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

#[path = "isolation.rs"]
mod isolation;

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

// Only these reviewed source bytes are eligible for additional shared-process
// execution. Never use an existing report or the old mixed-mode schedule.
const SHADOW_PACKS: [(&str, &str); 6] = [
    (
        "fortify_checked_wrapper_wave05.json",
        "f556a979c51ab1aafd2d570d5f352db2e6c5fcebf687e6de96f3bfe03adaa5f8",
    ),
    (
        "fortify_checked_wrapper_wave06.json",
        "3711b30f4b5f0340c45419f79b4e3012a4c160a694fc3b1842d8ca9ac7f1f606",
    ),
    (
        "iconv_phase1.json",
        "bbf31bfe15d7d6f5d428ad2c72b5329b10c29fc4f449e6f502ce9759c4cb2b6a",
    ),
    (
        "loader_edges.json",
        "a3f43b084faee65b4bfa0784068bdaf9a1a254bf04b27b2b4cbd488c87e1ca51",
    ),
    (
        "stdio_libio_wave02.json",
        "0fdebc49ae35620bb33c5510fa6f3ab69776369edbd9a523e769256a53a8809c",
    ),
    (
        "time_clock_wave01.json",
        "1f30a195b50fa3ade47427a82945e4c5154855e3553c15a91f01845da1af0890",
    ),
];

fn shadow_inputs(dir: &std::path::Path) -> Result<Vec<FixtureSet>, String> {
    use sha2::{Digest, Sha256};

    let mut sets = Vec::new();
    for (name, hash) in SHADOW_PACKS {
        let path = dir.join(name);
        if !path.is_file() || path.metadata().map_err(|e| e.to_string())?.len() > 65536 {
            return Err(format!("missing or oversized shadow input {name}"));
        }
        let input = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        if crate::verify::hex_digest(&Sha256::digest(input.as_bytes())) != hash {
            return Err(format!("changed shadow input {name}, use --isolate alone"));
        }
        let mut set = FixtureSet::from_json(&input).map_err(|e| e.to_string())?;
        if name == "loader_edges.json" {
            // No host semantics can be inferred for a second close. Withhold
            // these before *any* child, including the reference, can run them.
            set.cases.retain(|c| c.function != "dlclose");
        }
        sets.push(set);
    }
    let cases = sets.iter().flat_map(|s| &s.cases);
    if cases.clone().count() != 99
        || cases.clone().filter(|c| c.mode == "strict").count() != 55
        || cases.filter(|c| c.mode == "hardened").count() != 44
    {
        return Err("unexpected shadow case inventory".into());
    }
    Ok(sets)
}

const SHADOW_CAMPAIGN: &str = "isolation-shadow";

struct Trial {
    rows: Vec<VerificationResult>,
    // Raw adapter results, before rendering or numeric tolerance. Keep errno
    // and handle values. Only the validated transport identity is run-local.
    semantics: Vec<serde_json::Value>,
}

impl Trial {
    fn matches_reference(&self, offset: usize, reference: &Self, index: usize) -> bool {
        self.rows[offset].passed && self.semantics[offset] == reference.semantics[index]
    }

    fn output_failure(&self, offset: usize, reference: &Self, index: usize) -> bool {
        let row = &self.rows[offset];
        if row.passed
            || row.first_failing_field != Some(crate::verify::FailureField::Output)
            || row.host_parity == Some(false)
            || !row.errno_check.is_some_and(|e| e.passed())
        {
            return false;
        }
        // Even a passing errno verdict can hide a changed raw handle or
        // provider. Only the implementation output may differ.
        let mut expected = reference.semantics[index].clone();
        expected["impl_output"] = self.semantics[offset]["impl_output"].clone();
        expected == self.semantics[offset]
    }
}

/// Both iconv adapters run synchronously on the Linux CLI child's main thread.
/// Check the witness before normalizing run-local IDs for shadow comparisons.
fn valid_iconv_child(obs: &frankenlibc_fixture_exec::ObservedExecution) -> bool {
    let (Some(process), Some(call)) = (obs.runtime_mode.as_deref(), obs.observation) else {
        return false;
    };
    process.pid != 0
        && call.thread_id.and_then(|id| u32::try_from(id).ok()) == Some(process.pid)
        && call.provider == frankenlibc_fixture_exec::ErrorProvider::FrankenlibcAbi
        && call.errno_before == Some(0)
        && call.errno_after.is_some()
        && call.return_value.is_some()
}

/// Matching raw addresses across processes cannot establish lifetime. Require
/// independent open and close evidence even when both trials look identical.
fn valid_iconv_lifetime(obs: &frankenlibc_fixture_exec::ObservedExecution) -> bool {
    use frankenlibc_fixture_exec::{ErrorChannel, ErrorProvider, IconvLifetime};

    let Some(open) = obs.observation else {
        return false;
    };
    if open.provider != ErrorProvider::FrankenlibcAbi
        || open.thread_id.is_none_or(|id| id <= 0)
        || open.errno_before != Some(0)
        || open.errno_after.is_none()
    {
        return false;
    }
    match (obs.run.impl_output.as_str(), open.return_value) {
        ("INVALID", Some(-1)) => {
            open.channel == ErrorChannel::Errno && obs.iconv_lifetime.is_none()
        }
        ("VALID_DESCRIPTOR", Some(handle)) if handle != 0 && handle != -1 => {
            open.channel == ErrorChannel::Unspecified
                && obs.iconv_lifetime
                    == Some(IconvLifetime {
                        registered: true,
                        close_return: 0,
                        released: true,
                        host_close_return: Some(0),
                    })
        }
        _ => false,
    }
}

#[test]
fn shadow_rejects_missing_or_inconsistent_iconv_lifetimes() -> Result<(), String> {
    let execute = |from: &str| {
        execute_observed_fixture_case(
            "iconv_open",
            &json!({"fromcode": from, "tocode": "UTF-16LE"}),
            "strict",
        )
    };
    let open = execute("UTF-8")?;
    assert!(valid_iconv_lifetime(&open));
    // Rust tests may run on a secondary thread. Model a child with known IDs
    // using the real operation's captured return value and errno.
    let mut child = open.clone();
    child.runtime_mode.as_mut().ok_or("missing process")?.pid = 17;
    for tid in [Some(17), Some(18), Some(0), Some(-1), None] {
        child.observation.as_mut().ok_or("missing open")?.thread_id = tid;
        assert_eq!(valid_iconv_child(&child), tid == Some(17));
    }
    let call = child.observation.as_mut().ok_or("missing open")?;
    call.thread_id = Some(17);
    call.provider = frankenlibc_fixture_exec::ErrorProvider::RustCore;
    assert!(!valid_iconv_child(&child));
    for (field, change) in [
        ("/observation/thread_id", json!(null)),
        ("/observation/errno_after", json!(null)),
        ("/observation/return_value", json!(null)),
        ("/observation/return_value", json!(-1)),
        ("/observation/return_value", json!(0)),
        ("/iconv_lifetime", json!(null)),
        ("/iconv_lifetime/registered", json!(false)),
        ("/iconv_lifetime/released", json!(false)),
        ("/iconv_lifetime/close_return", json!(-1)),
        ("/iconv_lifetime/host_close_return", json!(null)),
        ("/iconv_lifetime/host_close_return", json!(-1)),
    ] {
        let mut wire = json!(open);
        *wire.pointer_mut(field).ok_or("missing witness field")? = change;
        let invalid = serde_json::from_value(wire).map_err(|e| e.to_string())?;
        assert!(!valid_iconv_lifetime(&invalid), "{field}");
    }
    let mut failed = execute("NONEXISTENT-ENCODING")?;
    assert!(valid_iconv_lifetime(&failed));
    failed.iconv_lifetime = open.iconv_lifetime;
    assert!(!valid_iconv_lifetime(&failed));
    Ok(())
}

fn shadow_trial(
    sets: &[FixtureSet],
    isolated: bool,
    mut execute: impl FnMut(&FixtureCase, &str) -> CaseExecution,
    trials: &mut Vec<serde_json::Value>,
    processes: &mut std::collections::BTreeSet<u32>,
) -> Result<Trial, String> {
    let route = if isolated { "isolated" } else { "direct" };
    let mut semantics = Vec::new();
    let mut invalid_iconv = None;
    let start = Instant::now();
    let run = run_with_executor(SHADOW_CAMPAIGN, sets, route, |case, mode| {
        let result = execute(case, mode);
        if let CaseExecution::Completed(obs) = &result {
            if matches!(case.function.as_str(), "iconv" | "iconv_open") && !valid_iconv_child(obs) {
                invalid_iconv = Some(format!("invalid iconv child observation for {}", case.name));
            } else if case.function == "iconv_open" && !valid_iconv_lifetime(obs) {
                invalid_iconv = Some(format!("invalid iconv_open lifetime for {}", case.name));
            }
            let mut raw = obs.clone();
            raw.runtime_mode = None;
            if let Some(error) = &mut raw.observation {
                error.thread_id = error.thread_id.map(|_| 0);
            }
            semantics.push(json!(raw));
        }
        result
    });
    let duration_us = start.elapsed().as_micros();
    let rows = run.verification_results;
    trials.push(json!({
        "route": route, "dispatch": rows, "semantics": semantics, "duration_us": duration_us,
    }));
    validate_suite_evidence(&rows, &run.suite, isolated)?;
    if rows.len() != semantics.len() || rows.is_empty() {
        return Err("incomplete shadow execution".into());
    }
    if let Some(error) = invalid_iconv {
        return Err(error);
    }
    let mut streams = std::collections::BTreeMap::new();
    for row in &rows {
        let process = row.runtime_mode.as_deref().ok_or("missing process")?;
        let (pid, sequence) = streams.entry(&row.mode).or_insert((process.pid, 0u64));
        *sequence += 1;
        let request = crate::verify::child_request(
            process.pid,
            if isolated { 1 } else { *sequence },
            isolated,
            &row.symbol,
            &row.inputs,
            &row.mode,
        );
        if !process.matches(&row.mode)
            || process.child.as_ref() != Some(&request)
            || (!isolated && *pid != process.pid)
            || ((isolated || *sequence == 1) && !processes.insert(process.pid))
        {
            return Err(format!(
                "wrong process or dispatch order for {}",
                row.trace_id
            ));
        }
    }
    Ok(Trial { rows, semantics })
}

/// Run offline observations only. The factory supplies a fresh set of
/// mode-specific processes for every experiment. Isolation remains authoritative.
pub fn run_isolation_shadow<E>(
    dir: &std::path::Path,
    mut worker: impl FnMut(bool) -> Result<E, String>,
) -> Result<serde_json::Value, String>
where
    E: FnMut(&FixtureCase, &str) -> CaseExecution,
{
    use crate::verify::{ErrorVerdict, harness_sha256, hex_digest};
    use sha2::{Digest, Sha256};
    use std::collections::BTreeSet;

    if !cfg!(target_os = "linux") {
        return Err("unsupported shadow target, use --isolate alone".into());
    }
    let binary = harness_sha256().ok_or("shadow requires Linux procfs, use --isolate alone")?;
    let sets = shadow_inputs(dir)?;
    let mut trials = Vec::new();
    let mut processes = BTreeSet::new();
    let mut reductions = Vec::new();
    let mut remaining = isolation::MAX_REDUCTION_DISPATCHES;
    let identity = json!({
        "binary_sha256": binary, "sources": SHADOW_PACKS,
        "arch": std::env::consts::ARCH, "os": std::env::consts::OS,
        "debug_assertions": cfg!(debug_assertions),
        "asupersync_tooling": true, "frankentui_ui": cfg!(feature = "frankentui-ui"),
    });
    let mut report = json!({
        "diagnostic_only": true, "release_eligible": false, "reference": "isolated",
        "identity": identity, "case_count": 99,
        "model": "one shared process per observed mode plus isolated singletons",
        "scope": "ten reviewed pairs and deletion trials on unexplained same-mode output failures",
        "withheld": ["dlclose_double_close_strict", "dlclose_double_close_hardened"],
    });
    let attempt = (|| -> Result<(), String> {
        let reference = shadow_trial(&sets, true, worker(true)?, &mut trials, &mut processes)?;
        let rows = &reference.rows;
        let ids: Vec<_> = rows.iter().map(|r| r.trace_id.as_str()).collect();
        if ids.len() != 99
            || ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
            || rows.iter().any(|r| !r.passed)
        {
            return Err("missing, duplicate or failing isolated reference".into());
        }
        let mut denials = rows.iter().filter(|r| {
            r.mode == "hardened" && r.symbol == "iconv" && r.case_name.ends_with("_denied")
        });
        if denials.clone().count() != 2
            || !denials.all(|r| {
                r.errno_check.is_some_and(|c| {
                    c.verdict == ErrorVerdict::Matched
                        && c.observed_errno() == Some(22)
                        && c.observation.and_then(|o| o.return_value) == Some(-1)
                })
            })
        {
            return Err("missing observed hardened iconv errno".into());
        }

        // Select by identity and require the actual orchestrator order. The
        // caller's requested order cannot stand in for observed dispatch.
        let mut replay = |indices: &[usize], isolated| -> Result<Trial, String> {
            let expected: Vec<_> = indices.iter().map(|&i| ids[i]).collect();
            let mut subset = sets.clone();
            for set in &mut subset {
                set.cases.retain(|c| {
                    expected.contains(&c.trace_id(SHADOW_CAMPAIGN, &set.family, &c.mode).as_str())
                });
            }
            subset.retain(|s| !s.cases.is_empty());
            let trial = shadow_trial(
                &subset,
                isolated,
                worker(isolated)?,
                &mut trials,
                &mut processes,
            )?;
            if trial.rows.iter().map(|r| r.trace_id.as_str()).ne(expected) {
                return Err("changed shadow dispatch order".into());
            }
            Ok(trial)
        };
        let modes: Vec<_> = rows.iter().map(|r| r.mode.as_str()).collect();
        let all: Vec<_> = (0..rows.len()).collect();
        let grouped = replay(&all, false)?;
        let grouped_differences: Vec<_> = all
            .iter()
            .copied()
            .filter(|&i| !grouped.matches_reference(i, &reference, i))
            .collect();
        report["grouped_differences"] = json!(grouped_differences);
        let mut conflicts = Vec::new();
        let mut explained = BTreeSet::new();
        let mut reviewed = BTreeSet::new();
        for mode in ["strict", "hardened"] {
            let position = |symbol: &str| {
                rows.iter()
                    .position(|r| r.mode == mode && r.symbol == symbol)
                    .ok_or_else(|| format!("missing {mode} {symbol}"))
            };
            for (a, b) in [
                ("__printf_chk", "__wprintf_chk"),
                ("__vprintf_chk", "__vwprintf_chk"),
                ("__isoc99_vscanf", "__isoc99_wscanf"),
                ("ctime", "environ"),
                ("ctime_r", "environ"),
            ] {
                let pair = [position(a)?, position(b)?];
                reviewed.insert(pair);
                let trial = replay(&pair, false)?;
                if !trial.matches_reference(0, &reference, pair[0]) {
                    return Err(format!("changed predecessor {mode} {a}"));
                }
                if trial.matches_reference(1, &reference, pair[1]) {
                    continue;
                }
                if !trial.output_failure(1, &reference, pair[1]) {
                    return Err(format!("unclassified interaction {mode} {a} -> {b}"));
                }
                // Deleting either vertex must restore its counterpart in a
                // fresh stream of the same type, independently of --isolate.
                for v in pair {
                    let single = replay(&[v], false)?;
                    if !single.matches_reference(0, &reference, v) {
                        return Err(format!("unresolved singleton {}", ids[v]));
                    }
                }
                // Sharing a target symbol alone cannot explain a different
                // grouped failure (including a different raw return value).
                if grouped.output_failure(pair[1], &reference, pair[1])
                    && trial.semantics[1] == grouped.semantics[pair[1]]
                {
                    explained.insert(pair[1]);
                }
                conflicts.push(pair.to_vec());
            }
        }
        for &target in &grouped_differences {
            if explained.contains(&target) || !grouped.output_failure(target, &reference, target) {
                continue;
            }
            // Only admit stable predecessors. If this drops a necessary
            // interaction, the first fresh reproduction fails closed.
            let prefix: Vec<_> = (0..target)
                .filter(|&i| {
                    modes[i] == modes[target] && grouped.matches_reference(i, &reference, i)
                })
                .chain([target])
                .collect();
            let mut probes = Vec::new();
            let result = isolation::reduce_conflict(&modes, &prefix, &mut remaining, |cases| {
                probes.push(cases.to_vec());
                let trial = replay(cases, false)?;
                for (offset, &i) in cases.iter().enumerate() {
                    if trial.matches_reference(offset, &reference, i) {
                        continue;
                    }
                    if i == target
                        && trial.output_failure(offset, &reference, target)
                        && trial.semantics[offset] == grouped.semantics[target]
                    {
                        return Ok(true);
                    }
                    return Err(format!("unexpected reduction result for {}", ids[i]));
                }
                Ok(false)
            });
            reductions.push(json!({
                "target": target, "prefix": prefix, "probes": probes,
                "conflict": result.as_ref().ok(), "error": result.as_ref().err(),
            }));
            let edge = result?;
            if let &[a, b] = edge.as_slice()
                && reviewed.contains(&[a, b])
            {
                return Err(format!(
                    "inconsistent repeated interaction for {}",
                    ids[target]
                ));
            }
            conflicts.push(edge);
            explained.insert(target);
        }
        conflicts.sort_unstable();
        report["conflicts"] = json!(conflicts);
        let start = Instant::now();
        let planned = isolation::schedule(&modes, &conflicts);
        report["planning_us"] = json!(start.elapsed().as_micros());
        let plan = planned?;
        let schedule = json!({
            "dispatch_order": ids, "shared": plan.shared, "singletons": plan.singletons,
            "disjoint_conflicts": plan.disjoint,
            "bounds_equal": plan.disjoint.len() == plan.singletons.len(),
        });
        let context = json!([identity, modes, conflicts, schedule]);
        report["schedule_sha256"] =
            json!(hex_digest(&Sha256::digest(context.to_string().as_bytes())));
        report["schedule"] = schedule;
        // Compare batching the selected cases together separately from
        // the one-shared-stream-plus-singletons model certified above.
        let mut regrouped_differences = Vec::new();
        if !plan.singletons.is_empty() {
            let regrouped = replay(&plan.singletons, false)?;
            for (offset, &i) in plan.singletons.iter().enumerate() {
                if !regrouped.matches_reference(offset, &reference, i) {
                    regrouped_differences.push(ids[i]);
                }
            }
        }
        report["regrouped_differences"] = json!(regrouped_differences);
        let mut differences = Vec::new();
        for (batch, isolated) in [
            (&plan.shared[0], false),
            (&plan.shared[1], false),
            (&plan.singletons, true),
        ] {
            if batch.is_empty() {
                continue;
            }
            let trial = replay(batch, isolated)?;
            for (offset, &i) in batch.iter().enumerate() {
                if !trial.matches_reference(offset, &reference, i) {
                    differences.push(ids[i]);
                }
            }
        }
        report["differences"] = json!(differences);
        if !differences.is_empty() {
            return Err("shadow differs from full isolation".into());
        }
        if !regrouped_differences.is_empty() {
            return Err("regrouped cases differ from full isolation".into());
        }
        if grouped_differences.iter().any(|i| !explained.contains(i)) {
            return Err("unexplained grouped difference".into());
        }
        Ok(())
    })();
    report["reductions"] = json!(reductions);
    report["reduction_dispatches"] = json!(isolation::MAX_REDUCTION_DISPATCHES - remaining);
    report["fallback"] = json!(attempt.err());
    report["trials"] = serde_json::Value::Array(trials);
    Ok(report)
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
    let passed = rows.iter().filter(|row| row.passed).count();
    if suite.passed != passed || suite.failed != rows.len() - passed || suite.skipped != 0 {
        return Err(format!("inconsistent {route} suite counts"));
    }
    for (row, item) in rows.iter().zip(&suite.results) {
        let invalid = |field: &str| format!("{}: inconsistent {route} {field}", row.trace_id);
        let message = (!row.passed).then(|| row.diff.as_deref().unwrap_or("mismatch"));
        if item.test_id != row.trace_id
            || item.test_name != row.case_name
            || item.category != category_for_family(&row.family)
            || item.expected != row.expected
            || item.result.passed != row.passed
            || item.result.message.as_deref() != message
            || item.result.duration_ms.is_none()
        {
            return Err(invalid("suite row"));
        }
        let [meta, inputs, outcome] = item.result.checkpoints.as_slice() else {
            return Err(invalid("checkpoint count"));
        };
        let Some(case_name) = meta.data["case"].as_str() else {
            return Err(invalid("missing case name"));
        };
        if meta.name != "meta"
            || meta.data["trace_id"] != row.trace_id
            || row.trace_id
                != format!(
                    "{}::{}::{}::{}::{case_name}",
                    row.campaign, row.family, row.symbol, row.mode
                )
            || meta.data["campaign"] != row.campaign
            || meta.data["family"] != row.family
            || meta.data["function"] != row.symbol
            || meta.data["spec_section"] != row.spec_section
            || meta.data["mode"] != row.mode
            || meta.data["route"] != route
            || meta.data["category"] != json!(item.category)
            || inputs.name != "inputs"
            || inputs.data["inputs"] != row.inputs
        {
            return Err(invalid("checkpoint identity"));
        }
        let diagnostic = if let Some(check) = row.errno_check {
            if outcome.name != "execution"
                || inputs.data["expected_errno"] != check.expected
                || outcome.data["impl_output"] != row.actual
                || outcome.data["errno_check"] != json!(check)
                || outcome.data.get("host_output") != Some(&json!(row.host_output))
                || outcome.data.get("host_parity") != Some(&json!(row.host_parity))
                || outcome.data.get("host_observation") != Some(&json!(row.host_observation))
                || outcome.data.get("runtime_mode") != Some(&json!(row.runtime_mode))
                || outcome.data.get("printf_check") != Some(&json!(row.printf_check))
                || outcome.data.get("first_failing_field") != Some(&json!(row.first_failing_field))
                || outcome.data.get("diff") != Some(&json!(row.diff))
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
