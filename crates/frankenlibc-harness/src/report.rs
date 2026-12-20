//! Report generation for conformance results.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::conformance_matrix::{ConformanceCaseRow, ConformanceMatrixReport, FixtureCounts};
use crate::verify::{VerificationResult, VerificationSummary};
use crate::{FixtureCase, FixtureSet};

/// A conformance report combining verification and traceability data.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConformanceReport {
    /// Report title.
    pub title: String,
    /// Runtime mode tested (strict or hardened).
    pub mode: String,
    /// Timestamp (UTC).
    pub timestamp: String,
    /// Fixture inputs and executions, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_counts: Option<FixtureCounts>,
    /// Verification summary.
    pub summary: VerificationSummary,
}

impl ConformanceReport {
    /// Render the report as markdown.
    #[must_use]
    pub fn to_markdown(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("# {}\n\n", self.title));
        out.push_str(&format!("- Mode: {}\n", self.mode));
        out.push_str(&format!("- Timestamp: {}\n", self.timestamp));
        if let Some(counts) = self.fixture_counts {
            out.push_str(&counts.to_markdown());
        }
        out.push_str(&format!("- Total: {}\n", self.summary.total));
        out.push_str(&format!("- Passed: {}\n", self.summary.passed));
        out.push_str(&format!("- Failed: {}\n\n", self.summary.failed));

        out.push_str("## Host comparisons\n\n");
        out.push_str("A library and version identify a replayed reference. Unverified comparisons lack that provider check. Missing comparisons do not affect fixture-only results.\n\n");
        out.push_str("| Family | Mode | Provider | Agreed | Differed | Missing | Agreement |\n");
        out.push_str("|--------|------|----------|-------:|---------:|--------:|----------:|\n");
        for group in aggregate_host_parity_by_family(&self.summary.results) {
            let rate = group
                .parity_pct
                .map_or_else(|| "n/a".to_string(), |p| format!("{p:.2}%"));
            out.push_str(&format!(
                "| {} | {} | {} | {} | {} | {} | {rate} |\n",
                group.family,
                group.mode,
                group.provider,
                group.parity_true,
                group.parity_false,
                group.parity_missing,
            ));
        }
        out.push_str("\n## Fixture results\n\n");
        out.push_str("| Trace | Family | Symbol | Mode | Case | Spec | Host Parity | Status |\n");
        out.push_str("|-------|--------|--------|------|------|------|-------------|--------|\n");
        for r in &self.summary.results {
            let status = if r.passed { "PASS" } else { "FAIL" };
            let host_parity = r
                .observed_host_parity()
                .map(|value| value.to_string())
                .unwrap_or_else(|| "n/a".to_string());
            out.push_str(&format!(
                "| `{}` | {} | {} | {} | {} | {} | {} | {} |\n",
                r.trace_id,
                r.family,
                r.symbol,
                r.mode,
                r.case_name,
                r.spec_section,
                host_parity,
                status
            ));
        }
        out
    }

    /// Render the report as JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|e| format!("{{\"error\": \"{e}\"}}"))
    }
}

/// Missing-link diagnostic for decision traceability aggregation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecisionTraceFinding {
    pub trace_id: String,
    pub symbol: Option<String>,
    pub reason: String,
}

/// Aggregated explainability report over JSONL structured logs.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct DecisionTraceReport {
    pub total_events: usize,
    pub decision_events: usize,
    pub explainable_decision_events: usize,
    pub missing_explainability: usize,
    pub findings: Vec<DecisionTraceFinding>,
}

impl DecisionTraceReport {
    /// Build an explainability report from JSONL content.
    #[must_use]
    pub fn from_jsonl_str(jsonl: &str) -> Self {
        let mut report = Self {
            total_events: 0,
            decision_events: 0,
            explainable_decision_events: 0,
            missing_explainability: 0,
            findings: Vec::new(),
        };

        for (line_no, raw) in jsonl.lines().enumerate() {
            let line = raw.trim();
            if line.is_empty() {
                continue;
            }
            report.total_events += 1;

            let value: serde_json::Value = match serde_json::from_str(line) {
                Ok(v) => v,
                Err(err) => {
                    report.missing_explainability += 1;
                    report.findings.push(DecisionTraceFinding {
                        trace_id: "<invalid-json>".to_string(),
                        symbol: None,
                        reason: format!("line {} invalid JSON: {}", line_no + 1, err),
                    });
                    continue;
                }
            };

            let Some(obj) = value.as_object() else {
                report.missing_explainability += 1;
                report.findings.push(DecisionTraceFinding {
                    trace_id: "<invalid-object>".to_string(),
                    symbol: None,
                    reason: format!("line {} is not a JSON object", line_no + 1),
                });
                continue;
            };

            let is_runtime_decision_event = obj
                .get("event")
                .and_then(|v| v.as_str())
                .is_some_and(|e| e == "runtime_decision");
            if !is_runtime_decision_event {
                continue;
            }
            report.decision_events += 1;

            let trace_id = obj
                .get("trace_id")
                .and_then(|v| v.as_str())
                .unwrap_or("<missing-trace-id>")
                .to_string();
            let symbol = obj
                .get("symbol")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);

            if obj.get("decision").is_none() {
                report.missing_explainability += 1;
                report.findings.push(DecisionTraceFinding {
                    trace_id,
                    symbol,
                    reason: "missing fields: decision".to_string(),
                });
                continue;
            }

            let mut missing = Vec::new();
            if obj
                .get("trace_id")
                .and_then(|v| v.as_str())
                .is_none_or(str::is_empty)
            {
                missing.push("trace_id");
            }
            if obj
                .get("symbol")
                .and_then(|v| v.as_str())
                .is_none_or(str::is_empty)
            {
                missing.push("symbol");
            }
            if obj
                .get("span_id")
                .and_then(|v| v.as_str())
                .is_none_or(str::is_empty)
            {
                missing.push("span_id");
            }
            if obj
                .get("parent_span_id")
                .and_then(|v| v.as_str())
                .is_none_or(str::is_empty)
            {
                missing.push("parent_span_id");
            }
            match obj.get("decision_id").and_then(|v| v.as_u64()) {
                Some(0) | None => missing.push("decision_id"),
                Some(_) => {}
            }
            if obj
                .get("controller_id")
                .and_then(|v| v.as_str())
                .is_none_or(str::is_empty)
            {
                missing.push("controller_id");
            }
            match obj.get("decision_action").and_then(|v| v.as_str()) {
                Some(action) if ["Allow", "FullValidate", "Repair", "Deny"].contains(&action) => {}
                Some(_) | None => missing.push("decision_action"),
            }
            if !obj
                .get("risk_inputs")
                .is_some_and(serde_json::Value::is_object)
            {
                missing.push("risk_inputs");
            }

            if missing.is_empty() {
                report.explainable_decision_events += 1;
            } else {
                report.missing_explainability += 1;
                report.findings.push(DecisionTraceFinding {
                    trace_id,
                    symbol,
                    reason: format!("missing fields: {}", missing.join(", ")),
                });
            }
        }

        report
    }

    /// True when every decision event has complete explainability context.
    #[must_use]
    pub const fn fully_explainable(&self) -> bool {
        self.missing_explainability == 0
    }
}

/// Taxonomy count summary derived from support matrix symbols.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RealityCounts {
    pub implemented: u64,
    pub raw_syscall: u64,
    pub wraps_host_libc: u64,
    pub glibc_call_through: u64,
    pub stub: u64,
}

const REALITY_REPORT_SCHEMA_VERSION: &str = "v1";

/// Machine-readable single source-of-truth report for docs reality tables.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RealityReport {
    pub schema_version: String,
    pub generated_at_utc: String,
    pub source_commit: String,
    pub total_exported: u64,
    pub counts: RealityCounts,
    pub stubs: Vec<String>,
}

impl RealityReport {
    /// Build report from support_matrix JSON bytes.
    pub fn from_support_matrix_json_str(json: &str) -> Result<Self, String> {
        let matrix: serde_json::Value = serde_json::from_str(json)
            .map_err(|err| format!("invalid support matrix JSON: {err}"))?;

        let generated_at_utc = matrix["generated_at_utc"]
            .as_str()
            .ok_or("missing generated_at_utc in support matrix")?
            .to_string();
        let source_commit = matrix["source_commit"]
            .as_str()
            .ok_or("missing source_commit in support matrix")?
            .to_string();
        if !matches!(source_commit.len(), 40 | 64)
            || !source_commit.bytes().all(|byte| byte.is_ascii_hexdigit())
        {
            return Err(
                "support matrix source_commit must be a full 40- or 64-character Git object ID"
                    .to_string(),
            );
        }
        let total_exported = matrix["total_exported"]
            .as_u64()
            .ok_or("missing total_exported in support matrix")?;

        let symbols = matrix["symbols"]
            .as_array()
            .ok_or("missing symbols[] in support matrix")?;
        let symbol_count = u64::try_from(symbols.len())
            .map_err(|_| "support matrix symbols[] length does not fit u64".to_string())?;
        if symbol_count != total_exported {
            return Err(format!(
                "support matrix total_exported ({total_exported}) does not match symbols[] length ({symbol_count})"
            ));
        }

        let mut stubs = Vec::new();
        let mut implemented = 0u64;
        let mut raw_syscall = 0u64;
        let mut wraps_host_libc = 0u64;
        let mut glibc_call_through = 0u64;
        let mut stub = 0u64;

        for sym in symbols {
            let status = sym["status"].as_str().ok_or("symbol missing status")?;
            let symbol_name = sym["symbol"].as_str().ok_or("symbol missing symbol name")?;
            match status {
                "Implemented" => implemented += 1,
                "RawSyscall" => raw_syscall += 1,
                "WrapsHostLibc" => wraps_host_libc += 1,
                "GlibcCallThrough" => glibc_call_through += 1,
                "Stub" => {
                    stub += 1;
                    stubs.push(symbol_name.to_string());
                }
                _ => {
                    return Err(format!(
                        "unknown support status '{status}' for symbol '{symbol_name}'"
                    ));
                }
            }
        }

        stubs.sort();

        let computed_total =
            implemented + raw_syscall + wraps_host_libc + glibc_call_through + stub;
        if computed_total != total_exported {
            return Err(format!(
                "support matrix status totals ({computed_total}) do not match total_exported ({total_exported})"
            ));
        }

        Ok(Self {
            schema_version: REALITY_REPORT_SCHEMA_VERSION.to_string(),
            generated_at_utc,
            source_commit,
            total_exported,
            counts: RealityCounts {
                implemented,
                raw_syscall,
                wraps_host_libc,
                glibc_call_through,
                stub,
            },
            stubs,
        })
    }

    /// Build report from support_matrix file on disk.
    pub fn from_support_matrix_path(path: &Path) -> Result<Self, String> {
        let json = std::fs::read_to_string(path)
            .map_err(|err| format!("failed reading support matrix '{}': {err}", path.display()))?;
        Self::from_support_matrix_json_str(&json)
    }

    /// Render report as pretty JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
    }
}

/// Per-category fixture-case counts used for POSIX conformance coverage quality.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PosixCaseCategoryCounts {
    pub normal: u64,
    pub boundary: u64,
    pub error: u64,
    pub other: u64,
}

impl PosixCaseCategoryCounts {
    #[must_use]
    pub const fn all_core_categories_present(&self) -> bool {
        self.normal > 0 && self.boundary > 0 && self.error > 0
    }

    #[must_use]
    pub const fn total(&self) -> u64 {
        self.normal + self.boundary + self.error + self.other
    }
}

/// Execution-status counts from conformance matrix rows.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Default)]
pub struct PosixExecutionCounts {
    pub total: u64,
    pub pass: u64,
    pub fail: u64,
    pub error: u64,
    pub timeout: u64,
    pub crash: u64,
}

impl PosixExecutionCounts {
    #[must_use]
    pub const fn has_failures(&self) -> bool {
        self.fail > 0 || self.error > 0 || self.timeout > 0 || self.crash > 0
    }
}

/// Per-symbol POSIX conformance coverage row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PosixSymbolCoverageRow {
    pub symbol: String,
    pub status: String,
    pub module: String,
    pub case_count: u64,
    pub strict_cases: u64,
    pub hardened_cases: u64,
    pub has_errno_case: bool,
    pub spec_sections: Vec<String>,
    pub categories: PosixCaseCategoryCounts,
    pub execution: PosixExecutionCounts,
    pub quality_flags: Vec<String>,
}

/// Summary section for POSIX conformance coverage report.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PosixConformanceSummary {
    pub total_exported: u64,
    pub eligible_symbols: u64,
    pub symbols_with_cases: u64,
    pub symbols_with_all_core_categories: u64,
    pub symbols_with_errno_case: u64,
    pub symbols_with_missing_spec_traceability: u64,
    pub symbols_with_execution_failures: u64,
    pub total_fixture_cases: u64,
    pub total_execution_cases: u64,
}

/// Machine-readable report for bd-18qq.7 POSIX conformance campaign.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PosixConformanceReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_counts: Option<FixtureCounts>,
    pub schema_version: String,
    pub bead: String,
    pub generated_at_utc: String,
    pub summary: PosixConformanceSummary,
    #[serde(default)]
    pub input_sha256: BTreeMap<String, String>,
    pub symbols: Vec<PosixSymbolCoverageRow>,
}

#[derive(Debug, Default)]
struct FixtureSymbolAggregate {
    case_count: u64,
    strict_cases: u64,
    hardened_cases: u64,
    has_errno_case: bool,
    spec_sections: BTreeSet<String>,
    categories: PosixCaseCategoryCounts,
}

impl PosixConformanceReport {
    /// Build report from on-disk support matrix + fixture directory + conformance matrix.
    pub fn from_paths(
        support_matrix_path: &Path,
        fixture_dir: &Path,
        conformance_matrix_path: &Path,
    ) -> Result<Self, String> {
        let support_matrix_json = std::fs::read_to_string(support_matrix_path).map_err(|err| {
            format!(
                "failed reading support matrix '{}': {err}",
                support_matrix_path.display()
            )
        })?;
        let conformance_matrix_json =
            std::fs::read_to_string(conformance_matrix_path).map_err(|err| {
                format!(
                    "failed reading conformance matrix '{}': {err}",
                    conformance_matrix_path.display()
                )
            })?;
        let mut inputs = input_digests(
            support_matrix_path,
            &support_matrix_json,
            conformance_matrix_path,
            &conformance_matrix_json,
        );
        let fixture_sets = load_fixture_sets_from_dir(fixture_dir, &mut inputs)?;
        let mut report = Self::from_inputs(
            &support_matrix_json,
            &fixture_sets,
            &conformance_matrix_json,
        )?;
        report.input_sha256 = inputs;
        Ok(report)
    }

    /// Build report from parsed fixture sets and raw JSON blobs.
    pub fn from_inputs(
        support_matrix_json: &str,
        fixture_sets: &[FixtureSet],
        conformance_matrix_json: &str,
    ) -> Result<Self, String> {
        let support_value: serde_json::Value = serde_json::from_str(support_matrix_json)
            .map_err(|err| format!("invalid support matrix JSON: {err}"))?;
        let generated_at_utc = support_value["generated_at_utc"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();
        let total_exported = support_value["total_exported"]
            .as_u64()
            .ok_or("missing total_exported in support matrix")?;
        let support_symbols = support_value["symbols"]
            .as_array()
            .ok_or("missing symbols[] in support matrix")?;

        let mut eligible_symbols: Vec<(String, String, String)> = Vec::new();
        for symbol_row in support_symbols {
            let symbol = symbol_row["symbol"]
                .as_str()
                .ok_or("support matrix symbol row missing symbol")?;
            let status = symbol_row["status"]
                .as_str()
                .ok_or("support matrix symbol row missing status")?;
            let module = symbol_row["module"].as_str().unwrap_or("unknown");
            if status == "Implemented" || status == "RawSyscall" {
                eligible_symbols.push((symbol.to_string(), status.to_string(), module.to_string()));
            }
        }
        eligible_symbols.sort_by(|a, b| a.0.cmp(&b.0));

        let mut fixture_by_symbol: BTreeMap<String, FixtureSymbolAggregate> = BTreeMap::new();
        for fixture_set in fixture_sets {
            for case in &fixture_set.cases {
                let agg = fixture_by_symbol.entry(case.function.clone()).or_default();
                agg.case_count = agg.case_count.saturating_add(1);
                if case.mode.eq_ignore_ascii_case("strict")
                    || case.mode.eq_ignore_ascii_case("both")
                {
                    agg.strict_cases = agg.strict_cases.saturating_add(1);
                }
                if case.mode.eq_ignore_ascii_case("hardened")
                    || case.mode.eq_ignore_ascii_case("both")
                {
                    agg.hardened_cases = agg.hardened_cases.saturating_add(1);
                }
                if case.expected_errno != 0 {
                    agg.has_errno_case = true;
                }
                let spec_section = case.spec_section.trim();
                if !spec_section.is_empty() {
                    agg.spec_sections.insert(spec_section.to_string());
                }
                match classify_posix_case(case) {
                    PosixCaseClass::Normal => {
                        agg.categories.normal = agg.categories.normal.saturating_add(1)
                    }
                    PosixCaseClass::Boundary => {
                        agg.categories.boundary = agg.categories.boundary.saturating_add(1)
                    }
                    PosixCaseClass::Error => {
                        agg.categories.error = agg.categories.error.saturating_add(1)
                    }
                    PosixCaseClass::Other => {
                        agg.categories.other = agg.categories.other.saturating_add(1)
                    }
                }
            }
        }

        let matrix: ConformanceMatrixReport = serde_json::from_str(conformance_matrix_json)
            .map_err(|err| format!("invalid conformance matrix JSON: {err}"))?;
        let mut execution_by_symbol: BTreeMap<String, PosixExecutionCounts> = BTreeMap::new();
        for case in &matrix.cases {
            let counts = execution_by_symbol.entry(case.symbol.clone()).or_default();
            counts.total = counts.total.saturating_add(1);
            match case.status.as_str() {
                "pass" => counts.pass = counts.pass.saturating_add(1),
                "fail" => counts.fail = counts.fail.saturating_add(1),
                "error" => counts.error = counts.error.saturating_add(1),
                "timeout" => counts.timeout = counts.timeout.saturating_add(1),
                "crash" => counts.crash = counts.crash.saturating_add(1),
                _ => {}
            }
        }

        let mut rows = Vec::with_capacity(eligible_symbols.len());
        for (symbol, status, module) in eligible_symbols {
            let fixture = fixture_by_symbol.remove(&symbol).unwrap_or_default();
            let execution = execution_by_symbol.remove(&symbol).unwrap_or_default();
            let spec_sections: Vec<String> = fixture.spec_sections.into_iter().collect();

            let mut quality_flags = Vec::new();
            if fixture.case_count == 0 {
                quality_flags.push(String::from("missing_fixture_cases"));
            }
            if fixture.strict_cases == 0 {
                quality_flags.push(String::from("missing_strict_case"));
            }
            if fixture.hardened_cases == 0 {
                quality_flags.push(String::from("missing_hardened_case"));
            }
            if fixture.categories.normal == 0 {
                quality_flags.push(String::from("missing_normal_case"));
            }
            if fixture.categories.boundary == 0 {
                quality_flags.push(String::from("missing_boundary_case"));
            }
            if fixture.categories.error == 0 {
                quality_flags.push(String::from("missing_error_case"));
            }
            if !fixture.has_errno_case {
                quality_flags.push(String::from("missing_errno_case"));
            }
            if spec_sections.is_empty() {
                quality_flags.push(String::from("missing_spec_traceability"));
            }
            if execution.has_failures() {
                quality_flags.push(String::from("execution_failures_present"));
            }

            rows.push(PosixSymbolCoverageRow {
                symbol,
                status,
                module,
                case_count: fixture.case_count,
                strict_cases: fixture.strict_cases,
                hardened_cases: fixture.hardened_cases,
                has_errno_case: fixture.has_errno_case,
                spec_sections,
                categories: fixture.categories,
                execution,
                quality_flags,
            });
        }

        rows.sort_by(|a, b| a.symbol.cmp(&b.symbol));

        let eligible_symbols =
            u64::try_from(rows.len()).map_err(|_| "eligible symbol count overflow".to_string())?;
        let symbols_with_cases =
            u64::try_from(rows.iter().filter(|row| row.case_count > 0).count()).unwrap_or(0);
        let symbols_with_all_core_categories = u64::try_from(
            rows.iter()
                .filter(|row| row.categories.all_core_categories_present())
                .count(),
        )
        .unwrap_or(0);
        let symbols_with_errno_case =
            u64::try_from(rows.iter().filter(|row| row.has_errno_case).count()).unwrap_or(0);
        let symbols_with_missing_spec_traceability = u64::try_from(
            rows.iter()
                .filter(|row| row.spec_sections.is_empty())
                .count(),
        )
        .unwrap_or(0);
        let symbols_with_execution_failures = u64::try_from(
            rows.iter()
                .filter(|row| row.execution.has_failures())
                .count(),
        )
        .unwrap_or(0);
        let total_fixture_cases = rows
            .iter()
            .fold(0u64, |acc, row| acc.saturating_add(row.case_count));
        let total_execution_cases = rows
            .iter()
            .fold(0u64, |acc, row| acc.saturating_add(row.execution.total));

        Ok(Self {
            fixture_counts: matrix.counts_for(fixture_sets),
            schema_version: "v1".to_string(),
            bead: "bd-18qq.7".to_string(),
            input_sha256: BTreeMap::new(),
            generated_at_utc,
            summary: PosixConformanceSummary {
                total_exported,
                eligible_symbols,
                symbols_with_cases,
                symbols_with_all_core_categories,
                symbols_with_errno_case,
                symbols_with_missing_spec_traceability,
                symbols_with_execution_failures,
                total_fixture_cases,
                total_execution_cases,
            },
            symbols: rows,
        })
    }

    /// Render report as pretty JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
    }
}

/// Summary section for POSIX obligation traceability coverage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PosixObligationSummary {
    pub total_exported: u64,
    pub tracked_symbols: u64,
    pub total_obligations: u64,
    pub covered_obligations: u64,
    /// Same-symbol support may include executions of unrelated test packs.
    #[serde(default)]
    pub obligations_with_symbol_support: u64,
    #[serde(default)]
    pub obligations_requiring_c_fixtures: u64,
    #[serde(default)]
    pub obligations_with_verified_c_fixtures: u64,
    pub mapped_without_execution: u64,
    pub obligations_with_execution_failures: u64,
    pub error_condition_obligations: u64,
    pub async_concurrency_obligations: u64,
    pub symbols_missing_any_mapping: u64,
    pub symbols_missing_execution_evidence: u64,
    pub symbols_missing_error_conditions: u64,
    pub symbols_missing_async_concurrency: u64,
}

/// Per-obligation traceability row.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PosixObligationRow {
    pub obligation_id: String,
    pub posix_ref: String,
    pub symbol: String,
    pub symbol_family: String,
    pub owner: String,
    pub support_status: String,
    /// Aggregate support for this symbol, including related Rust cases.
    pub coverage_state: String,
    /// All of the specifically mapped tests must execute to earn coverage.
    #[serde(default)]
    pub requirement_state: String,
    #[serde(default)]
    pub test_outcomes: BTreeMap<String, String>,
    pub obligation_kinds: Vec<String>,
    pub modes: Vec<String>,
    pub test_refs: Vec<String>,
    pub artifact_refs: Vec<String>,
    pub execution: PosixExecutionCounts,
}

/// Explicit gap row for symbols that lack obligation coverage.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PosixObligationGapRow {
    pub symbol: String,
    pub symbol_family: String,
    pub owner: String,
    pub support_status: String,
    pub mapped_posix_refs: Vec<String>,
    pub test_refs: Vec<String>,
    pub gap_reasons: Vec<String>,
}

/// Machine-readable report for bd-2tq.4 POSIX obligation mapping.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PosixObligationMatrixReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_counts: Option<FixtureCounts>,
    pub schema_version: String,
    pub bead: String,
    pub generated_at_utc: String,
    pub summary: PosixObligationSummary,
    #[serde(default)]
    pub input_sha256: BTreeMap<String, String>,
    /// Named program executions. A mapping to a program does not establish
    /// the provider or symbol version of every call made by that program.
    #[serde(default)]
    pub c_executions: BTreeMap<String, CFixtureExecution>,
    #[serde(default)]
    pub excluded_symbols: BTreeMap<String, String>,
    pub obligations: Vec<PosixObligationRow>,
    pub gaps: Vec<PosixObligationGapRow>,
}

/// Summary section for bd-2tq.5 errno/edge-case prioritization.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrnoEdgeCaseSummary {
    pub tracked_symbols: u64,
    pub total_edge_cases: u64,
    pub errno_cases: u64,
    pub covered_edge_cases: u64,
    pub failing_edge_cases: u64,
    pub execution_error_cases: u64,
    pub missing_execution_cases: u64,
    pub symbols_with_failures: u64,
}

/// One errno/edge-case differential row with an actionable triage template.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrnoEdgeCaseRow {
    pub priority_score: u64,
    pub trace_id: String,
    pub symbol: String,
    pub symbol_family: String,
    pub owner: String,
    pub support_status: String,
    pub runtime_mode: String,
    pub case_id: String,
    pub spec_section: String,
    pub edge_class: String,
    pub expected_output: String,
    pub actual_output: Option<String>,
    pub host_output: Option<String>,
    pub expected_errno: i32,
    pub actual_errno: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errno_check: Option<crate::verify::ErrnoCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_failing_field: Option<crate::verify::FailureField>,
    pub status: String,
    pub failure_kind: String,
    pub diff_ref: String,
    pub artifact_refs: Vec<String>,
    pub triage_steps: Vec<String>,
}

/// Machine-readable report for bd-2tq.5 errno + edge-case conformance expansion.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ErrnoEdgeCaseReport {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fixture_counts: Option<FixtureCounts>,
    pub schema_version: String,
    pub bead: String,
    pub generated_at_utc: String,
    pub summary: ErrnoEdgeCaseSummary,
    #[serde(default)]
    pub input_sha256: BTreeMap<String, String>,
    pub rows: Vec<ErrnoEdgeCaseRow>,
}

/// RC-WS5.4: Family-level host-parity summary for differential testing.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct FamilyHostParitySummary {
    /// Fixture family name.
    pub family: String,
    /// Strict and hardened outcomes are distinct executions.
    pub mode: String,
    /// Replayed library and symbol version, or the reason they are absent.
    pub provider: String,
    /// Total cases with host_parity data.
    pub total_with_parity: u64,
    /// Cases where our impl matched host glibc.
    pub parity_true: u64,
    /// Cases where our impl diverged from host glibc.
    pub parity_false: u64,
    /// Cases missing host_parity (unsupported functions).
    pub parity_missing: u64,
    /// Percentage among defined comparisons, absent when there were none.
    pub parity_pct: Option<f64>,
}

/// Separate replayed references from older comparisons and absent oracles.
/// The fixture loader rejects duplicate traces. Re-read reports can also
/// contain duplicates, so give an ambiguous trace no comparison credit.
pub fn aggregate_host_parity_by_family(
    results: &[VerificationResult],
) -> Vec<FamilyHostParitySummary> {
    let mut unique = BTreeMap::new();
    for r in results {
        unique
            .entry(r.trace_id.as_str())
            .and_modify(|entry| *entry = None)
            .or_insert(Some(r));
    }

    let mut groups = BTreeMap::new();
    for (trace_id, row) in unique {
        let (family, mode, provider, parity) = match row {
            Some(r) if !trace_id.trim().is_empty() => {
                let parity = r.observed_host_parity();
                let provider = match (parity, &r.host_observation) {
                    (Some(_), Some(call)) => format!("{} {}", call.library, call.symbol_version),
                    (Some(_), None) => "Unverified".into(),
                    (None, _) => "Unavailable".into(),
                };
                (r.family.as_str(), r.mode.as_str(), provider, parity)
            }
            _ => ("n/a", "n/a", "Ambiguous trace".into(), None),
        };
        let entry = groups
            .entry((family, mode, provider))
            .or_insert((0, 0, 0, 0));
        match parity {
            Some(true) => {
                entry.0 += 1;
                entry.1 += 1;
            }
            Some(false) => {
                entry.0 += 1;
                entry.2 += 1;
            }
            None => {
                entry.3 += 1;
            }
        }
    }

    groups
        .into_iter()
        .map(
            |((family, mode, provider), (total, parity_true, parity_false, parity_missing))| {
                let parity_pct = (total > 0).then(|| (parity_true as f64 / total as f64) * 100.0);
                FamilyHostParitySummary {
                    family: family.to_owned(),
                    mode: mode.to_owned(),
                    provider,
                    total_with_parity: total,
                    parity_true,
                    parity_false,
                    parity_missing,
                    parity_pct,
                }
            },
        )
        .collect()
}

#[derive(Debug, Clone)]
struct FixtureCatalogEntry {
    source: String,
    set: FixtureSet,
}

#[derive(Debug, Clone)]
struct SupportSymbolMetadata {
    status: String,
    module: String,
    family: String,
}

#[derive(Debug, Clone, Default)]
struct PosixObligationAggregate {
    symbol_family: String,
    owner: String,
    support_status: String,
    obligation_kinds: BTreeSet<String>,
    modes: BTreeSet<String>,
    test_refs: BTreeSet<String>,
    test_outcomes: BTreeMap<String, String>,
    artifact_refs: BTreeSet<String>,
    execution: PosixExecutionCounts,
}

#[derive(Debug, Deserialize, Default)]
struct CFixtureSpec {
    #[serde(default)]
    fixtures: Vec<CFixturePack>,
}

#[derive(Debug, Deserialize, Default)]
struct CFixturePack {
    id: String,
    source: String,
    #[serde(default)]
    tests: usize,
    #[serde(default)]
    require_direct_imports: bool,
    #[serde(default)]
    description: String,
    #[serde(default)]
    covered_symbols: Vec<String>,
    #[serde(default)]
    covered_modules: Vec<String>,
    #[serde(default)]
    spec_traceability: CFixtureTraceability,
    #[serde(default)]
    mode_expectations: BTreeMap<String, serde_json::Value>,
}

#[derive(Debug, Deserialize, Default)]
struct CFixtureTraceability {
    #[serde(default)]
    posix: Vec<String>,
}

/// Identifies an executed fixture and the library preloaded for that process.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CFixtureExecution {
    pub trace_id: String,
    pub source_sha256: String,
    pub binary_sha256: String,
    pub preload_sha256: String,
    /// Keep imports (possibly versioned) distinct from exports. Neither
    /// table alone is evidence of a call or its resolved implementation.
    pub imports: Vec<String>,
    pub candidate_exports: Vec<String>,
}

#[derive(Deserialize)]
struct CRun {
    run_id: String,
    bead_id: String,
    lib_path: String,
    lib_sha256: String,
    spec_sha256: String,
    runner_sha256: String,
    allocator_header_sha256: String,
    total: usize,
    passes: usize,
    fails: usize,
    fixtures: Vec<CRunCase>,
}

#[derive(Deserialize)]
struct CRunCase {
    name: String,
    mode: String,
    trace_id: String,
    duration_ns: u64,
    source_sha256: String,
    binary_sha256: String,
    stdout_sha256: String,
    stderr_sha256: String,
    runtime_sha256: String,
    exit_code: i32,
    pass: bool,
    stdout: String,
    stderr: String,
}

fn sha256(bytes: &[u8]) -> String {
    crate::conformance_matrix::hex_encode(&Sha256::digest(bytes))
}

fn input_digests(
    support_path: &Path,
    support: &str,
    matrix_path: &Path,
    matrix: &str,
) -> BTreeMap<String, String> {
    BTreeMap::from([
        (
            stable_artifact_source_path(support_path),
            sha256(support.as_bytes()),
        ),
        (
            stable_artifact_source_path(matrix_path),
            sha256(matrix.as_bytes()),
        ),
    ])
}

fn checked_bytes(path: &Path, digest: &str) -> Result<Vec<u8>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if sha256(&bytes) != digest {
        return Err(format!("digest mismatch for {}", path.display()));
    }
    Ok(bytes)
}

fn elf_functions(path: &Path, imports: bool) -> Result<BTreeSet<String>, String> {
    let output = std::process::Command::new("readelf")
        .env("LC_ALL", "C")
        .args(["--wide", "--dyn-syms", "--"])
        .arg(path)
        .output()
        .map_err(|e| format!("readelf {}: {e}", path.display()))?;
    let mut names = BTreeSet::new();
    for line in String::from_utf8_lossy(&output.stdout).lines() {
        let fields: Vec<_> = line.split_ascii_whitespace().collect();
        if let [
            _,
            _,
            _,
            "FUNC" | "IFUNC",
            "GLOBAL" | "WEAK",
            "DEFAULT",
            index,
            name,
            ..,
        ] = fields.as_slice()
            && (*index == "UND") == imports
        {
            names.insert((*name).to_owned());
        }
    }
    if !output.status.success() || names.is_empty() {
        return Err(format!("unreadable dynamic symbols in {}", path.display()));
    }
    Ok(names)
}

/// Verify the local runner's files against the caller's spec and library.
/// A successful pack establishes pack execution, not per-symbol call counts.
fn verified_c_cases(
    results: &Path,
    library: &Path,
    spec_json: &str,
    inputs: &mut BTreeMap<String, String>,
) -> Result<BTreeMap<String, CFixtureExecution>, String> {
    let bytes = std::fs::read(results).map_err(|e| e.to_string())?;
    let run: CRun = serde_json::from_slice(&bytes).map_err(|e| format!("C results: {e}"))?;
    let root = results.parent().ok_or("missing C run directory")?;
    if run.run_id.is_empty()
        || run.bead_id.is_empty()
        || root.file_name().and_then(|v| v.to_str()) != Some(run.run_id.as_str())
        || run.spec_sha256 != sha256(spec_json.as_bytes())
        || run.total == 0
        || run.total != run.fixtures.len()
        || run.passes != run.total
        || run.fails != 0
    {
        return Err("wrong run, stale spec or incomplete C fixture results".into());
    }
    let expected = library.canonicalize().map_err(|e| e.to_string())?;
    if Path::new(&run.lib_path)
        .canonicalize()
        .map_err(|e| e.to_string())?
        != expected
    {
        return Err("wrong C fixture library".into());
    }
    checked_bytes(library, &run.lib_sha256)?;
    let exports = elf_functions(library, false)?;
    checked_bytes(Path::new("scripts/c_fixture_suite.sh"), &run.runner_sha256)?;
    checked_bytes(
        Path::new("tests/integration/allocator_provider.h"),
        &run.allocator_header_sha256,
    )?;
    let spec: CFixtureSpec = serde_json::from_str(spec_json).map_err(|e| e.to_string())?;
    let trace_path = root.join("trace.jsonl");
    let trace = std::fs::read_to_string(&trace_path).map_err(|e| e.to_string())?;
    let mut traces = BTreeMap::new();
    let mut summaries = 0;
    for (index, line) in trace.lines().enumerate() {
        let event: serde_json::Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
        let id = format!("{}::{}::{:03}", run.bead_id, run.run_id, index + 1);
        if event["run_id"] != run.run_id
            || event["bead_id"] != run.bead_id
            || event["trace_id"] != id
            || event["outcome"] != "pass"
            || event["errno"] != 0
        {
            return Err("failed or mismatched C fixture trace".into());
        }
        match event["event"].as_str() {
            Some("fixture_result") if index < run.total => {
                traces.insert(id, event);
            }
            Some("run_summary")
                if index == run.total
                    && event["mode"] == "strict+hardened"
                    && event["symbol"] == "c_fixture_suite" =>
            {
                summaries += 1;
            }
            _ => return Err("unknown C fixture trace event".into()),
        }
    }
    if summaries != 1 || traces.len() != run.total {
        return Err("incomplete C fixture trace".into());
    }
    let mut verified = BTreeMap::new();
    for case in &run.fixtures {
        let name = &case.name;
        let mode = &case.mode;
        let fixture = spec
            .fixtures
            .iter()
            .find(|f| f.id == *name)
            .ok_or("unknown C fixture")?;
        let event = traces
            .remove(&case.trace_id)
            .ok_or("missing C fixture trace")?;
        if name.is_empty()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
            || !matches!(mode.as_str(), "strict" | "hardened")
            || event["symbol"] != *name
            || event["mode"] != *mode
            || event["latency_ns"] != case.duration_ns
            || case.duration_ns == 0
            || !case.pass
            || case.exit_code != 0
        {
            return Err(format!("invalid C execution {name} {mode}"));
        }
        let dir = root.join(mode).join(name);
        checked_bytes(Path::new(&fixture.source), &case.source_sha256)?;
        let binary = root.join("bin").join(name);
        checked_bytes(&binary, &case.binary_sha256)?;
        let stdout = checked_bytes(&dir.join("stdout.txt"), &case.stdout_sha256)?;
        let stderr = checked_bytes(&dir.join("stderr.txt"), &case.stderr_sha256)?;
        let preview = |v: &[u8]| {
            String::from_utf8_lossy(v)
                .trim()
                .chars()
                .take(500)
                .collect::<String>()
        };
        if preview(&stdout) != case.stdout
            || preview(&stderr) != case.stderr
            || std::fs::read(dir.join("exit_code")).map_err(|e| e.to_string())? != b"0\n"
            || !std::fs::read(dir.join("runtime_log_validation.txt"))
                .map_err(|e| e.to_string())?
                .is_empty()
        {
            return Err(format!(
                "C result disagrees with artifacts for {name} {mode}"
            ));
        }
        if matches!(name.as_str(), "fixture_malloc" | "fixture_malloc_stress")
            && std::fs::read_to_string(dir.join("provider.tsv")).map_err(|e| e.to_string())?
                != format!("{mode}\t{}\n", run.lib_path)
        {
            return Err(format!("wrong allocator binding for {name} {mode}"));
        }
        let actual = String::from_utf8_lossy(&stdout);
        let pass = format!("{name}: PASS ({} tests)", fixture.tests);
        let count_matches = if fixture.source.ends_with(".cpp") {
            actual.lines().filter(|s| s.starts_with("ok: ")).count() == fixture.tests
        } else {
            actual.lines().any(|line| {
                line == pass
                    || line
                        .strip_prefix(&pass)
                        .is_some_and(|s| s.starts_with(" checksum="))
            })
        };
        if fixture.tests == 0 || !count_matches {
            return Err(format!("missing C test count for {name} {mode}"));
        }
        if let Some(contract) = fixture.mode_expectations.get(mode)
            && (contract["expected_exit"] != 0
                || contract["expected_stdout"]
                    .as_str()
                    .is_some_and(|s| s.as_bytes() != stdout)
                || contract["expected_stdout_contains"]
                    .as_str()
                    .is_none_or(|s| s.is_empty() || !actual.contains(s)))
        {
            return Err(format!("C output violates spec for {name} {mode}"));
        }
        let runtime = checked_bytes(&dir.join("runtime.jsonl"), &case.runtime_sha256)?;
        let mut exited = false;
        for line in std::str::from_utf8(&runtime)
            .map_err(|e| e.to_string())?
            .lines()
        {
            let row: serde_json::Value = serde_json::from_str(line).map_err(|e| e.to_string())?;
            if row["event"] == "exit_summary" {
                if row["runtime_mode"] != *mode {
                    return Err(format!("wrong C runtime mode for {name}"));
                }
                exited = true;
            }
        }
        if !exited {
            return Err(format!("missing C runtime summary for {name} {mode}"));
        }
        let mapped = |symbols: &BTreeSet<String>| {
            symbols
                .iter()
                .filter(|s| {
                    let base = s.split('@').next().unwrap_or_default();
                    fixture.covered_symbols.iter().any(|name| name == base)
                })
                .cloned()
                .collect::<Vec<_>>()
        };
        let evidence = CFixtureExecution {
            trace_id: case.trace_id.clone(),
            source_sha256: case.source_sha256.clone(),
            binary_sha256: case.binary_sha256.clone(),
            preload_sha256: run.lib_sha256.clone(),
            imports: mapped(&elf_functions(&binary, true)?),
            candidate_exports: mapped(&exports),
        };
        if fixture.require_direct_imports {
            for symbol in &fixture.covered_symbols {
                for names in [&evidence.imports, &evidence.candidate_exports] {
                    if !names
                        .iter()
                        .any(|s| s.split('@').next() == Some(symbol.as_str()))
                    {
                        return Err(format!("missing binding for {symbol} in {name}"));
                    }
                }
            }
        }
        let test_id = format!("c_fixture::{name}::{mode}");
        if verified.insert(test_id, evidence).is_some() {
            return Err(format!("duplicate C execution {name} {mode}"));
        }
    }
    for case in &run.fixtures {
        for mode in ["strict", "hardened"] {
            if !verified.contains_key(&format!("c_fixture::{}::{mode}", case.name)) {
                return Err(format!("missing {mode} execution of {}", case.name));
            }
        }
    }
    inputs.insert(stable_artifact_source_path(results), sha256(&bytes));
    inputs.insert(
        stable_artifact_source_path(&trace_path),
        sha256(trace.as_bytes()),
    );
    inputs.insert(stable_artifact_source_path(library), run.lib_sha256);
    Ok(verified)
}

impl PosixObligationMatrixReport {
    /// Build report from on-disk support matrix + fixture directory + conformance matrix + C fixture spec.
    pub fn from_paths(
        support_matrix_path: &Path,
        fixture_dir: &Path,
        conformance_matrix_path: &Path,
        c_fixture_spec_path: &Path,
        c_run: Option<(&Path, &Path)>,
    ) -> Result<Self, String> {
        let support_matrix_json = std::fs::read_to_string(support_matrix_path).map_err(|err| {
            format!(
                "failed reading support matrix '{}': {err}",
                support_matrix_path.display()
            )
        })?;
        let conformance_matrix_json =
            std::fs::read_to_string(conformance_matrix_path).map_err(|err| {
                format!(
                    "failed reading conformance matrix '{}': {err}",
                    conformance_matrix_path.display()
                )
            })?;
        let c_fixture_spec_json = std::fs::read_to_string(c_fixture_spec_path).map_err(|err| {
            format!(
                "failed reading C fixture spec '{}': {err}",
                c_fixture_spec_path.display()
            )
        })?;
        let mut inputs = BTreeMap::new();
        let fixture_catalog = load_fixture_catalog_from_dir(fixture_dir, &mut inputs)?;
        let mut report = Self::from_fixture_catalog_inputs(
            &support_matrix_json,
            &fixture_catalog,
            &conformance_matrix_json,
            &c_fixture_spec_json,
            Some((conformance_matrix_path, c_fixture_spec_path)),
            c_run,
        )?;
        report.input_sha256.extend(inputs);
        report.input_sha256.insert(
            stable_artifact_source_path(support_matrix_path),
            sha256(support_matrix_json.as_bytes()),
        );
        Ok(report)
    }

    /// Build report from parsed fixture sets and raw JSON blobs.
    pub fn from_inputs(
        support_matrix_json: &str,
        fixture_sets: &[FixtureSet],
        conformance_matrix_json: &str,
        c_fixture_spec_json: &str,
    ) -> Result<Self, String> {
        let fixture_catalog = fixture_sets
            .iter()
            .map(|set| FixtureCatalogEntry {
                source: format!("tests/conformance/fixtures/{}.json", set.family),
                set: set.clone(),
            })
            .collect::<Vec<_>>();
        Self::from_fixture_catalog_inputs(
            support_matrix_json,
            &fixture_catalog,
            conformance_matrix_json,
            c_fixture_spec_json,
            None,
            None,
        )
    }

    fn from_fixture_catalog_inputs(
        support_matrix_json: &str,
        fixture_catalog: &[FixtureCatalogEntry],
        conformance_matrix_json: &str,
        c_fixture_spec_json: &str,
        paths: Option<(&Path, &Path)>,
        c_run: Option<(&Path, &Path)>,
    ) -> Result<Self, String> {
        let (matrix_source, c_source) = paths.map_or_else(
            || ("in-memory matrix".to_owned(), "in-memory C spec".to_owned()),
            |(matrix, spec)| {
                (
                    stable_artifact_source_path(matrix),
                    stable_artifact_source_path(spec),
                )
            },
        );
        let mut input_sha256 = BTreeMap::from([
            (
                matrix_source.clone(),
                sha256(conformance_matrix_json.as_bytes()),
            ),
            (c_source.clone(), sha256(c_fixture_spec_json.as_bytes())),
        ]);
        let verified = if let Some((results, library)) = c_run {
            verified_c_cases(results, library, c_fixture_spec_json, &mut input_sha256)?
        } else {
            BTreeMap::new()
        };
        let support_value: serde_json::Value = serde_json::from_str(support_matrix_json)
            .map_err(|err| format!("invalid support matrix JSON: {err}"))?;
        let generated_at_utc = support_value["generated_at_utc"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();
        let total_exported = support_value["total_exported"]
            .as_u64()
            .ok_or("missing total_exported in support matrix")?;
        let support_symbols = support_value["symbols"]
            .as_array()
            .ok_or("missing symbols[] in support matrix")?;

        let mut tracked_symbols = BTreeMap::new();
        let mut excluded_symbols = BTreeMap::new();
        for symbol_row in support_symbols {
            let symbol = symbol_row["symbol"]
                .as_str()
                .ok_or("support matrix symbol row missing symbol")?;
            let status = symbol_row["status"]
                .as_str()
                .ok_or("support matrix symbol row missing status")?;
            if !status_tracks_posix_obligations(status) {
                excluded_symbols.insert(symbol.to_owned(), format!("support status {status}"));
                continue;
            }

            let module = symbol_row["module"].as_str().unwrap_or("unknown");
            tracked_symbols.insert(
                symbol.to_string(),
                SupportSymbolMetadata {
                    status: status.to_string(),
                    module: module.to_string(),
                    family: derive_family_from_module(module),
                },
            );
        }

        let mut obligations: BTreeMap<(String, String), PosixObligationAggregate> = BTreeMap::new();
        let mut matrix_case_lookup = BTreeMap::new();
        let matrix: ConformanceMatrixReport = serde_json::from_str(conformance_matrix_json)
            .map_err(|err| format!("invalid conformance matrix JSON: {err}"))?;
        let mut by_trace = BTreeMap::new();
        let mut identities = BTreeSet::new();
        for row in &matrix.cases {
            if row.trace_id.is_empty()
                || by_trace.insert(&row.trace_id, row).is_some()
                || !identities.insert((&row.family, &row.symbol, &row.case_name, &row.mode))
            {
                return Err(format!("missing or ambiguous execution: {}", row.trace_id));
            }
        }

        for entry in fixture_catalog {
            for case in &entry.set.cases {
                let posix_ref = normalize_obligation_ref(&case.spec_section);
                if !is_posix_ref(&posix_ref) {
                    if posix_ref.to_ascii_lowercase().contains("posix") {
                        excluded_symbols.insert(case.function.clone(), posix_ref);
                    }
                    continue;
                }

                let symbol = case.function.clone();
                let key = (symbol.clone(), posix_ref.clone());
                let support_meta = tracked_symbols.get(&symbol);
                let aggregate = obligations.entry(key.clone()).or_default();
                if aggregate.symbol_family.is_empty() {
                    aggregate.symbol_family = if !entry.set.family.trim().is_empty() {
                        entry.set.family.clone()
                    } else {
                        support_meta
                            .map(|meta| meta.family.clone())
                            .unwrap_or_else(|| "unknown".to_string())
                    };
                }
                if aggregate.owner.is_empty() {
                    aggregate.owner = support_meta
                        .map(|meta| meta.module.clone())
                        .unwrap_or_else(|| "unknown".to_string());
                }
                if aggregate.support_status.is_empty() {
                    aggregate.support_status = support_meta
                        .map(|meta| meta.status.clone())
                        .unwrap_or_else(|| "Untracked".to_string());
                }

                aggregate.obligation_kinds.extend(classify_obligation_kinds(
                    &[
                        &entry.set.family,
                        &case.function,
                        &case.name,
                        &case.spec_section,
                        &case.inputs.to_string(),
                    ],
                    case.expected_errno,
                ));
                let input = crate::conformance_matrix::hex_encode(
                    &serde_json::to_vec(&case.inputs).map_err(|e| e.to_string())?,
                );
                for mode in expand_modes(&case.mode) {
                    aggregate.modes.insert(mode.clone());
                    let test_ref =
                        format!("fixture::{}::{}::{}", entry.set.family, case.name, mode);
                    let trace = case.trace_id(&matrix.campaign, &entry.set.family, &mode);
                    let execution = by_trace.get(&trace).filter(|row| {
                        !matrix.campaign.trim().is_empty()
                            && row.family == entry.set.family
                            && row.symbol == symbol
                            && row.mode == mode
                            && row.case_name == case.display_name(&mode)
                            && row.spec_section == case.spec_section
                            && row.input_hex == input
                            && row.expected_output == case.expected_output
                            && row
                                .errno_check
                                .is_none_or(|check| check.expected == case.expected_errno)
                    });
                    let outcome = match execution {
                        Some(row) => {
                            let check = crate::verify::ErrnoCheck::evaluate(
                                case,
                                row.errno_check.and_then(|c| c.observation),
                            );
                            if execution_failure(case, row, check).is_none() {
                                "covered"
                            } else {
                                "execution_failures"
                            }
                        }
                        None => "mapped_without_execution",
                    };
                    if aggregate
                        .test_outcomes
                        .insert(test_ref.clone(), outcome.into())
                        .is_some()
                    {
                        return Err(format!("duplicate mapped case: {test_ref}"));
                    }
                    aggregate.test_refs.insert(test_ref);
                    aggregate.artifact_refs.insert(matrix_source.clone());
                    matrix_case_lookup.insert(
                        (
                            &entry.set.family,
                            symbol.clone(),
                            case.name.clone(),
                            mode.clone(),
                        ),
                        key.clone(),
                    );
                    matrix_case_lookup.insert(
                        (
                            &entry.set.family,
                            symbol.clone(),
                            format!("{} [{}]", case.name, mode),
                            mode.clone(),
                        ),
                        key.clone(),
                    );
                }
                aggregate.artifact_refs.insert(entry.source.clone());
            }
        }

        let c_fixture_spec: CFixtureSpec = serde_json::from_str(c_fixture_spec_json)
            .map_err(|err| format!("invalid C fixture spec JSON: {err}"))?;
        let mut fixture_ids = BTreeSet::new();
        for fixture in &c_fixture_spec.fixtures {
            if fixture.id.is_empty() || !fixture_ids.insert(&fixture.id) {
                return Err(format!("empty or duplicate C fixture: {}", fixture.id));
            }
            for posix_ref_raw in &fixture.spec_traceability.posix {
                let posix_ref = normalize_obligation_ref(posix_ref_raw);
                // This field explicitly selects the standard. A section
                // number or header reference need not repeat its name.
                if posix_ref.is_empty() {
                    return Err(format!("empty POSIX mapping in {}", fixture.id));
                }

                for symbol in &fixture.covered_symbols {
                    let key = (symbol.clone(), posix_ref.clone());
                    let support_meta = tracked_symbols.get(symbol);
                    let aggregate = obligations.entry(key).or_default();
                    if aggregate.symbol_family.is_empty() {
                        aggregate.symbol_family = support_meta
                            .map(|meta| meta.family.clone())
                            .or_else(|| {
                                fixture
                                    .covered_modules
                                    .first()
                                    .map(|module| derive_family_from_module(module))
                            })
                            .unwrap_or_else(|| "unknown".to_string());
                    }
                    if aggregate.owner.is_empty() {
                        aggregate.owner = support_meta
                            .map(|meta| meta.module.clone())
                            .or_else(|| fixture.covered_modules.first().cloned())
                            .unwrap_or_else(|| "unknown".to_string());
                    }
                    if aggregate.support_status.is_empty() {
                        aggregate.support_status = support_meta
                            .map(|meta| meta.status.clone())
                            .unwrap_or_else(|| "Untracked".to_string());
                    }

                    aggregate.obligation_kinds.extend(classify_obligation_kinds(
                        &[&fixture.id, &fixture.description, posix_ref_raw],
                        0,
                    ));

                    if fixture.mode_expectations.is_empty() {
                        aggregate
                            .test_refs
                            .insert(format!("c_fixture::{}", fixture.id));
                    } else {
                        for mode in fixture.mode_expectations.keys() {
                            let mode = mode.to_ascii_lowercase();
                            aggregate.modes.extend(expand_modes(&mode));
                            aggregate
                                .test_refs
                                .insert(format!("c_fixture::{}::{}", fixture.id, mode));
                        }
                    }
                    aggregate.artifact_refs.insert(fixture.source.clone());
                    aggregate.artifact_refs.insert(c_source.clone());
                }
            }
        }

        let mut c_fixture_obligations_by_symbol_mode: BTreeMap<
            (String, String),
            Vec<(String, String)>,
        > = BTreeMap::new();
        for (obligation_key, aggregate) in &mut obligations {
            for test in aggregate
                .test_refs
                .iter()
                .filter(|s| s.starts_with("c_fixture::"))
            {
                let state = if verified.contains_key(test) {
                    if let Some((results, _)) = c_run {
                        aggregate
                            .artifact_refs
                            .insert(stable_artifact_source_path(results));
                    }
                    "covered"
                } else {
                    "mapped_without_execution"
                };
                aggregate.test_outcomes.insert(test.clone(), state.into());
            }
            if !aggregate
                .test_refs
                .iter()
                .all(|test_ref| test_ref.starts_with("c_fixture::"))
            {
                continue;
            }

            for mode in &aggregate.modes {
                c_fixture_obligations_by_symbol_mode
                    .entry((obligation_key.0.clone(), mode.clone()))
                    .or_default()
                    .push(obligation_key.clone());
            }
        }
        for case in &matrix.cases {
            let lookup_key = (
                &case.family,
                case.symbol.clone(),
                case.case_name.clone(),
                case.mode.to_ascii_lowercase(),
            );
            let fallback_key = (case.symbol.clone(), case.mode.to_ascii_lowercase());
            if let Some(obligation_key) = matrix_case_lookup.get(&lookup_key) {
                if let Some(aggregate) = obligations.get_mut(obligation_key) {
                    record_posix_execution(&mut aggregate.execution, &case.status);
                }
                if let Some(obligation_keys) =
                    c_fixture_obligations_by_symbol_mode.get(&fallback_key)
                {
                    for c_fixture_obligation_key in obligation_keys {
                        if c_fixture_obligation_key == obligation_key {
                            continue;
                        }
                        if let Some(aggregate) = obligations.get_mut(c_fixture_obligation_key) {
                            record_posix_execution(&mut aggregate.execution, &case.status);
                            aggregate.test_refs.insert(format!(
                                "conformance_matrix::{}::{}::{}",
                                case.symbol, case.case_name, case.mode
                            ));
                            aggregate.artifact_refs.insert(matrix_source.clone());
                        }
                    }
                }
                continue;
            }

            let Some(obligation_keys) = c_fixture_obligations_by_symbol_mode.get(&fallback_key)
            else {
                continue;
            };
            for obligation_key in obligation_keys {
                if let Some(aggregate) = obligations.get_mut(obligation_key) {
                    record_posix_execution(&mut aggregate.execution, &case.status);
                    aggregate.test_refs.insert(format!(
                        "conformance_matrix::{}::{}::{}",
                        case.symbol, case.case_name, case.mode
                    ));
                    aggregate.artifact_refs.insert(matrix_source.clone());
                }
            }
        }

        let mut obligation_rows = obligations
            .into_iter()
            .map(|((symbol, posix_ref), aggregate)| PosixObligationRow {
                obligation_id: format!("{}::{}", symbol, obligation_ref_slug(&posix_ref)),
                posix_ref,
                symbol,
                symbol_family: aggregate.symbol_family,
                owner: aggregate.owner,
                support_status: aggregate.support_status,
                coverage_state: classify_obligation_coverage_state(&aggregate.execution)
                    .to_string(),
                requirement_state: requirement_state(&aggregate.test_outcomes).to_owned(),
                test_outcomes: aggregate.test_outcomes,
                obligation_kinds: aggregate.obligation_kinds.into_iter().collect(),
                modes: aggregate.modes.into_iter().collect(),
                test_refs: aggregate.test_refs.into_iter().collect(),
                artifact_refs: aggregate.artifact_refs.into_iter().collect(),
                execution: aggregate.execution,
            })
            .collect::<Vec<_>>();
        obligation_rows.sort_by(|a, b| {
            a.symbol
                .cmp(&b.symbol)
                .then_with(|| a.posix_ref.cmp(&b.posix_ref))
        });

        let mut gaps = Vec::new();
        for (symbol, meta) in &tracked_symbols {
            let symbol_rows = obligation_rows
                .iter()
                .filter(|row| row.symbol == *symbol)
                .collect::<Vec<_>>();
            let mut gap_reasons = Vec::new();
            if symbol_rows.is_empty() {
                gap_reasons.push(String::from("missing_test_mapping"));
                gap_reasons.push(String::from("missing_posix_traceability"));
            } else {
                if symbol_rows.iter().all(|row| row.execution.total == 0) {
                    gap_reasons.push(String::from("missing_execution_evidence"));
                }
                if symbol_rows
                    .iter()
                    .any(|row| row.requirement_state == "mapped_without_execution")
                {
                    gap_reasons.push("missing_exact_execution".to_owned());
                }
                if symbol_rows.iter().all(|row| {
                    !row.obligation_kinds
                        .iter()
                        .any(|kind| kind == "error_condition")
                }) {
                    gap_reasons.push(String::from("missing_error_condition_obligation"));
                }
                if async_concurrency_candidate_for_symbol(symbol, &meta.family, &meta.module)
                    && symbol_rows.iter().all(|row| {
                        !row.obligation_kinds
                            .iter()
                            .any(|kind| kind == "async_concurrency")
                    })
                {
                    gap_reasons.push(String::from("missing_async_concurrency_obligation"));
                }
            }

            if gap_reasons.is_empty() {
                continue;
            }

            gaps.push(PosixObligationGapRow {
                symbol: symbol.clone(),
                symbol_family: meta.family.clone(),
                owner: meta.module.clone(),
                support_status: meta.status.clone(),
                mapped_posix_refs: symbol_rows
                    .iter()
                    .map(|row| row.posix_ref.clone())
                    .collect(),
                test_refs: symbol_rows
                    .iter()
                    .flat_map(|row| row.test_refs.iter().cloned())
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                gap_reasons,
            });
        }
        gaps.sort_by(|a, b| a.symbol.cmp(&b.symbol));

        let total_obligations = u64::try_from(obligation_rows.len())
            .map_err(|_| "obligation count overflow".to_string())?;
        let tracked_symbols_count = u64::try_from(tracked_symbols.len())
            .map_err(|_| "tracked symbol count overflow".to_string())?;
        let covered_obligations = u64::try_from(
            obligation_rows
                .iter()
                .filter(|row| row.requirement_state == "covered")
                .count(),
        )
        .unwrap_or(0);
        let mapped_without_execution = u64::try_from(
            obligation_rows
                .iter()
                .filter(|row| row.requirement_state == "mapped_without_execution")
                .count(),
        )
        .unwrap_or(0);
        let obligations_with_execution_failures = u64::try_from(
            obligation_rows
                .iter()
                .filter(|row| row.requirement_state == "execution_failures")
                .count(),
        )
        .unwrap_or(0);
        let error_condition_obligations = u64::try_from(
            obligation_rows
                .iter()
                .filter(|row| {
                    row.obligation_kinds
                        .iter()
                        .any(|kind| kind == "error_condition")
                })
                .count(),
        )
        .unwrap_or(0);
        let async_concurrency_obligations = u64::try_from(
            obligation_rows
                .iter()
                .filter(|row| {
                    row.obligation_kinds
                        .iter()
                        .any(|kind| kind == "async_concurrency")
                })
                .count(),
        )
        .unwrap_or(0);
        let symbols_missing_any_mapping = u64::try_from(
            gaps.iter()
                .filter(|gap| {
                    gap.gap_reasons
                        .iter()
                        .any(|reason| reason == "missing_test_mapping")
                })
                .count(),
        )
        .unwrap_or(0);
        let symbols_missing_execution_evidence = u64::try_from(
            gaps.iter()
                .filter(|gap| {
                    gap.gap_reasons
                        .iter()
                        .any(|reason| reason == "missing_execution_evidence")
                })
                .count(),
        )
        .unwrap_or(0);
        let symbols_missing_error_conditions = u64::try_from(
            gaps.iter()
                .filter(|gap| {
                    gap.gap_reasons
                        .iter()
                        .any(|reason| reason == "missing_error_condition_obligation")
                })
                .count(),
        )
        .unwrap_or(0);
        let symbols_missing_async_concurrency = u64::try_from(
            gaps.iter()
                .filter(|gap| {
                    gap.gap_reasons
                        .iter()
                        .any(|reason| reason == "missing_async_concurrency_obligation")
                })
                .count(),
        )
        .unwrap_or(0);

        Ok(Self {
            fixture_counts: matrix.counts_for(fixture_catalog.iter().map(|entry| &entry.set)),
            schema_version: "v1".to_string(),
            bead: "bd-2tq.4".to_string(),
            generated_at_utc,
            summary: PosixObligationSummary {
                total_exported,
                tracked_symbols: tracked_symbols_count,
                total_obligations,
                covered_obligations,
                obligations_with_symbol_support: obligation_rows
                    .iter()
                    .filter(|row| row.coverage_state == "covered")
                    .count() as u64,
                obligations_requiring_c_fixtures: obligation_rows
                    .iter()
                    .filter(|row| {
                        row.test_outcomes
                            .keys()
                            .any(|s| s.starts_with("c_fixture::"))
                    })
                    .count() as u64,
                obligations_with_verified_c_fixtures: obligation_rows
                    .iter()
                    .filter(|row| {
                        let mut cases = row
                            .test_outcomes
                            .keys()
                            .filter(|s| s.starts_with("c_fixture::"))
                            .peekable();
                        cases.peek().is_some() && cases.all(|s| verified.contains_key(s))
                    })
                    .count() as u64,
                mapped_without_execution,
                obligations_with_execution_failures,
                error_condition_obligations,
                async_concurrency_obligations,
                symbols_missing_any_mapping,
                symbols_missing_execution_evidence,
                symbols_missing_error_conditions,
                symbols_missing_async_concurrency,
            },
            obligations: obligation_rows,
            input_sha256,
            c_executions: verified,
            excluded_symbols,
            gaps,
        })
    }

    /// Render report as pretty JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
    }
}

impl ErrnoEdgeCaseReport {
    /// Build report from on-disk support matrix + fixture directory + conformance matrix.
    pub fn from_paths(
        support_matrix_path: &Path,
        fixture_dir: &Path,
        conformance_matrix_path: &Path,
    ) -> Result<Self, String> {
        let support_matrix_json = std::fs::read_to_string(support_matrix_path).map_err(|err| {
            format!(
                "failed reading support matrix '{}': {err}",
                support_matrix_path.display()
            )
        })?;
        let conformance_matrix_json =
            std::fs::read_to_string(conformance_matrix_path).map_err(|err| {
                format!(
                    "failed reading conformance matrix '{}': {err}",
                    conformance_matrix_path.display()
                )
            })?;
        let mut inputs = input_digests(
            support_matrix_path,
            &support_matrix_json,
            conformance_matrix_path,
            &conformance_matrix_json,
        );
        let fixture_catalog = load_fixture_catalog_from_dir(fixture_dir, &mut inputs)?;
        let mut report = Self::from_fixture_catalog_inputs(
            &support_matrix_json,
            &fixture_catalog,
            &conformance_matrix_json,
            &stable_artifact_source_path(conformance_matrix_path),
        )?;
        report.input_sha256 = inputs;
        Ok(report)
    }

    /// Build report from parsed fixture sets and raw JSON blobs.
    pub fn from_inputs(
        support_matrix_json: &str,
        fixture_sets: &[FixtureSet],
        conformance_matrix_json: &str,
    ) -> Result<Self, String> {
        let fixture_catalog = fixture_sets
            .iter()
            .map(|set| FixtureCatalogEntry {
                source: format!("in-memory fixture family {}", set.family),
                set: set.clone(),
            })
            .collect::<Vec<_>>();
        Self::from_fixture_catalog_inputs(
            support_matrix_json,
            &fixture_catalog,
            conformance_matrix_json,
            "in-memory conformance matrix",
        )
    }

    fn from_fixture_catalog_inputs(
        support_matrix_json: &str,
        fixture_catalog: &[FixtureCatalogEntry],
        conformance_matrix_json: &str,
        matrix_source: &str,
    ) -> Result<Self, String> {
        let support_value: serde_json::Value = serde_json::from_str(support_matrix_json)
            .map_err(|err| format!("invalid support matrix JSON: {err}"))?;
        let generated_at_utc = support_value["generated_at_utc"]
            .as_str()
            .unwrap_or("unknown")
            .to_string();
        let support_symbols = support_value["symbols"]
            .as_array()
            .ok_or("missing symbols[] in support matrix")?;

        let mut tracked_symbols = BTreeMap::new();
        for symbol_row in support_symbols {
            let symbol = symbol_row["symbol"]
                .as_str()
                .ok_or("support matrix symbol row missing symbol")?;
            let status = symbol_row["status"]
                .as_str()
                .ok_or("support matrix symbol row missing status")?;
            if !status_tracks_posix_obligations(status) {
                continue;
            }

            let module = symbol_row["module"].as_str().unwrap_or("unknown");
            tracked_symbols.insert(
                symbol.to_string(),
                SupportSymbolMetadata {
                    status: status.to_string(),
                    module: module.to_string(),
                    family: derive_family_from_module(module),
                },
            );
        }

        let matrix: ConformanceMatrixReport = serde_json::from_str(conformance_matrix_json)
            .map_err(|err| format!("invalid conformance matrix JSON: {err}"))?;
        let mut matrix_rows = BTreeMap::new();
        let mut trace_ids = BTreeSet::new();
        for row in &matrix.cases {
            if row.trace_id.is_empty() || !trace_ids.insert(&row.trace_id) {
                return Err(format!(
                    "missing or duplicate matrix trace: {}",
                    row.trace_id
                ));
            }
            let key = (
                row.family.as_str(),
                row.symbol.as_str(),
                row.case_name.as_str(),
                row.mode.to_ascii_lowercase(),
            );
            if let Some(other) = matrix_rows.insert(key, row) {
                return Err(format!(
                    "ambiguous matrix execution: {} and {}",
                    other.trace_id, row.trace_id
                ));
            }
        }

        // Resolve once. Counts, priority and the displayed result must refer to
        // the same execution even when two families reuse a function and name.
        let mut symbol_failure_counts: BTreeMap<String, u64> = BTreeMap::new();
        let mut edges = Vec::new();
        let mut seen = BTreeSet::new();
        for entry in fixture_catalog {
            for case in &entry.set.cases {
                if !is_errno_or_edge_case(case) {
                    continue;
                }
                let bytes = serde_json::to_vec(&case.inputs).map_err(|e| e.to_string())?;
                let input_hex = crate::conformance_matrix::hex_encode(&bytes);
                for mode in expand_modes(&case.mode) {
                    let case_name = case.display_name(&mode);
                    let family = entry.set.family.as_str();
                    let symbol = case.function.as_str();
                    if !seen.insert((family, symbol, case_name.clone(), mode.clone())) {
                        return Err(format!(
                            "duplicate fixture: {family} {symbol} {case_name} {mode}"
                        ));
                    }
                    let row = matrix_rows
                        .get(&(family, symbol, case_name.as_str(), mode.clone()))
                        .copied();
                    // A historical matrix may predate a changed fixture. Keep
                    // the rejected trace for triage without reusing its output.
                    let stale = row.is_some_and(|r| {
                        matrix.campaign.trim().is_empty()
                            || r.trace_id != case.trace_id(&matrix.campaign, family, &mode)
                            || r.input_hex != input_hex
                            || r.expected_output != case.expected_output
                            || r.errno_check
                                .is_some_and(|check| check.expected != case.expected_errno)
                    });
                    let check = row.filter(|_| !stale).map(|r| {
                        crate::verify::ErrnoCheck::evaluate(
                            case,
                            r.errno_check.and_then(|check| check.observation),
                        )
                    });
                    let failure = row
                        .zip(check)
                        .and_then(|(r, check)| execution_failure(case, r, check));
                    if stale || row.is_none() || failure.is_some() {
                        *symbol_failure_counts
                            .entry(case.function.clone())
                            .or_insert(0) += 1;
                    }
                    edges.push((entry, case, case_name, mode, row, stale, check, failure));
                }
            }
        }

        let mut rows = Vec::new();
        for (entry, case, case_name, mode, candidate, stale, check, failure) in edges {
            let matrix_row = candidate.filter(|_| !stale);
            let support_meta = tracked_symbols.get(&case.function);
            let symbol_family = if !entry.set.family.trim().is_empty() {
                entry.set.family.clone()
            } else {
                support_meta
                    .map(|meta| meta.family.clone())
                    .unwrap_or_else(|| "unknown".to_string())
            };
            let owner = support_meta
                .map(|meta| meta.module.clone())
                .unwrap_or_else(|| "unknown".to_string());
            let support_status = support_meta
                .map(|meta| meta.status.clone())
                .unwrap_or_else(|| "Untracked".to_string());
            let edge_class = classify_errno_edge_class(case).to_string();
            let mut status = matrix_row
                .map(|row| row.status.clone())
                .unwrap_or_else(|| "missing_execution".to_string());
            let actual_output = matrix_row.map(|row| row.actual_output.clone());
            let host_output = matrix_row.and_then(|row| row.host_output.clone());
            let actual_errno = check.and_then(crate::verify::ErrnoCheck::observed_errno);
            if status == "pass" && failure.is_some() {
                status = "fail".to_string();
            }
            let failure_kind = if stale {
                "fixture_contract_mismatch".to_string()
            } else {
                classify_errno_edge_failure_kind(&status, matrix_row, check, failure)
            };
            let diff_ref = candidate
                .map(|row| format!("conformance_matrix::trace_id::{}", row.trace_id))
                .unwrap_or_else(|| {
                    format!(
                        "conformance_matrix::missing::{}::{}::{}::{}",
                        entry.set.family, case.function, case_name, mode
                    )
                });
            let priority_score = symbol_failure_counts
                .get(&case.function)
                .copied()
                .unwrap_or(0)
                .saturating_mul(100)
                .saturating_add(errno_edge_status_weight(&status))
                .saturating_add(if case.expected_errno != 0 { 20 } else { 0 })
                .saturating_add(match edge_class.as_str() {
                    "error_condition" => 10,
                    "boundary" => 5,
                    _ => 0,
                })
                .saturating_add(match support_status.as_str() {
                    "RawSyscall" => 10,
                    "WrapsHostLibc" | "GlibcCallThrough" => 5,
                    _ => 0,
                });
            let triage_steps =
                build_errno_edge_triage_steps(case, &failure_kind, &diff_ref, matrix_row);
            rows.push(ErrnoEdgeCaseRow {
                priority_score,
                trace_id: matrix_row
                    .map(|row| row.trace_id.clone())
                    .unwrap_or_else(|| {
                        format!(
                            "missing::{}::{}::{}::{}",
                            entry.set.family, case.function, mode, case.name
                        )
                    }),
                symbol: case.function.clone(),
                symbol_family,
                owner,
                support_status,
                runtime_mode: mode,
                case_id: case_name,
                spec_section: case.spec_section.clone(),
                edge_class,
                expected_output: case.expected_output.clone(),
                actual_output,
                host_output,
                expected_errno: case.expected_errno,
                actual_errno,
                errno_check: check,
                first_failing_field: failure,
                status,
                failure_kind,
                diff_ref,
                artifact_refs: vec![entry.source.clone(), matrix_source.to_string()],
                triage_steps,
            });
        }

        rows.sort_by(|a, b| {
            b.priority_score
                .cmp(&a.priority_score)
                .then_with(|| a.symbol.cmp(&b.symbol))
                .then_with(|| a.case_id.cmp(&b.case_id))
                .then_with(|| a.runtime_mode.cmp(&b.runtime_mode))
                .then_with(|| a.symbol_family.cmp(&b.symbol_family))
        });

        let tracked_symbols_count = u64::try_from(tracked_symbols.len())
            .map_err(|_| "tracked symbol count overflow".to_string())?;
        let total_edge_cases =
            u64::try_from(rows.len()).map_err(|_| "errno/edge row count overflow".to_string())?;
        let errno_cases =
            u64::try_from(rows.iter().filter(|row| row.expected_errno != 0).count()).unwrap_or(0);
        let covered_edge_cases =
            u64::try_from(rows.iter().filter(|row| row.status == "pass").count()).unwrap_or(0);
        let failing_edge_cases =
            u64::try_from(rows.iter().filter(|row| row.status != "pass").count()).unwrap_or(0);
        let execution_error_cases = u64::try_from(
            rows.iter()
                .filter(|row| matches!(row.status.as_str(), "error" | "timeout" | "crash"))
                .count(),
        )
        .unwrap_or(0);
        let missing_execution_cases = u64::try_from(
            rows.iter()
                .filter(|row| row.status == "missing_execution")
                .count(),
        )
        .unwrap_or(0);
        let symbols_with_failures = u64::try_from(
            rows.iter()
                .filter(|row| row.status != "pass")
                .map(|row| row.symbol.clone())
                .collect::<BTreeSet<_>>()
                .len(),
        )
        .unwrap_or(0);

        Ok(Self {
            fixture_counts: matrix.counts_for(fixture_catalog.iter().map(|entry| &entry.set)),
            schema_version: "v1".to_string(),
            bead: "bd-2tq.5".to_string(),
            input_sha256: BTreeMap::new(),
            generated_at_utc,
            summary: ErrnoEdgeCaseSummary {
                tracked_symbols: tracked_symbols_count,
                total_edge_cases,
                errno_cases,
                covered_edge_cases,
                failing_edge_cases,
                execution_error_cases,
                missing_execution_cases,
                symbols_with_failures,
            },
            rows,
        })
    }

    /// Render report as pretty JSON.
    #[must_use]
    pub fn to_json(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_else(|e| format!("{{\"error\":\"{e}\"}}"))
    }
}

fn requirement_state(outcomes: &BTreeMap<String, String>) -> &'static str {
    if outcomes.values().any(|v| v == "execution_failures") {
        "execution_failures"
    } else if outcomes.is_empty() || outcomes.values().any(|v| v != "covered") {
        "mapped_without_execution"
    } else {
        "covered"
    }
}

fn classify_obligation_coverage_state(execution: &PosixExecutionCounts) -> &'static str {
    if execution.total == 0 {
        "mapped_without_execution"
    } else if execution.has_failures() {
        "execution_failures"
    } else {
        "covered"
    }
}

fn record_posix_execution(execution: &mut PosixExecutionCounts, status: &str) {
    execution.total = execution.total.saturating_add(1);
    match status {
        "pass" => execution.pass = execution.pass.saturating_add(1),
        "fail" => execution.fail = execution.fail.saturating_add(1),
        "error" => execution.error = execution.error.saturating_add(1),
        "timeout" => execution.timeout = execution.timeout.saturating_add(1),
        "crash" => execution.crash = execution.crash.saturating_add(1),
        _ => {}
    }
}

fn status_tracks_posix_obligations(status: &str) -> bool {
    matches!(
        status,
        "Implemented" | "RawSyscall" | "WrapsHostLibc" | "GlibcCallThrough"
    )
}

fn derive_family_from_module(module: &str) -> String {
    module.strip_suffix("_abi").unwrap_or(module).to_string()
}

fn normalize_obligation_ref(raw: &str) -> String {
    raw.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn is_posix_ref(spec_ref: &str) -> bool {
    spec_ref
        .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .any(|token| token.eq_ignore_ascii_case("posix"))
}

fn obligation_ref_slug(spec_ref: &str) -> String {
    let mut slug = String::new();
    let mut last_was_sep = false;
    for ch in spec_ref.chars() {
        let normalized = ch.to_ascii_lowercase();
        if normalized.is_ascii_alphanumeric() {
            slug.push(normalized);
            last_was_sep = false;
        } else if !last_was_sep {
            slug.push('_');
            last_was_sep = true;
        }
    }
    slug.trim_matches('_').to_string()
}

fn is_errno_or_edge_case(case: &FixtureCase) -> bool {
    !crate::verify::ErrnoCheck::evaluate(case, None).passed()
        || !matches!(classify_posix_case(case), PosixCaseClass::Normal)
}

fn classify_errno_edge_class(case: &FixtureCase) -> &'static str {
    if case.expected_errno != 0 {
        return "error_condition";
    }

    match classify_posix_case(case) {
        PosixCaseClass::Normal => "normal",
        PosixCaseClass::Boundary => "boundary",
        PosixCaseClass::Error => "error_condition",
        PosixCaseClass::Other => "other_edge",
    }
}

fn errno_edge_status_weight(status: &str) -> u64 {
    match status {
        "error" => 80,
        "timeout" | "crash" => 70,
        "fail" => 60,
        "missing_execution" => 50,
        _ => 0,
    }
}

// Replay the matrix comparison once. Never promote a rejected execution or
// let a stale pass flag overrule the evidence used for counts and triage.
fn execution_failure(
    case: &FixtureCase,
    row: &ConformanceCaseRow,
    check: crate::verify::ErrnoCheck,
) -> Option<crate::verify::FailureField> {
    use crate::verify::{FailureField, OutputCheck};

    if row.error.is_some() || !matches!(row.status.as_str(), "pass" | "fail") {
        return Some(FailureField::Execution);
    }
    let output = OutputCheck::evaluate(
        case,
        &row.actual_output,
        row.printf_check.as_ref().and_then(|v| v.observed.clone()),
    );
    output
        .first_failure(check, row.host_parity != Some(false))
        .or_else(|| {
            (!row.passed
                || row.status != "pass"
                || row.first_failing_field.is_some()
                || row.printf_check != output.printf
                || !host_observation_consistent(case, row, check)
                || row.errno_check.is_some_and(|stored| stored != check))
            .then_some(FailureField::Execution)
        })
}

fn host_observation_consistent(
    case: &FixtureCase,
    row: &ConformanceCaseRow,
    check: crate::verify::ErrnoCheck,
) -> bool {
    use frankenlibc_fixture_exec::HostObservation;
    if matches!(case.function.as_str(), "sprintf" | "snprintf") {
        let Some(observed) = row.printf_check.as_ref().and_then(|v| v.observed.as_ref()) else {
            return false;
        };
        return row.host_observation.is_none()
            && crate::verify::printf_mode_matches(
                row.runtime_mode.as_deref(),
                observed,
                &case.function,
                &case.inputs,
                &row.mode,
            )
            && observed
                .validate_route(&case.function, &case.inputs, &row.mode)
                .is_ok()
            && row.host_parity == observed.symbol_parity()
            && (!observed.bounded_sprintf || row.host_output.is_none());
    }
    if !HostObservation::requires_validation(&case.function, &case.inputs) {
        return row.host_observation.is_none();
    }
    let Some(host_output) = row.host_output.as_deref() else {
        return false;
    };
    HostObservation::replay(
        &case.function,
        &row.mode,
        row.runtime_mode.as_deref(),
        &case.inputs,
        row.host_observation.as_deref(),
        check.observation,
        (&row.actual_output, host_output),
    )
    .is_ok_and(|verified| verified == row.host_parity)
}

fn classify_errno_edge_failure_kind(
    status: &str,
    matrix_row: Option<&ConformanceCaseRow>,
    check: Option<crate::verify::ErrnoCheck>,
    failure: Option<crate::verify::FailureField>,
) -> String {
    use crate::verify::FailureField;
    match status {
        "pass" => String::from("covered"),
        "missing_execution" => String::from("missing_execution"),
        "timeout" => String::from("timeout"),
        "crash" => String::from("crash"),
        "error" => {
            if matrix_row
                .and_then(|row| row.error.as_deref())
                .is_some_and(|err| err.contains("unsupported function"))
            {
                String::from("unsupported_function")
            } else if matrix_row
                .and_then(|row| row.error.as_deref())
                .is_some_and(|err| err.contains("missing "))
            {
                String::from("input_schema_mismatch")
            } else {
                String::from("execution_error")
            }
        }
        "fail" if failure == Some(FailureField::Output) => "output_mismatch".into(),
        "fail" if failure == Some(FailureField::ReturnValue) => "return_mismatch".into(),
        "fail" if failure == Some(FailureField::CountWrite) => "count_write_mismatch".into(),
        "fail" if failure == Some(FailureField::Terminator) => "missing_terminator".into(),
        "fail" if failure == Some(FailureField::HostParity) => "host_parity_mismatch".into(),
        "fail" if failure == Some(FailureField::Execution) => "inconsistent_execution".into(),
        "fail"
            if check.is_some_and(|c| {
                c.contract == crate::verify::ErrorContract::DirectReturn && !c.passed()
            }) =>
        {
            if check.is_some_and(|c| c.verdict == crate::verify::ErrorVerdict::Unavailable) {
                "direct_error_unavailable".into()
            } else {
                "direct_error_mismatch".into()
            }
        }
        "fail" => match check.map(|c| c.verdict) {
            Some(crate::verify::ErrorVerdict::Unavailable) => "errno_unavailable".into(),
            Some(crate::verify::ErrorVerdict::Mismatch) => "errno_mismatch".into(),
            _ => "output_mismatch".into(),
        },
        _ => String::from("unknown"),
    }
}

fn build_errno_edge_triage_steps(
    case: &FixtureCase,
    failure_kind: &str,
    diff_ref: &str,
    matrix_row: Option<&ConformanceCaseRow>,
) -> Vec<String> {
    let mut steps = vec![format!(
        "Inspect fixture '{}' for '{}' and compare it against {}.",
        case.name, case.function, diff_ref
    )];

    match failure_kind {
        "inconsistent_execution" => steps.push(
            "Re-run this case. The saved verdict conflicts with its execution evidence.".into(),
        ),
        "host_parity_mismatch" => steps.push(
            "Compare the host and implementation results for the same input and mode.".into(),
        ),
        "unsupported_function" => steps.push(format!(
            "Add '{}' to frankenlibc_conformance::execute_fixture_case or narrow the fixture until the harness can execute it deterministically.",
            case.function
        )),
        "input_schema_mismatch" => steps.push(format!(
            "Align the fixture input schema for '{}' with the executor decoder before rerunning the differential case.",
            case.function
        )),
        "direct_error_mismatch" | "direct_error_unavailable" => steps.push(format!(
            "Compare the direct return code from '{}' with the expected error {}.",
            case.function, case.expected_errno
        )),
        "errno_mismatch" => steps.push(format!(
            "Check where '{}' sets or preserves errno {} and inspect the captured value before cleanup.",
            case.function, case.expected_errno
        )),
        "errno_unavailable" => steps.push(format!(
            "Capture the error channel for '{}' at the call site before checking errno {}.",
            case.function, case.expected_errno
        )),
        "output_mismatch" => steps.push(format!(
            "Diff expected vs actual output for '{}' and inspect strict/hardened repair behavior on this edge path.",
            case.function
        )),
        "missing_execution" => steps.push(format!(
            "Regenerate the conformance matrix or add missing execution wiring so '{}' runs for this scenario.",
            case.function
        )),
        "timeout" | "crash" => steps.push(format!(
            "Reproduce '{}' in isolation and capture a minimized replay for the failing edge case.",
            case.function
        )),
        _ => {}
    }

    if let Some(row) = matrix_row
        && let Some(error) = &row.error
    {
        steps.push(format!("Recorded execution error: {error}"));
    }

    steps
}

fn classify_obligation_kinds(text_fragments: &[&str], expected_errno: i32) -> BTreeSet<String> {
    let mut kinds = BTreeSet::from([String::from("functional")]);
    let combined = text_fragments
        .iter()
        .map(|text| text.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join("\n");

    if expected_errno != 0
        || [
            "errno",
            "error",
            "invalid",
            "fault",
            "efault",
            "einval",
            "eperm",
            "ebusy",
            "eagain",
            "range",
            "adversarial",
            "denied",
        ]
        .iter()
        .any(|marker| combined.contains(marker))
    {
        kinds.insert(String::from("error_condition"));
    }

    if [
        "pthread",
        "thread",
        "mutex",
        "cond",
        "rwlock",
        "signal",
        "sig",
        "setjmp",
        "longjmp",
        "concurrent",
        "concurrency",
        "spawn",
        "exec",
        "cancel",
        "poll",
        "select",
        "fork",
    ]
    .iter()
    .any(|marker| combined.contains(marker))
    {
        kinds.insert(String::from("async_concurrency"));
    }

    kinds
}

fn async_concurrency_candidate_for_symbol(symbol: &str, family: &str, owner: &str) -> bool {
    let combined = format!("{symbol}\n{family}\n{owner}").to_ascii_lowercase();
    [
        "pthread", "thread", "mutex", "cond", "rwlock", "signal", "sig", "setjmp", "spawn", "exec",
        "poll", "select", "fork",
    ]
    .iter()
    .any(|marker| combined.contains(marker))
}

fn expand_modes(raw: &str) -> Vec<String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "both" => vec![String::from("hardened"), String::from("strict")],
        "hardened" => vec![String::from("hardened")],
        "strict" => vec![String::from("strict")],
        other => vec![other.to_string()],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PosixCaseClass {
    Normal,
    Boundary,
    Error,
    Other,
}

fn classify_posix_case(case: &FixtureCase) -> PosixCaseClass {
    if case.expected_errno != 0 {
        return PosixCaseClass::Error;
    }

    let mut haystack = String::new();
    haystack.push_str(&case.name.to_ascii_lowercase());
    haystack.push('\n');
    haystack.push_str(&case.spec_section.to_ascii_lowercase());
    haystack.push('\n');
    haystack.push_str(&case.expected_output.to_ascii_lowercase());
    haystack.push('\n');
    haystack.push_str(&case.inputs.to_string().to_ascii_lowercase());

    let has_boundary_marker = [
        "boundary",
        "bound",
        "limit",
        "max",
        "min",
        "overflow",
        "underflow",
        "size_max",
        "long_max",
        "int_max",
        "empty",
        "zero",
        "null",
        "eof",
    ]
    .iter()
    .any(|marker| haystack.contains(marker));
    if has_boundary_marker {
        return PosixCaseClass::Boundary;
    }

    let has_error_marker = [
        "invalid",
        "error",
        "errno",
        "efault",
        "einval",
        "failed",
        "denied",
        "uaf",
        "double_free",
    ]
    .iter()
    .any(|marker| haystack.contains(marker));
    if has_error_marker {
        return PosixCaseClass::Error;
    }

    if haystack.contains("normal") || haystack.contains("happy_path") || haystack.contains("basic")
    {
        return PosixCaseClass::Normal;
    }

    PosixCaseClass::Other
}

fn stable_artifact_source_path(path: &Path) -> String {
    if path.is_relative() {
        return path.to_string_lossy().to_string();
    }

    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    if let Some(workspace_root) = manifest_dir.parent().and_then(|parent| parent.parent())
        && let Ok(relative) = path.strip_prefix(workspace_root)
    {
        return relative.to_string_lossy().to_string();
    }

    if let Ok(current_dir) = std::env::current_dir()
        && let Ok(relative) = path.strip_prefix(&current_dir)
    {
        return relative.to_string_lossy().to_string();
    }

    path.to_string_lossy().to_string()
}

fn load_fixture_catalog_from_dir(
    fixture_dir: &Path,
    inputs: &mut BTreeMap<String, String>,
) -> Result<Vec<FixtureCatalogEntry>, String> {
    let mut entries = Vec::new();
    let sets = FixtureSet::from_directory_with_source(fixture_dir, |path, bytes| {
        inputs.insert(stable_artifact_source_path(path), sha256(bytes));
    })?;
    for (path, set) in sets {
        entries.push(FixtureCatalogEntry {
            source: stable_artifact_source_path(&path),
            set,
        });
    }

    Ok(entries)
}

fn load_fixture_sets_from_dir(
    fixture_dir: &Path,
    inputs: &mut BTreeMap<String, String>,
) -> Result<Vec<FixtureSet>, String> {
    let entries = load_fixture_catalog_from_dir(fixture_dir, inputs)?;
    let mut sets = Vec::with_capacity(entries.len());
    for entry in entries {
        sets.push(entry.set);
    }

    Ok(sets)
}

#[cfg(test)]
mod tests {
    use super::{
        DecisionTraceReport, ErrnoEdgeCaseReport, PosixCaseCategoryCounts, PosixConformanceReport,
        PosixObligationMatrixReport, RealityCounts, RealityReport, aggregate_host_parity_by_family,
    };
    use crate::FixtureSet;
    use crate::conformance_matrix::ConformanceMatrixReport;

    fn sample_matrix(symbol_rows: &str, total_exported: u64) -> String {
        format!(
            r#"{{
  "generated_at_utc": "2026-02-11T03:14:20Z",
  "source_commit": "0123456789abcdef0123456789abcdef01234567",
  "total_exported": {total_exported},
  "symbols": [
{symbol_rows}
  ]
}}"#
        )
    }

    #[test]
    fn parses_valid_support_matrix() {
        let json = sample_matrix(
            r#"    { "symbol": "zeta", "status": "Stub" },
    { "symbol": "alpha", "status": "Implemented" },
    { "symbol": "beta", "status": "RawSyscall" },
    { "symbol": "gamma", "status": "GlibcCallThrough" },
    { "symbol": "delta", "status": "WrapsHostLibc" },
    { "symbol": "eta", "status": "Stub" }"#,
            6,
        );
        let report = RealityReport::from_support_matrix_json_str(&json).unwrap();

        assert_eq!(report.schema_version, "v1");
        assert_eq!(report.generated_at_utc, "2026-02-11T03:14:20Z");
        assert_eq!(
            report.source_commit,
            "0123456789abcdef0123456789abcdef01234567"
        );
        assert_eq!(report.total_exported, 6);
        assert_eq!(
            report.counts,
            RealityCounts {
                implemented: 1,
                raw_syscall: 1,
                wraps_host_libc: 1,
                glibc_call_through: 1,
                stub: 2
            }
        );
        assert_eq!(report.stubs, vec!["eta".to_string(), "zeta".to_string()]);
    }

    #[test]
    fn rejects_unknown_status() {
        let json = sample_matrix(
            r#"    { "symbol": "alpha", "status": "Implemented" },
    { "symbol": "omega", "status": "Experimental" }"#,
            2,
        );

        let err = RealityReport::from_support_matrix_json_str(&json).unwrap_err();
        assert!(err.contains("unknown support status"));
        assert!(err.contains("Experimental"));
    }

    #[test]
    fn rejects_missing_required_fields() {
        let json = r#"{
  "generated_at_utc": "2026-02-11T03:14:20Z",
  "source_commit": "0123456789abcdef0123456789abcdef01234567",
  "total_exported": 1,
  "symbols": [
    { "status": "Implemented" }
  ]
}"#;

        let err = RealityReport::from_support_matrix_json_str(json).unwrap_err();
        assert!(err.contains("symbol missing symbol name"));
    }

    #[test]
    fn rejects_missing_or_symbolic_source_commit() {
        let missing = r#"{
  "generated_at_utc": "2026-02-11T03:14:20Z",
  "total_exported": 0,
  "symbols": []
}"#;
        let err = RealityReport::from_support_matrix_json_str(missing).unwrap_err();
        assert!(err.contains("missing source_commit"));

        let symbolic = r#"{
  "generated_at_utc": "2026-02-11T03:14:20Z",
  "source_commit": "current",
  "total_exported": 0,
  "symbols": []
}"#;
        let err = RealityReport::from_support_matrix_json_str(symbolic).unwrap_err();
        assert!(err.contains("full 40- or 64-character Git object ID"));
    }

    #[test]
    fn rejects_total_export_mismatch() {
        let json = sample_matrix(r#"    { "symbol": "alpha", "status": "Implemented" }"#, 2);

        let err = RealityReport::from_support_matrix_json_str(&json).unwrap_err();
        assert!(err.contains("does not match symbols[] length"));
    }

    #[test]
    fn decision_trace_report_flags_missing_explainability() {
        let jsonl = r#"{"timestamp":"2026-02-12T00:00:00Z","trace_id":"bd-33p.2::run::001","level":"error","event":"runtime_decision","decision":"Deny","symbol":"malloc","controller_id":"runtime_math_kernel.v1","decision_action":"Deny"}"#;
        let report = DecisionTraceReport::from_jsonl_str(jsonl);
        assert_eq!(report.total_events, 1);
        assert_eq!(report.decision_events, 1);
        assert_eq!(report.explainable_decision_events, 0);
        assert_eq!(report.missing_explainability, 1);
        assert!(!report.fully_explainable());
        assert_eq!(report.findings.len(), 1);
        assert!(report.findings[0].reason.contains("risk_inputs"));
        assert!(report.findings[0].reason.contains("parent_span_id"));
        assert!(report.findings[0].reason.contains("decision_id"));
    }

    #[test]
    fn decision_trace_report_accepts_complete_decision_chain() {
        let jsonl = r#"{"timestamp":"2026-02-12T00:00:00Z","trace_id":"bd-33p.2::run::002","span_id":"abi::malloc::decision::0000000000000001","parent_span_id":"abi::malloc::entry::0000000000000001","level":"info","event":"runtime_decision","symbol":"malloc","decision":"FullValidate","decision_id":42,"policy_id":7,"evidence_seqno":11,"controller_id":"runtime_math_kernel.v1","decision_action":"FullValidate","risk_inputs":{"requested_bytes":128,"bloom_negative":false}}"#;
        let report = DecisionTraceReport::from_jsonl_str(jsonl);
        assert_eq!(report.total_events, 1);
        assert_eq!(report.decision_events, 1);
        assert_eq!(report.explainable_decision_events, 1);
        assert_eq!(report.missing_explainability, 0);
        assert!(report.fully_explainable());
        assert!(report.findings.is_empty());
    }

    #[test]
    fn decision_trace_report_rejects_unjoinable_decision_rows() {
        let jsonl = r#"{"timestamp":"2026-02-12T00:00:00Z","trace_id":"bd-33p.2::run::003","span_id":"abi::free::decision::0000000000000002","level":"error","event":"runtime_decision","symbol":"free","decision":"Deny","decision_id":0,"controller_id":"runtime_math_kernel.v1","decision_action":"Deny","risk_inputs":{"requested_bytes":0,"bloom_negative":true}}"#;
        let report = DecisionTraceReport::from_jsonl_str(jsonl);

        assert_eq!(report.decision_events, 1);
        assert_eq!(report.explainable_decision_events, 0);
        assert_eq!(report.missing_explainability, 1);
        assert!(!report.fully_explainable());
        assert_eq!(report.findings.len(), 1);
        assert!(report.findings[0].reason.contains("parent_span_id"));
        assert!(report.findings[0].reason.contains("decision_id"));
    }

    fn sample_fixture_set() -> FixtureSet {
        FixtureSet::from_json(
            r#"{
  "version":"v1",
  "family":"string",
  "captured_at":"2026-02-26T00:00:00Z",
  "cases":[
    {
      "name":"normal_strlen",
      "function":"strlen",
      "spec_section":"POSIX.1-2024 strlen",
      "inputs":{"s":"abc"},
      "expected_output":"3",
      "expected_errno":0,
      "mode":"strict"
    },
    {
      "name":"boundary_strlen_size_max",
      "function":"strlen",
      "spec_section":"POSIX.1-2024 strlen boundary",
      "inputs":{"s":"a"},
      "expected_output":"1",
      "expected_errno":0,
      "mode":"hardened"
    },
    {
      "name":"error_strlen_efault",
      "function":"strlen",
      "spec_section":"POSIX.1-2024 strlen errno",
      "inputs":{"s":null},
      "expected_output":"0",
      "expected_errno":14,
      "mode":"both"
    }
  ]
}"#,
        )
        .expect("fixture set should parse")
    }

    fn sample_c_fixture_spec() -> &'static str {
        r#"{
  "schema_version": 1,
  "fixtures": [
    {
      "id": "fixture_pthread",
      "source": "tests/integration/fixture_pthread.c",
      "description": "Concurrent pthread create/join lifecycle fixture",
      "covered_symbols": ["pthread_create"],
      "covered_modules": ["pthread_abi"],
      "spec_traceability": {
        "posix": ["POSIX.1-2017 pthread create/join lifecycle under concurrent execution"]
      },
      "mode_expectations": {
        "strict": {"expected_exit": 0},
        "hardened": {"expected_exit": 0}
      }
    }
  ]
}"#
    }

    fn sample_errno_edge_fixture_sets() -> Vec<FixtureSet> {
        vec![
            FixtureSet::from_json(
                r#"{
  "version":"v1",
  "family":"socket_ops",
  "captured_at":"2026-03-01T00:00:00Z",
  "cases":[
    {
      "name":"error_bind_invalid_fd",
      "function":"bind",
      "spec_section":"POSIX.1-2024 bind error",
      "inputs":{"fd":-1,"addrlen":16},
      "expected_output":"-1",
      "expected_errno":9,
      "mode":"both"
    },
    {
      "name":"boundary_bind_zero_length",
      "function":"bind",
      "spec_section":"POSIX.1-2024 bind boundary",
      "inputs":{"fd":3,"addrlen":0},
      "expected_output":"0",
      "expected_errno":0,
      "mode":"strict"
    }
  ]
}"#,
            )
            .expect("socket errno fixture set should parse"),
            FixtureSet::from_json(
                r#"{
  "version":"v1",
  "family":"pthread_cond",
  "captured_at":"2026-03-01T00:00:00Z",
  "cases":[
    {
      "name":"error_pthread_cond_init_invalid_attr",
      "function":"pthread_cond_init",
      "spec_section":"POSIX.1-2024 pthread_cond_init error",
      "inputs":{"cond":"0x1","attr":"invalid"},
      "expected_output":"-1",
      "expected_errno":22,
      "mode":"strict"
    }
  ]
}"#,
            )
            .expect("pthread errno fixture set should parse"),
        ]
    }

    #[test]
    fn posix_conformance_report_builds_from_inputs() {
        let support_matrix = r#"{
  "generated_at_utc":"2026-02-26T00:00:00Z",
  "total_exported":2,
  "symbols":[
    {"symbol":"strlen","status":"Implemented","module":"string_abi"},
    {"symbol":"malloc","status":"RawSyscall","module":"malloc_abi"}
  ]
}"#;
        let conformance_matrix = r#"{
  "schema_version":"v1",
  "bead":"bd-l93x.2",
  "generated_at_utc":"2026-02-26T00:00:00Z",
  "campaign":"test",
  "mode":"both",
  "total_fixture_sets":1,
  "summary":{"total_cases":3,"passed":2,"failed":1,"errors":0,"pass_rate_percent":66.7},
  "symbol_matrix":[],
  "cases":[
    {"trace_id":"t1","family":"string","symbol":"strlen","mode":"strict","case_name":"normal_strlen","spec_section":"POSIX","input_hex":"","expected_output":"3","actual_output":"3","host_output":"3","host_parity":true,"note":null,"status":"pass","passed":true,"error":null,"diff_offset":null},
    {"trace_id":"t2","family":"string","symbol":"strlen","mode":"hardened","case_name":"boundary_strlen_size_max","spec_section":"POSIX","input_hex":"","expected_output":"1","actual_output":"1","host_output":"1","host_parity":true,"note":null,"status":"pass","passed":true,"error":null,"diff_offset":null},
    {"trace_id":"t3","family":"string","symbol":"strlen","mode":"strict","case_name":"error_strlen_efault","spec_section":"POSIX","input_hex":"","expected_output":"0","actual_output":"-1","host_output":"-1","host_parity":false,"note":null,"status":"fail","passed":false,"error":null,"diff_offset":0}
  ]
}"#;

        let fixture_set = sample_fixture_set();
        let report =
            PosixConformanceReport::from_inputs(support_matrix, &[fixture_set], conformance_matrix)
                .expect("report should build");

        assert_eq!(report.schema_version, "v1");
        assert_eq!(report.bead, "bd-18qq.7");
        assert_eq!(report.summary.total_exported, 2);
        assert_eq!(report.summary.eligible_symbols, 2);
        assert_eq!(report.summary.symbols_with_cases, 1);
        assert_eq!(report.summary.symbols_with_all_core_categories, 1);

        let strlen_row = report
            .symbols
            .iter()
            .find(|row| row.symbol == "strlen")
            .expect("strlen row");
        assert!(strlen_row.has_errno_case);
        assert_eq!(
            strlen_row.categories,
            PosixCaseCategoryCounts {
                normal: 1,
                boundary: 1,
                error: 1,
                other: 0
            }
        );
        assert!(strlen_row.execution.has_failures());
        assert!(
            strlen_row
                .quality_flags
                .contains(&"execution_failures_present".to_string())
        );

        let malloc_row = report
            .symbols
            .iter()
            .find(|row| row.symbol == "malloc")
            .expect("malloc row");
        assert_eq!(malloc_row.case_count, 0);
        assert!(
            malloc_row
                .quality_flags
                .contains(&"missing_fixture_cases".to_string())
        );
    }

    #[test]
    fn posix_obligation_matrix_report_builds_rows_and_gaps() {
        let support_matrix = r#"{
  "generated_at_utc":"2026-02-26T00:00:00Z",
  "total_exported":3,
  "symbols":[
    {"symbol":"strlen","status":"Implemented","module":"string_abi"},
    {"symbol":"pthread_create","status":"Implemented","module":"pthread_abi"},
    {"symbol":"malloc","status":"RawSyscall","module":"malloc_abi"}
  ]
}"#;
        let conformance_matrix = r#"{
  "schema_version":"v1",
  "bead":"bd-l93x.2",
  "generated_at_utc":"2026-02-26T00:00:00Z",
  "campaign":"test",
  "mode":"both",
  "total_fixture_sets":1,
  "summary":{"total_cases":3,"passed":2,"failed":1,"errors":0,"pass_rate_percent":66.7},
  "symbol_matrix":[],
  "cases":[
    {"trace_id":"t1","family":"string","symbol":"strlen","mode":"strict","case_name":"normal_strlen","spec_section":"POSIX","input_hex":"","expected_output":"3","actual_output":"3","host_output":"3","host_parity":true,"note":null,"status":"pass","passed":true,"error":null,"diff_offset":null},
    {"trace_id":"t2","family":"string","symbol":"strlen","mode":"hardened","case_name":"boundary_strlen_size_max","spec_section":"POSIX","input_hex":"","expected_output":"1","actual_output":"1","host_output":"1","host_parity":true,"note":null,"status":"pass","passed":true,"error":null,"diff_offset":null},
    {"trace_id":"t3","family":"string","symbol":"strlen","mode":"strict","case_name":"error_strlen_efault","spec_section":"POSIX","input_hex":"","expected_output":"0","actual_output":"-1","host_output":"-1","host_parity":false,"note":null,"status":"fail","passed":false,"error":null,"diff_offset":0}
  ]
}"#;

        let report = PosixObligationMatrixReport::from_inputs(
            support_matrix,
            &[sample_fixture_set()],
            conformance_matrix,
            sample_c_fixture_spec(),
        )
        .expect("report should build");

        assert_eq!(report.schema_version, "v1");
        assert_eq!(report.bead, "bd-2tq.4");
        assert_eq!(report.summary.tracked_symbols, 3);
        assert!(report.summary.total_obligations >= 2);
        assert_eq!(report.summary.symbols_missing_any_mapping, 1);

        let strlen_error = report
            .obligations
            .iter()
            .find(|row| row.symbol == "strlen" && row.posix_ref.contains("errno"))
            .expect("strlen errno obligation");
        assert_eq!(strlen_error.coverage_state, "execution_failures");
        assert!(
            strlen_error
                .obligation_kinds
                .contains(&"error_condition".to_string())
        );
        assert!(
            strlen_error
                .test_refs
                .iter()
                .any(|test_ref| test_ref.contains("error_strlen_efault"))
        );

        let pthread_row = report
            .obligations
            .iter()
            .find(|row| row.symbol == "pthread_create")
            .expect("pthread_create obligation");
        assert_eq!(pthread_row.coverage_state, "mapped_without_execution");
        assert!(
            pthread_row
                .obligation_kinds
                .contains(&"async_concurrency".to_string())
        );
        assert!(
            pthread_row
                .artifact_refs
                .contains(&"tests/integration/fixture_pthread.c".to_string())
        );

        let malloc_gap = report
            .gaps
            .iter()
            .find(|gap| gap.symbol == "malloc")
            .expect("malloc gap");
        assert!(
            malloc_gap
                .gap_reasons
                .contains(&"missing_test_mapping".to_string())
        );

        let pthread_gap = report
            .gaps
            .iter()
            .find(|gap| gap.symbol == "pthread_create")
            .expect("pthread gap");
        assert!(
            pthread_gap
                .gap_reasons
                .contains(&"missing_execution_evidence".to_string())
        );
    }

    #[test]
    fn posix_obligation_matrix_credits_symbol_execution_for_c_fixture_posix_rows() {
        let support_matrix = r#"{
  "generated_at_utc":"2026-02-26T00:00:00Z",
  "total_exported":1,
  "symbols":[
    {"symbol":"cos","status":"Implemented","module":"math_abi"}
  ]
}"#;
        let fixture_set = FixtureSet::from_json(
            r#"{
  "version":"v1",
  "family":"math",
  "captured_at":"2026-02-26T00:00:00Z",
  "cases":[
    {
      "name":"cos_zero",
      "function":"cos",
      "spec_section":"C11 7.12.4.5 cos",
      "inputs":{"x":0.0},
      "expected_output":"1.0",
      "expected_errno":0,
      "mode":"both"
    }
  ]
}"#,
        )
        .expect("fixture set should parse");
        let conformance_matrix = r#"{
  "schema_version":"v1",
  "bead":"bd-l93x.2",
  "generated_at_utc":"2026-02-26T00:00:00Z",
  "campaign":"test",
  "mode":"both",
  "total_fixture_sets":1,
  "summary":{"total_cases":2,"passed":2,"failed":0,"errors":0,"pass_rate_percent":100.0},
  "symbol_matrix":[],
  "cases":[
    {"trace_id":"cos-strict","family":"math","symbol":"cos","mode":"strict","case_name":"cos_zero [strict]","spec_section":"C11 7.12.4.5 cos","input_hex":"","expected_output":"1.0","actual_output":"1.0","host_output":"1.0","host_parity":true,"note":null,"status":"pass","passed":true,"error":null,"diff_offset":null},
    {"trace_id":"cos-hardened","family":"math","symbol":"cos","mode":"hardened","case_name":"cos_zero [hardened]","spec_section":"C11 7.12.4.5 cos","input_hex":"","expected_output":"1.0","actual_output":"1.0","host_output":"1.0","host_parity":true,"note":null,"status":"pass","passed":true,"error":null,"diff_offset":null}
  ]
}"#;
        let c_fixture_spec = r#"{
  "schema_version":1,
  "fixtures":[
    {
      "id":"fixture_math",
      "source":"tests/integration/fixture_math.c",
      "description":"Floating-point math fixture",
      "covered_symbols":["cos"],
      "covered_modules":["math_abi"],
      "spec_traceability":{
        "posix":["POSIX.1-2017 <math.h>: cos contract"]
      },
      "mode_expectations":{
        "strict":{"expected_exit":0},
        "hardened":{"expected_exit":0}
      }
    }
  ]
}"#;

        let report = PosixObligationMatrixReport::from_inputs(
            support_matrix,
            &[fixture_set],
            conformance_matrix,
            c_fixture_spec,
        )
        .expect("report should build");

        let cos_row = report
            .obligations
            .iter()
            .find(|row| row.symbol == "cos")
            .expect("cos obligation row");
        assert_eq!(cos_row.coverage_state, "covered");
        assert_eq!(cos_row.requirement_state, "mapped_without_execution");
        assert_eq!(report.summary.obligations_requiring_c_fixtures, 1);
        assert_eq!(report.summary.obligations_with_verified_c_fixtures, 0);
        assert_eq!(report.summary.covered_obligations, 0);
        assert_eq!(report.summary.obligations_with_symbol_support, 1);
        assert_eq!(cos_row.test_outcomes.len(), 2);
        assert!(
            cos_row
                .test_outcomes
                .values()
                .all(|v| v == "mapped_without_execution")
        );
        assert_eq!(cos_row.execution.total, 2);
        assert_eq!(cos_row.execution.pass, 2);
        assert!(
            cos_row
                .test_refs
                .iter()
                .any(|test_ref| test_ref.starts_with("conformance_matrix::cos::"))
        );
        assert!(report.gaps.iter().all(|gap| {
            gap.symbol != "cos"
                || !gap
                    .gap_reasons
                    .contains(&"missing_execution_evidence".to_string())
        }));
    }

    #[test]
    fn posix_obligation_matrix_also_credits_c_fixture_aggregate_when_direct_row_matches() {
        let support_matrix = r#"{
  "generated_at_utc":"2026-02-26T00:00:00Z",
  "total_exported":1,
  "symbols":[
    {"symbol":"isalpha","status":"Implemented","module":"ctype_abi"}
  ]
}"#;
        let fixture_set = FixtureSet::from_json(
            r#"{
  "version":"v1",
  "family":"ctype",
  "captured_at":"2026-02-26T00:00:00Z",
  "cases":[
    {
      "name":"isalpha_letter_A",
      "function":"isalpha",
      "spec_section":"POSIX.1-2017 isalpha",
      "inputs":{"c":65},
      "expected_output":"1",
      "expected_errno":0,
      "mode":"both"
    }
  ]
}"#,
        )
        .expect("fixture set should parse");
        let conformance_matrix = r#"{
  "schema_version":"v1",
  "bead":"bd-l93x.2",
  "generated_at_utc":"2026-02-26T00:00:00Z",
  "campaign":"test",
  "mode":"both",
  "total_fixture_sets":1,
  "summary":{"total_cases":2,"passed":2,"failed":0,"errors":0,"pass_rate_percent":100.0},
  "symbol_matrix":[],
  "cases":[
    {"trace_id":"isalpha-strict","family":"ctype","symbol":"isalpha","mode":"strict","case_name":"isalpha_letter_A [strict]","spec_section":"POSIX.1-2017 isalpha","input_hex":"","expected_output":"1","actual_output":"1","host_output":"1","host_parity":true,"note":null,"status":"pass","passed":true,"error":null,"diff_offset":null},
    {"trace_id":"isalpha-hardened","family":"ctype","symbol":"isalpha","mode":"hardened","case_name":"isalpha_letter_A [hardened]","spec_section":"POSIX.1-2017 isalpha","input_hex":"","expected_output":"1","actual_output":"1","host_output":"1","host_parity":true,"note":null,"status":"pass","passed":true,"error":null,"diff_offset":null}
  ]
}"#;
        let c_fixture_spec = r#"{
  "schema_version":1,
  "fixtures":[
    {
      "id":"fixture_ctype",
      "source":"tests/integration/fixture_ctype.c",
      "description":"ctype aggregate fixture",
      "covered_symbols":["isalpha"],
      "covered_modules":["ctype_abi"],
      "spec_traceability":{
        "posix":["POSIX.1-2017 <ctype.h>: isalpha/isupper/islower/isdigit/isxdigit/isspace/isprint/ispunct/isalnum and tolower/toupper behavior"]
      },
      "mode_expectations":{
        "strict":{"expected_exit":0},
        "hardened":{"expected_exit":0}
      }
    }
  ]
}"#;

        let report = PosixObligationMatrixReport::from_inputs(
            support_matrix,
            &[fixture_set],
            conformance_matrix,
            c_fixture_spec,
        )
        .expect("report should build");

        let aggregate_row = report
            .obligations
            .iter()
            .find(|row| row.symbol == "isalpha" && row.posix_ref.contains("<ctype.h>"))
            .expect("aggregate ctype obligation row");
        assert_eq!(aggregate_row.coverage_state, "covered");
        assert_eq!(aggregate_row.requirement_state, "mapped_without_execution");
        assert_eq!(aggregate_row.execution.total, 2);
        assert_eq!(aggregate_row.execution.pass, 2);
        assert!(
            aggregate_row
                .test_refs
                .iter()
                .any(|test_ref| test_ref.starts_with("conformance_matrix::isalpha::"))
        );

        let direct_row = report
            .obligations
            .iter()
            .find(|row| row.symbol == "isalpha" && row.posix_ref == "POSIX.1-2017 isalpha")
            .expect("direct isalpha obligation row");
        assert_eq!(direct_row.coverage_state, "covered");
        assert_eq!(direct_row.execution.total, 2);
    }

    #[test]
    fn posix_mapping_requires_a_standard_reference_outside_symbol_names() {
        assert!(super::is_posix_ref("C99 _Exit / POSIX _exit"));
        assert!(super::is_posix_ref("POSIX.1-2017 <spawn.h>"));
        assert!(!super::is_posix_ref(
            "GNU posix_spawn_file_actions_addchdir_np"
        ));
        assert!(!super::is_posix_ref("_POSIX_C_SOURCE"));
        assert!(!super::is_posix_ref("nonposix"));
        let report = PosixObligationMatrixReport::from_inputs(
            &sample_matrix("", 0),
            &[],
            &serde_json::to_string(&crate::conformance_matrix::build_conformance_matrix(
                &[],
                crate::conformance_matrix::MatrixMode::Both,
                "explicit",
            ))
            .unwrap(),
            r#"{"fixtures":[{
                "id":"fixture_io","source":"tests/integration/fixture_io.c",
                "covered_symbols":["read"],
                "spec_traceability":{"posix":["<unistd.h> read()"]}
            }]}"#,
        )
        .unwrap();
        assert_eq!(report.summary.total_obligations, 1);
        assert_eq!(report.summary.mapped_without_execution, 1);
    }

    #[test]
    fn posix_obligation_rechecks_case_identity_and_observed_output() {
        use crate::conformance_matrix::{MatrixMode, build_conformance_matrix};
        let mut set = FixtureSet::from_json(include_str!(
            "../../../tests/conformance/fixtures/allocator.json"
        ))
        .unwrap();
        set.cases.retain(|c| c.name == "malloc_basic");
        let fixtures = [set];
        let original = build_conformance_matrix(&fixtures, MatrixMode::Strict, "identity");
        assert_eq!(original.cases.len(), 1);
        let support = sample_matrix(
            r#"{"symbol":"malloc","status":"Implemented","module":"malloc_abi"}"#,
            1,
        );
        let report = |matrix: &ConformanceMatrixReport| {
            PosixObligationMatrixReport::from_inputs(
                &support,
                &fixtures,
                &serde_json::to_string(matrix).unwrap(),
                r#"{"fixtures":[]}"#,
            )
        };
        assert_eq!(report(&original).unwrap().summary.covered_obligations, 1);
        for field in [
            "family", "mode", "input", "trace", "spec", "errno", "output",
        ] {
            let mut changed = original.clone();
            let row = &mut changed.cases[0];
            match field {
                "family" => row.family = "math".into(),
                "mode" => row.mode = "hardened".into(),
                "input" => row.input_hex.push_str("00"),
                "trace" => row.trace_id.push_str("::unrelated"),
                "spec" => row.spec_section.push_str(" elsewhere"),
                "errno" => row.errno_check.as_mut().unwrap().expected = 12,
                _ => row.actual_output = "NULL".into(),
            }
            let result = report(&changed).unwrap();
            assert_eq!(result.summary.covered_obligations, 0, "{field}");
            let expected = if field == "output" {
                "execution_failures"
            } else {
                "mapped_without_execution"
            };
            assert_eq!(result.obligations[0].requirement_state, expected, "{field}");
        }
        let mut duplicate = original.clone();
        duplicate.cases.push(original.cases[0].clone());
        assert!(report(&duplicate).is_err());
    }

    #[test]
    fn errno_edge_case_report_prioritizes_failures_and_checks_typed_errno() {
        let support_matrix = r#"{
  "generated_at_utc":"2026-03-01T00:00:00Z",
  "total_exported":3,
  "symbols":[
    {"symbol":"bind","status":"Implemented","module":"socket_abi"},
    {"symbol":"pthread_cond_init","status":"RawSyscall","module":"pthread_abi"},
    {"symbol":"malloc","status":"Stub","module":"malloc_abi"}
  ]
}"#;
        let conformance_matrix = r#"{
  "schema_version":"v1",
  "bead":"bd-l93x.2",
  "generated_at_utc":"2026-03-01T00:00:00Z",
  "campaign":"errno-edge",
  "mode":"both",
  "total_fixture_sets":2,
  "summary":{"total_cases":4,"passed":1,"failed":1,"errors":2,"pass_rate_percent":25.0},
  "symbol_matrix":[],
  "cases":[
    {"trace_id":"errno-edge::socket_ops::bind::strict::error_bind_invalid_fd","family":"socket_ops","symbol":"bind","mode":"strict","case_name":"error_bind_invalid_fd [strict]","spec_section":"POSIX","input_hex":"","expected_output":"-1","actual_output":"-1","host_output":"-1","errno_check":{"expected":9,"observation":{"provider":"frankenlibc_abi","channel":"errno","thread_id":17,"return_value":-1,"errno_before":0,"errno_after":22},"verdict":"mismatch"},"host_parity":false,"note":null,"status":"fail","passed":false,"error":null,"diff_offset":0},
    {"trace_id":"errno-edge::socket_ops::bind::hardened::error_bind_invalid_fd","family":"socket_ops","symbol":"bind","mode":"hardened","case_name":"error_bind_invalid_fd [hardened]","spec_section":"POSIX","input_hex":"","expected_output":"-1","actual_output":"","host_output":null,"host_parity":null,"note":null,"status":"error","passed":false,"error":"missing sockaddr field for bind","diff_offset":null},
    {"trace_id":"errno-edge::socket_ops::bind::strict::boundary_bind_zero_length","family":"socket_ops","symbol":"bind","mode":"strict","case_name":"boundary_bind_zero_length","spec_section":"POSIX","input_hex":"","expected_output":"0","actual_output":"0","host_output":"0","host_parity":true,"note":null,"status":"pass","passed":true,"error":null,"diff_offset":null},
    {"trace_id":"errno-edge::pthread_cond::pthread_cond_init::strict::error_pthread_cond_init_invalid_attr","family":"pthread_cond","symbol":"pthread_cond_init","mode":"strict","case_name":"error_pthread_cond_init_invalid_attr","spec_section":"POSIX","input_hex":"","expected_output":"-1","actual_output":"","host_output":null,"host_parity":null,"note":null,"status":"error","passed":false,"error":"unsupported function: pthread_cond_init","diff_offset":null}
  ]
}"#;

        let fixtures = sample_errno_edge_fixture_sets();
        let mut matrix: ConformanceMatrixReport = serde_json::from_str(conformance_matrix).unwrap();
        for (row, case) in matrix.cases.iter_mut().zip([
            &fixtures[0].cases[0],
            &fixtures[0].cases[0],
            &fixtures[0].cases[1],
            &fixtures[1].cases[0],
        ]) {
            row.input_hex =
                crate::conformance_matrix::hex_encode(&serde_json::to_vec(&case.inputs).unwrap());
        }
        let report = ErrnoEdgeCaseReport::from_inputs(
            support_matrix,
            &fixtures,
            &serde_json::to_string(&matrix).unwrap(),
        )
        .expect("errno edge report should build");

        assert_eq!(report.schema_version, "v1");
        assert_eq!(report.bead, "bd-2tq.5");
        assert_eq!(report.summary.tracked_symbols, 2);
        assert_eq!(report.summary.total_edge_cases, 4);
        assert_eq!(report.summary.errno_cases, 3);
        assert_eq!(report.summary.covered_edge_cases, 1);
        assert_eq!(report.summary.failing_edge_cases, 3);
        assert_eq!(report.summary.execution_error_cases, 2);
        assert_eq!(report.summary.missing_execution_cases, 0);
        assert_eq!(report.summary.symbols_with_failures, 2);

        assert_eq!(
            report.rows[0].trace_id,
            "errno-edge::socket_ops::bind::hardened::error_bind_invalid_fd"
        );
        assert_eq!(report.rows[0].failure_kind, "input_schema_mismatch");

        let bind_strict = report
            .rows
            .iter()
            .find(|row| {
                row.trace_id == "errno-edge::socket_ops::bind::strict::error_bind_invalid_fd"
            })
            .expect("bind strict row");
        assert_eq!(bind_strict.actual_errno, Some(22));
        assert_eq!(bind_strict.failure_kind, "errno_mismatch");
        assert_eq!(bind_strict.case_id, "error_bind_invalid_fd [strict]");
        assert!(bind_strict.diff_ref.contains(&bind_strict.trace_id));
        assert!(
            bind_strict
                .triage_steps
                .iter()
                .any(|step| step.contains("errno 9"))
        );
        assert_eq!(
            bind_strict.artifact_refs,
            vec![
                "in-memory fixture family socket_ops".to_string(),
                "in-memory conformance matrix".to_string(),
            ]
        );

        let pthread_row = report
            .rows
            .iter()
            .find(|row| row.symbol == "pthread_cond_init")
            .expect("pthread row");
        assert_eq!(pthread_row.support_status, "RawSyscall");
        assert_eq!(pthread_row.failure_kind, "unsupported_function");
        assert_eq!(pthread_row.actual_errno, None);

        let boundary_row = report
            .rows
            .iter()
            .find(|row| row.case_id == "boundary_bind_zero_length")
            .expect("boundary row");
        assert_eq!(boundary_row.edge_class, "boundary");
        assert_eq!(boundary_row.status, "pass");
        assert_eq!(boundary_row.failure_kind, "covered");
    }

    #[test]
    fn stdbit_edges_bind_provider_input_and_unsigned_return_to_the_same_call() {
        use crate::conformance_matrix::{MatrixMode, build_conformance_matrix};
        let mut set = FixtureSet::from_json(include_str!(
            "../../../tests/conformance/fixtures/stdbit_ops.json"
        ))
        .unwrap();
        set.cases.retain(|c| c.name == "stdc_bit_ceil_uc_sparse");
        let fixtures = [set];
        let matrix = build_conformance_matrix(&fixtures, MatrixMode::Both, "stdbit");
        assert_eq!(matrix.cases.len(), 2);
        let report = |m: &ConformanceMatrixReport| {
            ErrnoEdgeCaseReport::from_inputs(
                r#"{"symbols":[]}"#,
                &fixtures,
                &serde_json::to_string(m).unwrap(),
            )
            .unwrap()
        };
        let baseline = report(&matrix);
        assert_eq!(baseline.summary.covered_edge_cases, 2);
        assert_eq!(baseline.summary.failing_edge_cases, 0);
        for field in ["provider", "input", "return", "missing", "output", "skip"] {
            let mut changed = matrix.clone();
            let row = &mut changed.cases[0];
            let host = row.host_observation.as_mut().unwrap();
            match field {
                "provider" => host.library = "libfrankenlibc_abi.so".into(),
                "input" => host.input -= 1, // Still rounds up to 128.
                "return" => {
                    let check = row.errno_check.as_mut().unwrap();
                    check.observation.as_mut().unwrap().return_value = Some(0);
                }
                "missing" => row.host_observation = None,
                "skip" => {
                    row.host_observation = None;
                    row.host_parity = None;
                    row.host_output = Some("UNSUPPORTED_HOST_ORACLE".into());
                }
                "output" => row.host_output = Some("7".into()),
                _ => unreachable!(),
            }
            let rejected = report(&changed);
            assert_eq!(rejected.summary.covered_edge_cases, 1, "{field}");
            assert_eq!(rejected.summary.failing_edge_cases, 1, "{field}");
            assert_eq!(rejected.rows[0].failure_kind, "inconsistent_execution");
            assert_eq!(rejected.rows[0].trace_id, matrix.cases[0].trace_id);
            assert_eq!(rejected.rows[1].trace_id, matrix.cases[1].trace_id);
        }
    }

    #[test]
    fn errno_edges_reject_missing_and_stale_observations_even_on_pass_rows() {
        use crate::conformance_matrix::{MatrixMode, build_conformance_matrix};
        let mut set = FixtureSet::from_json(include_str!(
            "../../../tests/conformance/fixtures/errno_ops.json"
        ))
        .unwrap();
        set.cases.retain(|c| c.name == "errno_set_read_roundtrip");
        let fixtures = [set];
        let mut matrix = build_conformance_matrix(&fixtures, MatrixMode::Strict, "errno");
        assert_eq!(matrix.cases.len(), 1);
        assert!(matrix.cases[0].passed);
        let report = |m: &ConformanceMatrixReport| {
            ErrnoEdgeCaseReport::from_inputs(
                r#"{"symbols":[]}"#,
                &fixtures,
                &serde_json::to_string(m).unwrap(),
            )
            .unwrap()
        };
        assert_eq!(report(&matrix).summary.covered_edge_cases, 1);
        for (field, kind) in [
            ("output", "output_mismatch"),
            ("host", "host_parity_mismatch"),
            ("failure", "inconsistent_execution"),
            ("error", "inconsistent_execution"),
            ("verdict", "inconsistent_execution"),
            ("both", "output_mismatch"),
        ] {
            use crate::verify::{ErrorVerdict, FailureField};
            let mut changed = matrix.clone();
            let row = &mut changed.cases[0];
            let expected_field = match field {
                "output" | "both" => {
                    row.actual_output = "wrong".into();
                    if field == "both" {
                        row.errno_check = None;
                        row.first_failing_field = Some(FailureField::Errno);
                    }
                    FailureField::Output
                }
                "host" => {
                    row.host_parity = Some(false);
                    FailureField::HostParity
                }
                _ => {
                    match field {
                        "failure" => row.first_failing_field = Some(FailureField::Output),
                        "error" => row.error = Some("failed to execute".into()),
                        _ => row.errno_check.as_mut().unwrap().verdict = ErrorVerdict::Mismatch,
                    }
                    FailureField::Execution
                }
            };
            let result = report(&changed);
            assert_eq!(result.summary.covered_edge_cases, 0, "{field}");
            let strict = result
                .rows
                .iter()
                .find(|r| r.runtime_mode == "strict")
                .unwrap();
            assert_eq!(strict.first_failing_field, Some(expected_field), "{field}");
            assert_eq!(strict.failure_kind, kind, "{field}");
            assert_eq!(strict.status, "fail");
        }
        let mut check = matrix.cases[0].errno_check.take().unwrap();
        let legacy = report(&matrix);
        assert_eq!(legacy.summary.covered_edge_cases, 0);
        assert!(legacy.rows.iter().any(|r| {
            r.failure_kind == "errno_unavailable" && r.actual_errno.is_none() && r.status == "fail"
        }));
        check.observation.as_mut().unwrap().errno_after = Some(33);
        matrix.cases[0].errno_check = Some(check);
        let conflict = report(&matrix);
        assert_eq!(conflict.summary.covered_edge_cases, 0);
        assert!(
            conflict
                .rows
                .iter()
                .any(|r| r.failure_kind == "errno_mismatch")
        );
        check.expected = 33;
        matrix.cases[0].errno_check = Some(check);
        let stale = report(&matrix);
        assert!(stale.rows.iter().any(|r| {
            r.failure_kind == "fixture_contract_mismatch" && r.actual_errno.is_none()
        }));
    }

    #[test]
    fn errno_edges_include_zero_direct_returns_without_an_edge_in_the_name() {
        use crate::conformance_matrix::{MatrixMode, build_conformance_matrix};
        let mut set = FixtureSet::from_json(include_str!(
            "../../../tests/conformance/fixtures/pthread_cond.json"
        ))
        .unwrap();
        set.cases.retain(|c| c.name == "wait_basic");
        assert_eq!(set.cases.len(), 1);
        assert_eq!(set.cases[0].expected_errno, 0);
        let fixtures = [set];
        let mut matrix = build_conformance_matrix(&fixtures, MatrixMode::Both, "direct");
        assert_eq!(matrix.cases.len(), 2);
        assert!(matrix.all_passed());
        let changed = &mut matrix.cases[0];
        changed.errno_check = None;
        let report = ErrnoEdgeCaseReport::from_inputs(
            r#"{"symbols":[]}"#,
            &fixtures,
            &serde_json::to_string(&matrix).unwrap(),
        )
        .unwrap();
        assert_eq!(report.summary.total_edge_cases, 2);
        assert_eq!(report.summary.covered_edge_cases, 1);
        assert_eq!(report.rows[0].failure_kind, "direct_error_unavailable");
        assert_eq!(report.rows[1].failure_kind, "covered");
    }

    #[test]
    fn errno_edges_keep_distinct_atoi_executions_and_reject_stale_inputs() {
        use crate::conformance_matrix::{MatrixMode, build_conformance_matrix};
        let fixtures = [
            include_str!("../../../tests/conformance/fixtures/stdlib_conversion.json"),
            include_str!("../../../tests/conformance/fixtures/stdlib_numeric.json"),
        ]
        .map(|json| {
            let mut set = FixtureSet::from_json(json).unwrap();
            set.cases.retain(|case| case.name == "atoi_whitespace");
            assert_eq!(set.cases.len(), 1);
            set
        });
        let mut matrix = build_conformance_matrix(&fixtures, MatrixMode::Strict, "errno-identity");
        let report = |m: &ConformanceMatrixReport| {
            ErrnoEdgeCaseReport::from_inputs(
                r#"{"symbols":[]}"#,
                &fixtures,
                &serde_json::to_string(m).unwrap(),
            )
        };
        let original = report(&matrix).unwrap();
        assert_eq!(original.rows.len(), 2);
        assert_eq!(original.rows[0].actual_output.as_deref(), Some("123"));
        assert_eq!(original.rows[1].actual_output.as_deref(), Some("99"));
        assert_ne!(original.rows[0].trace_id, original.rows[1].trace_id);
        matrix.cases.reverse();
        assert_eq!(report(&matrix).unwrap().to_json(), original.to_json());

        for scenario in ["swapped", "campaign", "empty"] {
            let mut other = matrix.clone();
            if scenario == "swapped" {
                let (left, right) = other.cases.split_at_mut(1);
                std::mem::swap(&mut left[0].trace_id, &mut right[0].trace_id);
            } else if scenario == "empty" {
                other.campaign.clear();
            } else {
                other.campaign.push_str("-other");
            }
            let rejected = report(&other).unwrap();
            assert_eq!(rejected.summary.failing_edge_cases, 2, "{scenario}");
            for row in &rejected.rows {
                assert_eq!(row.failure_kind, "fixture_contract_mismatch");
                assert!(row.actual_output.is_none() && row.actual_errno.is_none());
                let raw = other
                    .cases
                    .iter()
                    .find(|r| r.family == row.symbol_family)
                    .unwrap();
                assert!(row.diff_ref.contains(&raw.trace_id));
            }
        }

        matrix.cases.retain(|row| row.family == fixtures[1].family);
        let missing = report(&matrix).unwrap();
        assert_eq!(missing.summary.missing_execution_cases, 1);
        assert_eq!(missing.rows[0].symbol_family, fixtures[0].family);
        assert_eq!(missing.rows[0].status, "missing_execution");
        assert_eq!(missing.rows[1].actual_output.as_deref(), Some("99"));

        matrix.cases.push(matrix.cases[0].clone());
        assert!(
            report(&matrix)
                .unwrap_err()
                .contains("duplicate matrix trace")
        );
        matrix.cases[1].trace_id.push_str("::another");
        assert!(report(&matrix).unwrap_err().contains("ambiguous matrix"));
        matrix.cases.pop();
        matrix.cases[0].input_hex.push_str("00");
        let stale = report(&matrix).unwrap();
        assert_eq!(stale.summary.covered_edge_cases, 0);
        assert_eq!(stale.summary.missing_execution_cases, 2);
        let rejected = stale
            .rows
            .iter()
            .find(|r| r.symbol_family == fixtures[1].family)
            .unwrap();
        assert_eq!(rejected.failure_kind, "fixture_contract_mismatch");
        assert!(rejected.diff_ref.contains(&matrix.cases[0].trace_id));
        assert!(rejected.actual_output.is_none());
    }

    #[test]
    fn family_host_parity_aggregation_reports_per_family() {
        use crate::verify::VerificationResult;

        let results = vec![
            VerificationResult {
                inputs: serde_json::Value::Null,
                trace_id: "t1".into(),
                host_observation: None,
                runtime_mode: None,
                printf_check: None,
                campaign: "fixture-verify".into(),
                family: "string".into(),
                symbol: "strlen".into(),
                mode: "strict".into(),
                case_name: "normal".into(),
                spec_section: "POSIX".into(),
                passed: true,
                expected: "3".into(),
                actual: "3".into(),
                host_output: Some("3".into()),
                host_parity: Some(true),
                errno_check: None,
                first_failing_field: None,
                diff: None,
            },
            VerificationResult {
                inputs: serde_json::Value::Null,
                trace_id: "t2".into(),
                host_observation: None,
                runtime_mode: None,
                printf_check: None,
                campaign: "fixture-verify".into(),
                family: "string".into(),
                symbol: "strlen".into(),
                mode: "strict".into(),
                case_name: "edge".into(),
                spec_section: "POSIX".into(),
                passed: false,
                expected: "0".into(),
                actual: "-1".into(),
                host_output: Some("-1".into()),
                host_parity: Some(false),
                errno_check: None,
                first_failing_field: None,
                diff: None,
            },
            VerificationResult {
                inputs: serde_json::Value::Null,
                trace_id: "t3".into(),
                host_observation: None,
                runtime_mode: None,
                printf_check: None,
                campaign: "fixture-verify".into(),
                family: "math".into(),
                symbol: "sin".into(),
                mode: "strict".into(),
                case_name: "zero".into(),
                spec_section: "C11".into(),
                passed: true,
                expected: "0.0".into(),
                actual: "0.0".into(),
                host_output: Some("0.0".into()),
                host_parity: Some(true),
                errno_check: None,
                first_failing_field: None,
                diff: None,
            },
            VerificationResult {
                inputs: serde_json::Value::Null,
                trace_id: "t4".into(),
                host_observation: None,
                runtime_mode: None,
                printf_check: None,
                campaign: "fixture-verify".into(),
                family: "pthread".into(),
                symbol: "pthread_create".into(),
                mode: "strict".into(),
                case_name: "unsupported".into(),
                spec_section: "POSIX".into(),
                passed: false,
                expected: "0".into(),
                actual: "unsupported".into(),
                host_output: None,
                host_parity: None,
                errno_check: None,
                first_failing_field: None,
                diff: None,
            },
        ];

        let summaries = aggregate_host_parity_by_family(&results);

        assert_eq!(summaries.len(), 3);

        let string_family = summaries.iter().find(|s| s.family == "string").unwrap();
        assert_eq!(string_family.total_with_parity, 2);
        assert_eq!(string_family.parity_true, 1);
        assert_eq!(string_family.parity_false, 1);
        assert_eq!(string_family.parity_missing, 0);
        assert_eq!(string_family.parity_pct, Some(50.0));

        let math_family = summaries.iter().find(|s| s.family == "math").unwrap();
        assert_eq!(math_family.total_with_parity, 1);
        assert_eq!(math_family.parity_true, 1);
        assert_eq!(math_family.parity_false, 0);
        assert_eq!(math_family.parity_pct, Some(100.0));

        let pthread_family = summaries.iter().find(|s| s.family == "pthread").unwrap();
        assert_eq!(pthread_family.total_with_parity, 0);
        assert_eq!(pthread_family.parity_missing, 1);
        assert_eq!(pthread_family.parity_pct, None);

        assert_eq!(string_family.provider, "Unverified");
        assert_eq!(pthread_family.provider, "Unavailable");
        let mut hardened = results[0].clone();
        hardened.mode = "hardened".into();
        hardened.trace_id = "t5".into();
        let mut mixed = results.clone();
        mixed.push(hardened);
        mixed.push(results[0].clone());
        let groups = aggregate_host_parity_by_family(&mixed);
        assert_eq!(groups.len(), 5);
        assert!(
            groups
                .iter()
                .any(|g| g.mode == "hardened" && g.parity_true == 1)
        );
        assert!(
            groups.iter().any(|g| {
                g.family == "string" && g.mode == "strict" && g.parity_pct == Some(0.0)
            })
        );
        assert!(groups.iter().any(|g| {
            g.provider == "Ambiguous trace" && g.parity_missing == 1 && g.parity_pct.is_none()
        }));
    }
}
