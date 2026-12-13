//! Structured logging contract for frankenlibc test/e2e/perf workflows.
//!
//! Bead: `bd-144`
//!
//! Provides:
//! - [`LogEntry`]: canonical JSONL log record with required + optional fields.
//! - [`ArtifactIndex`]: links logs to verification artifacts with SHA-256 integrity.
//! - [`LogEmitter`]: writes JSONL lines to a file or stdout.
//! - [`validate_log_line`]: validates a single JSONL line against the schema.
//! - [`validate_log_file`]: validates an entire JSONL file.

use serde::{Deserialize, Deserializer, Serialize};
use std::io::Write;
use std::path::Path;

// ---------------------------------------------------------------------------
// Log entry
// ---------------------------------------------------------------------------

/// Severity level for log entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LogLevel {
    Trace,
    Debug,
    Info,
    Warn,
    Error,
    Fatal,
}

/// TSM pipeline decision (for membrane events).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    Allow,
    FullValidate,
    Repair,
    Deny,
}

/// Test/verification outcome.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Outcome {
    Pass,
    Fail,
    Skip,
    Error,
    Timeout,
}

/// Evidence stream / workflow domain.
///
/// This helps unify log aggregation across unit, conformance, e2e, perf, and release workflows.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StreamKind {
    Unit,
    Conformance,
    E2e,
    Perf,
    Release,
}

/// Membrane validation profile (depth) selected by runtime policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValidationProfile {
    Fast,
    Full,
}

/// Canonical structured log entry.
///
/// Required fields: `timestamp`, `trace_id`, `level`, `event`.
/// Optional fields provide context for test/e2e/perf workflows.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    // Required
    pub timestamp: String,
    pub trace_id: String,
    pub level: LogLevel,
    pub event: String,

    // Optional
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bead_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stream: Option<StreamKind>,
    /// Pipeline step / gate name (e.g. `ci`, `e2e_suite`, `perf_gate`, `closure_gate`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub gate: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scenario_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<String>,
    /// Canonical runtime mode for ambition evidence rows. Kept separate from legacy `mode`
    /// during migration so old logs still deserialize, while new gates can require the
    /// explicit field named in the evidence contract.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runtime_mode: Option<String>,
    /// Replacement-readiness level proved by this row (`L0`..`L3`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub replacement_level: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub api_family: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub symbol: Option<String>,
    /// Oracle used to decide expected behavior (unit, fixture, host_glibc, e2e, etc.).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub oracle_kind: Option<String>,
    /// Expected value for row-level comparisons. Free-form JSON keeps tests, fixtures, and
    /// benchmark gates on the same log record shape.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expected: Option<serde_json::Value>,
    /// Actual observed value for row-level comparisons.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actual: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_path: Option<String>,
    /// Optional span id for multi-component traces under one `trace_id`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub span_id: Option<String>,
    /// Optional parent span id.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_span_id: Option<String>,
    /// Validation profile selected by runtime policy (when applicable).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profile: Option<ValidationProfile>,
    /// Healing action applied (hardened mode) when applicable. Keep this as a string so new
    /// actions do not require schema churn; stable families should still use a bounded vocab.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub healing_action: Option<String>,
    /// Runtime controller identity for decision explainability.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub controller_id: Option<String>,
    /// Canonical decision identifier for cross-artifact joins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_id: Option<u64>,
    /// Canonical policy identifier for cross-artifact joins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub policy_id: Option<u32>,
    /// Canonical evidence sequence number for replay/ledger joins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub evidence_seqno: Option<u64>,
    /// Action selected by the decision controller (`Allow|FullValidate|Repair|Deny`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision_action: Option<String>,
    /// Decision risk/context inputs required for explainability joins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub risk_inputs: Option<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub decision: Option<Decision>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub outcome: Option<Outcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub errno: Option<i32>,
    /// Exit code for external processes/scripts when relevant.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub latency_ns: Option<u64>,
    /// Wall-clock duration for a higher-level gate step (milliseconds).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration_ms: Option<u64>,
    /// Source commit that produced the evidence row.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_commit: Option<String>,
    /// Target directory used for the run, normally an isolated cargo target dir.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub target_dir: Option<String>,
    /// Deterministic failure classifier. Successful rows should use `none` when the field is
    /// required by a gate.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub failure_signature: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub artifact_refs: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub details: Option<serde_json::Value>,
}

impl LogEntry {
    /// Create a new log entry with required fields only.
    #[must_use]
    pub fn new(trace_id: impl Into<String>, level: LogLevel, event: impl Into<String>) -> Self {
        Self {
            timestamp: now_utc(),
            trace_id: trace_id.into(),
            level,
            event: event.into(),
            bead_id: None,
            stream: None,
            gate: None,
            scenario_id: None,
            mode: None,
            runtime_mode: None,
            replacement_level: None,
            api_family: None,
            symbol: None,
            oracle_kind: None,
            expected: None,
            actual: None,
            decision_path: None,
            span_id: None,
            parent_span_id: None,
            profile: None,
            healing_action: None,
            controller_id: None,
            decision_id: None,
            policy_id: None,
            evidence_seqno: None,
            decision_action: None,
            risk_inputs: None,
            decision: None,
            outcome: None,
            errno: None,
            exit_code: None,
            latency_ns: None,
            duration_ms: None,
            source_commit: None,
            target_dir: None,
            failure_signature: None,
            artifact_refs: None,
            details: None,
        }
    }

    /// Set the bead ID.
    #[must_use]
    pub fn with_bead(mut self, bead_id: impl Into<String>) -> Self {
        self.bead_id = Some(bead_id.into());
        self
    }

    /// Set the evidence stream kind.
    #[must_use]
    pub fn with_stream(mut self, stream: StreamKind) -> Self {
        self.stream = Some(stream);
        self
    }

    /// Set the pipeline step / gate name.
    #[must_use]
    pub fn with_gate(mut self, gate: impl Into<String>) -> Self {
        self.gate = Some(gate.into());
        self
    }

    /// Set the scenario identifier for manifest-driven workflows.
    #[must_use]
    pub fn with_scenario_id(mut self, scenario_id: impl Into<String>) -> Self {
        self.scenario_id = Some(scenario_id.into());
        self
    }

    /// Set the runtime mode.
    #[must_use]
    pub fn with_mode(mut self, mode: impl Into<String>) -> Self {
        self.mode = Some(mode.into());
        self
    }

    /// Set the canonical runtime mode for ambition evidence. This also fills the legacy `mode`
    /// field when it is absent so old aggregators still see the runtime mode.
    #[must_use]
    pub fn with_runtime_mode(mut self, runtime_mode: impl Into<String>) -> Self {
        let runtime_mode = runtime_mode.into();
        if self.mode.is_none() {
            self.mode = Some(runtime_mode.clone());
        }
        self.runtime_mode = Some(runtime_mode);
        self
    }

    /// Set the replacement-readiness level (`L0`..`L3`).
    #[must_use]
    pub fn with_replacement_level(mut self, replacement_level: impl Into<String>) -> Self {
        self.replacement_level = Some(replacement_level.into());
        self
    }

    /// Set the API family and symbol.
    #[must_use]
    pub fn with_api(mut self, family: impl Into<String>, symbol: impl Into<String>) -> Self {
        self.api_family = Some(family.into());
        self.symbol = Some(symbol.into());
        self
    }

    /// Set the oracle kind used for expected behavior.
    #[must_use]
    pub fn with_oracle_kind(mut self, oracle_kind: impl Into<String>) -> Self {
        self.oracle_kind = Some(oracle_kind.into());
        self
    }

    /// Set expected and actual values for row-level comparisons.
    #[must_use]
    pub fn with_expected_actual(
        mut self,
        expected: serde_json::Value,
        actual: serde_json::Value,
    ) -> Self {
        self.expected = Some(expected);
        self.actual = Some(actual);
        self
    }

    /// Set the explainable decision path label.
    #[must_use]
    pub fn with_decision_path(mut self, decision_path: impl Into<String>) -> Self {
        self.decision_path = Some(decision_path.into());
        self
    }

    /// Set span identifiers (optional).
    #[must_use]
    pub fn with_span(mut self, span_id: impl Into<String>, parent_span_id: Option<String>) -> Self {
        self.span_id = Some(span_id.into());
        self.parent_span_id = parent_span_id;
        self
    }

    /// Set validation profile.
    #[must_use]
    pub fn with_profile(mut self, profile: ValidationProfile) -> Self {
        self.profile = Some(profile);
        self
    }

    /// Set healing action.
    #[must_use]
    pub fn with_healing_action(mut self, action: impl Into<String>) -> Self {
        self.healing_action = Some(action.into());
        self
    }

    /// Set runtime controller identifier.
    #[must_use]
    pub fn with_controller_id(mut self, controller_id: impl Into<String>) -> Self {
        self.controller_id = Some(controller_id.into());
        self
    }

    /// Set canonical join keys for evidence correlation.
    #[must_use]
    pub fn with_join_keys(
        mut self,
        decision_id: Option<u64>,
        policy_id: Option<u32>,
        evidence_seqno: Option<u64>,
    ) -> Self {
        self.decision_id = decision_id;
        self.policy_id = policy_id;
        self.evidence_seqno = evidence_seqno;
        self
    }

    /// Set a decision identifier.
    #[must_use]
    pub fn with_decision_id(mut self, decision_id: u64) -> Self {
        self.decision_id = Some(decision_id);
        self
    }

    /// Set a policy identifier.
    #[must_use]
    pub fn with_policy_id(mut self, policy_id: u32) -> Self {
        self.policy_id = Some(policy_id);
        self
    }

    /// Set an evidence sequence number.
    #[must_use]
    pub fn with_evidence_seqno(mut self, evidence_seqno: u64) -> Self {
        self.evidence_seqno = Some(evidence_seqno);
        self
    }

    /// Set explainability action (`Allow|FullValidate|Repair|Deny`).
    #[must_use]
    pub fn with_decision_action(mut self, action: impl Into<String>) -> Self {
        self.decision_action = Some(action.into());
        self
    }

    /// Set explainability risk/context inputs.
    #[must_use]
    pub fn with_risk_inputs(mut self, risk_inputs: serde_json::Value) -> Self {
        self.risk_inputs = Some(risk_inputs);
        self
    }

    /// Set the complete explainability tuple for decision events.
    #[must_use]
    pub fn with_decision_explainability(
        mut self,
        controller_id: impl Into<String>,
        action: impl Into<String>,
        risk_inputs: serde_json::Value,
    ) -> Self {
        self.controller_id = Some(controller_id.into());
        self.decision_action = Some(action.into());
        self.risk_inputs = Some(risk_inputs);
        self
    }

    /// Set the outcome.
    #[must_use]
    pub fn with_outcome(mut self, outcome: Outcome) -> Self {
        self.outcome = Some(outcome);
        self
    }

    /// Set the membrane decision.
    #[must_use]
    pub fn with_decision(mut self, decision: Decision) -> Self {
        self.decision = Some(decision);
        self
    }

    /// Set errno.
    #[must_use]
    pub fn with_errno(mut self, errno: i32) -> Self {
        self.errno = Some(errno);
        self
    }

    /// Set exit code.
    #[must_use]
    pub fn with_exit_code(mut self, exit_code: i32) -> Self {
        self.exit_code = Some(exit_code);
        self
    }

    /// Set latency in nanoseconds.
    #[must_use]
    pub fn with_latency_ns(mut self, ns: u64) -> Self {
        self.latency_ns = Some(ns);
        self
    }

    /// Set duration in milliseconds.
    #[must_use]
    pub fn with_duration_ms(mut self, ms: u64) -> Self {
        self.duration_ms = Some(ms);
        self
    }

    /// Set source commit metadata.
    #[must_use]
    pub fn with_source_commit(mut self, source_commit: impl Into<String>) -> Self {
        self.source_commit = Some(source_commit.into());
        self
    }

    /// Set target directory metadata.
    #[must_use]
    pub fn with_target_dir(mut self, target_dir: impl Into<String>) -> Self {
        self.target_dir = Some(target_dir.into());
        self
    }

    /// Set deterministic failure signature metadata.
    #[must_use]
    pub fn with_failure_signature(mut self, failure_signature: impl Into<String>) -> Self {
        self.failure_signature = Some(failure_signature.into());
        self
    }

    /// Add artifact references.
    #[must_use]
    pub fn with_artifacts(mut self, refs: Vec<String>) -> Self {
        self.artifact_refs = Some(refs);
        self
    }

    /// Set free-form details.
    #[must_use]
    pub fn with_details(mut self, details: serde_json::Value) -> Self {
        self.details = Some(details);
        self
    }

    /// Serialize to a single JSONL line (no trailing newline).
    pub fn to_jsonl(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }
}

// ---------------------------------------------------------------------------
// Artifact index
// ---------------------------------------------------------------------------

/// A single artifact entry in the index.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactEntry {
    pub path: String,
    pub kind: String,
    pub sha256: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub join_keys: Option<ArtifactJoinKeys>,
}

/// Join metadata that lets one artifact be correlated with logs/evidence rows.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ArtifactJoinKeys {
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        alias = "trace_id",
        deserialize_with = "deserialize_one_or_many"
    )]
    pub trace_ids: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        alias = "span_id",
        deserialize_with = "deserialize_one_or_many"
    )]
    pub span_ids: Vec<String>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        alias = "decision_id",
        deserialize_with = "deserialize_one_or_many"
    )]
    pub decision_ids: Vec<u64>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        alias = "policy_id",
        deserialize_with = "deserialize_one_or_many"
    )]
    pub policy_ids: Vec<u32>,
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        alias = "evidence_seqno",
        deserialize_with = "deserialize_one_or_many"
    )]
    pub evidence_seqnos: Vec<u64>,
}

impl ArtifactJoinKeys {
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.trace_ids.is_empty()
            && self.span_ids.is_empty()
            && self.decision_ids.is_empty()
            && self.policy_ids.is_empty()
            && self.evidence_seqnos.is_empty()
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ArtifactIndexCompatibility {
    pub synthesized_run_id: bool,
    pub synthesized_generated_utc: bool,
}

/// Artifact index linking logs to verification artifacts.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArtifactIndex {
    pub index_version: u32,
    #[serde(default)]
    pub run_id: String,
    pub bead_id: String,
    #[serde(default)]
    pub generated_utc: String,
    pub artifacts: Vec<ArtifactEntry>,
}

impl ArtifactIndex {
    /// Create a new artifact index.
    #[must_use]
    pub fn new(run_id: impl Into<String>, bead_id: impl Into<String>) -> Self {
        Self {
            index_version: 1,
            run_id: run_id.into(),
            bead_id: bead_id.into(),
            generated_utc: now_utc(),
            artifacts: Vec::new(),
        }
    }

    /// Fill deterministic defaults for legacy artifact indexes that predate `run_id`/timestamp.
    #[must_use]
    pub fn normalize_legacy_defaults(&mut self) -> ArtifactIndexCompatibility {
        let mut compatibility = ArtifactIndexCompatibility::default();
        if self.run_id.trim().is_empty() {
            let bead_id = if self.bead_id.trim().is_empty() {
                "unknown"
            } else {
                self.bead_id.trim()
            };
            self.run_id = format!("legacy::{bead_id}");
            compatibility.synthesized_run_id = true;
        }
        if self.generated_utc.trim().is_empty() {
            self.generated_utc = "1970-01-01T00:00:00.000Z".to_string();
            compatibility.synthesized_generated_utc = true;
        }
        compatibility
    }

    /// Add an artifact entry.
    pub fn add(
        &mut self,
        path: impl Into<String>,
        kind: impl Into<String>,
        sha256: impl Into<String>,
    ) -> &mut Self {
        self.artifacts.push(ArtifactEntry {
            path: path.into(),
            kind: kind.into(),
            sha256: sha256.into(),
            size_bytes: None,
            description: None,
            join_keys: None,
        });
        self
    }

    /// Add an artifact entry with explicit join metadata.
    pub fn add_with_join_keys(
        &mut self,
        path: impl Into<String>,
        kind: impl Into<String>,
        sha256: impl Into<String>,
        join_keys: ArtifactJoinKeys,
    ) -> &mut Self {
        self.artifacts.push(ArtifactEntry {
            path: path.into(),
            kind: kind.into(),
            sha256: sha256.into(),
            size_bytes: None,
            description: None,
            join_keys: (!join_keys.is_empty()).then_some(join_keys),
        });
        self
    }

    /// Serialize to JSON.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum OneOrMany<T> {
    One(T),
    Many(Vec<T>),
}

fn deserialize_one_or_many<'de, D, T>(deserializer: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    let value = Option::<OneOrMany<T>>::deserialize(deserializer)?;
    Ok(match value {
        None => Vec::new(),
        Some(OneOrMany::One(single)) => vec![single],
        Some(OneOrMany::Many(items)) => items,
    })
}

// ---------------------------------------------------------------------------
// Log emitter
// ---------------------------------------------------------------------------

/// Writes structured JSONL log entries to a file or stdout.
pub struct LogEmitter {
    writer: Box<dyn Write>,
    seq: u64,
    bead_id: String,
    run_id: String,
}

impl LogEmitter {
    /// Create an emitter that writes to a file.
    pub fn to_file(path: &Path, bead_id: &str, run_id: &str) -> std::io::Result<Self> {
        let file = std::fs::File::create(path)?;
        Ok(Self {
            writer: Box::new(std::io::BufWriter::new(file)),
            seq: 0,
            bead_id: bead_id.to_string(),
            run_id: run_id.to_string(),
        })
    }

    /// Create an emitter that writes to a Vec<u8> buffer (for testing).
    #[must_use]
    pub fn to_buffer(bead_id: &str, run_id: &str) -> Self {
        Self {
            writer: Box::new(Vec::new()),
            seq: 0,
            bead_id: bead_id.to_string(),
            run_id: run_id.to_string(),
        }
    }

    /// Generate the next trace ID.
    fn next_trace_id(&mut self) -> String {
        self.seq += 1;
        format!("{}::{}::{:03}", self.bead_id, self.run_id, self.seq)
    }

    /// Emit a log entry with auto-generated trace_id and bead_id.
    pub fn emit(&mut self, level: LogLevel, event: &str) -> std::io::Result<LogEntry> {
        let trace_id = self.next_trace_id();
        let entry = LogEntry::new(&trace_id, level, event).with_bead(&self.bead_id);
        let line = serde_json::to_string(&entry).map_err(std::io::Error::other)?;
        writeln!(self.writer, "{line}")?;
        Ok(entry)
    }

    /// Emit a fully-populated log entry.
    pub fn emit_entry(&mut self, mut entry: LogEntry) -> std::io::Result<()> {
        if entry.trace_id.is_empty() {
            entry.trace_id = self.next_trace_id();
        }
        if entry.bead_id.is_none() {
            entry.bead_id = Some(self.bead_id.clone());
        }
        let line = serde_json::to_string(&entry).map_err(std::io::Error::other)?;
        writeln!(self.writer, "{line}")
    }

    /// Flush the underlying writer.
    pub fn flush(&mut self) -> std::io::Result<()> {
        self.writer.flush()
    }
}

// ---------------------------------------------------------------------------
// Validation
// ---------------------------------------------------------------------------

/// Validation error for a log line.
#[derive(Debug)]
pub struct LogValidationError {
    pub line_number: usize,
    pub field: String,
    pub message: String,
}

impl std::fmt::Display for LogValidationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "line {}: field '{}': {}",
            self.line_number, self.field, self.message
        )
    }
}

/// Validate a single JSONL line against the schema.
///
/// Returns `Ok(())` if valid, or a list of validation errors.
pub fn validate_log_line(
    line: &str,
    line_number: usize,
) -> Result<LogEntry, Vec<LogValidationError>> {
    let mut errors = Vec::new();

    let value: serde_json::Value = match serde_json::from_str(line) {
        Ok(v) => v,
        Err(e) => {
            errors.push(LogValidationError {
                line_number,
                field: "<json>".to_string(),
                message: format!("invalid JSON: {e}"),
            });
            return Err(errors);
        }
    };

    let obj = match value.as_object() {
        Some(o) => o,
        None => {
            errors.push(LogValidationError {
                line_number,
                field: "<root>".to_string(),
                message: "expected JSON object".to_string(),
            });
            return Err(errors);
        }
    };

    // Required string fields must be present and meaningful.
    for field in ["timestamp", "trace_id", "event"] {
        match obj.get(field).and_then(|v| v.as_str()) {
            Some(value) if !value.trim().is_empty() => {}
            Some(_) => errors.push(LogValidationError {
                line_number,
                field: field.to_string(),
                message: "required field must be a non-empty string".to_string(),
            }),
            None => errors.push(LogValidationError {
                line_number,
                field: field.to_string(),
                message: "required field missing".to_string(),
            }),
        }
    }

    if !obj.contains_key("level") {
        errors.push(LogValidationError {
            line_number,
            field: "level".to_string(),
            message: "required field missing".to_string(),
        });
    }

    // Validate level enum
    if let Some(level) = obj.get("level").and_then(|v| v.as_str())
        && !["trace", "debug", "info", "warn", "error", "fatal"].contains(&level)
    {
        errors.push(LogValidationError {
            line_number,
            field: "level".to_string(),
            message: format!("invalid level: '{level}'"),
        });
    }

    // Validate mode enum if present
    if let Some(mode) = obj.get("mode").and_then(|v| v.as_str())
        && !["strict", "hardened"].contains(&mode)
    {
        errors.push(LogValidationError {
            line_number,
            field: "mode".to_string(),
            message: format!("invalid mode: '{mode}'"),
        });
    }

    // Validate canonical runtime_mode enum if present. `mode` remains accepted for legacy
    // emitters, but new ambition evidence rows must populate runtime_mode explicitly.
    if let Some(runtime_mode) = obj.get("runtime_mode").and_then(|v| v.as_str())
        && !["strict", "hardened"].contains(&runtime_mode)
    {
        errors.push(LogValidationError {
            line_number,
            field: "runtime_mode".to_string(),
            message: format!("invalid runtime_mode: '{runtime_mode}'"),
        });
    }

    if let (Some(mode), Some(runtime_mode)) = (
        obj.get("mode").and_then(|v| v.as_str()),
        obj.get("runtime_mode").and_then(|v| v.as_str()),
    ) && mode != runtime_mode
    {
        errors.push(LogValidationError {
            line_number,
            field: "runtime_mode".to_string(),
            message: format!("runtime_mode '{runtime_mode}' must match legacy mode '{mode}'"),
        });
    }

    if let Some(level) = obj.get("replacement_level").and_then(|v| v.as_str())
        && !["L0", "L1", "L2", "L3"].contains(&level)
    {
        errors.push(LogValidationError {
            line_number,
            field: "replacement_level".to_string(),
            message: format!("invalid replacement_level: '{level}'"),
        });
    }

    // Validate outcome enum if present
    if let Some(outcome) = obj.get("outcome").and_then(|v| v.as_str())
        && !["pass", "fail", "skip", "error", "timeout"].contains(&outcome)
    {
        errors.push(LogValidationError {
            line_number,
            field: "outcome".to_string(),
            message: format!("invalid outcome: '{outcome}'"),
        });
    }

    // Validate decision enum if present
    if let Some(decision) = obj.get("decision").and_then(|v| v.as_str())
        && !["Allow", "FullValidate", "Repair", "Deny"].contains(&decision)
    {
        errors.push(LogValidationError {
            line_number,
            field: "decision".to_string(),
            message: format!("invalid decision: '{decision}'"),
        });
    }

    // Validate decision_action enum if present
    if let Some(action) = obj.get("decision_action").and_then(|v| v.as_str())
        && !["Allow", "FullValidate", "Repair", "Deny"].contains(&action)
    {
        errors.push(LogValidationError {
            line_number,
            field: "decision_action".to_string(),
            message: format!("invalid decision_action: '{action}'"),
        });
    }

    // Decision explainability contract:
    // Only enforce explainability on explicit decision events (not on incidental
    // "decision" annotations attached to other events like "test_failure").
    let is_runtime_decision_event = obj
        .get("event")
        .and_then(|v| v.as_str())
        .is_some_and(|e| e == "runtime_decision");

    let is_ambition_evidence_event = obj
        .get("event")
        .and_then(|v| v.as_str())
        .is_some_and(|e| e == "ambition_evidence")
        || obj
            .get("gate")
            .and_then(|v| v.as_str())
            .is_some_and(|g| g == "ambition_evidence");

    if is_ambition_evidence_event {
        for field in [
            "bead_id",
            "scenario_id",
            "runtime_mode",
            "replacement_level",
            "api_family",
            "symbol",
            "oracle_kind",
            "decision_path",
            "healing_action",
            "source_commit",
            "target_dir",
            "failure_signature",
        ] {
            match obj.get(field).and_then(|v| v.as_str()) {
                Some(value) if !value.trim().is_empty() => {}
                _ => errors.push(LogValidationError {
                    line_number,
                    field: field.to_string(),
                    message: format!("ambition_evidence events must include non-empty {field}"),
                }),
            }
        }

        for field in ["expected", "actual"] {
            if obj.get(field).is_none_or(serde_json::Value::is_null) {
                errors.push(LogValidationError {
                    line_number,
                    field: field.to_string(),
                    message: format!("ambition_evidence events must include {field}"),
                });
            }
        }

        match obj.get("errno").and_then(|v| v.as_i64()) {
            Some(_) => {}
            None => errors.push(LogValidationError {
                line_number,
                field: "errno".to_string(),
                message: "ambition_evidence events must include integer errno".to_string(),
            }),
        }

        match obj.get("latency_ns").and_then(|v| v.as_u64()) {
            Some(_) => {}
            None => errors.push(LogValidationError {
                line_number,
                field: "latency_ns".to_string(),
                message: "ambition_evidence events must include integer latency_ns".to_string(),
            }),
        }

        match obj.get("artifact_refs").and_then(|v| v.as_array()) {
            Some(refs) if !refs.is_empty() && refs.iter().all(serde_json::Value::is_string) => {}
            _ => errors.push(LogValidationError {
                line_number,
                field: "artifact_refs".to_string(),
                message:
                    "ambition_evidence events must include non-empty string artifact_refs array"
                        .to_string(),
            }),
        }

        if matches!(
            obj.get("outcome").and_then(|v| v.as_str()),
            Some("fail" | "error" | "timeout")
        ) && obj
            .get("failure_signature")
            .and_then(|v| v.as_str())
            .is_none_or(|sig| sig.trim().is_empty() || sig == "none")
        {
            errors.push(LogValidationError {
                line_number,
                field: "failure_signature".to_string(),
                message:
                    "failing ambition_evidence events must include a concrete failure_signature"
                        .to_string(),
            });
        }
    }

    if is_runtime_decision_event {
        match obj.get("symbol").and_then(|v| v.as_str()) {
            Some(sym) if !sym.trim().is_empty() => {}
            _ => errors.push(LogValidationError {
                line_number,
                field: "symbol".to_string(),
                message: "runtime_decision events must include non-empty symbol".to_string(),
            }),
        }

        match obj.get("span_id").and_then(|v| v.as_str()) {
            Some(span) if !span.trim().is_empty() => {}
            _ => errors.push(LogValidationError {
                line_number,
                field: "span_id".to_string(),
                message: "runtime_decision events must include non-empty span_id".to_string(),
            }),
        }

        match obj.get("parent_span_id").and_then(|v| v.as_str()) {
            Some(parent) if !parent.trim().is_empty() => {}
            _ => errors.push(LogValidationError {
                line_number,
                field: "parent_span_id".to_string(),
                message: "runtime_decision events must include non-empty parent_span_id"
                    .to_string(),
            }),
        }

        if obj.get("decision").is_none() {
            errors.push(LogValidationError {
                line_number,
                field: "decision".to_string(),
                message: "runtime_decision events must include decision".to_string(),
            });
        }

        match obj.get("decision_id").and_then(|v| v.as_u64()) {
            Some(0) => errors.push(LogValidationError {
                line_number,
                field: "decision_id".to_string(),
                message: "runtime_decision events must include non-zero decision_id".to_string(),
            }),
            Some(_) => {}
            None => errors.push(LogValidationError {
                line_number,
                field: "decision_id".to_string(),
                message: "runtime_decision events must include decision_id for correlation"
                    .to_string(),
            }),
        }
    }

    if is_runtime_decision_event && obj.get("decision").is_some() {
        match obj.get("controller_id").and_then(|v| v.as_str()) {
            Some(controller) if !controller.trim().is_empty() => {}
            _ => errors.push(LogValidationError {
                line_number,
                field: "controller_id".to_string(),
                message:
                    "runtime_decision events must include non-empty controller_id explainability"
                        .to_string(),
            }),
        }

        match obj.get("decision_action").and_then(|v| v.as_str()) {
            Some(action) if ["Allow", "FullValidate", "Repair", "Deny"].contains(&action) => {}
            Some(action) => errors.push(LogValidationError {
                line_number,
                field: "decision_action".to_string(),
                message: format!("invalid decision_action for decision event: '{action}'"),
            }),
            None => errors.push(LogValidationError {
                line_number,
                field: "decision_action".to_string(),
                message: "runtime_decision events must include decision_action explainability"
                    .to_string(),
            }),
        }

        if !obj
            .get("risk_inputs")
            .is_some_and(serde_json::Value::is_object)
        {
            errors.push(LogValidationError {
                line_number,
                field: "risk_inputs".to_string(),
                message: "runtime_decision events must include risk_inputs object".to_string(),
            });
        }
    }

    // Validate stream enum if present
    if let Some(stream) = obj.get("stream").and_then(|v| v.as_str())
        && !["unit", "conformance", "e2e", "perf", "release"].contains(&stream)
    {
        errors.push(LogValidationError {
            line_number,
            field: "stream".to_string(),
            message: format!("invalid stream: '{stream}'"),
        });
    }

    // Validate profile enum if present
    if let Some(profile) = obj.get("profile").and_then(|v| v.as_str())
        && !["Fast", "Full"].contains(&profile)
    {
        errors.push(LogValidationError {
            line_number,
            field: "profile".to_string(),
            message: format!("invalid profile: '{profile}'"),
        });
    }

    // Validate trace_id format: should contain ::
    if let Some(trace_id) = obj.get("trace_id").and_then(|v| v.as_str())
        && !trace_id.contains("::")
    {
        errors.push(LogValidationError {
            line_number,
            field: "trace_id".to_string(),
            message: format!(
                "trace_id should follow <bead_id>::<run_id>::<seq> format, got: '{trace_id}'"
            ),
        });
    }

    if let Some(decision_id) = obj.get("decision_id").and_then(|v| v.as_u64())
        && decision_id == 0
    {
        errors.push(LogValidationError {
            line_number,
            field: "decision_id".to_string(),
            message: "decision_id must be non-zero when present".to_string(),
        });
    }

    if let Some(policy_id) = obj.get("policy_id").and_then(|v| v.as_u64())
        && policy_id == 0
    {
        errors.push(LogValidationError {
            line_number,
            field: "policy_id".to_string(),
            message: "policy_id must be non-zero when present".to_string(),
        });
    }

    if !errors.is_empty() {
        return Err(errors);
    }

    // If validation passed, try full deserialization
    match serde_json::from_value::<LogEntry>(value) {
        Ok(entry) => Ok(entry),
        Err(e) => {
            errors.push(LogValidationError {
                line_number,
                field: "<deserialization>".to_string(),
                message: format!("failed to deserialize: {e}"),
            });
            Err(errors)
        }
    }
}

/// Validate an entire JSONL file.
///
/// Returns the total line count and any validation errors found.
pub fn validate_log_file(path: &Path) -> Result<(usize, Vec<LogValidationError>), std::io::Error> {
    let content = std::fs::read_to_string(path)?;
    let mut all_errors = Vec::new();
    let mut line_count = 0;

    for (i, line) in content.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        line_count += 1;
        if let Err(errs) = validate_log_line(line, i + 1) {
            all_errors.extend(errs);
        }
    }

    Ok((line_count, all_errors))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub(crate) fn now_utc() -> String {
    let duration = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    utc_millis(duration)
}

fn utc_millis(duration: std::time::Duration) -> String {
    let seconds = crate::capture::format_utc_from_unix_seconds(duration.as_secs());
    format!(
        "{}.{:03}Z",
        seconds.trim_end_matches('Z'),
        duration.subsec_millis()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn log_timestamps_follow_calendar_boundaries() {
        for (sec, ms, expected) in [
            (0, 0, "1970-01-01T00:00:00.000Z"),
            (1_709_251_199, 999, "2024-02-29T23:59:59.999Z"),
            (1_709_251_200, 1, "2024-03-01T00:00:00.001Z"),
            (1_797_142_901, 803, "2026-12-13T06:21:41.803Z"),
        ] {
            let elapsed = std::time::Duration::new(sec, ms * 1_000_000);
            assert_eq!(utc_millis(elapsed), expected);
        }
    }

    #[test]
    fn log_entry_serializes_required_fields() {
        let entry = LogEntry::new("bd-test::run-1::001", LogLevel::Info, "test_start");
        let json = entry.to_jsonl().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed["timestamp"].is_string());
        assert_eq!(parsed["trace_id"], "bd-test::run-1::001");
        assert_eq!(parsed["level"], "info");
        assert_eq!(parsed["event"], "test_start");
        // Optional fields should be absent
        assert!(parsed.get("bead_id").is_none());
        assert!(parsed.get("stream").is_none());
        assert!(parsed.get("gate").is_none());
        assert!(parsed.get("mode").is_none());
        assert!(parsed.get("runtime_mode").is_none());
        assert!(parsed.get("replacement_level").is_none());
        assert!(parsed.get("controller_id").is_none());
        assert!(parsed.get("decision_action").is_none());
        assert!(parsed.get("risk_inputs").is_none());
    }

    #[test]
    fn log_entry_with_all_optional_fields() {
        let entry = LogEntry::new("bd-test::run-1::002", LogLevel::Error, "test_failure")
            .with_bead("bd-144")
            .with_stream(StreamKind::E2e)
            .with_gate("e2e_suite")
            .with_runtime_mode("hardened")
            .with_replacement_level("L1")
            .with_api("malloc", "realloc")
            .with_oracle_kind("host_glibc")
            .with_span("span-1", None)
            .with_profile(ValidationProfile::Full)
            .with_healing_action("ClampSize")
            .with_join_keys(Some(42), Some(7), Some(11))
            .with_decision_explainability(
                "runtime_math_kernel.v1",
                "Deny",
                serde_json::json!({"requested_bytes": 4096, "bloom_negative": true}),
            )
            .with_outcome(Outcome::Fail)
            .with_decision(Decision::Deny)
            .with_errno(12)
            .with_exit_code(1)
            .with_latency_ns(150)
            .with_duration_ms(2)
            .with_expected_actual(
                serde_json::json!({"return":"non-null"}),
                serde_json::json!({"return":null}),
            )
            .with_source_commit("0123456789abcdef")
            .with_target_dir("target/rch/bd-bp8fl.7.5")
            .with_failure_signature("allocator_bounds_exceeded")
            .with_artifacts(vec!["path/to/backtrace".to_string()])
            .with_details(serde_json::json!({"expected": "non-null"}));

        let json = entry.to_jsonl().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["bead_id"], "bd-144");
        assert_eq!(parsed["stream"], "e2e");
        assert_eq!(parsed["gate"], "e2e_suite");
        assert_eq!(parsed["mode"], "hardened");
        assert_eq!(parsed["runtime_mode"], "hardened");
        assert_eq!(parsed["replacement_level"], "L1");
        assert_eq!(parsed["api_family"], "malloc");
        assert_eq!(parsed["symbol"], "realloc");
        assert_eq!(parsed["oracle_kind"], "host_glibc");
        assert_eq!(parsed["span_id"], "span-1");
        assert_eq!(parsed["profile"], "Full");
        assert_eq!(parsed["healing_action"], "ClampSize");
        assert_eq!(parsed["controller_id"], "runtime_math_kernel.v1");
        assert_eq!(parsed["decision_id"], 42);
        assert_eq!(parsed["policy_id"], 7);
        assert_eq!(parsed["evidence_seqno"], 11);
        assert_eq!(parsed["decision_action"], "Deny");
        assert!(parsed["risk_inputs"].is_object());
        assert_eq!(parsed["outcome"], "fail");
        assert_eq!(parsed["decision"], "Deny");
        assert_eq!(parsed["errno"], 12);
        assert_eq!(parsed["exit_code"], 1);
        assert_eq!(parsed["latency_ns"], 150);
        assert_eq!(parsed["duration_ms"], 2);
        assert_eq!(parsed["expected"]["return"], "non-null");
        assert!(parsed["actual"]["return"].is_null());
        assert_eq!(parsed["source_commit"], "0123456789abcdef");
        assert_eq!(parsed["target_dir"], "target/rch/bd-bp8fl.7.5");
        assert_eq!(parsed["failure_signature"], "allocator_bounds_exceeded");
        assert!(parsed["artifact_refs"].is_array());
        assert!(parsed["details"].is_object());
    }

    #[test]
    fn validate_valid_line() {
        let entry = LogEntry::new("bd-test::run-1::001", LogLevel::Info, "test_start");
        let json = entry.to_jsonl().unwrap();
        let result = validate_log_line(&json, 1);
        assert!(result.is_ok(), "Valid line should pass: {result:?}");
    }

    #[test]
    fn validate_missing_required_field() {
        let json = r#"{"timestamp":"2026-01-01T00:00:00Z","level":"info","event":"test"}"#;
        let result = validate_log_line(json, 1);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(
            errors.iter().any(|e| e.field == "trace_id"),
            "Should report missing trace_id"
        );
    }

    #[test]
    fn validate_rejects_blank_required_strings() {
        let json =
            r#"{"timestamp":" ","trace_id":"bd-test::run-1::001","level":"info","event":""}"#;
        let result = validate_log_line(json, 1).expect_err("blank required fields must fail");
        assert!(result.iter().any(|e| e.field == "timestamp"));
        assert!(result.iter().any(|e| e.field == "event"));

        let blank_trace =
            r#"{"timestamp":"2026-01-01T00:00:00Z","trace_id":" ","level":"info","event":"test"}"#;
        let errors =
            validate_log_line(blank_trace, 2).expect_err("blank trace_id must fail validation");
        assert!(errors.iter().any(|e| e.field == "trace_id"));
    }

    #[test]
    fn validate_invalid_level() {
        let json = r#"{"timestamp":"2026-01-01T00:00:00Z","trace_id":"a::b::c","level":"critical","event":"test"}"#;
        let result = validate_log_line(json, 1);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.iter().any(|e| e.field == "level"));
    }

    #[test]
    fn validate_invalid_json() {
        let result = validate_log_line("not json at all", 1);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.iter().any(|e| e.field == "<json>"));
    }

    #[test]
    fn validate_bad_trace_id_format() {
        let json = r#"{"timestamp":"2026-01-01T00:00:00Z","trace_id":"no-separator","level":"info","event":"test"}"#;
        let result = validate_log_line(json, 1);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.iter().any(|e| e.field == "trace_id"));
    }

    #[test]
    fn validate_decision_requires_explainability_fields() {
        let json = r#"{"timestamp":"2026-02-12T00:00:00Z","trace_id":"bd-test::run::001","level":"error","event":"runtime_decision","decision":"Deny"}"#;
        let result = validate_log_line(json, 1);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.iter().any(|e| e.field == "decision_id"));
        assert!(errors.iter().any(|e| e.field == "controller_id"));
        assert!(errors.iter().any(|e| e.field == "decision_action"));
        assert!(errors.iter().any(|e| e.field == "risk_inputs"));
    }

    #[test]
    fn validate_decision_rejects_zero_join_ids() {
        let json = r#"{"timestamp":"2026-02-12T00:00:00Z","trace_id":"bd-test::run::001","level":"info","event":"runtime_decision","symbol":"malloc","span_id":"abi::malloc::decision::0001","decision":"Deny","decision_id":0,"policy_id":0,"controller_id":"runtime_math_kernel.v1","decision_action":"Deny","risk_inputs":{"requested_bytes":128}}"#;
        let result = validate_log_line(json, 1);
        assert!(result.is_err());
        let errors = result.unwrap_err();
        assert!(errors.iter().any(|e| e.field == "decision_id"));
        assert!(errors.iter().any(|e| e.field == "policy_id"));
    }

    #[test]
    fn ambition_evidence_requires_full_contract_fields() {
        let json = r#"{"timestamp":"2026-05-01T00:00:00Z","trace_id":"bd-bp8fl.7.5::run::001","level":"info","event":"ambition_evidence","bead_id":"bd-bp8fl.7.5","scenario_id":"unit-positive","mode":"strict","runtime_mode":"strict","replacement_level":"L0","api_family":"evidence","symbol":"structured_log","oracle_kind":"unit","expected":{"ok":true},"actual":{"ok":true},"errno":0,"decision_path":"schema->validator->pass","healing_action":"None","latency_ns":1,"source_commit":"0123456789abcdef","target_dir":"target/rch/bd-bp8fl.7.5","failure_signature":"none","artifact_refs":["tests/conformance/log_schema.json"],"outcome":"pass"}"#;
        assert!(
            validate_log_line(json, 1).is_ok(),
            "complete ambition evidence row should pass"
        );

        let missing = r#"{"timestamp":"2026-05-01T00:00:00Z","trace_id":"bd-bp8fl.7.5::run::001","level":"info","event":"ambition_evidence","bead_id":"bd-bp8fl.7.5","scenario_id":"unit-negative","mode":"strict","replacement_level":"L0","api_family":"evidence","symbol":"structured_log","oracle_kind":"unit","expected":{"ok":true},"actual":{"ok":true},"errno":0,"decision_path":"schema->validator->fail","healing_action":"None","latency_ns":1,"source_commit":"0123456789abcdef","target_dir":"target/rch/bd-bp8fl.7.5","failure_signature":"none","artifact_refs":["tests/conformance/log_schema.json"],"outcome":"pass"}"#;
        let errors = validate_log_line(missing, 1).expect_err("runtime_mode is required");
        assert!(errors.iter().any(|e| e.field == "runtime_mode"));
    }

    #[test]
    fn artifact_index_serializes() {
        let mut idx = ArtifactIndex::new("run-001", "bd-144");
        idx.add_with_join_keys(
            "path/to/log.jsonl",
            "log",
            "abc123",
            ArtifactJoinKeys {
                trace_ids: vec!["bd-144::run-001::001".to_string()],
                span_ids: vec!["abi::malloc::decision::0001".to_string()],
                decision_ids: vec![42],
                policy_ids: vec![7],
                evidence_seqnos: vec![11],
            },
        );
        let json = idx.to_json().unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["index_version"], 1);
        assert_eq!(parsed["run_id"], "run-001");
        assert_eq!(parsed["bead_id"], "bd-144");
        assert_eq!(parsed["artifacts"].as_array().unwrap().len(), 1);
        let join_keys = &parsed["artifacts"][0]["join_keys"];
        assert_eq!(join_keys["decision_ids"][0], 42);
        assert_eq!(join_keys["policy_ids"][0], 7);
        assert_eq!(join_keys["evidence_seqnos"][0], 11);
    }

    #[test]
    fn artifact_index_deserializes_legacy_defaults_and_join_key_aliases() {
        let legacy = serde_json::json!({
            "index_version": 1,
            "bead_id": "bd-144",
            "artifacts": [
                {
                    "path": "logs/test.jsonl",
                    "kind": "log",
                    "sha256": "abc123",
                    "join_keys": {
                        "trace_id": "bd-144::run-001::003",
                        "span_id": "abi::realloc::decision::000000000000002a",
                        "decision_id": 42,
                        "policy_id": 7,
                        "evidence_seqno": 11
                    }
                }
            ]
        });

        let mut parsed: ArtifactIndex = serde_json::from_value(legacy).expect("legacy index");
        let compatibility = parsed.normalize_legacy_defaults();
        assert!(compatibility.synthesized_run_id);
        assert!(compatibility.synthesized_generated_utc);
        assert_eq!(parsed.run_id, "legacy::bd-144");
        assert_eq!(parsed.generated_utc, "1970-01-01T00:00:00.000Z");

        let join_keys = parsed.artifacts[0]
            .join_keys
            .as_ref()
            .expect("legacy join keys");
        assert_eq!(join_keys.trace_ids, vec!["bd-144::run-001::003"]);
        assert_eq!(
            join_keys.span_ids,
            vec!["abi::realloc::decision::000000000000002a"]
        );
        assert_eq!(join_keys.decision_ids, vec![42]);
        assert_eq!(join_keys.policy_ids, vec![7]);
        assert_eq!(join_keys.evidence_seqnos, vec![11]);

        let serialized = parsed.to_json().expect("serialize normalized index");
        assert!(serialized.contains("\"trace_ids\""));
        assert!(!serialized.contains("\"trace_id\""));
    }

    #[test]
    fn emitter_generates_sequential_trace_ids() {
        let mut emitter = LogEmitter::to_buffer("bd-test", "run-42");
        let e1 = emitter.emit(LogLevel::Info, "start").unwrap();
        let e2 = emitter.emit(LogLevel::Info, "end").unwrap();
        assert!(e1.trace_id.ends_with("::001"));
        assert!(e2.trace_id.ends_with("::002"));
        assert!(e1.trace_id.starts_with("bd-test::run-42::"));
    }

    #[test]
    fn roundtrip_deserialization() {
        let entry = LogEntry::new("bd-test::run-1::001", LogLevel::Warn, "slow_op")
            .with_mode("strict")
            .with_latency_ns(25000);
        let json = entry.to_jsonl().unwrap();
        let restored: LogEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(restored.trace_id, "bd-test::run-1::001");
        assert_eq!(restored.level, LogLevel::Warn);
        assert_eq!(restored.event, "slow_op");
        assert_eq!(restored.mode.as_deref(), Some("strict"));
        assert_eq!(restored.latency_ns, Some(25000));
    }
}
