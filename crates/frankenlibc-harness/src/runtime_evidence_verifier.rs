//! Runtime evidence JSONL verifier for membrane decision replay gates.
//!
//! The verifier consumes `runtime_evidence.decision.v1` rows emitted by the
//! membrane evidence log, applies the membrane-owned row schema, then enforces
//! replay-specific invariants such as freshness, monotone timestamps, valid
//! decision transitions, repair evidence, and gate expectations.

use std::collections::BTreeSet;

use frankenlibc_membrane::SafetyLevel;
use frankenlibc_membrane::runtime_math::evidence::{
    RuntimeEvidenceRowValidationError, validate_runtime_evidence_row_v1,
};
use frankenlibc_membrane::runtime_math::{
    ApiFamily, MembraneAction, RuntimeContext, RuntimeMathKernel, ValidationProfile,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::kernel_snapshot::CanonicalRegime;

const REPORT_SCHEMA: &str = "runtime_evidence_verifier.v1";
const STATUS_PASS: &str = "pass";
const STATUS_FAIL: &str = "fail";

const DECISION_ALLOW: &str = "Allow";
const DECISION_FULL_VALIDATE: &str = "FullValidate";
const DECISION_REPAIR: &str = "Repair";
const DECISION_DENY: &str = "Deny";

const KNOWN_HEALING_ACTIONS: &[&str] = &[
    "ClampSize",
    "TruncateWithNull",
    "IgnoreDoubleFree",
    "IgnoreForeignFree",
    "ReallocAsMalloc",
    "ReturnSafeDefault",
    "UpgradeToSafeVariant",
    "None",
];

/// Gate-level expectation for one runtime evidence row family.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeEvidenceExpectation {
    pub symbol: String,
    pub runtime_mode: String,
    pub decision_action: String,
    pub denied: bool,
}

impl RuntimeEvidenceExpectation {
    #[must_use]
    pub fn new(
        symbol: impl Into<String>,
        runtime_mode: impl Into<String>,
        decision_action: impl Into<String>,
        denied: bool,
    ) -> Self {
        Self {
            symbol: symbol.into(),
            runtime_mode: runtime_mode.into(),
            decision_action: decision_action.into(),
            denied,
        }
    }

    fn key(&self) -> String {
        expectation_key(&self.symbol, &self.runtime_mode)
    }
}

/// Runtime evidence verifier configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeEvidenceVerifierConfig {
    pub expected_source_commit: String,
    pub expectations: Vec<RuntimeEvidenceExpectation>,
    pub allow_unexpected_denials: bool,
}

impl RuntimeEvidenceVerifierConfig {
    #[must_use]
    pub fn new(expected_source_commit: impl Into<String>) -> Self {
        Self {
            expected_source_commit: expected_source_commit.into(),
            expectations: Vec::new(),
            allow_unexpected_denials: true,
        }
    }

    #[must_use]
    pub fn with_expectation(mut self, expectation: RuntimeEvidenceExpectation) -> Self {
        self.expectations.push(expectation);
        self
    }

    #[must_use]
    pub fn deny_unexpected_denials(mut self) -> Self {
        self.allow_unexpected_denials = false;
        self
    }
}

/// One verifier failure with a deterministic signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeEvidenceFailure {
    pub line: usize,
    pub trace_id: Option<String>,
    pub failure_signature: String,
    pub message: String,
}

/// Structured verifier report for harness and checker output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RuntimeEvidenceVerificationReport {
    pub schema: &'static str,
    pub status: &'static str,
    pub expected_source_commit: String,
    pub total_rows: usize,
    pub failure_count: usize,
    pub observed_expectations: Vec<String>,
    pub failures: Vec<RuntimeEvidenceFailure>,
}

impl RuntimeEvidenceVerificationReport {
    #[must_use]
    pub fn passed(&self) -> bool {
        self.failure_count == 0
    }

    #[must_use]
    pub fn has_failure_signature(&self, signature: &str) -> bool {
        self.failures
            .iter()
            .any(|failure| failure.failure_signature == signature)
    }

    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }
}

/// Verify runtime evidence JSONL against schema, ordering, freshness, and expectations.
#[must_use]
pub fn verify_runtime_evidence_jsonl(
    jsonl: &str,
    config: &RuntimeEvidenceVerifierConfig,
) -> RuntimeEvidenceVerificationReport {
    let mut failures = Vec::new();
    let mut total_rows = 0usize;
    let mut last_timestamp_mono_ns = None;
    let mut observed_expectations = BTreeSet::new();

    for (zero_based_line, raw_line) in jsonl.lines().enumerate() {
        let line_no = zero_based_line + 1;
        if raw_line.trim().is_empty() {
            continue;
        }
        total_rows = total_rows.saturating_add(1);

        let row: Value = match serde_json::from_str(raw_line) {
            Ok(row) => row,
            Err(err) => {
                push_failure(
                    &mut failures,
                    line_no,
                    None,
                    "runtime_evidence_corrupt_jsonl",
                    format!("line {line_no} is not valid JSON: {err}"),
                );
                continue;
            }
        };
        let trace_id = string_field(&row, "trace_id").map(str::to_owned);

        if let Err(err) = validate_runtime_evidence_row_v1(&row) {
            let signature = schema_error_signature(err);
            push_failure(
                &mut failures,
                line_no,
                trace_id.clone(),
                signature,
                format!("schema validation failed: {err:?}"),
            );
            continue;
        }

        let source_commit = string_field(&row, "source_commit").unwrap_or_default();
        if !config.expected_source_commit.is_empty()
            && source_commit != config.expected_source_commit
        {
            push_failure(
                &mut failures,
                line_no,
                trace_id.clone(),
                "runtime_evidence_stale_source_commit",
                format!(
                    "source_commit {source_commit} does not match expected {}",
                    config.expected_source_commit
                ),
            );
        }

        match row.get("timestamp_mono_ns").and_then(Value::as_u64) {
            Some(timestamp) => {
                if last_timestamp_mono_ns.is_some_and(|last| timestamp < last) {
                    push_failure(
                        &mut failures,
                        line_no,
                        trace_id.clone(),
                        "runtime_evidence_out_of_order_timestamp",
                        "timestamp_mono_ns moved backward".to_string(),
                    );
                }
                last_timestamp_mono_ns = Some(timestamp);
            }
            None => push_failure(
                &mut failures,
                line_no,
                trace_id.clone(),
                "runtime_evidence_missing_timestamp_mono_ns",
                "timestamp_mono_ns is required for replay ordering".to_string(),
            ),
        }

        let runtime_mode = string_field(&row, "runtime_mode").unwrap_or_default();
        let symbol = string_field(&row, "symbol").unwrap_or_default();
        let action = string_field(&row, "decision_action").unwrap_or_default();
        let denied = row.get("denied").and_then(Value::as_bool).unwrap_or(false);
        let decision_path = string_field(&row, "decision_path").unwrap_or_default();
        let healing_action = row.get("healing_action");

        validate_decision_transition(
            &mut failures,
            DecisionTransitionRow {
                line: line_no,
                trace_id: trace_id.clone(),
                action,
                denied,
                decision_path,
                healing_action,
                allow_unexpected_denials: config.allow_unexpected_denials,
            },
        );

        let key = expectation_key(symbol, runtime_mode);
        for expectation in config
            .expectations
            .iter()
            .filter(|expectation| expectation.key() == key)
        {
            observed_expectations.insert(key.clone());
            if expectation.decision_action != action {
                push_failure(
                    &mut failures,
                    line_no,
                    trace_id.clone(),
                    "runtime_evidence_expectation_mismatch",
                    format!(
                        "{} {} expected decision {}, got {action}",
                        expectation.runtime_mode, expectation.symbol, expectation.decision_action
                    ),
                );
            }
            if expectation.denied != denied {
                let signature = if denied {
                    "runtime_evidence_unexpected_denial"
                } else {
                    "runtime_evidence_expectation_mismatch"
                };
                push_failure(
                    &mut failures,
                    line_no,
                    trace_id.clone(),
                    signature,
                    format!(
                        "{} {} expected denied={}, got {denied}",
                        expectation.runtime_mode, expectation.symbol, expectation.denied
                    ),
                );
            }
        }
    }

    for expectation in &config.expectations {
        let key = expectation.key();
        if !observed_expectations.contains(&key) {
            push_failure(
                &mut failures,
                0,
                None,
                "runtime_evidence_expectation_missing",
                format!(
                    "missing expected row for {} {}",
                    expectation.runtime_mode, expectation.symbol
                ),
            );
        }
    }

    let failure_count = failures.len();
    let status = if failure_count == 0 {
        STATUS_PASS
    } else {
        STATUS_FAIL
    };
    RuntimeEvidenceVerificationReport {
        schema: REPORT_SCHEMA,
        status,
        expected_source_commit: config.expected_source_commit.clone(),
        total_rows,
        failure_count,
        observed_expectations: observed_expectations.into_iter().collect(),
        failures,
    }
}

struct DecisionTransitionRow<'a> {
    line: usize,
    trace_id: Option<String>,
    action: &'a str,
    denied: bool,
    decision_path: &'a str,
    healing_action: Option<&'a Value>,
    allow_unexpected_denials: bool,
}

fn validate_decision_transition(
    failures: &mut Vec<RuntimeEvidenceFailure>,
    row: DecisionTransitionRow<'_>,
) {
    let Some(expected_terminal) = decision_path_terminal(row.action) else {
        push_failure(
            failures,
            row.line,
            row.trace_id,
            "runtime_evidence_impossible_transition",
            format!("decision_action {} is not known", row.action),
        );
        return;
    };

    let actual_terminal = row
        .decision_path
        .rsplit("->")
        .next()
        .unwrap_or_default()
        .replace('-', "_")
        .to_ascii_lowercase();
    if actual_terminal != expected_terminal {
        push_failure(
            failures,
            row.line,
            row.trace_id.clone(),
            "runtime_evidence_impossible_transition",
            format!(
                "decision_path terminal {actual_terminal} does not match {}",
                row.action
            ),
        );
    }

    match row.action {
        DECISION_REPAIR => {
            let action_name = row
                .healing_action
                .and_then(Value::as_str)
                .unwrap_or_default();
            if action_name.is_empty() || action_name == "None" {
                push_failure(
                    failures,
                    row.line,
                    row.trace_id.clone(),
                    "runtime_evidence_missing_healing_action",
                    "Repair decision must carry a non-empty healing_action".to_string(),
                );
            } else if !KNOWN_HEALING_ACTIONS.contains(&action_name) {
                push_failure(
                    failures,
                    row.line,
                    row.trace_id.clone(),
                    "runtime_evidence_unknown_healing_action",
                    format!("unknown healing_action {action_name}"),
                );
            }
            if row.denied {
                push_failure(
                    failures,
                    row.line,
                    row.trace_id.clone(),
                    "runtime_evidence_impossible_transition",
                    "Repair decision cannot also be denied=true".to_string(),
                );
            }
        }
        DECISION_DENY => {
            if !row.denied || !row.allow_unexpected_denials {
                push_failure(
                    failures,
                    row.line,
                    row.trace_id.clone(),
                    "runtime_evidence_unexpected_denial",
                    "Deny decision was not allowed by gate expectations".to_string(),
                );
            }
        }
        _ => {
            if row.denied {
                push_failure(
                    failures,
                    row.line,
                    row.trace_id.clone(),
                    "runtime_evidence_unexpected_denial",
                    format!("{} decision cannot carry denied=true", row.action),
                );
            }
            if row.healing_action.is_some_and(|value| !value.is_null()) {
                push_failure(
                    failures,
                    row.line,
                    row.trace_id,
                    "runtime_evidence_impossible_transition",
                    format!("{} decision cannot carry healing_action", row.action),
                );
            }
        }
    }
}

fn decision_path_terminal(action: &str) -> Option<&'static str> {
    match action {
        DECISION_ALLOW => Some("allow"),
        DECISION_FULL_VALIDATE => Some("full_validate"),
        DECISION_REPAIR => Some("repair"),
        DECISION_DENY => Some("deny"),
        _ => None,
    }
}

fn schema_error_signature(err: RuntimeEvidenceRowValidationError) -> &'static str {
    match err {
        RuntimeEvidenceRowValidationError::UnexpectedValue("mode" | "runtime_mode") => {
            "runtime_evidence_invalid_mode"
        }
        RuntimeEvidenceRowValidationError::UnexpectedValue("validation_profile") => {
            "runtime_evidence_invalid_profile"
        }
        RuntimeEvidenceRowValidationError::WrongType("latency_ns") => {
            "runtime_evidence_invalid_latency"
        }
        RuntimeEvidenceRowValidationError::MissingRequiredField("healing_action") => {
            "runtime_evidence_missing_healing_action"
        }
        RuntimeEvidenceRowValidationError::MissingRequiredField("source_commit") => {
            "runtime_evidence_stale_source_commit"
        }
        _ => "runtime_evidence_schema_invalid",
    }
}

fn expectation_key(symbol: &str, runtime_mode: &str) -> String {
    format!("{runtime_mode}::{symbol}")
}

fn string_field<'a>(row: &'a Value, field: &str) -> Option<&'a str> {
    row.get(field).and_then(Value::as_str)
}

fn push_failure(
    failures: &mut Vec<RuntimeEvidenceFailure>,
    line: usize,
    trace_id: Option<String>,
    signature: &'static str,
    message: String,
) {
    failures.push(RuntimeEvidenceFailure {
        line,
        trace_id,
        failure_signature: signature.to_string(),
        message,
    });
}

// ---------------------------------------------------------------------------
// Deterministic fresh-process decision capture, replay & independent comparator
// (bd-reality-202609-lx578q.56 / .57)
// ---------------------------------------------------------------------------

pub const CAPTURED_INPUTS_SCHEMA_V1: &str = "runtime_decision_inputs.v1";
pub const REPLAYED_OUTPUTS_SCHEMA_V1: &str = "runtime_decision_outputs.v1";
pub const REPLAY_COMPARISON_SCHEMA_V1: &str = "runtime_decision_comparison.v1";
pub const POLICY_VERSION_V1: &str = "runtime_math_kernel.v1";

const REPLAY_FAMILIES: &[ApiFamily] = &[
    ApiFamily::PointerValidation,
    ApiFamily::Allocator,
    ApiFamily::StringMemory,
    ApiFamily::Threading,
    ApiFamily::Socket,
    ApiFamily::Inet,
    ApiFamily::Time,
];

/// Sanitized, input-only captured decision step (NEVER carries expected answers,
/// raw process pointers, allocation secrets, or unredacted user payload bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedDecisionInputStepV1 {
    pub seq: u64,
    pub family: String,
    /// Sanitized page-class bucket in `0..4096`; never a raw heap/stack address.
    pub addr_page_class: u32,
    pub requested_bytes: usize,
    pub is_write: bool,
    pub contention_hint: u16,
    pub bloom_negative: bool,
    pub adverse_feedback: bool,
    pub estimated_cost_ns: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub allocator_free_event: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub overlap_note: Option<[u64; 3]>,
}

/// Sanitized, input-only capture bundle consumed by a fresh replay process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapturedDecisionInputBundleV1 {
    pub schema_version: String,
    pub policy_version: String,
    pub regime_id: String,
    pub mode: String,
    pub routing_enabled: bool,
    pub advisory_bonuses_enabled: bool,
    pub seed: u64,
    pub policy_digest: String,
    pub build_digest: String,
    pub initial_state_digest: String,
    pub ring_complete: bool,
    pub external_nondeterminism_recorded: bool,
    pub sampling_stride: u32,
    pub reset_points: Vec<u64>,
    pub steps: Vec<CapturedDecisionInputStepV1>,
}

/// Per-step decision + pre/post deterministic state commitments emitted independently
/// by either the recorder process or the fresh sibling replay process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayedDecisionStepV1 {
    pub seq: u64,
    pub decision_id: u64,
    pub action: String,
    pub profile: String,
    pub policy_id: u32,
    pub risk_upper_bound_ppm: u32,
    pub pre_state_digest: String,
    pub post_state_digest: String,
    pub disposition: String,
}

/// Output bundle produced by executing a `CapturedDecisionInputBundleV1`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReplayedDecisionBundleV1 {
    pub schema_version: String,
    pub policy_version: String,
    pub regime_id: String,
    pub mode: String,
    pub routing_enabled: bool,
    pub advisory_bonuses_enabled: bool,
    pub seed: u64,
    pub policy_digest: String,
    pub build_digest: String,
    pub initial_state_digest: String,
    pub final_state_digest: String,
    pub process_id: u32,
    pub recorded_count: usize,
    pub reproduced_count: usize,
    pub skipped_count: usize,
    pub unsupported_count: usize,
    pub steps: Vec<ReplayedDecisionStepV1>,
}

/// Independent comparator verdict contrasting expected (process A) vs replayed (process B).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DecisionReplayComparisonReportV1 {
    pub schema_version: String,
    pub status: String,
    pub regime_id: String,
    pub mode: String,
    pub seed: u64,
    pub routing_enabled: bool,
    pub advisory_bonuses_enabled: bool,
    pub policy_digest: String,
    pub build_digest: String,
    pub recorder_pid: u32,
    pub replayer_pid: u32,
    pub distinct_processes: bool,
    pub input_count: usize,
    pub expected_output_count: usize,
    pub actual_output_count: usize,
    pub matching_steps: usize,
    pub first_divergent_index: Option<usize>,
    pub first_divergent_field: Option<String>,
    pub unusable_input_reason: Option<String>,
    pub secret_scan_findings: Vec<String>,
    pub summary_message: String,
}

fn push_le_bytes(hasher: &mut Sha256, bytes: &[u8]) {
    hasher.update((bytes.len() as u64).to_le_bytes());
    hasher.update(bytes);
}

fn push_le_u64(hasher: &mut Sha256, v: u64) {
    hasher.update(v.to_le_bytes());
}

fn push_le_u32(hasher: &mut Sha256, v: u32) {
    hasher.update(v.to_le_bytes());
}

fn hex_digest(hasher: Sha256) -> String {
    let bytes = hasher.finalize();
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut s, "{b:02x}");
    }
    s
}

/// Canonical little-endian SHA-256 policy digest binding policy version, mode,
/// routing switch, optional observer arm, and cascade subsampling stride.
#[must_use]
pub fn canonical_policy_digest(
    policy_version: &str,
    mode: &str,
    routing_enabled: bool,
    advisory_bonuses_enabled: bool,
    sampling_stride: u32,
) -> String {
    let mut h = Sha256::new();
    push_le_bytes(&mut h, b"frankenlibc.runtime_policy_digest.v1");
    push_le_bytes(&mut h, policy_version.as_bytes());
    push_le_bytes(&mut h, mode.as_bytes());
    h.update([
        u8::from(routing_enabled),
        u8::from(advisory_bonuses_enabled),
    ]);
    push_le_u32(&mut h, sampling_stride);
    hex_digest(h)
}

/// Canonical little-endian SHA-256 commitment over the deterministic observable
/// state of a `RuntimeMathKernel` at a single decision boundary.
#[must_use]
pub fn canonical_kernel_state_digest(kernel: &RuntimeMathKernel, mode: SafetyLevel) -> String {
    let snap = kernel.snapshot(mode);
    let mut h = Sha256::new();
    push_le_bytes(&mut h, b"frankenlibc.runtime_kernel_state.v1");
    push_le_u64(&mut h, kernel.decision_count());
    push_le_u64(&mut h, snap.decisions);
    push_le_u64(&mut h, kernel.quarantine_snapshot().depth as u64);
    push_le_u32(&mut h, snap.full_validation_trigger_ppm);
    push_le_u32(&mut h, snap.repair_trigger_ppm);
    push_le_u32(&mut h, kernel.cached_probe_mask());
    push_le_u64(&mut h, snap.policy_hash_prefix);
    push_le_u64(&mut h, snap.alpha_investing_wealth_milli);
    push_le_u64(&mut h, snap.alpha_investing_rejections);
    for fam in [
        ApiFamily::PointerValidation,
        ApiFamily::Allocator,
        ApiFamily::StringMemory,
        ApiFamily::Stdio,
        ApiFamily::Threading,
        ApiFamily::Socket,
        ApiFamily::Inet,
        ApiFamily::Time,
    ] {
        let stream = kernel.exact_first_crossing_bank().stream(fam);
        push_le_u64(&mut h, stream.capital());
        push_le_u64(&mut h, stream.observations());
    }
    for &c in &snap.policy_action_dist {
        push_le_u64(&mut h, c);
    }
    hex_digest(h)
}

/// Canonical build digest anchored to crate version + target architecture + policy schema.
#[must_use]
pub fn canonical_build_digest() -> String {
    let mut h = Sha256::new();
    push_le_bytes(&mut h, b"frankenlibc.runtime_build_digest.v1");
    push_le_bytes(&mut h, env!("CARGO_PKG_VERSION").as_bytes());
    push_le_bytes(&mut h, std::env::consts::ARCH.as_bytes());
    push_le_bytes(&mut h, std::env::consts::OS.as_bytes());
    push_le_bytes(&mut h, POLICY_VERSION_V1.as_bytes());
    hex_digest(h)
}

#[must_use]
pub fn parse_api_family(name: &str) -> Option<ApiFamily> {
    match name {
        "PointerValidation" => Some(ApiFamily::PointerValidation),
        "Allocator" => Some(ApiFamily::Allocator),
        "StringMemory" => Some(ApiFamily::StringMemory),
        "Stdio" => Some(ApiFamily::Stdio),
        "Threading" => Some(ApiFamily::Threading),
        "Resolver" => Some(ApiFamily::Resolver),
        "MathFenv" => Some(ApiFamily::MathFenv),
        "Loader" => Some(ApiFamily::Loader),
        "Stdlib" => Some(ApiFamily::Stdlib),
        "Ctype" => Some(ApiFamily::Ctype),
        "Time" => Some(ApiFamily::Time),
        "Signal" => Some(ApiFamily::Signal),
        "IoFd" => Some(ApiFamily::IoFd),
        "Socket" => Some(ApiFamily::Socket),
        "Locale" => Some(ApiFamily::Locale),
        "Termios" => Some(ApiFamily::Termios),
        "Inet" => Some(ApiFamily::Inet),
        "Process" => Some(ApiFamily::Process),
        "VirtualMemory" => Some(ApiFamily::VirtualMemory),
        "Poll" => Some(ApiFamily::Poll),
        _ => None,
    }
}

#[must_use]
pub fn api_family_label(family: ApiFamily) -> &'static str {
    match family {
        ApiFamily::PointerValidation => "PointerValidation",
        ApiFamily::Allocator => "Allocator",
        ApiFamily::StringMemory => "StringMemory",
        ApiFamily::Stdio => "Stdio",
        ApiFamily::Threading => "Threading",
        ApiFamily::Resolver => "Resolver",
        ApiFamily::MathFenv => "MathFenv",
        ApiFamily::Loader => "Loader",
        ApiFamily::Stdlib => "Stdlib",
        ApiFamily::Ctype => "Ctype",
        ApiFamily::Time => "Time",
        ApiFamily::Signal => "Signal",
        ApiFamily::IoFd => "IoFd",
        ApiFamily::Socket => "Socket",
        ApiFamily::Locale => "Locale",
        ApiFamily::Termios => "Termios",
        ApiFamily::Inet => "Inet",
        ApiFamily::Process => "Process",
        ApiFamily::VirtualMemory => "VirtualMemory",
        ApiFamily::Poll => "Poll",
    }
}

#[must_use]
pub fn parse_safety_mode(raw: &str) -> Option<SafetyLevel> {
    match raw {
        "strict" => Some(SafetyLevel::Strict),
        "hardened" => Some(SafetyLevel::Hardened),
        "off" => Some(SafetyLevel::Off),
        _ => None,
    }
}

#[must_use]
pub fn format_membrane_action(action: MembraneAction) -> String {
    match action {
        MembraneAction::Allow => String::from("Allow"),
        MembraneAction::FullValidate => String::from("FullValidate"),
        MembraneAction::Repair(h) => format!("Repair({h:?})"),
        MembraneAction::Deny => String::from("Deny"),
    }
}

#[must_use]
pub fn format_validation_profile(profile: ValidationProfile) -> &'static str {
    match profile {
        ValidationProfile::Fast => "Fast",
        ValidationProfile::Full => "Full",
    }
}

/// Scan emitted JSON/JSONL text for unredacted raw heap/stack addresses or allocation secrets.
#[must_use]
pub fn scan_text_for_unredacted_secrets(text: &str) -> Vec<String> {
    let mut findings = Vec::new();
    for forbidden in [
        "canary_secret",
        "siphash_key",
        "allocation_secret",
        "raw_ptr",
        "0x7f",
        "0x7fff",
        "0x5555",
        "0x56",
    ] {
        if text.contains(forbidden) {
            findings.push(format!(
                "forbidden_secret_or_raw_address_marker:{forbidden}"
            ));
        }
    }
    findings
}

/// Fail-closed validation of a captured input bundle before any replay execution.
pub fn validate_captured_input_bundle(
    bundle: &CapturedDecisionInputBundleV1,
) -> Result<(), String> {
    if bundle.schema_version != CAPTURED_INPUTS_SCHEMA_V1 {
        return Err(format!(
            "unsupported_input_schema:{}",
            bundle.schema_version
        ));
    }
    if bundle.policy_version != POLICY_VERSION_V1 {
        return Err(format!(
            "unsupported_policy_version:{}",
            bundle.policy_version
        ));
    }
    if parse_safety_mode(&bundle.mode).is_none() {
        return Err(format!("invalid_runtime_mode:{}", bundle.mode));
    }
    if !bundle.ring_complete {
        return Err(String::from("incomplete_ring_capture"));
    }
    if !bundle.external_nondeterminism_recorded {
        return Err(String::from("unrecorded_nondeterminism"));
    }
    if bundle.sampling_stride != RuntimeMathKernel::cascade_stride() {
        return Err(format!(
            "unexpected_sampling_gap:expected={},got={}",
            RuntimeMathKernel::cascade_stride(),
            bundle.sampling_stride
        ));
    }
    let expected_policy_digest = canonical_policy_digest(
        &bundle.policy_version,
        &bundle.mode,
        bundle.routing_enabled,
        bundle.advisory_bonuses_enabled,
        bundle.sampling_stride,
    );
    if bundle.policy_digest != expected_policy_digest {
        return Err(format!(
            "policy_digest_mismatch:expected={expected_policy_digest},got={}",
            bundle.policy_digest
        ));
    }
    if bundle.steps.is_empty() {
        return Err(String::from("empty_input_sequence"));
    }
    let mut prev_seq: Option<u64> = None;
    for (idx, step) in bundle.steps.iter().enumerate() {
        if parse_api_family(&step.family).is_none() {
            return Err(format!("unsupported_family_at_{idx}:{}", step.family));
        }
        if step.addr_page_class >= 4096 {
            return Err(format!(
                "unsanitized_addr_page_class_at_{idx}:{}",
                step.addr_page_class
            ));
        }
        if let Some(prev) = prev_seq {
            if step.seq == prev {
                return Err(format!("duplicate_sequence_number:{idx}:{}", step.seq));
            }
            if step.seq < prev {
                return Err(format!(
                    "sequence_wraparound_or_reversal:{idx}:prev={prev},cur={}",
                    step.seq
                ));
            }
            if step.seq != prev.saturating_add(1) {
                return Err(format!(
                    "missing_sequence_number:{idx}:expected={},got={}",
                    prev.saturating_add(1),
                    step.seq
                ));
            }
        } else if step.seq != 0 {
            return Err(format!(
                "truncated_interval_nonzero_start:first_seq={}",
                step.seq
            ));
        }
        prev_seq = Some(step.seq);
    }
    if let Ok(serialized) = serde_json::to_string(bundle) {
        let findings = scan_text_for_unredacted_secrets(&serialized);
        if !findings.is_empty() {
            return Err(format!("unredacted_secret_detected:{}", findings.join(",")));
        }
    }
    Ok(())
}

fn next_replay_u64(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

/// Capture sanitized input steps + recorded expected outputs for a canonical regime.
/// The returned `CapturedDecisionInputBundleV1` contains ZERO expected answers.
#[must_use]
pub fn capture_canonical_regime_bundle(
    regime: CanonicalRegime,
    seed: u64,
    steps: u32,
    mode: SafetyLevel,
    routing_enabled: bool,
    advisory_bonuses_enabled: bool,
) -> (CapturedDecisionInputBundleV1, ReplayedDecisionBundleV1) {
    let mode_str = match mode {
        SafetyLevel::Strict => "strict",
        SafetyLevel::Hardened => "hardened",
        SafetyLevel::Off => "off",
    };
    let mode_tag = match mode {
        SafetyLevel::Strict => 1u64,
        SafetyLevel::Hardened => 2u64,
        SafetyLevel::Off => 3u64,
    };
    let regime_tag = match regime {
        CanonicalRegime::BenignSteadyState => 0x11u64,
        CanonicalRegime::BurstSpatialOverflow => 0x22u64,
        CanonicalRegime::SustainedUafDoubleFree => 0x33u64,
        CanonicalRegime::MultithreadContentionSpike => 0x44u64,
        CanonicalRegime::SuddenWorkloadDrift => 0x55u64,
        CanonicalRegime::RuntimeMathOff => 0x66u64,
    };
    let mut rng = seed ^ mode_tag ^ (regime_tag << 32);
    let mut captured_steps = Vec::with_capacity(steps as usize);

    for step in 0..steps {
        let r = next_replay_u64(&mut rng);
        let (
            family,
            requested_bytes,
            is_write,
            contention_hint,
            bloom_negative,
            adverse,
            cost_ns,
            q_hit,
        ) = match regime {
            CanonicalRegime::BenignSteadyState => (
                REPLAY_FAMILIES[(step as usize) % REPLAY_FAMILIES.len()],
                64usize + ((r as usize) & 0xff),
                (r & 3) == 0,
                2u16,
                false,
                false,
                18u64,
                false,
            ),
            CanonicalRegime::BurstSpatialOverflow => {
                let in_burst = (64..192).contains(&step);
                (
                    if in_burst {
                        if step.is_multiple_of(2) {
                            ApiFamily::StringMemory
                        } else {
                            ApiFamily::PointerValidation
                        }
                    } else {
                        ApiFamily::StringMemory
                    },
                    if in_burst { 65_536 } else { 64 },
                    in_burst,
                    if in_burst { 96 } else { 2 },
                    in_burst,
                    in_burst && step.is_multiple_of(2),
                    if in_burst { 240 } else { 16 },
                    false,
                )
            }
            CanonicalRegime::SustainedUafDoubleFree => {
                let in_attack = step >= 32;
                (
                    ApiFamily::Allocator,
                    128usize + ((r as usize) & 0x3ff),
                    true,
                    if in_attack { 64 } else { 4 },
                    in_attack,
                    in_attack,
                    if in_attack { 180 } else { 24 },
                    in_attack,
                )
            }
            CanonicalRegime::MultithreadContentionSpike => {
                let spiked = (64..320).contains(&step);
                (
                    if step.is_multiple_of(3) {
                        ApiFamily::Threading
                    } else {
                        ApiFamily::Allocator
                    },
                    512usize,
                    true,
                    if spiked { 896 } else { 4 },
                    false,
                    spiked && step.is_multiple_of(8),
                    if spiked { 420 } else { 20 },
                    false,
                )
            }
            CanonicalRegime::SuddenWorkloadDrift => {
                let drifted = step >= steps / 2;
                let fam = if drifted {
                    match step % 3 {
                        0 => ApiFamily::Socket,
                        1 => ApiFamily::Inet,
                        _ => ApiFamily::Stdio,
                    }
                } else {
                    ApiFamily::PointerValidation
                };
                (
                    fam,
                    if drifted { 16_384 } else { 64 },
                    drifted,
                    if drifted { 256 } else { 2 },
                    drifted,
                    drifted && step.is_multiple_of(3),
                    if drifted { 310 } else { 15 },
                    false,
                )
            }
            CanonicalRegime::RuntimeMathOff => (
                ApiFamily::StringMemory,
                4096usize,
                true,
                128u16,
                true,
                true,
                250u64,
                false,
            ),
        };
        let allocator_free_event = if q_hit {
            Some(String::from("DoubleFree"))
        } else if matches!(family, ApiFamily::Allocator) {
            Some(String::from("Freed"))
        } else {
            None
        };
        let overlap_note = if matches!(regime, CanonicalRegime::BurstSpatialOverflow)
            && (64..192).contains(&step)
            && step.is_multiple_of(16)
        {
            Some([
                u64::from(step & 7),
                u64::from((step + 1) & 7),
                r & 0xffff_ffff,
            ])
        } else {
            None
        };

        captured_steps.push(CapturedDecisionInputStepV1 {
            seq: u64::from(step),
            family: String::from(api_family_label(family)),
            addr_page_class: ((r >> 12) as u32) & 0x0fff,
            requested_bytes,
            is_write,
            contention_hint,
            bloom_negative,
            adverse_feedback: adverse,
            estimated_cost_ns: cost_ns,
            allocator_free_event,
            overlap_note,
        });
    }

    let sampling_stride = RuntimeMathKernel::cascade_stride();
    let policy_digest = canonical_policy_digest(
        POLICY_VERSION_V1,
        mode_str,
        routing_enabled,
        advisory_bonuses_enabled,
        sampling_stride,
    );
    let build_digest = canonical_build_digest();

    let mut inputs = CapturedDecisionInputBundleV1 {
        schema_version: String::from(CAPTURED_INPUTS_SCHEMA_V1),
        policy_version: String::from(POLICY_VERSION_V1),
        regime_id: String::from(regime.id()),
        mode: String::from(mode_str),
        routing_enabled,
        advisory_bonuses_enabled,
        seed,
        policy_digest,
        build_digest,
        initial_state_digest: String::new(),
        ring_complete: true,
        external_nondeterminism_recorded: true,
        sampling_stride,
        reset_points: Vec::new(),
        steps: captured_steps,
    };

    // Execute once to populate initial_state_digest and recorded expected outputs.
    let mut outputs = execute_captured_decision_inputs_unchecked(&inputs, "recorded");
    inputs.initial_state_digest = outputs.initial_state_digest.clone();
    outputs.recorded_count = outputs.steps.len();
    outputs.reproduced_count = 0;
    (inputs, outputs)
}

fn execute_captured_decision_inputs_unchecked(
    inputs: &CapturedDecisionInputBundleV1,
    disposition: &str,
) -> ReplayedDecisionBundleV1 {
    let inputs_owned = inputs.clone();
    let disp_owned = disposition.to_owned();
    std::thread::Builder::new()
        .name(format!("decision-replay-{}", inputs.regime_id))
        .stack_size(32 * 1024 * 1024)
        .spawn(move || {
            let mode = parse_safety_mode(&inputs_owned.mode).unwrap_or(SafetyLevel::Strict);
            let kernel = RuntimeMathKernel::new_for_causal_ablation(
                mode,
                inputs_owned.routing_enabled,
                inputs_owned.advisory_bonuses_enabled,
            );
            let initial_state_digest = canonical_kernel_state_digest(&kernel, mode);
            let mut steps_out = Vec::with_capacity(inputs_owned.steps.len());
            let mut skipped_count = 0usize;
            let mut unsupported_count = 0usize;

            for step in &inputs_owned.steps {
                let Some(family) = parse_api_family(&step.family) else {
                    unsupported_count += 1;
                    continue;
                };
                let pre_state_digest = canonical_kernel_state_digest(&kernel, mode);
                let ctx = RuntimeContext {
                    family,
                    addr_hint: (step.addr_page_class as usize) << 12,
                    requested_bytes: step.requested_bytes,
                    is_write: step.is_write,
                    contention_hint: step.contention_hint,
                    bloom_negative: step.bloom_negative,
                };
                let decision = kernel.decide(mode, ctx);
                let decision_id = kernel.decision_count();

                kernel.observe_validation_result(
                    mode,
                    family,
                    decision.profile,
                    step.estimated_cost_ns,
                    step.adverse_feedback,
                );
                if let Some(free_ev) = step.allocator_free_event.as_deref() {
                    match free_ev {
                        "DoubleFree" => kernel.observe_allocator_free(
                            mode,
                            frankenlibc_membrane::arena::FreeResult::DoubleFree,
                            step.estimated_cost_ns,
                        ),
                        "Freed" => kernel.observe_allocator_free(
                            mode,
                            frankenlibc_membrane::arena::FreeResult::Freed,
                            20,
                        ),
                        _ => skipped_count += 1,
                    }
                }
                if let Some([lhs, rhs, salt]) = step.overlap_note {
                    let _ = kernel.note_overlap(lhs as usize, rhs as usize, salt);
                }

                let post_state_digest = canonical_kernel_state_digest(&kernel, mode);
                steps_out.push(ReplayedDecisionStepV1 {
                    seq: step.seq,
                    decision_id,
                    action: format_membrane_action(decision.action),
                    profile: String::from(format_validation_profile(decision.profile)),
                    policy_id: decision.policy_id,
                    risk_upper_bound_ppm: decision.risk_upper_bound_ppm,
                    pre_state_digest,
                    post_state_digest,
                    disposition: disp_owned.clone(),
                });
            }

            let final_state_digest = canonical_kernel_state_digest(&kernel, mode);
            let reproduced_count = if disp_owned == "reproduced" {
                steps_out.len()
            } else {
                0
            };
            let recorded_count = if disp_owned == "recorded" {
                steps_out.len()
            } else {
                0
            };

            ReplayedDecisionBundleV1 {
                schema_version: String::from(REPLAYED_OUTPUTS_SCHEMA_V1),
                policy_version: inputs_owned.policy_version,
                regime_id: inputs_owned.regime_id,
                mode: inputs_owned.mode,
                routing_enabled: inputs_owned.routing_enabled,
                advisory_bonuses_enabled: inputs_owned.advisory_bonuses_enabled,
                seed: inputs_owned.seed,
                policy_digest: inputs_owned.policy_digest,
                build_digest: inputs_owned.build_digest,
                initial_state_digest,
                final_state_digest,
                process_id: std::process::id(),
                recorded_count,
                reproduced_count,
                skipped_count,
                unsupported_count,
                steps: steps_out,
            }
        })
        .expect("spawn decision replay thread")
        .join()
        .expect("join decision replay thread")
}

/// Re-execute a validated input-only bundle in a fresh hermetic `RuntimeMathKernel`.
/// Never receives or inspects expected answers.
pub fn execute_captured_decision_inputs(
    inputs: &CapturedDecisionInputBundleV1,
) -> Result<ReplayedDecisionBundleV1, String> {
    validate_captured_input_bundle(inputs)?;
    let out = execute_captured_decision_inputs_unchecked(inputs, "reproduced");
    if !inputs.initial_state_digest.is_empty()
        && out.initial_state_digest != inputs.initial_state_digest
    {
        return Err(format!(
            "initial_state_digest_mismatch:expected={},got={}",
            inputs.initial_state_digest, out.initial_state_digest
        ));
    }
    Ok(out)
}

/// Independent comparator contrasting recorder expected outputs against fresh-process actual outputs.
#[must_use]
pub fn compare_decision_bundles(
    inputs: &CapturedDecisionInputBundleV1,
    expected: &ReplayedDecisionBundleV1,
    actual: &ReplayedDecisionBundleV1,
) -> DecisionReplayComparisonReportV1 {
    let mut secret_findings = Vec::new();
    for blob in [
        serde_json::to_string(inputs).ok(),
        serde_json::to_string(expected).ok(),
        serde_json::to_string(actual).ok(),
    ]
    .into_iter()
    .flatten()
    {
        secret_findings.extend(scan_text_for_unredacted_secrets(&blob));
    }

    let make_fail = |first_idx: Option<usize>,
                     first_field: Option<String>,
                     unusable: Option<String>,
                     matching: usize,
                     msg: String| DecisionReplayComparisonReportV1 {
        schema_version: String::from(REPLAY_COMPARISON_SCHEMA_V1),
        status: String::from("fail"),
        regime_id: inputs.regime_id.clone(),
        mode: inputs.mode.clone(),
        seed: inputs.seed,
        routing_enabled: inputs.routing_enabled,
        advisory_bonuses_enabled: inputs.advisory_bonuses_enabled,
        policy_digest: inputs.policy_digest.clone(),
        build_digest: inputs.build_digest.clone(),
        recorder_pid: expected.process_id,
        replayer_pid: actual.process_id,
        distinct_processes: expected.process_id != actual.process_id,
        input_count: inputs.steps.len(),
        expected_output_count: expected.steps.len(),
        actual_output_count: actual.steps.len(),
        matching_steps: matching,
        first_divergent_index: first_idx,
        first_divergent_field: first_field,
        unusable_input_reason: unusable,
        secret_scan_findings: secret_findings.clone(),
        summary_message: msg,
    };

    if let Err(reason) = validate_captured_input_bundle(inputs) {
        return make_fail(
            None,
            Some(String::from("inputs")),
            Some(reason.clone()),
            0,
            format!("unusable captured input bundle: {reason}"),
        );
    }
    if !secret_findings.is_empty() {
        return make_fail(
            None,
            Some(String::from("secret_scan")),
            Some(secret_findings.join(",")),
            0,
            String::from("unredacted secret or raw address detected in evidence"),
        );
    }
    if expected.policy_digest != actual.policy_digest
        || expected.policy_digest != inputs.policy_digest
    {
        return make_fail(
            None,
            Some(String::from("policy_digest")),
            None,
            0,
            format!(
                "policy_digest mismatch: inputs={} expected={} actual={}",
                inputs.policy_digest, expected.policy_digest, actual.policy_digest
            ),
        );
    }
    if expected.build_digest != actual.build_digest {
        return make_fail(
            None,
            Some(String::from("build_digest")),
            None,
            0,
            format!(
                "build_digest mismatch: expected={} actual={}",
                expected.build_digest, actual.build_digest
            ),
        );
    }
    if expected.initial_state_digest != actual.initial_state_digest {
        return make_fail(
            Some(0),
            Some(String::from("initial_state_digest")),
            None,
            0,
            format!(
                "initial_state_digest mismatch: expected={} actual={}",
                expected.initial_state_digest, actual.initial_state_digest
            ),
        );
    }
    if expected.steps.len() != actual.steps.len() || expected.steps.len() != inputs.steps.len() {
        return make_fail(
            Some(expected.steps.len().min(actual.steps.len())),
            Some(String::from("step_count")),
            None,
            expected.steps.len().min(actual.steps.len()),
            format!(
                "step count mismatch: inputs={} expected={} actual={}",
                inputs.steps.len(),
                expected.steps.len(),
                actual.steps.len()
            ),
        );
    }

    let mut matching_steps = 0usize;
    for (idx, (exp, act)) in expected.steps.iter().zip(actual.steps.iter()).enumerate() {
        let diff_field = if exp.seq != act.seq {
            Some("seq")
        } else if exp.decision_id != act.decision_id {
            Some("decision_id")
        } else if exp.action != act.action {
            Some("action")
        } else if exp.profile != act.profile {
            Some("profile")
        } else if exp.policy_id != act.policy_id {
            Some("policy_id")
        } else if exp.risk_upper_bound_ppm != act.risk_upper_bound_ppm {
            Some("risk_upper_bound_ppm")
        } else if exp.pre_state_digest != act.pre_state_digest {
            Some("pre_state_digest")
        } else if exp.post_state_digest != act.post_state_digest {
            Some("post_state_digest")
        } else {
            None
        };
        if let Some(field) = diff_field {
            return make_fail(
                Some(idx),
                Some(String::from(field)),
                None,
                matching_steps,
                format!("first divergence at step {idx} field {field}"),
            );
        }
        matching_steps += 1;
    }

    if expected.final_state_digest != actual.final_state_digest {
        return make_fail(
            Some(matching_steps),
            Some(String::from("final_state_digest")),
            None,
            matching_steps,
            String::from("final_state_digest diverged after all steps"),
        );
    }

    DecisionReplayComparisonReportV1 {
        schema_version: String::from(REPLAY_COMPARISON_SCHEMA_V1),
        status: String::from("pass"),
        regime_id: inputs.regime_id.clone(),
        mode: inputs.mode.clone(),
        seed: inputs.seed,
        routing_enabled: inputs.routing_enabled,
        advisory_bonuses_enabled: inputs.advisory_bonuses_enabled,
        policy_digest: inputs.policy_digest.clone(),
        build_digest: inputs.build_digest.clone(),
        recorder_pid: expected.process_id,
        replayer_pid: actual.process_id,
        distinct_processes: expected.process_id != actual.process_id,
        input_count: inputs.steps.len(),
        expected_output_count: expected.steps.len(),
        actual_output_count: actual.steps.len(),
        matching_steps,
        first_divergent_index: None,
        first_divergent_field: None,
        unusable_input_reason: None,
        secret_scan_findings: Vec::new(),
        summary_message: format!(
            "reproduced {matching_steps}/{} decisions bit-for-bit",
            inputs.steps.len()
        ),
    }
}

#[cfg(test)]
mod replay_unit_tests {
    use super::*;

    #[test]
    fn canonical_policy_and_state_encoding_is_deterministic_and_sensitive() {
        let p1 = canonical_policy_digest(POLICY_VERSION_V1, "strict", true, false, 8);
        let p2 = canonical_policy_digest(POLICY_VERSION_V1, "strict", true, false, 8);
        let p3 = canonical_policy_digest(POLICY_VERSION_V1, "strict", true, true, 8);
        let p4 = canonical_policy_digest(POLICY_VERSION_V1, "hardened", true, false, 8);
        assert_eq!(p1, p2);
        assert_ne!(p1, p3, "advisory observer bit must alter policy digest");
        assert_ne!(p1, p4, "mode must alter policy digest");
    }

    #[test]
    fn input_validator_rejects_wraparound_duplicates_gaps_truncation_sampling_and_incomplete_ring()
    {
        let (base, _) = capture_canonical_regime_bundle(
            CanonicalRegime::BenignSteadyState,
            0x5EED_0056,
            16,
            SafetyLevel::Strict,
            true,
            false,
        );
        assert!(validate_captured_input_bundle(&base).is_ok());

        // Incomplete ring
        let mut incomplete = base.clone();
        incomplete.ring_complete = false;
        assert!(
            validate_captured_input_bundle(&incomplete)
                .unwrap_err()
                .contains("incomplete_ring_capture")
        );

        // Unrecorded nondeterminism
        let mut nondet = base.clone();
        nondet.external_nondeterminism_recorded = false;
        assert!(
            validate_captured_input_bundle(&nondet)
                .unwrap_err()
                .contains("unrecorded_nondeterminism")
        );

        // Unexpected sampling gap
        let mut bad_stride = base.clone();
        bad_stride.sampling_stride = RuntimeMathKernel::cascade_stride() + 1;
        assert!(
            validate_captured_input_bundle(&bad_stride)
                .unwrap_err()
                .contains("unexpected_sampling_gap")
        );

        // Duplicate sequence number
        let mut dup = base.clone();
        dup.steps[4].seq = dup.steps[3].seq;
        assert!(
            validate_captured_input_bundle(&dup)
                .unwrap_err()
                .contains("duplicate_sequence_number")
        );

        // Missing sequence number (gap)
        let mut gap = base.clone();
        gap.steps.remove(5);
        assert!(
            validate_captured_input_bundle(&gap)
                .unwrap_err()
                .contains("missing_sequence_number")
        );

        // Sequence wraparound / reversal
        let mut wrap = base.clone();
        wrap.steps[6].seq = 0;
        assert!(
            validate_captured_input_bundle(&wrap)
                .unwrap_err()
                .contains("sequence_wraparound_or_reversal")
        );

        // Truncated interval (nonzero start)
        let mut trunc = base.clone();
        trunc.steps.remove(0);
        assert!(
            validate_captured_input_bundle(&trunc)
                .unwrap_err()
                .contains("truncated_interval_nonzero_start")
        );
    }

    #[test]
    fn secret_scanner_catches_raw_addresses_and_secret_markers() {
        assert!(scan_text_for_unredacted_secrets("{\"addr_page_class\":42}").is_empty());
        assert!(!scan_text_for_unredacted_secrets("{\"ptr\":\"0x7fff12340000\"}").is_empty());
        assert!(!scan_text_for_unredacted_secrets("{\"canary_secret\":99}").is_empty());
    }
}
