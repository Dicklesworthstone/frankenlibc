//! Output comparison and verification.

use std::collections::BTreeSet;

use frankenlibc_fixture_exec::{ErrorChannel, ErrorObservation, ErrorProvider, preserves_errno};
use regex::Regex;
use serde::{Deserialize, Serialize};

use crate::FixtureCase;

/// A fixture error expectation is distinct from its output contract. A
/// direct pthread error is a return value, never a read of thread-local errno.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorVerdict {
    Matched,
    Mismatch,
    Unavailable,
    Unspecified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FailureField {
    Output,
    ReturnValue,
    CountWrite,
    Terminator,
    Errno,
    DirectError,
    HostParity,
    Execution,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorContract {
    Exact,
    Input,
    Preserved,
    DirectReturn,
    Unspecified,
    #[default]
    Unreviewed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrnoCheck {
    pub expected: i32,
    #[serde(default)]
    pub contract: ErrorContract,
    pub observation: Option<ErrorObservation>,
    pub verdict: ErrorVerdict,
}

impl ErrnoCheck {
    /// The adapter identifies the channel at the point of observation. A
    /// legacy nonzero expectation with no adapter remains an outstanding
    /// obligation. A legacy zero alone does not require errno to be cleared.
    #[must_use]
    pub fn evaluate(case: &FixtureCase, observation: Option<ErrorObservation>) -> Self {
        let expected = case.expected_errno;
        let requires_slot = match case.function.as_str() {
            "__errno_location" => {
                case.inputs.get("set_value").is_some() || case.inputs["check_value"] == true
            }
            "isatty" => case.inputs["fd"].as_i64().is_some_and(|fd| fd < 0),
            "dlinfo" => case.inputs["handle"] == "NULL" && case.inputs["info"] == "NULL",
            _ => false,
        };
        let direct = matches!(
            case.function.as_str(),
            "pthread_cond_init"
                | "pthread_cond_destroy"
                | "pthread_cond_signal"
                | "pthread_cond_broadcast"
                | "pthread_cond_wait"
                | "pthread_cond_timedwait"
                | "pthread_cond_clockwait"
                | "pthread_tryjoin_np"
                | "pthread_timedjoin_np"
                | "pthread_clockjoin_np"
                | "pthread_getattr_np"
                | "pthread_create"
                | "pthread_mutex_init"
                | "pthread_mutex_destroy"
                | "pthread_mutex_lock"
                | "pthread_mutex_trylock"
                | "pthread_mutex_unlock"
                | "__pthread_mutex_init"
                | "__pthread_mutex_destroy"
                | "__pthread_mutex_lock"
                | "__pthread_mutex_trylock"
                | "__pthread_mutex_unlock"
                | "pthread_join"
                | "pthread_detach"
                | "pthread_key_create"
                | "pthread_key_delete"
                | "pthread_setspecific"
                | "fgetgrent_r"
                | "fgetpwent_r"
                | "fgetspent_r"
                | "posix_spawn"
                | "posix_spawn_file_actions_init"
                | "posix_spawn_file_actions_destroy"
                | "posix_spawn_file_actions_addchdir_np"
                | "posix_spawn_file_actions_addclose"
                | "posix_spawn_file_actions_adddup2"
                | "posix_spawn_file_actions_addfchdir_np"
                | "posix_spawn_file_actions_addopen"
                | "posix_spawnattr_init"
                | "posix_spawnattr_destroy"
                | "strerror_r"
        );
        let input_key = match case.function.as_str() {
            "perror" => Some("errno_preset"),
            "err" | "verr" | "warn" | "vwarn" => Some("errno"),
            _ => None,
        };
        // inet_pton returns 0 for invalid text without setting errno. Only
        // -1 (or a null inet_ntop result) selects the errno failure channel.
        let inet_failure = matches!(
            (
                case.function.as_str(),
                observation.and_then(|o| o.return_value)
            ),
            ("inet_pton", Some(-1)) | ("inet_ntop", Some(0))
        );
        let contract = if matches!(case.function.as_str(), "sprintf" | "snprintf") {
            if case.expectations.expected_errno.is_some() {
                ErrorContract::Exact
            } else {
                ErrorContract::Unspecified
            }
        } else if inet_failure {
            ErrorContract::Exact
        } else if expected == 0
            && observation.is_none()
            && frankenlibc_fixture_exec::HostObservation::undefined_memory_request(
                &case.function,
                &case.inputs,
            )
        {
            // A local bounds-policy fixture never calls either ABI.
            ErrorContract::Unspecified
        } else if preserves_errno(&case.function) {
            ErrorContract::Preserved
        } else if input_key.is_some() {
            ErrorContract::Input
        } else if direct {
            ErrorContract::DirectReturn
        } else if requires_slot || observation.is_some_and(|o| o.channel == ErrorChannel::Errno) {
            ErrorContract::Exact
        } else if expected != 0 {
            ErrorContract::Unreviewed
        } else {
            ErrorContract::Unspecified
        };
        let verdict = match (contract, observation) {
            (ErrorContract::Unspecified, _) => ErrorVerdict::Unspecified,
            (_, Some(obs)) if obs.thread_id.is_none_or(|tid| tid <= 0) => ErrorVerdict::Unavailable,
            (ErrorContract::Input, Some(obs))
                if obs.provider == ErrorProvider::FrankenlibcAbi
                    && obs.channel == ErrorChannel::Input
                    && obs.errno_before.map(i64::from)
                        == input_key.and_then(|key| case.inputs[key].as_i64()) =>
            {
                compare_error(obs.errno_before, expected)
            }
            (ErrorContract::DirectReturn, Some(obs))
                if obs.channel == ErrorChannel::DirectReturn
                    && (obs.provider == ErrorProvider::FrankenlibcAbi
                        || matches!(
                            case.function.as_str(),
                            "pthread_key_create" | "pthread_key_delete" | "pthread_setspecific"
                        )) =>
            {
                compare_error(obs.return_value, i64::from(expected))
            }
            (ErrorContract::Preserved, Some(obs))
                if obs.provider == ErrorProvider::FrankenlibcAbi
                    && obs.channel == ErrorChannel::Preserved =>
            {
                let preset = match case.inputs.get("preset_errno") {
                    Some(value) => value.as_i64(),
                    None if case.function == "errno_preservation" => None,
                    None => Some(0),
                };
                if obs.return_value.is_none()
                    || (case.function == "strerror" && obs.return_value == Some(0))
                    || obs.errno_before.is_none()
                    || obs.errno_before.map(i64::from) != preset
                {
                    ErrorVerdict::Unavailable
                } else if obs.errno_before != Some(expected) {
                    ErrorVerdict::Mismatch
                } else {
                    compare_error(obs.errno_after, expected)
                }
            }
            (ErrorContract::Exact, Some(obs))
                if obs.provider == ErrorProvider::FrankenlibcAbi
                    && obs.channel == ErrorChannel::Errno =>
            {
                match case.function.as_str() {
                    "__errno_location"
                        if case.inputs["set_value"].as_i64() != obs.errno_before.map(i64::from) =>
                    {
                        ErrorVerdict::Unavailable
                    }
                    "isatty" if obs.errno_before != Some(-1) || obs.return_value != Some(0) => {
                        ErrorVerdict::Unavailable
                    }
                    "dlinfo" if requires_slot && obs.return_value != Some(-1) => {
                        ErrorVerdict::Unavailable
                    }
                    "inet_pton" | "inet_ntop" if inet_failure => {
                        let seed = case
                            .inputs
                            .get("preset_errno")
                            .map_or(Some(0), |v| v.as_i64());
                        if seed.is_none() || obs.errno_before.map(i64::from) != seed {
                            ErrorVerdict::Unavailable
                        } else {
                            compare_error(obs.errno_after, expected)
                        }
                    }
                    "__errno_location" | "isatty" => compare_error(obs.errno_after, expected),
                    _ if obs.errno_before != Some(0) || obs.return_value.is_none() => {
                        ErrorVerdict::Unavailable
                    }
                    _ => compare_error(obs.errno_after, expected),
                }
            }
            _ => ErrorVerdict::Unavailable,
        };
        Self {
            expected,
            contract,
            observation,
            verdict,
        }
    }

    #[must_use]
    pub fn observed_errno(self) -> Option<i32> {
        let obs = self.observation?;
        if self.contract == ErrorContract::Input {
            obs.errno_before
        } else {
            obs.errno_after
        }
    }

    #[must_use]
    pub fn first_failure(self, output_matches: bool, host_matches: bool) -> Option<FailureField> {
        if !output_matches {
            Some(FailureField::Output)
        } else if !self.passed() {
            Some(if self.contract == ErrorContract::DirectReturn {
                FailureField::DirectError
            } else {
                FailureField::Errno
            })
        } else if !host_matches {
            Some(FailureField::HostParity)
        } else {
            None
        }
    }

    #[must_use]
    pub fn passed(self) -> bool {
        matches!(
            self.verdict,
            ErrorVerdict::Matched | ErrorVerdict::Unspecified
        )
    }

    /// Keep a return mismatch first, then include any independent error mismatch.
    #[must_use]
    pub fn with_diagnostic(self, diff: Option<String>) -> Option<String> {
        match (diff, self.failure()) {
            (Some(output), Some(error)) => Some(format!("{output}\n{error}")),
            (output, error) => output.or(error),
        }
    }

    #[must_use]
    pub fn failure(self) -> Option<String> {
        if self.passed() {
            return None;
        }
        let (field, actual) = match self.contract {
            ErrorContract::DirectReturn => (
                "direct_error",
                self.observation.and_then(|obs| obs.return_value),
            ),
            _ => ("errno", self.observed_errno().map(i64::from)),
        };
        Some(format!(
            "{field} {:?}: expected {}, observed {}",
            self.verdict,
            self.expected,
            actual.map_or_else(|| "unavailable".to_string(), |v| v.to_string())
        ))
    }
}

fn compare_error<T: Eq>(actual: Option<T>, expected: T) -> ErrorVerdict {
    match actual {
        Some(value) if value == expected => ErrorVerdict::Matched,
        Some(_) => ErrorVerdict::Mismatch,
        None => ErrorVerdict::Unavailable,
    }
}

/// How an actual output satisfied a fixture expected-output contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedOutputMatch {
    /// The output matched byte-for-byte.
    Exact,
    /// The output matched within the fixture numeric tolerance.
    NumericTolerance,
    /// The expected output was an anchored regex contract that matched.
    Pattern,
}

/// Keep the field verdicts and the raw bytes together so a matrix reader
/// can replay the check even if a report canonicalizes its display string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrintfCheck {
    pub expected: crate::fixtures::FixtureExpectations,
    pub observed: Option<Box<frankenlibc_fixture_exec::PrintfObservation>>,
    pub harness_sha256: Option<String>,
    pub requested_format_sha256: Option<String>,
    pub executed_format_sha256: Option<String>,
    pub adapter_parity: Option<bool>,
    pub output_matches: Option<bool>,
    pub return_matches: Option<bool>,
    pub count_matches: Option<bool>,
    pub first_byte_difference: Option<usize>,
}

pub struct OutputCheck {
    pub kind: Option<ExpectedOutputMatch>,
    pub printf: Option<Box<PrintfCheck>>,
}

pub(crate) fn hex_digest(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut hex = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

// Hash the running harness once. A child executes the same harness path,
// which is checked separately in PrintfObservation::validate_route.
pub(crate) fn harness_sha256() -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    static HASH: std::sync::OnceLock<Option<String>> = std::sync::OnceLock::new();
    HASH.get_or_init(|| {
        let mut file = std::fs::File::open("/proc/self/exe").ok()?;
        let mut hash = Sha256::new();
        let mut buffer = [0; 8192];
        loop {
            let n = file.read(&mut buffer).ok()?;
            if n == 0 {
                return Some(hex_digest(&hash.finalize()));
            }
            hash.update(&buffer[..n]);
        }
    })
    .clone()
}

impl OutputCheck {
    #[must_use]
    pub fn evaluate(
        case: &FixtureCase,
        actual: &str,
        observed: Option<Box<frankenlibc_fixture_exec::PrintfObservation>>,
    ) -> Self {
        if !matches!(case.function.as_str(), "sprintf" | "snprintf") {
            return Self {
                kind: expected_output_match(&case.expected_output, actual),
                printf: None,
            };
        }
        let expected = &case.expectations;
        let format_digest = |fmt: &str| {
            use sha2::{Digest, Sha256};
            hex_digest(&Sha256::digest(fmt.as_bytes()))
        };
        let requested_format_sha256 = case.inputs["format"].as_str().map(format_digest);
        let executed_format_sha256 = observed
            .as_ref()
            .map(|o| format_digest(&o.route.executed_format));
        let adapter_parity = observed
            .as_ref()
            .filter(|o| o.bounded_sprintf)
            .and_then(|o| o.host.as_ref().map(|host| host == &o.candidate));
        let candidate = observed.as_ref().map(|o| &o.candidate);
        let stored = candidate.and_then(|c| c.stored_bytes.as_deref());
        let bytes = expected.expected_output_bytes.as_deref().or_else(|| {
            expected
                .expected_output
                .as_ref()?
                .as_str()
                .map(str::as_bytes)
        });
        let output_matches = if let Some(pattern) = &expected.expected_output_pattern {
            Some(
                stored
                    .and_then(|s| std::str::from_utf8(s).ok())
                    .is_some_and(|s| regex_contract_match(pattern, s)),
            )
        } else {
            bytes.map(|b| Some(b) == stored)
        };
        let first_byte_difference = bytes.zip(stored).and_then(|(want, got)| {
            want.iter()
                .zip(got)
                .position(|(a, b)| a != b)
                .or_else(|| (want.len() != got.len()).then_some(want.len().min(got.len())))
        });
        let return_matches = expected
            .expected_return
            .map(|v| candidate.is_some_and(|c| c.return_value == v));
        let count_matches = expected
            .expected_n_value
            .map(|v| candidate.and_then(|c| c.n_value) == Some(v));
        let kind = match output_matches {
            Some(false) => None,
            Some(true) if expected.expected_output_pattern.is_some() => {
                Some(ExpectedOutputMatch::Pattern)
            }
            _ => Some(ExpectedOutputMatch::Exact),
        };
        Self {
            kind,
            printf: Some(Box::new(PrintfCheck {
                expected: expected.clone(),
                observed,
                harness_sha256: harness_sha256(),
                requested_format_sha256,
                executed_format_sha256,
                adapter_parity,
                output_matches,
                return_matches,
                count_matches,
                first_byte_difference,
            })),
        }
    }

    #[must_use]
    pub fn first_failure(&self, errno: ErrnoCheck, host_matches: bool) -> Option<FailureField> {
        if let Some(check) = &self.printf {
            let Some(observed) = &check.observed else {
                return Some(FailureField::Execution);
            };
            if check.return_matches == Some(false) {
                return Some(FailureField::ReturnValue);
            }
            if check.count_matches == Some(false) {
                return Some(FailureField::CountWrite);
            }
            let c = &observed.candidate;
            if c.return_value >= 0 && c.capacity > 0 && c.terminated != Some(true) {
                return Some(FailureField::Terminator);
            }
            if check.adapter_parity == Some(false) {
                return errno.first_failure(self.kind.is_some(), false);
            }
        }
        errno.first_failure(self.kind.is_some(), host_matches)
    }

    #[must_use]
    pub fn diagnostic(&self) -> Option<String> {
        let check = self.printf.as_ref()?;
        let Some(observed) = &check.observed else {
            return Some("missing printf observation".into());
        };
        let c = &observed.candidate;
        let mut errors = Vec::new();
        if check.adapter_parity == Some(false) {
            errors.push("bounded snprintf adapter differs from host".into());
        }
        if check.return_matches == Some(false) {
            errors.push(format!(
                "return: expected {:?}, observed {}",
                check.expected.expected_return, c.return_value
            ));
        }
        if check.count_matches == Some(false) {
            errors.push(format!(
                "%n write: expected {:?}, observed {:?}",
                check.expected.expected_n_value, c.n_value
            ));
        }
        if c.return_value >= 0 && c.capacity > 0 && c.terminated != Some(true) {
            errors.push("missing printf terminator".into());
        }
        if let Some(offset) = check.first_byte_difference {
            errors.push(format!("first differing byte at {offset}"));
        }
        (!errors.is_empty()).then(|| errors.join("\n"))
    }
}

/// Return the match class for a fixture expected-output contract.
#[must_use]
pub fn expected_output_match(expected: &str, actual: &str) -> Option<ExpectedOutputMatch> {
    if expected == actual {
        return Some(ExpectedOutputMatch::Exact);
    }
    if tolerant_numeric_match(expected, actual) {
        return Some(ExpectedOutputMatch::NumericTolerance);
    }
    if regex_contract_match(expected, actual) {
        return Some(ExpectedOutputMatch::Pattern);
    }
    None
}

/// Stable note suffix for non-exact expected-output matches.
#[must_use]
pub const fn expected_output_match_note(kind: ExpectedOutputMatch) -> Option<&'static str> {
    match kind {
        ExpectedOutputMatch::Exact => None,
        ExpectedOutputMatch::NumericTolerance => Some("numeric_tolerance_match"),
        ExpectedOutputMatch::Pattern => Some("expected_output_pattern_match"),
    }
}

/// Canonical actual value for deterministic verification reports.
/// Scalar replay needs the decimal result even when a pattern accepted it.
/// These calls cannot return a process-specific pointer or identifier.
#[must_use]
pub fn report_actual_output(
    function: &str,
    expected: &str,
    actual: &str,
    kind: Option<ExpectedOutputMatch>,
) -> String {
    match kind {
        Some(ExpectedOutputMatch::Pattern)
            if !frankenlibc_fixture_exec::HostObservation::required_for(function) =>
        {
            format!("PATTERN_MATCH:{expected}")
        }
        _ => actual.to_string(),
    }
}

/// Canonical output fragment for deterministic diagnostic notes.
#[must_use]
pub fn report_note_output(output: &str) -> String {
    if output.eq_ignore_ascii_case("nan") || output.eq_ignore_ascii_case("-nan") {
        "nan".to_string()
    } else {
        output.to_string()
    }
}

fn regex_contract_match(expected: &str, actual: &str) -> bool {
    if !expected.starts_with('^') || !expected.ends_with('$') {
        return false;
    }

    match Regex::new(expected) {
        Ok(pattern) => pattern.is_match(actual),
        Err(_) => false,
    }
}

fn tolerant_numeric_match(expected: &str, actual: &str) -> bool {
    if tolerant_return_values_match(expected, actual) {
        return true;
    }

    if !looks_float_like(expected) {
        return false;
    }

    let exp = match expected.parse::<f64>() {
        Ok(v) => v,
        Err(_) => return false,
    };
    let act = match actual.parse::<f64>() {
        Ok(v) => v,
        Err(_) => return false,
    };

    if exp.is_nan() && act.is_nan() {
        return true;
    }
    if exp.is_infinite() || act.is_infinite() {
        return exp == act;
    }

    let diff = (exp - act).abs();
    let scale = exp.abs().max(act.abs()).max(1.0);
    diff <= 1e-12 * scale
}

fn tolerant_return_values_match(expected: &str, actual: &str) -> bool {
    let Some((expected_ret, expected_values)) = split_return_values(expected) else {
        return false;
    };
    let Some((actual_ret, actual_values)) = split_return_values(actual) else {
        return false;
    };
    if expected_ret != actual_ret || expected_values.len() != actual_values.len() {
        return false;
    }
    expected_values
        .iter()
        .zip(actual_values.iter())
        .all(|(expected, actual)| tolerant_return_value_match(expected, actual))
}

fn split_return_values(text: &str) -> Option<(&str, Vec<&str>)> {
    let (ret, values) = text.split_once(":[")?;
    let values = values.strip_suffix(']')?;
    if values.is_empty() {
        return Some((ret, Vec::new()));
    }
    Some((ret, values.split(',').collect()))
}

fn tolerant_return_value_match(expected: &str, actual: &str) -> bool {
    if expected == actual {
        return true;
    }
    if !looks_float_like(expected) && !looks_float_like(actual) {
        return false;
    }
    let Ok(exp) = expected.parse::<f64>() else {
        return false;
    };
    let Ok(act) = actual.parse::<f64>() else {
        return false;
    };
    if exp.is_nan() && act.is_nan() {
        return true;
    }
    if exp.is_infinite() || act.is_infinite() {
        return exp == act;
    }
    let diff = (exp - act).abs();
    let scale = exp.abs().max(act.abs()).max(1.0);
    diff <= 1e-6 * scale
}

fn looks_float_like(value: &str) -> bool {
    value.contains('.') || value.contains('e') || value.contains('E')
}

/// Bind each reply to the actual child and its position in that mode's stream.
/// Equal output (or even equal inputs) must not make replies interchangeable.
#[must_use]
pub fn child_request(
    pid: u32,
    sequence: u64,
    isolated: bool,
    symbol: &str,
    inputs: &serde_json::Value,
    mode: &str,
) -> frankenlibc_fixture_exec::ChildRequest {
    use sha2::{Digest, Sha256};
    let bytes = serde_json::to_vec(&(pid, sequence, isolated, symbol, inputs, mode))
        .expect("fixture operands are JSON");
    frankenlibc_fixture_exec::ChildRequest {
        isolated,
        sequence,
        request_sha256: hex_digest(&Sha256::digest(bytes)),
    }
}

/// Replay the process and operation checks separately from the value comparison.
#[must_use]
pub fn printf_mode_matches(
    process: Option<&frankenlibc_fixture_exec::RuntimeModeObservation>,
    observed: &frankenlibc_fixture_exec::PrintfObservation,
    symbol: &str,
    inputs: &serde_json::Value,
    mode: &str,
) -> bool {
    process.is_some_and(|p| {
        observed.mode_matches(p, mode)
            && match &p.child {
                None => p.pid == std::process::id(),
                Some(request) => {
                    let sequence = request.sequence;
                    let isolated = request.isolated;
                    sequence > 0
                        && (!isolated || sequence == 1)
                        && *request
                            == child_request(p.pid, sequence, isolated, symbol, inputs, mode)
                }
            }
    })
}

/// Apply the same entry-mode check to live host comparisons and report replay.
/// Candidate-only fixture models can still run without an ABI comparison.
pub(crate) fn validate_live_comparison(
    case: &FixtureCase,
    mode: &str,
    run: &frankenlibc_fixture_exec::ObservedExecution,
) -> Result<(), String> {
    run.validate_host_observation(&case.function, &case.inputs, mode)?;
    if let Some(printf) = run.printf.as_deref()
        && printf.host.is_some()
        && !printf_mode_matches(
            run.runtime_mode.as_deref(),
            printf,
            &case.function,
            &case.inputs,
            mode,
        )
    {
        return Err(format!("snprintf ABI mode mismatch: expected {mode}"));
    }
    Ok(())
}

/// Result of verifying a single fixture case.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    /// Stable trace identifier for this execution.
    ///
    /// Contract:
    /// - deterministic within a run
    /// - includes enough context to locate the failing symbol without re-running
    pub trace_id: String,
    /// Campaign name (e.g. `fixture-verify`).
    pub campaign: String,
    /// Fixture family (e.g. `string/strlen`).
    pub family: String,
    /// ABI symbol/function under test (e.g. `memcpy`).
    pub symbol: String,
    /// Execution mode (`strict` or `hardened`).
    pub mode: String,
    /// Name of the test case.
    pub case_name: String,
    /// Original operands copied from the fixture before invoking the executor.
    /// Older reports lack this binding and cannot certify a scalar comparison.
    #[serde(default, skip_serializing_if = "serde_json::Value::is_null")]
    pub inputs: serde_json::Value,
    /// POSIX/C spec section reference.
    pub spec_section: String,
    /// Whether the case passed.
    pub passed: bool,
    /// Expected output.
    pub expected: String,
    /// Actual output from our implementation.
    pub actual: String,
    /// Absent for older reports and executions that did not return.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub errno_check: Option<ErrnoCheck>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_failing_field: Option<FailureField>,
    /// Host-glibc oracle output when the fixture executor reached the host path.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_output: Option<String>,
    /// Checked versioned reference for ctype, stdbit, inet and wide memory rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_observation: Option<Box<frankenlibc_fixture_exec::HostObservation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub runtime_mode: Option<Box<frankenlibc_fixture_exec::RuntimeModeObservation>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub printf_check: Option<Box<PrintfCheck>>,
    /// Whether our implementation matched the host-glibc oracle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_parity: Option<bool>,
    /// Diff if the case failed.
    pub diff: Option<String>,
}

impl VerificationResult {
    /// Old reports can have a comparison bit next to a non-observation marker.
    #[must_use]
    pub fn observed_host_parity(&self) -> Option<bool> {
        use frankenlibc_fixture_exec::{HostObservation, HostReference};
        let output = self.host_output.as_deref()?;
        if matches!(self.symbol.as_str(), "sprintf" | "snprintf") {
            let check = self.printf_check.as_ref()?;
            if check.harness_sha256.as_ref()? != &harness_sha256()?
                || self.host_observation.is_some()
            {
                return None;
            }
            let observed = check.observed.as_ref()?;
            if !printf_mode_matches(
                self.runtime_mode.as_deref(),
                observed,
                &self.symbol,
                &self.inputs,
                &self.mode,
            ) {
                return None;
            }
            observed
                .validate_route(&self.symbol, &self.inputs, &self.mode)
                .ok()?;
            return self
                .host_parity
                .filter(|bit| Some(*bit) == observed.symbol_parity());
        }
        if HostObservation::requires_validation(&self.symbol, &self.inputs) {
            let verified = HostObservation::replay(
                &self.symbol,
                &self.mode,
                self.runtime_mode.as_deref(),
                &self.inputs,
                self.host_observation.as_deref(),
                self.errno_check?.observation,
                (&self.actual, output),
            )
            .ok()??;
            return self.host_parity.filter(|&bit| bit == verified);
        }
        if self.host_observation.is_some() {
            return None;
        }
        self.host_parity
            .filter(|_| HostReference::from_output(output) == HostReference::Compared)
    }
}

/// Aggregate verification summary.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationSummary {
    /// Total cases run.
    pub total: usize,
    /// Cases passed.
    pub passed: usize,
    /// Cases failed.
    pub failed: usize,
    /// Individual results.
    pub results: Vec<VerificationResult>,
}

impl VerificationSummary {
    /// Build a summary from a list of results.
    #[must_use]
    pub fn from_results(results: Vec<VerificationResult>) -> Self {
        let total = results.len();
        let passed = results.iter().filter(|r| r.passed).count();
        let failed = total - passed;
        Self {
            total,
            passed,
            failed,
            results,
        }
    }

    /// Returns true if at least one case ran and every case passed.
    #[must_use]
    pub fn all_passed(&self) -> bool {
        self.total > 0 && self.passed == self.total && self.failed == 0
    }

    /// Returns results for a specific symbol.
    #[must_use]
    pub fn results_for_symbol(&self, symbol: &str) -> Vec<&VerificationResult> {
        self.results.iter().filter(|r| r.symbol == symbol).collect()
    }

    /// Returns all failing results.
    #[must_use]
    pub fn failures(&self) -> Vec<&VerificationResult> {
        self.results.iter().filter(|r| !r.passed).collect()
    }

    /// Fixture families with no reported host-glibc oracle result.
    #[must_use]
    pub fn families_without_host_parity_oracle(&self) -> Vec<String> {
        let all_families: BTreeSet<&str> =
            self.results.iter().map(|row| row.family.as_str()).collect();
        let families_with_oracle: BTreeSet<&str> = self
            .results
            .iter()
            .filter(|row| row.observed_host_parity().is_some())
            .map(|row| row.family.as_str())
            .collect();
        all_families
            .difference(&families_with_oracle)
            .map(|family| (*family).to_string())
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn printf_effects_compare_bytes_and_terminators_independently() {
        let mut source = serde_json::json!({
            "name":"nul", "function":"snprintf", "mode":"strict", "spec_section":"C",
            "inputs":{"format":"a%cb", "args":[0], "size":4},
            "expected_return":3, "expected_output_bytes":[97,0,98]
        });
        let case: FixtureCase = serde_json::from_value(source.clone()).unwrap();
        let run = frankenlibc_fixture_exec::execute_observed_fixture_case(
            "snprintf",
            &case.inputs,
            "strict",
        )
        .unwrap();
        let errno = ErrnoCheck::evaluate(&case, run.observation);
        assert_eq!(errno.verdict, ErrorVerdict::Unspecified);
        let mut observed = run.printf.unwrap();
        let check = |case, raw| OutputCheck::evaluate(case, &run.run.impl_output, Some(raw));
        assert_eq!(
            check(&case, observed.clone()).first_failure(errno, true),
            None
        );
        observed.candidate.terminated = Some(false);
        assert_eq!(
            check(&case, observed.clone()).first_failure(errno, true),
            Some(FailureField::Terminator)
        );
        observed.candidate.terminated = Some(true);
        observed.candidate.stored_bytes.as_mut().unwrap()[1] = 42;
        let mismatch = check(&case, observed);
        assert_eq!(
            mismatch.first_failure(errno, true),
            Some(FailureField::Output)
        );
        assert_eq!(mismatch.printf.unwrap().first_byte_difference, Some(1));
        source["expected_errno"] = 1.into();
        let case: FixtureCase = serde_json::from_value(source).unwrap();
        let error = ErrnoCheck::evaluate(&case, run.observation);
        assert_eq!(error.verdict, ErrorVerdict::Mismatch);
        assert_eq!(error.first_failure(true, true), Some(FailureField::Errno));
    }

    #[test]
    fn printf_effects_do_not_infer_writes_or_outputs_from_display() {
        let case: FixtureCase = serde_json::from_value(serde_json::json!({
            "name":"count", "function":"sprintf", "mode":"hardened", "spec_section":"C",
            "inputs":{"format":"%n", "args":[]}, "expected_n_value":0, "expected_output":""
        }))
        .unwrap();
        let errno = ErrnoCheck::evaluate(&case, None);
        let mut raw = frankenlibc_fixture_exec::execute_observed_fixture_case(
            "sprintf",
            &case.inputs,
            "hardened",
        )
        .unwrap()
        .printf
        .unwrap();
        raw.candidate.n_value = None;
        let output = OutputCheck::evaluate(&case, "", Some(raw.clone()));
        assert_eq!(
            output.first_failure(errno, true),
            Some(FailureField::CountWrite)
        );
        let missing = OutputCheck::evaluate(&case, "", None);
        assert_eq!(
            missing.first_failure(errno, true),
            Some(FailureField::Execution)
        );
        raw.candidate.return_value = -1;
        raw.candidate.stored_bytes = None;
        raw.candidate.terminated = None;
        let mut error: FixtureCase = serde_json::from_value(serde_json::json!({
            "name":"error", "function":"sprintf", "mode":"hardened", "spec_section":"C",
            "inputs":{"format":"%d", "args":[1]}, "expected_return":-1
        }))
        .unwrap();
        let output = OutputCheck::evaluate(&error, "printf error -1", Some(raw.clone()));
        assert_eq!(output.first_failure(errno, true), None);
        error.expectations.expected_output = Some("".into());
        let output = OutputCheck::evaluate(&error, "", Some(raw));
        assert_eq!(
            output.first_failure(errno, true),
            Some(FailureField::Output)
        );
    }

    #[test]
    fn preservation_requires_the_preset_and_a_live_result_even_for_zero() {
        let mut case = FixtureCase {
            name: "unknown".into(),
            function: "strerror".into(),
            spec_section: "GNU".into(),
            inputs: serde_json::json!({"errnum": -1}),
            expected_output: "Unknown error -1".into(),
            expectations: Default::default(),
            expected_errno: 0,
            mode: "both".into(),
            note: None,
        };
        let mut obs = ErrorObservation {
            channel: ErrorChannel::Preserved,
            thread_id: Some(23),
            provider: ErrorProvider::FrankenlibcAbi,
            return_value: Some(1),
            errno_before: Some(0),
            errno_after: Some(0),
        };
        let check = |case: &FixtureCase, obs| ErrnoCheck::evaluate(case, obs).verdict;
        assert_eq!(check(&case, None), ErrorVerdict::Unavailable);
        assert_eq!(check(&case, Some(obs)), ErrorVerdict::Matched);
        for value in [None, Some(0)] {
            let missing = ErrorObservation {
                return_value: value,
                ..obs
            };
            assert_eq!(check(&case, Some(missing)), ErrorVerdict::Unavailable);
        }
        case.inputs["preset_errno"] = 123.into();
        case.expected_errno = 123;
        for name in [
            "strerror",
            "__acos_finite",
            "__asin_finite",
            "__acoshl_finite",
            "__atanhl_finite",
        ] {
            case.function = name.into();
            obs.errno_before = Some(0);
            assert_eq!(check(&case, Some(obs)), ErrorVerdict::Unavailable);
            obs.errno_before = Some(123);
            obs.errno_after = Some(0);
            assert_eq!(check(&case, Some(obs)), ErrorVerdict::Mismatch);
            obs.errno_after = None;
            assert_eq!(check(&case, Some(obs)), ErrorVerdict::Unavailable);
            obs.errno_after = Some(123);
            assert_eq!(check(&case, Some(obs)), ErrorVerdict::Matched);
        }
    }

    #[test]
    fn error_channels_do_not_substitute_for_each_other() {
        let mut case = FixtureCase {
            name: "test".into(),
            function: "__errno_location".into(),
            spec_section: "POSIX".into(),
            inputs: serde_json::json!({"set_value": 0}),
            expected_output: "0".into(),
            expectations: Default::default(),
            expected_errno: 0,
            mode: "both".into(),
            note: None,
        };
        let mut obs = ErrorObservation {
            channel: ErrorChannel::Errno,
            thread_id: None,
            provider: ErrorProvider::FrankenlibcAbi,
            return_value: Some(0),
            errno_before: Some(0),
            errno_after: Some(9),
        };
        let check = |case: &FixtureCase, obs| ErrnoCheck::evaluate(case, obs).verdict;
        assert_eq!(check(&case, None), ErrorVerdict::Unavailable);
        assert_eq!(check(&case, Some(obs)), ErrorVerdict::Unavailable);
        obs.thread_id = Some(0);
        assert_eq!(check(&case, Some(obs)), ErrorVerdict::Unavailable);
        obs.thread_id = Some(17);
        assert_eq!(check(&case, Some(obs)), ErrorVerdict::Mismatch);
        obs.errno_before = Some(5);
        assert_eq!(check(&case, Some(obs)), ErrorVerdict::Unavailable);
        case.function = "perror".into();
        case.inputs = serde_json::json!({"errno_preset": 5});
        case.expected_errno = 5;
        obs.channel = ErrorChannel::Input;
        assert_eq!(check(&case, Some(obs)), ErrorVerdict::Matched);
        assert_eq!(
            ErrnoCheck::evaluate(&case, Some(obs)).observed_errno(),
            Some(5)
        );
        case.expected_errno = 0;
        case.function = "strlen".into();
        obs.channel = ErrorChannel::Unspecified;
        assert_eq!(check(&case, Some(obs)), ErrorVerdict::Unspecified);
        case.function = "errno_preservation".into();
        case.inputs = serde_json::json!({"preset_errno": 9});
        case.expected_errno = 9;
        obs.channel = ErrorChannel::Preserved;
        assert_eq!(check(&case, Some(obs)), ErrorVerdict::Unavailable);
        obs.errno_before = Some(9);
        assert_eq!(check(&case, Some(obs)), ErrorVerdict::Matched);
        obs.errno_after = Some(0);
        assert_eq!(check(&case, Some(obs)), ErrorVerdict::Mismatch);
        case.function = "pthread_join".into();
        obs.channel = ErrorChannel::Errno;
        obs.errno_after = Some(9);
        assert_eq!(check(&case, Some(obs)), ErrorVerdict::Unavailable);
        obs.channel = ErrorChannel::DirectReturn;
        let result = ErrnoCheck::evaluate(&case, Some(obs));
        assert_eq!(result.verdict, ErrorVerdict::Mismatch);
        assert_eq!(
            result.first_failure(true, true),
            Some(FailureField::DirectError)
        );
        assert_eq!(
            result.first_failure(false, true),
            Some(FailureField::Output)
        );
        obs.return_value = Some(9);
        obs.errno_after = None;
        assert_eq!(check(&case, Some(obs)), ErrorVerdict::Matched);
    }

    fn make_result(symbol: &str, passed: bool) -> VerificationResult {
        VerificationResult {
            inputs: serde_json::Value::Null,
            trace_id: format!("test::{}::strict::case1", symbol),
            campaign: "test".into(),
            family: "string/ops".into(),
            symbol: symbol.into(),
            mode: "strict".into(),
            case_name: "case1".into(),
            spec_section: "POSIX.1".into(),
            passed,
            expected: "ok".into(),
            actual: if passed { "ok".into() } else { "fail".into() },
            errno_check: None,
            first_failing_field: None,
            host_output: Some("ok".into()),
            host_observation: None,
            runtime_mode: None,
            printf_check: None,
            host_parity: Some(passed),
            diff: if passed {
                None
            } else {
                Some("-ok\n+fail\n".into())
            },
        }
    }

    #[test]
    fn summary_empty_results() {
        let s = VerificationSummary::from_results(vec![]);
        assert_eq!(s.total, 0);
        assert_eq!(s.passed, 0);
        assert_eq!(s.failed, 0);
        assert!(!s.all_passed());
    }

    #[test]
    fn summary_all_pass() {
        let results = vec![
            make_result("memcpy", true),
            make_result("strlen", true),
            make_result("strcmp", true),
        ];
        let s = VerificationSummary::from_results(results);
        assert_eq!(s.total, 3);
        assert_eq!(s.passed, 3);
        assert_eq!(s.failed, 0);
        assert!(s.all_passed());
    }

    #[test]
    fn summary_mixed_results() {
        let results = vec![
            make_result("memcpy", true),
            make_result("strlen", false),
            make_result("strcmp", true),
            make_result("strcat", false),
        ];
        let s = VerificationSummary::from_results(results);
        assert_eq!(s.total, 4);
        assert_eq!(s.passed, 2);
        assert_eq!(s.failed, 2);
        assert!(!s.all_passed());
    }

    #[test]
    fn summary_all_fail() {
        let results = vec![make_result("memcpy", false), make_result("strlen", false)];
        let s = VerificationSummary::from_results(results);
        assert_eq!(s.total, 2);
        assert_eq!(s.passed, 0);
        assert_eq!(s.failed, 2);
        assert!(!s.all_passed());
    }

    #[test]
    fn results_for_symbol_filters_correctly() {
        let results = vec![
            make_result("memcpy", true),
            make_result("strlen", false),
            make_result("memcpy", false),
        ];
        let s = VerificationSummary::from_results(results);
        let memcpy = s.results_for_symbol("memcpy");
        assert_eq!(memcpy.len(), 2);
        let strlen = s.results_for_symbol("strlen");
        assert_eq!(strlen.len(), 1);
        let missing = s.results_for_symbol("nonexistent");
        assert!(missing.is_empty());
    }

    #[test]
    fn failures_returns_only_failed() {
        let results = vec![
            make_result("memcpy", true),
            make_result("strlen", false),
            make_result("strcmp", true),
            make_result("strcat", false),
        ];
        let s = VerificationSummary::from_results(results);
        let fails = s.failures();
        assert_eq!(fails.len(), 2);
        assert!(fails.iter().all(|r| !r.passed));
        assert!(fails.iter().any(|r| r.symbol == "strlen"));
        assert!(fails.iter().any(|r| r.symbol == "strcat"));
    }

    #[test]
    fn verification_result_serialization_roundtrip() {
        let r = make_result("memcpy", true);
        let json = serde_json::to_string(&r).unwrap();
        let deserialized: VerificationResult = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.trace_id, r.trace_id);
        assert_eq!(deserialized.symbol, r.symbol);
        assert_eq!(deserialized.passed, r.passed);
        assert_eq!(deserialized.host_output, r.host_output);
        assert_eq!(deserialized.host_parity, r.host_parity);
        assert_eq!(deserialized.diff, r.diff);
    }

    #[test]
    fn verification_result_failed_has_diff() {
        let r = make_result("strlen", false);
        assert!(r.diff.is_some());
        assert!(r.diff.unwrap().contains("-ok"));
    }

    #[test]
    fn verification_result_passed_has_no_diff() {
        let r = make_result("strlen", true);
        assert!(r.diff.is_none());
    }

    #[test]
    fn expected_output_match_accepts_small_rounding_delta() {
        assert_eq!(
            expected_output_match("2.718281828459045", "2.7182818284590455"),
            Some(ExpectedOutputMatch::NumericTolerance)
        );
        assert_eq!(
            expected_output_match("1.3", "1.2999999999999998"),
            Some(ExpectedOutputMatch::NumericTolerance)
        );
        assert_eq!(expected_output_match("1.3", "1.31"), None);
        assert_eq!(expected_output_match("42", "42.00000000000001"), None);
    }

    #[test]
    fn expected_output_match_accepts_scanf_float_storage_delta() {
        assert_eq!(
            expected_output_match("1:[1.5e10]", "1:[15000000512]"),
            Some(ExpectedOutputMatch::NumericTolerance)
        );
        assert_eq!(
            expected_output_match("1:[123.4]", "1:[123.400002]"),
            Some(ExpectedOutputMatch::NumericTolerance)
        );
        assert_eq!(expected_output_match("1:[42]", "1:[43]"), None);
    }

    #[test]
    fn expected_output_match_honors_anchored_regex_contracts() {
        assert_eq!(
            expected_output_match("^0x[0-9a-f]+$", "0x1234abcd"),
            Some(ExpectedOutputMatch::Pattern)
        );
        assert_eq!(
            expected_output_match("^\\(nil\\)$|^0x0+$", "(nil)"),
            Some(ExpectedOutputMatch::Pattern)
        );
        assert_eq!(
            expected_output_match("^0x[0-9a-f]+$", "not-a-pointer"),
            None
        );
        assert_eq!(
            expected_output_match("literal", "literal"),
            Some(ExpectedOutputMatch::Exact)
        );
    }

    #[test]
    fn report_actual_output_scrubs_pattern_matches() {
        let kind = expected_output_match("^0x[0-9a-f]+$", "0x1234abcd");
        assert_eq!(
            report_actual_output("sprintf", "^0x[0-9a-f]+$", "0x1234abcd", kind),
            "PATTERN_MATCH:^0x[0-9a-f]+$"
        );
    }

    #[test]
    fn report_note_output_canonicalizes_nan_sign() {
        assert_eq!(report_note_output("-nan"), "nan");
        assert_eq!(report_note_output("nan"), "nan");
        assert_eq!(report_note_output("value"), "value");
    }

    #[test]
    fn summary_serialization_roundtrip() {
        let results = vec![make_result("memcpy", true), make_result("strlen", false)];
        let s = VerificationSummary::from_results(results);
        let json = serde_json::to_string(&s).unwrap();
        let deserialized: VerificationSummary = serde_json::from_str(&json).unwrap();
        assert_eq!(deserialized.total, 2);
        assert_eq!(deserialized.passed, 1);
        assert_eq!(deserialized.failed, 1);
        assert_eq!(deserialized.results.len(), 2);
    }

    #[test]
    fn non_observations_cannot_certify_or_fail_host_parity() {
        let mut row = make_result("strlen", true);
        for marker in ["SKIP", "UB", "UNSUPPORTED_HOST_ORACLE"] {
            row.host_output = Some(marker.into());
            for bit in [true, false] {
                row.host_parity = Some(bit);
                assert_eq!(row.observed_host_parity(), None);
                let summary = VerificationSummary::from_results(vec![row.clone()]);
                assert_eq!(
                    summary.families_without_host_parity_oracle(),
                    vec![row.family.clone()]
                );
            }
        }
        row.host_output = Some("defined".into());
        assert_eq!(row.observed_host_parity(), Some(false));
    }

    #[test]
    fn summary_reports_families_without_host_parity_oracle() {
        let mut with_oracle = make_result("strcpy", true);
        with_oracle.family = "string/strcpy".into();

        let mut unverified = make_result("memcpy", true);
        unverified.family = "string/memcpy".into();

        let mut missing_oracle = make_result("strlen", true);
        missing_oracle.family = "string/strlen".into();
        missing_oracle.host_output = None;
        missing_oracle.host_parity = None;

        let summary =
            VerificationSummary::from_results(vec![with_oracle, missing_oracle, unverified]);
        assert_eq!(
            summary.families_without_host_parity_oracle(),
            vec!["string/memcpy".to_string(), "string/strlen".to_string()]
        );
    }
}
