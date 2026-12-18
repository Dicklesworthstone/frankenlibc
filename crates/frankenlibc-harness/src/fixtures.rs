//! Fixture loading and management.

use serde::de::Deserializer;
use serde::{Deserialize, Serialize};

/// A single fixture test case.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(try_from = "RawFixtureCase")]
pub struct FixtureCase {
    /// Case identifier.
    pub name: String,
    /// Function being tested.
    pub function: String,
    /// POSIX/C spec section reference.
    pub spec_section: String,
    /// Input parameters (serialized).
    pub inputs: serde_json::Value,
    /// Display form for reports and legacy scalar comparisons.
    #[serde(skip)]
    pub expected_output: String,
    #[serde(skip)]
    pub expected_errno: i32,
    /// Preserve the source tags, including absent errno and explicit JSON null.
    #[serde(flatten)]
    pub expectations: FixtureExpectations,
    /// Whether this tests strict or hardened behavior.
    pub mode: String,
    /// Optional human-readable case note.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct RawFixtureCase {
    name: String,
    function: String,
    spec_section: String,
    inputs: serde_json::Value,
    #[serde(flatten)]
    expectations: FixtureExpectations,
    mode: String,
    #[serde(default)]
    note: Option<String>,
}

/// Output encodings are mutually exclusive. A return value, an errno and
/// a count written through %n are independent of the stored bytes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FixtureExpectations {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_output: Option<serde_json::Value>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_output_bytes: Option<Vec<u8>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_output_pattern: Option<String>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_return: Option<i32>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_values: Option<Vec<serde_json::Value>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_n_value: Option<i32>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub expected_errno: Option<i32>,
}

fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

impl TryFrom<RawFixtureCase> for FixtureCase {
    type Error = String;

    fn try_from(raw: RawFixtureCase) -> Result<Self, Self::Error> {
        let e = &raw.expectations;
        let encodings = [
            e.expected_output.is_some(),
            e.expected_output_bytes.is_some(),
            e.expected_output_pattern.is_some(),
            e.expected_values.is_some(),
        ];
        let buffered = matches!(raw.function.as_str(), "sprintf" | "snprintf");
        if encodings.into_iter().filter(|v| *v).count() > 1
            || (e.expected_values.is_some() && (buffered || e.expected_return.is_none()))
            || (e.expected_n_value.is_some() && !buffered)
            || (buffered && e.expected_output.as_ref().is_some_and(|v| !v.is_string()))
        {
            return Err(format!("{}: conflicting output contracts", raw.name));
        }
        if buffered {
            let has_count = frankenlibc_fixture_exec::validate_buffer_printf(
                &raw.function,
                &raw.inputs,
                &raw.mode,
            )
            .map_err(|err| format!("{}: {err}", raw.name))?;
            if e.expected_n_value.is_some() && !has_count {
                return Err(format!("{}: expected_n_value requires %n", raw.name));
            }
            if let Some(pattern) = &e.expected_output_pattern {
                if !pattern.starts_with('^') || !pattern.ends_with('$') {
                    return Err(format!("{}: unanchored printf output pattern", raw.name));
                }
                regex::Regex::new(pattern).map_err(|err| format!("{}: {err}", raw.name))?;
            }
            if raw.inputs.get("buffer").is_some() && encodings.into_iter().any(|v| v) {
                return Err(format!("{}: null buffer cannot have output", raw.name));
            }
        }
        let expected_output = e.display_output().ok_or_else(|| {
            format!(
                "fixture case {} is missing an expected output contract",
                raw.name
            )
        })?;

        Ok(Self {
            name: raw.name,
            function: raw.function,
            spec_section: raw.spec_section,
            inputs: raw.inputs,
            expected_output,
            expected_errno: e.expected_errno.unwrap_or_default(),
            expectations: raw.expectations,
            mode: raw.mode,
            note: raw.note,
        })
    }
}

/// A collection of fixture cases for a function family.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FixtureSet {
    /// Schema version.
    pub version: String,
    /// Function family name.
    pub family: String,
    /// UTC timestamp of capture.
    pub captured_at: String,
    /// Host identity used while refreshing strict host-glibc outputs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture_host: Option<CaptureHost>,
    /// Human-readable fixture family description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Standards or implementation reference covered by the fixture family.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec_reference: Option<String>,
    /// Individual test cases.
    pub cases: Vec<FixtureCase>,
}

/// Stable host fingerprint recorded on captured fixture sets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureHost {
    /// Kernel release observed on the capture host.
    pub kernel: String,
    /// Host glibc version used as the strict-mode oracle.
    pub glibc_version: String,
    /// Rust target architecture for the capture host.
    pub arch: String,
    /// Stable composite fingerprint for byte-identical rerun checks.
    pub fingerprint: String,
}

impl FixtureSet {
    /// Load fixture set from JSON string.
    pub fn from_json(json: &str) -> Result<Self, serde_json::Error> {
        match serde_json::from_str(json) {
            Ok(set) => Ok(set),
            Err(primary_err) => {
                let value: serde_json::Value = serde_json::from_str(json)?;
                StructuredFixtureSet::try_from_value(&value)
                    .ok_or(primary_err)
                    .map(StructuredFixtureSet::into_fixture_set)
            }
        }
    }

    /// Serialize fixture set to JSON string.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string_pretty(self)
    }

    /// Load fixture set from a file path.
    pub fn from_file(path: &std::path::Path) -> Result<Self, Box<dyn std::error::Error>> {
        let content = std::fs::read_to_string(path)?;
        let set = Self::from_json(&content)?;
        Ok(set)
    }

    /// Validate the entire input before any consumer filters, runs or publishes it.
    /// An unreadable template has no known family and cannot be filtered out safely.
    pub fn from_directory(
        dir: &std::path::Path,
    ) -> Result<Vec<(std::path::PathBuf, Self)>, String> {
        Self::from_directory_with_source(dir, |_, _| {})
    }

    /// Let reports hash the exact input bytes before JSON decoding and mode
    /// normalization. A second read could observe a different fixture revision.
    pub(crate) fn from_directory_with_source(
        dir: &std::path::Path,
        mut record: impl FnMut(&std::path::Path, &[u8]),
    ) -> Result<Vec<(std::path::PathBuf, Self)>, String> {
        let mut paths = Vec::new();
        for entry in std::fs::read_dir(dir).map_err(|e| format!("read {}: {e}", dir.display()))? {
            let path = entry
                .map_err(|e| format!("entry in {}: {e}", dir.display()))?
                .path();
            if path.extension().is_some_and(|ext| ext == "json") {
                paths.push(path);
            }
        }
        paths.sort();
        if paths.is_empty() {
            return Err(format!("No fixture JSON files found in {}", dir.display()));
        }
        let mut sets = Vec::with_capacity(paths.len());
        let mut errors = Vec::new();
        for path in paths {
            // Opening a FIFO can hang every consumer before a case timeout starts.
            if !path.is_file() {
                errors.push(format!(
                    "{}: expected a regular fixture file",
                    path.display()
                ));
                continue;
            }
            let content = match std::fs::read_to_string(&path) {
                Ok(content) => content,
                Err(err) => {
                    errors.push(format!("{}: {err}", path.display()));
                    continue;
                }
            };
            record(&path, content.as_bytes());
            match Self::from_json(&content) {
                Ok(mut set) => {
                    if set.cases.is_empty() {
                        errors.push(format!("{}: empty fixture set", path.display()));
                        continue;
                    }
                    // Normalize before *any* consumer expands or filters the modes.
                    // Otherwise verify can run " BOTH " once while the matrix runs it twice.
                    let mut valid = true;
                    for case in &mut set.cases {
                        if let Some(mode) =
                            crate::conformance_matrix::MatrixMode::from_str_loose(&case.mode)
                        {
                            case.mode = mode.as_str().to_owned();
                        } else {
                            errors.push(format!(
                                "{}: invalid fixture mode {:?} in {}",
                                path.display(),
                                case.mode,
                                case.name
                            ));
                            valid = false;
                            break;
                        }
                    }
                    if valid {
                        sets.push((path, set));
                    }
                }
                Err(err) => errors.push(format!("{}: {err}", path.display())),
            }
        }
        if !errors.is_empty() {
            return Err(format!(
                "incomplete fixture input ({} input, {} parsed, {} rejected, 0 executed): {}",
                sets.len() + errors.len(),
                sets.len(),
                errors.len(),
                errors.join("; ")
            ));
        }
        validate_case_ids(&sets)?;
        Ok(sets)
    }
}

/// Identity must be unique before filtering. The trace uses the original
/// name, while report joins also use the displayed name with a mode suffix.
fn validate_case_ids(sets: &[(std::path::PathBuf, FixtureSet)]) -> Result<(), String> {
    use std::collections::BTreeMap;

    let mut traces = BTreeMap::new();
    let mut labels = BTreeMap::new();
    for (path, set) in sets {
        for (index, case) in set.cases.iter().enumerate() {
            let modes = crate::conformance_matrix::MatrixMode::from_str_loose(&case.mode)
                .ok_or_else(|| format!("invalid fixture mode in {}", path.display()))?;
            for mode in modes.active_modes() {
                let trace = case.trace_id("fixture", &set.family, mode);
                let label = (&set.family, &case.function, mode, case.display_name(mode));
                let origin = (path, index + 1);
                if let Some((first, number)) = traces
                    .insert(trace.clone(), origin)
                    .or_else(|| labels.insert(label, origin))
                {
                    return Err(format!(
                        "duplicate fixture identity {trace} in {} case {number} and {} case {}, 0 executed",
                        first.display(),
                        path.display(),
                        index + 1
                    ));
                }
            }
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Deserialize)]
struct StructuredProgramScenario {
    scenario_id: String,
    source: String,
    #[serde(default)]
    expected: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize)]
struct StructuredUnsupportedScenario {
    scenario_id: String,
    #[serde(default)]
    expected_outcome: String,
    #[serde(default)]
    expected_errno: serde_json::Value,
}

#[derive(Debug, Clone, Deserialize)]
struct StructuredFixtureSet {
    #[serde(default)]
    version: String,
    #[serde(default)]
    schema_version: String,
    family: String,
    captured_at: String,
    #[serde(default)]
    capture_host: Option<CaptureHost>,
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    spec_reference: Option<String>,
    #[serde(default)]
    program_scenarios: Vec<StructuredProgramScenario>,
    #[serde(default)]
    unsupported_scenarios: Vec<StructuredUnsupportedScenario>,
}

impl StructuredFixtureSet {
    fn try_from_value(value: &serde_json::Value) -> Option<Self> {
        value.get("family")?;
        if value.get("program_scenarios").is_none() && value.get("unsupported_scenarios").is_none()
        {
            return None;
        }
        serde_json::from_value(value.clone()).ok()
    }

    fn into_fixture_set(self) -> FixtureSet {
        let version = if self.version.is_empty() {
            self.schema_version
        } else {
            self.version
        };

        let mut cases = Vec::new();

        for scenario in self.program_scenarios {
            cases.push(FixtureCase {
                name: scenario.scenario_id,
                function: self.family.clone(),
                spec_section: scenario.source,
                inputs: serde_json::json!({
                    "scenario_kind": "program",
                    "expected": scenario.expected,
                }),
                expected_output: String::from("structured_program_scenario"),
                expectations: FixtureExpectations {
                    expected_output: Some("structured_program_scenario".into()),
                    ..Default::default()
                },
                expected_errno: 0,
                mode: String::from("both"),
                note: None,
            });
        }

        for scenario in self.unsupported_scenarios {
            cases.push(FixtureCase {
                name: scenario.scenario_id,
                function: self.family.clone(),
                spec_section: String::from("unsupported_deferred"),
                inputs: serde_json::json!({
                    "scenario_kind": "unsupported",
                    "expected_outcome": scenario.expected_outcome,
                    "expected_errno": scenario.expected_errno,
                }),
                expected_output: normalize_expected_output_value(&scenario.expected_errno),
                expectations: FixtureExpectations {
                    expected_output: Some(scenario.expected_errno),
                    ..Default::default()
                },
                expected_errno: 0,
                mode: String::from("both"),
                note: None,
            });
        }

        FixtureSet {
            version,
            family: self.family,
            captured_at: self.captured_at,
            capture_host: self.capture_host,
            description: self.description,
            spec_reference: self.spec_reference,
            cases,
        }
    }
}

pub(crate) fn normalize_expected_output_value(value: &serde_json::Value) -> String {
    if let Some(text) = value.as_str() {
        return text.to_string();
    }
    serde_json::to_string(value).unwrap_or_else(|_| String::from("null"))
}

impl FixtureExpectations {
    fn display_output(&self) -> Option<String> {
        if let Some(value) = &self.expected_output {
            return Some(normalize_expected_output_value(value));
        }
        if let Some(values) = &self.expected_values {
            return Some(format_return_and_values(self.expected_return?, values));
        }
        if let Some(bytes) = &self.expected_output_bytes {
            return serde_json::to_string(bytes).ok();
        }
        self.expected_output_pattern.clone().or_else(|| {
            self.expected_return
                .or(self.expected_n_value)
                .map(|v| v.to_string())
        })
    }
}

fn format_return_and_values(expected_return: i32, expected_values: &[serde_json::Value]) -> String {
    let values = expected_values
        .iter()
        .map(format_sequence_expected_value)
        .collect::<Vec<_>>()
        .join(",");

    format!("{expected_return}:[{values}]")
}

fn format_sequence_expected_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => format!("\"{text}\""),
        serde_json::Value::Number(number) => {
            if let Some(integer) = number.as_i64() {
                integer.to_string()
            } else if let Some(integer) = number.as_u64() {
                integer.to_string()
            } else if let Some(float) = number.as_f64() {
                format_float_expected_value(float)
            } else {
                number.to_string()
            }
        }
        _ => normalize_expected_output_value(value),
    }
}

fn format_float_expected_value(float: f64) -> String {
    let rounded = (float * 1e6).round() / 1e6;
    if rounded == 0.0 {
        return "0".to_string();
    }

    let abs = rounded.abs();
    let text = if !(1e-4..1e9).contains(&abs) {
        format!("{rounded:e}")
    } else {
        format!("{rounded}")
    };
    trim_float_decimal_zeros(&text)
}

fn trim_float_decimal_zeros(text: &str) -> String {
    let (mantissa, exponent) = text
        .split_once('e')
        .or_else(|| text.split_once('E'))
        .map_or((text, ""), |(head, tail)| (head, tail));
    let trimmed = if mantissa.contains('.') {
        mantissa.trim_end_matches('0').trim_end_matches('.')
    } else {
        mantissa
    };
    if exponent.is_empty() {
        trimmed.to_string()
    } else {
        format!("{trimmed}e{exponent}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn case_ids_cover_overlapping_modes_and_display_names() {
        let strict = FixtureSet::from_json(
            r#"{
                "version":"v1", "family":"ctype", "captured_at":"2026-02-09T00:00:00Z",
                "cases":[{"name":"ascii","function":"isalpha","spec_section":"C",
                    "inputs":{"c":65},"expected_output":"1","mode":"strict"}]
            }"#,
        )
        .expect("valid fixture");
        let pair = |second: FixtureSet| {
            validate_case_ids(&[("a.json".into(), strict.clone()), ("b.json".into(), second)])
        };
        let mut other = strict.clone();
        other.cases[0].mode = "hardened".into();
        assert!(pair(other.clone()).is_ok());
        other.cases[0].mode = "both".into();
        other.cases[0].inputs["c"] = 66.into();
        let err = pair(other.clone()).unwrap_err();
        assert!(err.contains("isalpha::strict::ascii"), "{err}");
        assert!(err.contains("a.json") && err.contains("b.json"), "{err}");

        let mut labeled = strict.clone();
        labeled.cases[0].name = "ascii [strict]".into();
        other.cases.push(labeled.cases[0].clone());
        let err = validate_case_ids(&[("same.json".into(), other)]).unwrap_err();
        assert!(err.contains("case 1") && err.contains("case 2"), "{err}");
        labeled.cases[0].name = "ascii".into();
        labeled.family = "other".into();
        assert!(pair(labeled).is_ok());
    }

    #[test]
    fn fixture_case_parses_non_string_expected_output() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"resolv/dns",
                "captured_at":"2026-02-13T00:00:00Z",
                "cases":[
                    {
                        "name":"typed_expected",
                        "function":"ResolverConfig::default",
                        "spec_section":"resolver(5)",
                        "inputs":{},
                        "expected_output":{"attempts":2,"nameservers":["127.0.0.1"]},
                        "mode":"strict"
                    }
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(
            fixture.cases[0].expected_output,
            r#"{"attempts":2,"nameservers":["127.0.0.1"]}"#
        );
    }

    #[test]
    fn fixture_case_defaults_missing_errno_to_zero() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"elf/loader",
                "captured_at":"2026-02-13T00:00:00Z",
                "cases":[
                    {
                        "name":"missing_errno",
                        "function":"Elf64Header::parse",
                        "spec_section":"ELF64 Header",
                        "inputs":{"magic":[127,69,76,70]},
                        "expected_output":"Ok",
                        "mode":"strict"
                    }
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.cases[0].expected_errno, 0);
    }

    #[test]
    fn fixture_case_explicit_errno() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"errno/ops",
                "captured_at":"2026-02-13T00:00:00Z",
                "cases":[
                    {
                        "name":"einval",
                        "function":"strtol",
                        "spec_section":"POSIX.1 strtol",
                        "inputs":{"str":"abc","base":10},
                        "expected_output":"0",
                        "expected_errno":22,
                        "mode":"strict"
                    }
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.cases[0].expected_errno, 22);
    }

    #[test]
    fn structured_fixture_set_preserves_unsupported_expected_errno_in_inputs() {
        let fixture = FixtureSet::from_json(
            r#"{
                "schema_version":"structured-v1",
                "family":"setjmp_nested_edges",
                "captured_at":"2026-04-25T00:00:00Z",
                "program_scenarios":[
                    {
                        "scenario_id":"nested_two_level_longjmp",
                        "source":"tests/integration/fixture_setjmp_nested.c",
                        "expected":{"strict":{"exit_code":0},"hardened":{"exit_code":0}}
                    }
                ],
                "unsupported_scenarios":[
                    {
                        "scenario_id":"cross_thread_longjmp",
                        "expected_outcome":"unsupported_deferred",
                        "expected_errno":"ENOSYS"
                    }
                ]
            }"#,
        )
        .expect("structured fixture should deserialize");

        assert_eq!(fixture.version, "structured-v1");
        assert_eq!(fixture.cases.len(), 2);
        assert_eq!(
            fixture.cases[0].expected_output,
            "structured_program_scenario"
        );
        assert_eq!(fixture.cases[1].expected_output, "ENOSYS");
        assert_eq!(
            fixture.cases[1].inputs.get("expected_errno"),
            Some(&serde_json::json!("ENOSYS"))
        );
    }

    #[test]
    fn fixture_expected_output_null_normalizes_to_string() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"misc",
                "captured_at":"2026-02-13T00:00:00Z",
                "cases":[
                    {
                        "name":"null_output",
                        "function":"test",
                        "spec_section":"test",
                        "inputs":{},
                        "expected_output":null,
                        "mode":"strict"
                    }
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.cases[0].expected_output, "null");
    }

    #[test]
    fn fixture_expected_output_integer_normalizes() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"math/ops",
                "captured_at":"2026-02-13T00:00:00Z",
                "cases":[
                    {
                        "name":"int_result",
                        "function":"abs",
                        "spec_section":"POSIX.1 abs",
                        "inputs":{"x":-5},
                        "expected_output":5,
                        "mode":"strict"
                    }
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.cases[0].expected_output, "5");
    }

    #[test]
    fn fixture_expected_output_boolean_normalizes() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"misc",
                "captured_at":"2026-02-13T00:00:00Z",
                "cases":[
                    {
                        "name":"bool_result",
                        "function":"test",
                        "spec_section":"test",
                        "inputs":{},
                        "expected_output":true,
                        "mode":"strict"
                    }
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.cases[0].expected_output, "true");
    }

    #[test]
    fn fixture_expected_output_array_normalizes() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"string/ops",
                "captured_at":"2026-02-13T00:00:00Z",
                "cases":[
                    {
                        "name":"array_result",
                        "function":"memcpy",
                        "spec_section":"POSIX.1 memcpy",
                        "inputs":{},
                        "expected_output":[65,66,67],
                        "mode":"strict"
                    }
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.cases[0].expected_output, "[65,66,67]");
    }

    #[test]
    fn fixture_case_accepts_expected_return_and_values_contract() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"scanf_conformance",
                "captured_at":"2026-04-14T00:00:00Z",
                "cases":[
                    {
                        "name":"sscanf_pair",
                        "function":"sscanf",
                        "spec_section":"C11 7.21.6.2",
                        "inputs":{"input":"42 ok","format":"%d %s"},
                        "expected_return":2,
                        "expected_values":[42,"ok"],
                        "mode":"strict"
                    }
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.cases[0].expected_output, "2:[42,\"ok\"]");
        let serialized = serde_json::to_value(&fixture.cases[0]).unwrap();
        assert_eq!(serialized["expected_return"], 2);
        assert_eq!(serialized["expected_values"], serde_json::json!([42, "ok"]));
        assert!(serialized.get("expected_output").is_none());
    }

    #[test]
    fn fixture_return_values_preserve_float_exponents() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"scanf_conformance",
                "captured_at":"2026-04-14T00:00:00Z",
                "cases":[
                    {
                        "name":"sscanf_float_exp",
                        "function":"sscanf",
                        "spec_section":"C11 7.21.6.2",
                        "inputs":{"input":"1.5e10","format":"%f"},
                        "expected_return":1,
                        "expected_values":[1.5e10],
                        "mode":"strict"
                    }
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.cases[0].expected_output, "1:[1.5e10]");
    }

    #[test]
    fn fixture_case_accepts_expected_return_only_contract() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"errno_ops",
                "captured_at":"2026-04-15T00:50:00Z",
                "cases":[
                    {
                        "name":"strerror_r_null_buffer",
                        "function":"strerror_r",
                        "spec_section":"POSIX.1 strerror_r",
                        "inputs":{"errnum":22,"buf":null},
                        "expected_return":22,
                        "mode":"strict"
                    }
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.cases[0].expected_output, "22");
    }

    #[test]
    fn fixture_case_accepts_expected_bytes_contract() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"printf_conformance",
                "captured_at":"2026-04-14T00:00:00Z",
                "cases":[
                    {
                        "name":"sprintf_c_nul",
                        "function":"sprintf",
                        "spec_section":"C11 7.21.6.1",
                        "inputs":{"format":"a%cb","args":[0]},
                        "expected_output_bytes":[97,0,98],
                        "mode":"strict"
                    }
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.cases[0].expected_output, "[97,0,98]");
    }

    #[test]
    fn fixture_case_accepts_expected_pattern_contract() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"printf_conformance",
                "captured_at":"2026-04-14T00:00:00Z",
                "cases":[
                    {
                        "name":"sprintf_p_basic",
                        "function":"sprintf",
                        "spec_section":"C11 7.21.6.1",
                        "inputs":{"format":"%p","args":["0x12345678"]},
                        "expected_output_pattern":"^0x[0-9a-f]+$",
                        "mode":"strict"
                    }
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.cases[0].expected_output, "^0x[0-9a-f]+$");
    }

    #[test]
    fn fixture_set_metadata() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"string/strlen",
                "captured_at":"2026-02-08T00:00:00Z",
                "description":"strlen smoke cases",
                "spec_reference":"POSIX strlen",
                "cases":[]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.version, "v1");
        assert_eq!(fixture.family, "string/strlen");
        assert_eq!(fixture.captured_at, "2026-02-08T00:00:00Z");
        assert_eq!(fixture.description.as_deref(), Some("strlen smoke cases"));
        assert_eq!(fixture.spec_reference.as_deref(), Some("POSIX strlen"));
        assert!(fixture.cases.is_empty());
    }

    #[test]
    fn fixture_multiple_cases() {
        let fixture = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"string/ops",
                "captured_at":"2026-02-08T00:00:00Z",
                "cases":[
                    {"name":"a","function":"strlen","spec_section":"POSIX","inputs":{},"expected_output":"5","mode":"strict"},
                    {"name":"b","function":"strcmp","spec_section":"POSIX","inputs":{},"expected_output":"0","mode":"hardened"},
                    {"name":"c","function":"strcat","spec_section":"POSIX","inputs":{},"expected_output":"ab","mode":"both"}
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        assert_eq!(fixture.cases.len(), 3);
        assert_eq!(fixture.cases[0].mode, "strict");
        assert_eq!(fixture.cases[1].mode, "hardened");
        assert_eq!(fixture.cases[2].mode, "both");
    }

    #[test]
    fn printf_effects_reject_contradictory_or_missing_fields() {
        let source = serde_json::json!({
            "name":"probe", "function":"snprintf", "mode":"strict", "spec_section":"C",
            "inputs":{"format":"hello", "size":3}, "expected_return":5, "expected_output":"he"
        });
        for (key, value) in [
            ("expected_output_bytes", serde_json::json!([104, 101])),
            ("expected_output_pattern", serde_json::json!("^he$")),
            ("expected_n_value", serde_json::json!(0)),
            ("expected_values", serde_json::json!([])),
            ("expected_return", serde_json::json!(null)),
            ("expected_return", serde_json::json!(1.5)),
            ("expected_output", serde_json::json!(null)),
            ("inputs", serde_json::json!({"format":"hello"})),
            ("inputs", serde_json::json!({"format":"%d","size":3})),
            (
                "inputs",
                serde_json::json!({"format":"hello","size":0,"buffer":null}),
            ),
        ] {
            let mut bad = source.clone();
            bad[key] = value;
            assert!(serde_json::from_value::<FixtureCase>(bad).is_err(), "{key}");
        }
        let case: FixtureCase = serde_json::from_value(source.clone()).unwrap();
        assert_eq!(serde_json::to_value(case).unwrap(), source);
    }

    #[test]
    fn fixture_roundtrip_serialization() {
        let original = FixtureSet::from_json(
            r#"{
                "version":"v1",
                "family":"test",
                "captured_at":"2026-01-01T00:00:00Z",
                "description":"roundtrip metadata",
                "spec_reference":"roundtrip spec",
                "cases":[
                    {"name":"rt","function":"test","spec_section":"test","inputs":{"x":1},"expected_output":"ok","expected_errno":0,"mode":"strict","note":"keep case note"}
                ]
            }"#,
        )
        .expect("fixture should deserialize");

        let json = original.to_json().unwrap();
        let restored = FixtureSet::from_json(&json).unwrap();
        assert_eq!(restored.version, original.version);
        assert_eq!(restored.family, original.family);
        assert_eq!(restored.description, original.description);
        assert_eq!(restored.spec_reference, original.spec_reference);
        assert_eq!(restored.cases.len(), 1);
        assert_eq!(restored.cases[0].name, "rt");
        assert_eq!(restored.cases[0].expected_output, "ok");
        assert_eq!(restored.cases[0].note.as_deref(), Some("keep case note"));
    }

    #[test]
    fn fixture_invalid_json_returns_error() {
        let result = FixtureSet::from_json("not json");
        assert!(result.is_err());
    }

    #[test]
    fn fixture_missing_required_field_returns_error() {
        let result = FixtureSet::from_json(
            r#"{"version":"v1","family":"test"}"#, // missing captured_at and cases
        );
        assert!(result.is_err());
    }

    #[test]
    fn normalize_expected_output_string() {
        let v = serde_json::json!("hello");
        assert_eq!(normalize_expected_output_value(&v), "hello");
    }

    #[test]
    fn normalize_expected_output_object() {
        let v = serde_json::json!({"key": "val"});
        assert_eq!(normalize_expected_output_value(&v), r#"{"key":"val"}"#);
    }

    #[test]
    fn normalize_expected_output_float() {
        let v = serde_json::json!(2.5);
        assert_eq!(normalize_expected_output_value(&v), "2.5");
    }
}
