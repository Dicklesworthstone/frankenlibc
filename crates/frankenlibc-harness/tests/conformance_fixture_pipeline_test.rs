// conformance_fixture_pipeline_test.rs — bd-2hh.1
// Integration tests for the conformance fixture capture pipeline.

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

fn repo_root() -> Result<PathBuf, String> {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let crates_dir = manifest_dir
        .parent()
        .ok_or_else(|| "frankenlibc-harness manifest should have a parent".to_string())?;
    Ok(crates_dir
        .parent()
        .ok_or_else(|| "crates directory should have workspace parent".to_string())?
        .to_path_buf())
}

// A filtered test must still check a fresh report. Sharing stdout avoids
// racing readers against a test that truncates the tracked snapshot.
fn pipeline_report() -> Result<&'static Value, String> {
    static REPORT: std::sync::OnceLock<Result<Value, String>> = std::sync::OnceLock::new();
    REPORT
        .get_or_init(|| {
            let root = repo_root()?;
            let output = Command::new("python3")
                .arg("scripts/generate_conformance_fixture_pipeline.py")
                .current_dir(root)
                .output()
                .map_err(|err| format!("fixture pipeline generator: {err}"))?;
            if !output.status.success() {
                return Err(String::from_utf8_lossy(&output.stderr).into_owned());
            }
            serde_json::from_slice(&output.stdout).map_err(|err| format!("pipeline report: {err}"))
        })
        .as_ref()
        .map_err(Clone::clone)
}

fn json_u64(value: &Value, name: &str) -> Result<u64, String> {
    value.as_u64().ok_or_else(|| format!("{name} must be u64"))
}

fn json_f64(value: &Value, name: &str) -> Result<f64, String> {
    value.as_f64().ok_or_else(|| format!("{name} must be f64"))
}

fn json_bool(value: &Value, name: &str) -> Result<bool, String> {
    value
        .as_bool()
        .ok_or_else(|| format!("{name} must be bool"))
}

fn json_str<'a>(value: &'a Value, name: &str) -> Result<&'a str, String> {
    value
        .as_str()
        .ok_or_else(|| format!("{name} must be string"))
}

fn json_array<'a>(value: &'a Value, name: &str) -> Result<&'a Vec<Value>, String> {
    value
        .as_array()
        .ok_or_else(|| format!("{name} must be array"))
}

#[test]
fn pipeline_report_generates_successfully() -> Result<(), String> {
    let data = pipeline_report()?;
    let dir = repo_root()?.join("tests/conformance/fixtures");
    let inputs = frankenlibc_harness::FixtureSet::from_directory(&dir)?;
    let rows = json_array(&data["fixture_files"], "fixture_files")?;
    assert!(!inputs.is_empty());
    assert_eq!(rows.len(), inputs.len());
    for ((path, set), row) in inputs.iter().zip(rows) {
        assert_eq!(
            row["file"].as_str(),
            path.file_name().and_then(|n| n.to_str())
        );
        assert_eq!(row["total_cases"], set.cases.len(), "{}", path.display());
    }
    Ok(())
}

#[test]
fn pipeline_report_schema_complete() -> Result<(), String> {
    let data = pipeline_report()?;

    assert_eq!(data["schema_version"].as_str(), Some("v1"));
    assert_eq!(data["bead"].as_str(), Some("bd-2hh.1"));

    let summary = &data["summary"];
    for field in &[
        "total_fixture_files",
        "total_fixture_cases",
        "implemented_symbols",
        "symbols_with_fixtures",
        "coverage_pct",
        "min_coverage_pct",
    ] {
        assert!(!summary[field].is_null(), "Missing summary field: {field}");
    }
    assert!(data["module_summary"].is_array());
    assert!(data["symbol_coverage"].is_array());
    assert!(data["fixture_files"].is_array());
    Ok(())
}

#[test]
fn pipeline_fixtures_have_valid_format() -> Result<(), String> {
    let data = pipeline_report()?;

    let format_issues = json_u64(
        &data["summary"]["fixture_format_issues"],
        "summary.fixture_format_issues",
    )?;
    assert_eq!(format_issues, 0, "Fixture format issues found");

    let files = json_array(&data["fixture_files"], "fixture_files")?;
    for f in files {
        let valid = json_bool(&f["valid"], "fixture_files[].valid")?;
        let file = json_str(&f["file"], "fixture_files[].file")?;
        assert!(valid, "Invalid fixture file: {file}");
    }
    Ok(())
}

#[test]
fn pipeline_sufficient_coverage() -> Result<(), String> {
    let data = pipeline_report()?;

    let coverage = json_f64(&data["summary"]["coverage_pct"], "summary.coverage_pct")?;
    let min_coverage = json_f64(
        &data["summary"]["min_coverage_pct"],
        "summary.min_coverage_pct",
    )?;
    assert!(
        coverage >= min_coverage,
        "Symbol coverage {coverage}% is below {min_coverage}% minimum"
    );
    Ok(())
}

#[test]
fn pipeline_sufficient_cases() -> Result<(), String> {
    let data = pipeline_report()?;

    let total = json_u64(
        &data["summary"]["total_fixture_cases"],
        "summary.total_fixture_cases",
    )?;
    assert!(total >= 100, "Only {total} fixture cases (need >= 100)");
    Ok(())
}

#[test]
fn pipeline_multiple_modules_covered() -> Result<(), String> {
    let data = pipeline_report()?;

    let modules = json_array(&data["module_summary"], "module_summary")?;
    let mut covered = 0;
    for module in modules {
        if json_u64(
            &module["covered_symbols"],
            "module_summary[].covered_symbols",
        )? > 0
        {
            covered += 1;
        }
    }
    assert!(
        covered >= 5,
        "Only {covered} modules have fixtures (need >= 5)"
    );
    Ok(())
}
