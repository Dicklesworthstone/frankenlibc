//! Integration test: CI benchmark gate wiring (bd-l93x.3)
//!
//! Validates that:
//! 1. `scripts/ci.sh` routes benchmark validation through `check_benchmark_gate.sh`
//!    when `rch` is available.
//! 2. The fallback path remains deterministic and validates both the perf baseline
//!    contract and symbol latency artifact before running `perf_gate.sh`.

use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn test_error(message: impl Into<String>) -> Box<dyn Error> {
    std::io::Error::other(message.into()).into()
}

fn workspace_root() -> TestResult<PathBuf> {
    let Some(manifest) = option_env!("CARGO_MANIFEST_DIR") else {
        return Ok(std::env::current_dir()?);
    };
    let crate_dir = Path::new(manifest);
    let workspace = crate_dir
        .parent()
        .ok_or_else(|| test_error(format!("crate directory has no parent: {manifest}")))?;
    let repo = workspace
        .parent()
        .ok_or_else(|| test_error(format!("workspace directory has no parent: {manifest}")))?;
    Ok(repo.to_path_buf())
}

fn ci_script() -> TestResult<String> {
    let path = workspace_root()?.join("scripts/ci.sh");
    std::fs::read_to_string(&path)
        .map_err(|err| test_error(format!("scripts/ci.sh should exist: {err}")))
}

#[test]
fn benchmark_gate_prefers_rch_wrapper_when_available() -> TestResult {
    let script = ci_script()?;
    assert!(
        script.contains("scripts/check_benchmark_gate.sh"),
        "ci.sh should route the benchmark gate through scripts/check_benchmark_gate.sh"
    );
    Ok(())
}

#[test]
fn benchmark_gate_fallback_validates_local_contracts() -> TestResult {
    let script = ci_script()?;
    assert!(
        script.contains("scripts/check_perf_baseline.sh"),
        "ci.sh fallback should validate the perf baseline contract"
    );
    assert!(
        script.contains("scripts/check_symbol_latency_baseline.sh"),
        "ci.sh fallback should validate the symbol latency contract"
    );
    assert!(
        script.contains("scripts/perf_gate.sh"),
        "ci.sh fallback should still run scripts/perf_gate.sh locally"
    );
    assert!(
        script.contains("FRANKENLIBC_FORCE_LOCAL_BENCHMARK_GATE"),
        "ci.sh should expose a deterministic override for the local fallback path"
    );
    Ok(())
}

#[test]
fn ci_script_runs_elimination_backoff_gate() -> TestResult {
    let script = ci_script()?;
    assert!(
        script.contains("scripts/check_elimination_backoff.sh"),
        "ci.sh should run scripts/check_elimination_backoff.sh in the extended gate suite"
    );
    Ok(())
}

#[test]
fn ci_script_runs_metadata_read_benchmark_gate() -> TestResult {
    let script = ci_script()?;
    assert!(
        script.contains("scripts/check_metadata_read_benchmark.sh"),
        "ci.sh should run scripts/check_metadata_read_benchmark.sh in the extended gate suite"
    );
    Ok(())
}

const LATENCY_GATES: [&str; 2] = [
    "check_preload_e2e_battery.sh",
    "check_heavyweight_runtime_perf.sh",
];

#[test]
fn preload_latency_rejects_bad_counts_before_building() -> TestResult {
    let root = workspace_root()?;
    for gate in LATENCY_GATES {
        for (setting, value) in [
            ("SAMPLE_COUNT", "0"),
            ("SAMPLE_COUNT", "1.5"),
            ("WARMUP_RUNS", "-1"),
        ] {
            let result = Command::new("bash")
                .arg(root.join("scripts").join(gate))
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("FRANKENLIBC_SMOKE_LIB_PATH", root.join("missing-input.so"))
                .env(setting, value)
                .output()?;
            assert_eq!(result.status.code(), Some(2), "{gate}: {result:?}");
            let diagnostic = String::from_utf8(result.stderr)?;
            assert!(diagnostic.contains(setting), "{gate}: {diagnostic}");
            assert!(!diagnostic.contains("missing-input.so"));
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires FRANKENLIBC_TEST_LIBRARY, Perl and a native interposer"]
fn preload_latency_rejects_failed_warmups() -> TestResult {
    let library = fs::canonicalize(std::env::var("FRANKENLIBC_TEST_LIBRARY")?)?;
    let source = workspace_root()?.join("scripts");
    let run = std::env::temp_dir().join(format!("preload-warmup-{}", std::process::id()));
    fs::create_dir(&run)?;
    let scripts = run.join("scripts");
    fs::create_dir(&scripts)?;
    fs::create_dir_all(run.join("tests/conformance"))?;
    for name in [
        "rch_build_preflight.sh",
        "startup_workload.py",
        "ws8_build.py",
        "link_standalone.py",
        "audit_abi_exports.py",
    ] {
        fs::copy(source.join(name), scripts.join(name))?;
    }
    for gate in LATENCY_GATES {
        let script = scripts.join(gate);
        fs::copy(source.join(gate), &script)?;
        // Only the first invocation fails. If a failed warmup is discarded,
        // the next call succeeds and could still produce a passing ratio.
        let marker = run.join(gate);
        let startup = run.join(format!("{gate}.bash"));
        fs::write(
            &startup,
            "if [[ -n ${LD_PRELOAD:-} && ! -e $MARKER ]]; then\n  : > \"$MARKER\"\n  exit 43\nfi\n",
        )?;
        let result = Command::new("bash")
            .arg(script)
            .current_dir(&run)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("FRANKENLIBC_TEST_LIBRARY", &library)
            .env("WARMUP_RUNS", "1")
            .env("SAMPLE_COUNT", "1")
            .env("BASH_ENV", startup)
            .env("MARKER", &marker)
            .output()?;
        assert!(marker.is_file(), "{gate}: {result:?}");
        assert_eq!(result.status.code(), Some(1), "{gate}: {result:?}");
        let err = String::from_utf8(result.stderr)?;
        assert!(err.contains("preload failed (exit 43)"), "{gate}: {err}");
    }
    Ok(())
}
