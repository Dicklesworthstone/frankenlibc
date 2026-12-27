//! Integration test: CI benchmark gate wiring (bd-l93x.3)
//!
//! Validates that:
//! 1. CI evaluates the same baseline and symbol latency policy locally in both modes.
//! 2. Only a complete, successful remote benchmark may pass the live gate.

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
    let script = fs::read_to_string(workspace_root()?.join("scripts/check_benchmark_gate.sh"))?;
    assert!(
        script.contains("scripts/check_perf_baseline.sh"),
        "ci.sh fallback should validate the perf baseline contract"
    );
    assert!(
        script.contains("scripts/check_symbol_latency_baseline.sh"),
        "ci.sh fallback should validate the symbol latency contract"
    );
    assert!(
        script.contains("scripts/perf_gate.sh --require-live"),
        "the local evaluator must require a complete remote benchmark run"
    );
    assert!(
        ci_script()?.contains("FRANKENLIBC_FORCE_LOCAL_BENCHMARK_GATE"),
        "ci.sh should acknowledge requests for local policy evaluation"
    );
    Ok(())
}

#[test]
fn wrapper_rejects_injection_and_invalidates_previous_pass() -> TestResult {
    let run = std::env::temp_dir().join(format!("perf-wrapper-{}", std::process::id()));
    fs::create_dir(&run)?;
    let report = run.join("report.json");
    let events = run.join("events.jsonl");
    fs::write(&report, r#"{"status":"pass"}"#)?;
    fs::write(&events, r#"{"event":"benchmark_result"}"#)?;
    let output = Command::new("bash")
        .current_dir(workspace_root()?)
        .arg("scripts/check_benchmark_gate.sh")
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env(
            "FRANKENLIBC_PERF_INJECT_RESULTS",
            "scripts/perf_baseline.json",
        )
        .env("FRANKENLIBC_PERF_REPORT", &report)
        .env("FRANKENLIBC_PERF_EVENT_LOG", &events)
        .output()?;
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert_eq!(
        fs::read_to_string(report)?.trim(),
        r#"{"status":"invalid_inputs","execution":"none"}"#
    );
    assert_eq!(fs::metadata(events)?.len(), 0);
    Ok(())
}

#[test]
fn failed_benchmark_preserves_exit_and_retains_output() -> TestResult {
    let root = workspace_root()?;
    let log = std::env::temp_dir().join(format!("perf-gate-{}.log", std::process::id()));
    let output = Command::new("bash")
        .current_dir(root)
        .arg("-c")
        .arg(
            r#"source scripts/perf_gate.sh
capture_bench_lines "$1" bash -c 'echo "ERRNO_BENCH mode=strict bench=errno_location_fastpath samples=2 p50_ns_op=1"; exit 91'"#,
        )
        .arg("capture")
        .arg(&log)
        .output()?;
    assert_eq!(output.status.code(), Some(91), "{output:?}");
    assert!(fs::read_to_string(log)?.contains("p50_ns_op=1"));
    Ok(())
}

#[test]
fn live_benchmarks_need_both_complete_modes() -> TestResult {
    let root = workspace_root()?;
    let run = std::env::temp_dir().join(format!("perf-metrics-{}", std::process::id()));
    fs::create_dir(&run)?;
    let strict = run.join("strict.log");
    let hardened = run.join("hardened.log");
    let rows = |mode: &str| {
        let mut lines = String::new();
        for (prefix, names) in [
            ("RUNTIME_MATH_BENCH", "decide observe_fast decide_observe"),
            (
                "MEMBRANE_BENCH",
                "stage_null_check stage_tls_cache_hit stage_bloom_hit stage_arena_lookup \
                 stage_fingerprint_verify stage_canary_verify stage_bounds_check \
                 validate_null validate_foreign validate_known",
            ),
            (
                "ERRNO_BENCH",
                "errno_location_fastpath errno_set_then_read_roundtrip",
            ),
            (
                "RUNTIME_MATH_KERNEL_BENCH",
                "runtime_math_decide_resample_free runtime_math_decide_cadence_inclusive \
                 risk_upper_bound_ppm bandit_select_profile barrier_admissible \
                 pareto_recommend_profile design_choose_plan approachability_observe \
                 approachability_summary sos_barrier_provenance_eval sos_barrier_quarantine_eval \
                 sos_barrier_size_class_eval_with_lookup sos_barrier_fragmentation_eval",
            ),
        ] {
            for name in names.split_whitespace() {
                lines.push_str(&format!(
                    "{prefix} mode={mode} bench={name} samples=2 p50_ns_op=1.5\n"
                ));
            }
        }
        lines
    };
    let parse = |kernels: &str| {
        Command::new("bash")
            .current_dir(&root)
            .env_remove("BASELINE_FILE")
            .arg("-c")
            .arg(r#"source scripts/perf_gate.sh; read_bench_metrics "$1" "$2""#)
            .arg("parse")
            .arg(&run)
            .arg(kernels)
            .output()
    };
    fs::write(strict, rows("strict"))?;
    let good = rows("hardened");
    fs::write(&hardened, &good)?;
    let output = parse("1")?;
    assert!(output.status.success(), "{output:?}");
    assert!(String::from_utf8(output.stdout)?.contains("\"decide\": 1.5"));
    let (partial, _) = good
        .rsplit_once("RUNTIME_MATH_KERNEL_BENCH")
        .ok_or_else(|| test_error("missing kernel fixture"))?;
    fs::write(&hardened, partial)?;
    assert!(!parse("1")?.status.success());
    let (base, _) = good
        .split_once("RUNTIME_MATH_KERNEL_BENCH")
        .ok_or_else(|| test_error("missing kernel fixture"))?;
    fs::write(&hardened, base)?;
    assert!(parse("0")?.status.success());
    assert!(!parse("1")?.status.success());
    for bad in [
        String::new(),
        good.replacen("hardened", "strict", 1),
        good.replacen("samples=2", "samples=0", 1),
        good.replacen("decide ", "unknown ", 1),
        good.replacen("1.5", "NaN", 1),
        good.replacen("1.5", "1.5 p50_ns_op=2", 1),
        good.repeat(2),
    ] {
        fs::write(&hardened, bad)?;
        assert!(!parse("0")?.status.success());
    }
    Ok(())
}

#[test]
fn ci_cannot_pass_on_skipped_or_injected_benchmarks() -> TestResult {
    let root = workspace_root()?;
    let run = std::env::temp_dir().join(format!("perf-live-{}", std::process::id()));
    fs::create_dir(&run)?;
    for (injected, status) in [
        ("", "auto_throttled"),
        ("scripts/perf_baseline.json", "invalid_inputs"),
    ] {
        let report = run.join(format!("{status}.json"));
        let output = Command::new("bash")
            .current_dir(&root)
            .args(["scripts/perf_gate.sh", "--require-live"])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("FRANKENLIBC_PERF_FORCE_LOAD1", "10")
            .env("FRANKENLIBC_PERF_FORCE_CPUS", "1")
            .env("FRANKENLIBC_PERF_INJECT_RESULTS", injected)
            .env("FRANKENLIBC_PERF_REPORT", &report)
            .env("FRANKENLIBC_PERF_EVENT_LOG", run.join("events.jsonl"))
            .output()?;
        assert_eq!(output.status.code(), Some(2), "{output:?}");
        assert!(fs::read_to_string(report)?.contains(status));
    }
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
