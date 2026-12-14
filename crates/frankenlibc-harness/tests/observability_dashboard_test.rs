//! Integration tests for bd-282v observability dashboard bundle generation.

use std::path::{Path, PathBuf};
use std::process::Command;

fn workspace_root() -> PathBuf {
    let manifest = env!("CARGO_MANIFEST_DIR");
    Path::new(manifest)
        .parent()
        .unwrap()
        .parent()
        .unwrap()
        .to_path_buf()
}

#[test]
fn observability_capture_command_writes_exporter_bundle_files() {
    let root = workspace_root();
    let temp_dir = std::env::temp_dir().join(format!(
        "frankenlibc_observability_capture_cli_{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");

    let harness_bin = std::env::var("CARGO_BIN_EXE_harness").expect("CARGO_BIN_EXE_harness");
    let run = Command::new(harness_bin)
        .current_dir(&root)
        .arg("observability-capture")
        .arg("--out-dir")
        .arg(&temp_dir)
        .arg("--bead-id")
        .arg("bd-282v")
        .arg("--run-id")
        .arg("seeded")
        .arg("--mode")
        .arg("hardened")
        .arg("--seed-sample")
        .output()
        .expect("run observability capture command");

    assert!(
        run.status.success(),
        "observability capture failed\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );

    let output = temp_dir.join("observability_dashboard.current.v1.json");
    let prom = temp_dir.join("observability_dashboard.prom");
    let statsd = temp_dir.join("observability_dashboard.statsd");
    let grafana = temp_dir.join("observability_dashboard.grafana.json");
    let alerts = temp_dir.join("observability_dashboard.alerts.yaml");
    let membrane_input = temp_dir.join("inputs/membrane_metrics.jsonl");
    let allocator_input = temp_dir.join("inputs/allocator_metrics.jsonl");
    let runtime_input = temp_dir.join("inputs/runtime_math.jsonl");

    for path in [
        &output,
        &prom,
        &statsd,
        &grafana,
        &alerts,
        &membrane_input,
        &allocator_input,
        &runtime_input,
    ] {
        assert!(path.exists(), "expected artifact {}", path.display());
    }

    let report: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&output).expect("read json output"))
            .expect("json output should parse");
    assert_eq!(report["schema_version"].as_str(), Some("v1"));
    assert_eq!(report["bead"].as_str(), Some("bd-282v"));
    assert_eq!(report["summary"]["invalid_rows"].as_u64(), Some(0));
    assert_eq!(report["allocator"]["allocations_total"].as_u64(), Some(2));
    assert_eq!(report["allocator"]["frees_total"].as_u64(), Some(1));
    assert_eq!(report["allocator"]["active_allocations"].as_u64(), Some(1));
    assert_eq!(report["allocator"]["bytes_allocated"].as_u64(), Some(256));
    assert!(
        report["validation"]["validations_total"]
            .as_u64()
            .unwrap_or(0)
            >= 7
    );
    assert!(
        report["runtime_math"]["snapshot_decisions"]
            .as_u64()
            .unwrap_or(0)
            >= 1024
    );

    let prom_text = std::fs::read_to_string(&prom).expect("read prometheus output");
    assert!(
        prom_text.contains("frankenlibc_validations_total"),
        "prometheus bundle should contain validation gauge"
    );
    assert!(
        prom_text.contains("frankenlibc_allocator_bytes_allocated 256"),
        "prometheus bundle should contain allocator gauge"
    );
    assert!(
        prom_text.contains("frankenlibc_runtime_decisions_total"),
        "prometheus bundle should contain runtime decision totals"
    );

    let statsd_text = std::fs::read_to_string(&statsd).expect("read statsd output");
    assert!(
        statsd_text.contains("frankenlibc.allocator.allocations_total:2|g"),
        "statsd bundle should contain allocator totals"
    );

    let grafana_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&grafana).expect("read grafana output"))
            .expect("grafana output should parse");
    assert_eq!(
        grafana_json["title"].as_str(),
        Some("FrankenLibC Observability Dashboard")
    );

    let alerts_yaml = std::fs::read_to_string(&alerts).expect("read alert rules output");
    assert!(
        alerts_yaml.contains("FrankenLibCAllocatorArenaPressure"),
        "alert rules bundle should contain allocator pressure rule"
    );
}

fn write_inspector_fixture(path: &Path, rows: &[serde_json::Value], trailing_raw: Option<&str>) {
    let mut lines: Vec<String> = rows
        .iter()
        .map(|row| serde_json::to_string(row).expect("serialize fixture row"))
        .collect();
    if let Some(raw) = trailing_raw {
        lines.push(raw.to_string());
    }
    std::fs::write(path, lines.join("\n")).expect("write inspector fixture");
}

#[test]
fn inspect_dashboard_cli_redirected_stdout_matches_independent_projection() {
    use serde_json::json;

    let root = workspace_root();
    let temp_dir = std::env::temp_dir().join(format!(
        "frankenlibc_inspect_dashboard_cli_{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");
    let harness_bin = std::env::var("CARGO_BIN_EXE_harness").expect("CARGO_BIN_EXE_harness");

    // 1. Seed real exporter records with observability-capture
    let capture_dir = temp_dir.join("capture");
    let cap_run = Command::new(&harness_bin)
        .current_dir(&root)
        .args([
            "observability-capture",
            "--out-dir",
            capture_dir.to_str().unwrap(),
            "--bead-id",
            "bd-reality-202609-lx578q.65",
            "--run-id",
            "run_real_01",
            "--mode",
            "hardened",
            "--seed-sample",
        ])
        .output()
        .expect("run observability-capture");
    assert!(
        cap_run.status.success(),
        "capture failed: {}",
        String::from_utf8_lossy(&cap_run.stderr)
    );

    // 2. Clean single-run, single-provider parity + latency + healing JSONL stream
    let clean_jsonl = temp_dir.join("clean_run.jsonl");
    let clean_rows = vec![
        json!({
            "run_id": "run_clean_01",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "string",
            "case_id": "edge_null",
            "symbol": "strlen",
            "evidence_source": "independent_reference",
            "outcome": "pass",
            "expected_output": "0",
            "actual_output": "0",
            "expected_errno": 0,
            "actual_errno": 0,
            "latency_ns": 140,
            "artifact_refs": ["tests/conformance/fixtures/string.json"],
            "trace_id": "trace::strict::string::edge_null"
        }),
        // Exact duplicate record: must NOT double count
        json!({
            "run_id": "run_clean_01",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "string",
            "case_id": "edge_null",
            "symbol": "strlen",
            "evidence_source": "independent_reference",
            "outcome": "pass",
            "expected_output": "0",
            "actual_output": "0",
            "expected_errno": 0,
            "actual_errno": 0,
            "latency_ns": 140,
            "artifact_refs": ["tests/conformance/fixtures/string.json"],
            "trace_id": "trace::strict::string::edge_null"
        }),
        // Same case_id in a different family (stdio) with mismatched errno under matching output
        json!({
            "run_id": "run_clean_01",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "stdio",
            "case_id": "edge_null",
            "symbol": "fputs",
            "evidence_source": "actual_c_execution",
            "outcome": "pass",
            "expected_output": "EOF",
            "actual_output": "EOF",
            "expected_errno": 9,
            "actual_errno": 0,
            "latency_ns": 620,
            "artifact_refs": ["tests/integration/fixture_stdio.c"],
            "trace_id": "trace::strict::stdio::edge_null"
        }),
        // Costly healing case in hardened mode with raw pointer + secret token for redaction check
        json!({
            "run_id": "run_clean_01",
            "provider": "glibc_2.39",
            "mode": "hardened",
            "family": "malloc",
            "case_id": "uaf_repair",
            "symbol": "free",
            "evidence_source": "actual_c_execution",
            "outcome": "fail",
            "expected_output": "abort ptr=0x7fffdeadbeef00 token=secretvalue42",
            "actual_output": "healed ptr=0x555512345678 Bearer supersecretjwt",
            "expected_errno": 0,
            "actual_errno": 22,
            "latency_ns": 1850,
            "healing_action": "QuarantineFree",
            "repair_count": 3,
            "repair_cost_ns": 5550,
            "artifact_refs": ["target/conformance/healing_oracle.current.v1.json"],
            "trace_id": "trace::hardened::malloc::uaf_repair"
        }),
        // Literal SKIP (excluded from denominator)
        json!({
            "run_id": "run_clean_01",
            "provider": "glibc_2.39",
            "mode": "hardened",
            "family": "math",
            "case_id": "skip_f128",
            "evidence_source": "fixture_check",
            "outcome": "skip"
        }),
        // Absent reference (Unknown, NOT Skip, NOT Pass)
        json!({
            "run_id": "run_clean_01",
            "provider": "glibc_2.39",
            "mode": "hardened",
            "family": "math",
            "case_id": "absent_ref_case",
            "missing_reference": true,
            "outcome": "pass"
        }),
        // Legacy boolean without provenance -> Unknown
        json!({
            "run_id": "run_clean_01",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "ctype",
            "case_id": "legacy_bool",
            "pass": true
        }),
        // RPC with copied text -> Unknown (cannot count as Pass)
        json!({
            "run_id": "run_clean_01",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "net",
            "case_id": "rpc_copied",
            "evidence_source": "rpc_copied_text",
            "copied_rpc_text": true,
            "outcome": "pass"
        }),
        // Expected policy divergence (separate from Pass/Fail)
        json!({
            "run_id": "run_clean_01",
            "provider": "glibc_2.39",
            "mode": "hardened",
            "family": "malloc",
            "case_id": "hardened_clamp_expected",
            "evidence_source": "expected_policy_divergence",
            "outcome": "expected_policy_divergence",
            "healing_action": "ClampSize",
            "repair_count": 1,
            "repair_cost_ns": 400
        }),
        // Stress-only timing (separate from paired latency)
        json!({
            "run_id": "run_clean_01",
            "provider": "glibc_2.39",
            "mode": "hardened",
            "family": "malloc",
            "case_id": "stress_churn",
            "evidence_source": "fixture_check",
            "outcome": "skip",
            "stress_only": true,
            "latency_ns": 99000
        }),
    ];
    write_inspector_fixture(
        &clean_jsonl,
        &clean_rows,
        Some("{\"run_id\":\"truncated_tail"),
    );

    let proj_initial = temp_dir.join("proj_initial.json");
    let run_redirected = Command::new(&harness_bin)
        .current_dir(&root)
        .args([
            "inspect-dashboard",
            "--input",
            clean_jsonl.to_str().unwrap(),
            "--width",
            "120",
            "--height",
            "36",
            "--json-out",
            proj_initial.to_str().unwrap(),
        ])
        .output()
        .expect("run inspect-dashboard redirected");
    assert!(
        run_redirected.status.success(),
        "inspect-dashboard failed: {}",
        String::from_utf8_lossy(&run_redirected.stderr)
    );
    let stdout = String::from_utf8_lossy(&run_redirected.stdout);
    assert!(
        !stdout.contains('\x1b'),
        "redirected stdout MUST NOT emit ANSI control escapes"
    );
    assert!(!stdout.contains("0x7fffdeadbeef00"));
    assert!(!stdout.contains("secretvalue42"));
    assert!(!stdout.contains("supersecretjwt"));

    let proj: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&proj_initial).expect("read proj"))
            .expect("parse proj");
    // Independent expectation from raw JSONL:
    // 9 unique composite keys (duplicate string/edge_null merged):
    // pass=1 (string/edge_null), fail=2 (stdio/edge_null errno mismatch + malloc/uaf_repair),
    // skip=2 (math/skip_f128 + malloc/stress_churn), expected_policy_divergence=1,
    // unknown=3 (absent_ref_case + legacy_bool + rpc_copied), truncated=1.
    // Eligible denominator = 1 + 2 = 3; numerator = 1 -> 33.333...%
    // Paired latency eligible = 3 (140, 620, 1850), stress_only = 1 (99000 excluded from paired!)
    // Total repairs = 3 + 1 = 4, total_repair_cost_ns = 5550 + 400 = 5950.
    assert_eq!(proj["summary"]["total_cases"].as_u64(), Some(9));
    assert_eq!(proj["summary"]["pass_count"].as_u64(), Some(1));
    assert_eq!(proj["summary"]["fail_count"].as_u64(), Some(2));
    assert_eq!(proj["summary"]["skip_count"].as_u64(), Some(2));
    assert_eq!(
        proj["summary"]["expected_policy_divergence_count"].as_u64(),
        Some(1)
    );
    assert_eq!(proj["summary"]["unknown_count"].as_u64(), Some(3));
    assert_eq!(
        proj["summary"]["observed_parity_numerator"].as_u64(),
        Some(1)
    );
    assert_eq!(
        proj["summary"]["eligible_parity_denominator"].as_u64(),
        Some(3)
    );
    assert_eq!(
        proj["summary"]["parity_percentage_disabled"].as_bool(),
        Some(false)
    );
    assert_eq!(
        proj["summary"]["paired_latency_eligible_cases"].as_u64(),
        Some(3)
    );
    assert_eq!(
        proj["summary"]["stress_only_latency_cases"].as_u64(),
        Some(1)
    );
    assert_eq!(
        proj["summary"]["paired_latency_summary"]["max"].as_u64(),
        Some(1850),
        "stress-only 99000ns must be excluded from paired latency summary"
    );
    assert_eq!(proj["summary"]["total_repairs"].as_u64(), Some(4));
    assert_eq!(proj["summary"]["total_repair_cost_ns"].as_u64(), Some(5950));
    assert_eq!(proj["summary"]["truncated_lines"].as_u64(), Some(1));

    // Scripted navigation changes inspected evidence and works at narrow 60x16
    let proj_nav = temp_dir.join("proj_nav.json");
    let run_nav = Command::new(&harness_bin)
        .current_dir(&root)
        .args([
            "inspect-dashboard",
            "--input",
            clean_jsonl.to_str().unwrap(),
            "--keys",
            "mode:strict,family:stdio,sort:paired_latency,d,resize:60x16,q",
            "--json-out",
            proj_nav.to_str().unwrap(),
        ])
        .output()
        .expect("run inspect-dashboard scripted nav");
    assert!(run_nav.status.success());
    let nav_stdout = String::from_utf8_lossy(&run_nav.stdout);
    assert!(!nav_stdout.contains('\x1b'));
    assert!(nav_stdout.contains("[60x16]"));
    assert!(nav_stdout.contains("errno_mismatch_under_matching_output"));
    let nav: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&proj_nav).expect("read nav"))
            .expect("parse nav");
    assert_ne!(
        proj["selected_case_id"].as_str(),
        nav["selected_case_id"].as_str(),
        "navigation + filter must change selected case"
    );
    assert_eq!(
        nav["selected_case_id"].as_str(),
        Some("run_clean_01::glibc_2.39::strict::stdio::edge_null")
    );
    assert_eq!(nav["summary"]["total_cases"].as_u64(), Some(1));
    assert_eq!(nav["summary"]["fail_count"].as_u64(), Some(1));

    // Also verify real captured exporter JSONL streams load cleanly without panicking
    let cap_inputs = capture_dir.join("inputs");
    let run_cap_inspect = Command::new(&harness_bin)
        .current_dir(&root)
        .args([
            "inspect-dashboard",
            "--input",
            cap_inputs.join("membrane_metrics.jsonl").to_str().unwrap(),
            "--input",
            cap_inputs.join("allocator_metrics.jsonl").to_str().unwrap(),
            "--input",
            cap_inputs.join("runtime_math.jsonl").to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("inspect captured exporter JSONL");
    assert!(
        run_cap_inspect.status.success(),
        "inspecting real captured JSONL failed: {}",
        String::from_utf8_lossy(&run_cap_inspect.stderr)
    );
    let cap_proj: serde_json::Value =
        serde_json::from_slice(&run_cap_inspect.stdout).expect("parse capture projection");
    assert!(cap_proj["summary"]["total_cases"].as_u64().unwrap_or(0) >= 3);
    assert_eq!(
        cap_proj["summary"]["parity_percentage_disabled"].as_bool(),
        Some(true),
        "pure telemetry capture rows without parity references must not fabricate parity %"
    );
}

#[test]
fn inspect_dashboard_cli_disables_misleading_views_on_mixed_stale_and_stress_only() {
    use serde_json::json;

    let root = workspace_root();
    let temp_dir = std::env::temp_dir().join(format!(
        "frankenlibc_inspect_dashboard_neg_{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");
    let harness_bin = std::env::var("CARGO_BIN_EXE_harness").expect("CARGO_BIN_EXE_harness");

    let mixed_path = temp_dir.join("mixed_stale_stress.jsonl");
    let rows = vec![
        json!({
            "run_id": "run_old",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "string",
            "case_id": "c1",
            "evidence_source": "independent_reference",
            "outcome": "pass",
            "stale": true,
            "stress_only": true,
            "latency_ns": 5000
        }),
        json!({
            "run_id": "run_new",
            "provider": "musl_alt",
            "mode": "strict",
            "family": "string",
            "case_id": "c2",
            "evidence_source": "independent_reference",
            "outcome": "pass"
        }),
    ];
    write_inspector_fixture(&mixed_path, &rows, None);

    let out = Command::new(&harness_bin)
        .current_dir(&root)
        .args([
            "inspect-dashboard",
            "--input",
            mixed_path.to_str().unwrap(),
            "--format",
            "json",
        ])
        .output()
        .expect("run inspect-dashboard on mixed/stale");
    assert!(out.status.success());
    let proj: serde_json::Value = serde_json::from_slice(&out.stdout).expect("parse json");
    assert_eq!(
        proj["summary"]["parity_percentage_disabled"].as_bool(),
        Some(true)
    );
    assert!(proj["summary"]["parity_percentage"].is_null());
    assert_eq!(
        proj["summary"]["latency_ranking_disabled"].as_bool(),
        Some(true)
    );
    let reasons: Vec<&str> = proj["summary"]["parity_disable_reasons"]
        .as_array()
        .expect("reasons array")
        .iter()
        .filter_map(|v| v.as_str())
        .collect();
    assert!(reasons.contains(&"mixed_run_ids"));
    assert!(reasons.contains(&"mixed_providers"));
    assert!(reasons.contains(&"stale_run_present"));
    assert_eq!(
        proj["visible_rows"].as_array().map(|a| a.len()),
        Some(2),
        "raw rows remain inspectable even when aggregate view is disabled"
    );
}

#[test]
fn inspect_dashboard_pty_drives_interactive_session_resize_and_error_tty_restore() {
    use serde_json::json;

    let root = workspace_root();
    let temp_dir = std::env::temp_dir().join(format!(
        "frankenlibc_inspect_dashboard_pty_{}",
        std::process::id()
    ));
    std::fs::create_dir_all(&temp_dir).expect("create temp dir");
    let harness_bin = std::env::var("CARGO_BIN_EXE_harness").expect("CARGO_BIN_EXE_harness");

    let fixture_path = temp_dir.join("pty_run.jsonl");
    let proj_path = temp_dir.join("pty_proj.json");
    let rows = vec![
        json!({
            "run_id": "pty_run_1",
            "provider": "glibc_2.39",
            "mode": "hardened",
            "family": "malloc",
            "case_id": "double_free_heal",
            "symbol": "free",
            "evidence_source": "actual_c_execution",
            "outcome": "fail",
            "expected_output": "SIGABRT",
            "actual_output": "healed_noop",
            "expected_errno": 0,
            "actual_errno": 0,
            "latency_ns": 1450,
            "healing_action": "IgnoreDoubleFree",
            "repair_count": 2,
            "repair_cost_ns": 2900,
            "artifact_refs": ["target/conformance/healing_oracle.current.v1.json"]
        }),
        json!({
            "run_id": "pty_run_1",
            "provider": "glibc_2.39",
            "mode": "strict",
            "family": "string",
            "case_id": "strlen_basic",
            "symbol": "strlen",
            "evidence_source": "independent_reference",
            "outcome": "pass",
            "expected_output": "5",
            "actual_output": "5",
            "expected_errno": 0,
            "actual_errno": 0,
            "latency_ns": 95,
            "artifact_refs": ["tests/conformance/fixtures/string.json"]
        }),
    ];
    write_inspector_fixture(&fixture_path, &rows, None);

    let py_driver = r#"
import fcntl, json, os, pty, select, struct, subprocess, sys, termios, time

harness = sys.argv[1]
fixture = sys.argv[2]
proj_out = sys.argv[3]

def set_winsize(fd, rows, cols):
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", rows, cols, 0, 0))

def read_available(fd, wait_s=0.4):
    chunks = []
    deadline = time.monotonic() + wait_s
    while time.monotonic() < deadline:
        r, _, _ = select.select([fd], [], [], 0.05)
        if not r:
            if chunks:
                break
            continue
        try:
            data = os.read(fd, 65536)
        except OSError:
            break
        if not data:
            break
        chunks.append(data)
    return b"".join(chunks).decode("utf-8", errors="replace")

# Test 1: Interactive PTY session with mode switch, family select, sort, diff, resize, clean quit
master, slave = pty.openpty()
set_winsize(slave, 36, 120)
orig_attrs = termios.tcgetattr(slave)

proc = subprocess.Popen(
    [harness, "inspect-dashboard", "--interactive", "--input", fixture, "--json-out", proj_out],
    stdin=slave,
    stdout=slave,
    stderr=slave,
    close_fds=True,
)
transcript = read_available(master, 1.5)
for key in [b"m", b"f", b"s", b"d"]:
    os.write(master, key)
    transcript += read_available(master, 0.5)

set_winsize(slave, 16, 60)
os.write(master, b"w")
transcript += read_available(master, 0.5)

os.write(master, b"q")
transcript += read_available(master, 0.8)
rc = proc.wait(timeout=10)
after_attrs = termios.tcgetattr(slave)
os.close(master)
os.close(slave)

assert rc == 0, f"expected clean exit 0, got {rc}\n{transcript}"
assert "[120x36]" in transcript, f"missing initial 120x36 frame:\n{transcript}"
assert "[60x16]" in transcript, f"missing resized 60x16 frame:\n{transcript}"
assert (after_attrs[3] & termios.ICANON) == (orig_attrs[3] & termios.ICANON), "ICANON not restored"
assert (after_attrs[3] & termios.ECHO) == (orig_attrs[3] & termios.ECHO), "ECHO not restored"

with open(proj_out, "r", encoding="utf-8") as fh:
    proj = json.load(fh)
cmds = proj["commands_applied"]
for required in ["cycle_mode", "cycle_family", "cycle_sort:paired_latency", "toggle_diff:true", "resize:60x16", "quit"]:
    assert required in cmds, f"missing command {required} in {cmds}"

# Test 2: Error path (nonexistent input) MUST restore PTY termios cleanly
master2, slave2 = pty.openpty()
set_winsize(slave2, 24, 80)
orig_err_attrs = termios.tcgetattr(slave2)
proc2 = subprocess.Popen(
    [harness, "inspect-dashboard", "--interactive", "--input", fixture + ".does_not_exist"],
    stdin=slave2,
    stdout=slave2,
    stderr=slave2,
    close_fds=True,
)
_ = read_available(master2, 1.0)
rc2 = proc2.wait(timeout=10)
after_err_attrs = termios.tcgetattr(slave2)
os.close(master2)
os.close(slave2)

assert rc2 != 0, "expected non-zero exit for missing input"
assert (after_err_attrs[3] & termios.ICANON) == (orig_err_attrs[3] & termios.ICANON), "error path failed to restore ICANON"
assert (after_err_attrs[3] & termios.ECHO) == (orig_err_attrs[3] & termios.ECHO), "error path failed to restore ECHO"
print("PTY_OK")
"#;

    let run = Command::new("python3")
        .current_dir(&root)
        .args([
            "-c",
            py_driver,
            &harness_bin,
            fixture_path.to_str().unwrap(),
            proj_path.to_str().unwrap(),
        ])
        .output()
        .expect("run python3 PTY driver");
    assert!(
        run.status.success(),
        "PTY test failed\nstdout={}\nstderr={}",
        String::from_utf8_lossy(&run.stdout),
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(String::from_utf8_lossy(&run.stdout).contains("PTY_OK"));
}

#[test]
fn shipped_runtime_crates_never_depend_on_companion_ui_crates() {
    let root = workspace_root();
    for rel in [
        "crates/frankenlibc-abi/Cargo.toml",
        "crates/frankenlibc-core/Cargo.toml",
        "crates/frankenlibc-membrane/Cargo.toml",
    ] {
        let content = std::fs::read_to_string(root.join(rel)).expect("read runtime Cargo.toml");
        for forbidden in ["ftui-", "frankentui", "asupersync"] {
            assert!(
                !content.contains(forbidden),
                "shipped runtime crate {rel} must not depend on companion crate `{forbidden}`"
            );
        }
    }
}
