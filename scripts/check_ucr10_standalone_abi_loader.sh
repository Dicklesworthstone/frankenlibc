#!/usr/bin/env bash
# check_ucr10_standalone_abi_loader.sh — FrankenOS UCR-10 qualification gate (bd-fos-ucr-10-ib7)
# Proves standalone ABI (start-up, allocator, threads, stdio, dlopen/dlvsym), real ELF
# symbol-version nodes, standalone headers (-nostdinc), loader hardening, and fail-closed
# rejection of wrong symbol versions before invocation.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
INTERP="${UCR10_INTERPRETER:-$REPO_ROOT/target/standalone_rc5/ld-frankenlibc.so}"
LIBC="${UCR10_LIBC:-$REPO_ROOT/target/standalone_rc5/libfrankenlibc_replace.so}"
REPORT="${UCR10_REPORT:-$REPO_ROOT/target/conformance/ucr10_standalone_abi_loader.report.json}"
LOG="${UCR10_LOG:-$REPO_ROOT/target/conformance/ucr10_standalone_abi_loader.log.jsonl}"
FEATURES="${UCR10_FEATURES:-standalone,owned-unwind-stub,owned-tls-cache}"

while [ "$#" -gt 0 ]; do
    case "$1" in
        --interpreter) INTERP="$2"; shift 2 ;;
        --libc) LIBC="$2"; shift 2 ;;
        --report) REPORT="$2"; shift 2 ;;
        --log) LOG="$2"; shift 2 ;;
        --features) FEATURES="$2"; shift 2 ;;
        -h|--help)
            echo "usage: $0 [--interpreter path] [--libc path] [--report path] [--log path]"
            exit 0
            ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

mkdir -p "$(dirname "$REPORT")" "$(dirname "$LOG")"

python3 - "$REPO_ROOT" "$INTERP" "$LIBC" "$REPORT" "$LOG" "$FEATURES" <<'PY'
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import platform
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

repo_root = pathlib.Path(sys.argv[1]).resolve()
interp_path = pathlib.Path(sys.argv[2]).resolve()
libc_path = pathlib.Path(sys.argv[3]).resolve()
report_path = pathlib.Path(sys.argv[4]).resolve()
log_path = pathlib.Path(sys.argv[5]).resolve()
features = sys.argv[6]

fixture_src = repo_root / "tests" / "integration" / "fixture_ucr10_standalone_consumer.c"
include_dir = repo_root / "include"
link_driver = repo_root / "scripts" / "link_standalone.py"


def rel_or_abs(p: pathlib.Path) -> str:
    try:
        return str(p.relative_to(repo_root))
    except ValueError:
        return str(p)


def sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def redact(text: str) -> str:
    text = re.sub(r"0[xX][0-9a-fA-F]{8,16}", "0x[REDACTED_PTR]", text)
    text = re.sub(r"(?i)(token|secret|password|api_key|bearer)[=:\s]+[^\s,;\"']+", r"\1=[REDACTED]", text)
    return text


def run_cmd(argv: list[str], cwd: pathlib.Path | None = None, env: dict[str, str] | None = None, timeout: int = 45) -> dict:
    cmd_env = os.environ.copy()
    cmd_env.pop("LD_PRELOAD", None)
    cmd_env.pop("LD_AUDIT", None)
    if env:
        cmd_env.update(env)
    t0 = time.monotonic()
    proc = subprocess.run(argv, cwd=cwd or repo_root, env=cmd_env, capture_output=True, text=True, timeout=timeout, check=False)
    return {
        "exit_code": proc.returncode,
        "stdout": redact(proc.stdout),
        "stderr": redact(proc.stderr),
        "duration_ms": int((time.monotonic() - t0) * 1000),
    }


try:
    git_rev = subprocess.check_output(["git", "-C", str(repo_root), "rev-parse", "HEAD"], text=True).strip()
except Exception:
    git_rev = "unknown"

arch = platform.machine()
cc = os.environ.get("CC", "cc")
gcc_inc = subprocess.check_output([cc, "-print-file-name=include"], text=True).strip()

records: list[dict] = []
first_divergence: str | None = None


def add_case(case_id: str, expected: str, observed: str, status: str, exit_code: int | None, duration_ms: int, details: dict) -> None:
    global first_divergence
    if status == "fail" and first_divergence is None:
        first_divergence = f"{case_id}: expected={expected} observed={observed}"
    records.append({
        "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "trace_id": f"ucr10::{case_id}",
        "bead_id": "bd-fos-ucr-10-ib7",
        "downstream_ref": "frankenos/fos-cwhvq",
        "case_id": case_id,
        "expected_outcome": expected,
        "observed_outcome": observed,
        "status": status,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "details": details,
    })


missing = []
for label, p in [("interpreter", interp_path), ("libc", libc_path), ("fixture", fixture_src), ("include_dir", include_dir)]:
    if not p.exists():
        missing.append(f"{label}:{p}")
if missing:
    add_case("artifact_preflight", "all_present", ",".join(missing), "fail", 2, 0, {"missing": missing})
    sys.exit(1)

interp_sha = sha256_file(interp_path)
libc_sha = sha256_file(libc_path)
fixture_sha = sha256_file(fixture_src)

# 1. Inspect libfrankenlibc_replace.so ELF hardening, 0 DT_NEEDED, real VERDEF nodes
r_dyn = run_cmd(["readelf", "-dW", str(libc_path)])
r_ph = run_cmd(["readelf", "-lW", str(libc_path)])
r_ver = run_cmd(["readelf", "-VW", str(libc_path)])
needed = re.findall(r"\(NEEDED\).*?\[(.*?)\]", r_dyn["stdout"])
verdef_m = re.search(r"\(VERDEFNUM\)\s+(\d+)", r_dyn["stdout"])
verdef_num = int(verdef_m.group(1)) if verdef_m else 0
has_bind_now = "BIND_NOW" in r_dyn["stdout"]
has_relro = "GNU_RELRO" in r_ph["stdout"]
has_nx_stack = "GNU_STACK" in r_ph["stdout"] and "RWE" not in r_ph["stdout"]
has_glibc_225 = "GLIBC_2.2.5" in r_ver["stdout"] or "GLIBC_2.17" in r_ver["stdout"]
ok_elf = (len(needed) == 0) and (verdef_num >= 10) and has_bind_now and has_relro and has_nx_stack and has_glibc_225
add_case(
    "standalone_elf_hardening_and_verdef",
    "0_dt_needed,verdef>=10,bind_now,relro,nx_stack",
    f"needed={len(needed)},verdef={verdef_num},bind_now={has_bind_now},relro={has_relro},nx_stack={has_nx_stack},vernode={has_glibc_225}",
    "pass" if ok_elf else "fail",
    0 if ok_elf else 1,
    r_dyn["duration_ms"] + r_ph["duration_ms"] + r_ver["duration_ms"],
    {"dt_needed": needed, "verdefnum": verdef_num, "bind_now": has_bind_now, "relro": has_relro, "nx_stack": has_nx_stack},
)

# 2. Reuse existing loader version-node gate (ld_versions.sh) and CRT gate (ld_c_start.sh)
r_ld_ver = run_cmd(["bash", str(repo_root / "tests" / "integration" / "ld_versions.sh"), str(interp_path)])
pass_lines = [l for l in r_ld_ver["stdout"].splitlines() if l.startswith("PASS ")]
add_case(
    "reuse_ld_versions_gate",
    "exit_0_and_all_gnu_sysv_lld_version_checks_pass",
    f"exit={r_ld_ver['exit_code']},pass_lines={len(pass_lines)}",
    "pass" if r_ld_ver["exit_code"] == 0 and len(pass_lines) >= 16 else "fail",
    r_ld_ver["exit_code"],
    r_ld_ver["duration_ms"],
    {"pass_count": len(pass_lines), "stderr_tail": r_ld_ver["stderr"][-400:]},
)

r_ld_crt = run_cmd(["bash", str(repo_root / "tests" / "integration" / "ld_c_start.sh"), str(interp_path)])
add_case(
    "reuse_ld_c_start_gate",
    "exit_0_crt_and_closure_pass",
    f"exit={r_ld_crt['exit_code']}",
    "pass" if r_ld_crt["exit_code"] == 0 and "PASS:" in r_ld_crt["stdout"] else "fail",
    r_ld_crt["exit_code"],
    r_ld_crt["duration_ms"],
    {"stdout": r_ld_crt["stdout"].strip(), "stderr_tail": r_ld_crt["stderr"][-400:]},
)

work = pathlib.Path(tempfile.mkdtemp(prefix="frankenlibc-ucr10-"))
try:
    # Build versioned plugin DSO with UCR10_V1 (100+x) and UCR10_V2 (200+x, default)
    plugin_c = work / "ucr10_plugin.c"
    plugin_map = work / "ucr10_plugin.map"
    plugin_so = work / "libucr10_plugin.so"
    plugin_c.write_text(
        """
static int g_calls = 0;
int ucr10_invocation_count(void) { return g_calls; }
int ucr10_op_v1(int x) { g_calls += 1; return 100 + x; }
int ucr10_op_v2(int x) { g_calls += 1; return 200 + x; }
__asm__(".symver ucr10_op_v1,ucr10_op@UCR10_V1");
__asm__(".symver ucr10_op_v2,ucr10_op@@UCR10_V2");
""",
        encoding="utf-8",
    )
    plugin_map.write_text(
        """
UCR10_V1 { global: ucr10_op; ucr10_invocation_count; };
UCR10_V2 { global: ucr10_op; local: *; } UCR10_V1;
""",
        encoding="utf-8",
    )
    r_plug = run_cmd([
        cc, "-std=gnu11", "-O2", "-fPIC", "-shared", "-nostdlib",
        str(plugin_c), f"-Wl,-soname,libucr10_plugin.so,--version-script,{plugin_map}",
        "-o", str(plugin_so),
    ])
    add_case(
        "build_versioned_plugin_dso",
        "exit_0",
        f"exit={r_plug['exit_code']}",
        "pass" if r_plug["exit_code"] == 0 else "fail",
        r_plug["exit_code"],
        r_plug["duration_ms"],
        {"stderr": r_plug["stderr"][-400:]},
    )

    # 3. Compile standalone consumer strictly with -nostdinc + FrankenLibC include/ headers!
    consumer_obj = work / "ucr10_consumer.o"
    consumer_bin = work / "ucr10_consumer"
    r_cc = run_cmd([
        cc, "-std=gnu11", "-O2", "-Wall", "-Wextra", "-Werror", "-fPIE",
        "-nostdinc", "-isystem", gcc_inc, "-I", str(include_dir),
        "-c", str(fixture_src), "-o", str(consumer_obj),
    ])
    add_case(
        "compile_consumer_nostdinc_headers",
        "exit_0_zero_host_headers",
        f"exit={r_cc['exit_code']}",
        "pass" if r_cc["exit_code"] == 0 else "fail",
        r_cc["exit_code"],
        r_cc["duration_ms"],
        {"gcc_include": gcc_inc, "stderr": r_cc["stderr"][-400:]},
    )

    # Link standalone consumer with ld-frankenlibc.so + libfrankenlibc_replace.so
    if consumer_obj.exists() and r_cc["exit_code"] == 0:
        r_link = run_cmd([
            "python3", str(link_driver),
            "--interpreter", str(interp_path),
            "--libc", str(libc_path),
            "-o", str(consumer_bin),
            "--", str(consumer_obj),
        ])
        r_bin_dyn = run_cmd(["readelf", "-dW", str(consumer_bin)]) if consumer_bin.exists() else {"stdout": "", "duration_ms": 0}
        bin_needed = re.findall(r"\(NEEDED\).*?\[(.*?)\]", r_bin_dyn["stdout"])
        ok_link = r_link["exit_code"] == 0 and bin_needed == [libc_path.name]
        add_case(
            "link_standalone_consumer_zero_host_libc",
            f"exit_0_needed=[{libc_path.name}]",
            f"exit={r_link['exit_code']},needed={bin_needed}",
            "pass" if ok_link else "fail",
            r_link["exit_code"],
            r_link["duration_ms"],
            {"needed": bin_needed, "stderr": r_link["stderr"][-400:]},
        )
    else:
        ok_link = False
        add_case(
            "link_standalone_consumer_zero_host_libc",
            f"exit_0_needed=[{libc_path.name}]",
            "unrun_blocked_by_compile_consumer_nostdinc_headers",
            "unrun",
            None,
            0,
            {"blocked_by": "compile_consumer_nostdinc_headers"},
        )

    # 4. Run standalone consumer in strict AND hardened modes (no host glibc, threads, stdio, dlvsym)
    for mode in ("strict", "hardened"):
        if not ok_link or not consumer_bin.exists() or not plugin_so.exists():
            add_case(
                f"run_standalone_consumer_{mode}",
                "exit_0_and_UCR10_STANDALONE_PASS",
                "unrun_blocked_by_consumer_link",
                "unrun",
                None,
                0,
                {"mode": mode, "blocked_by": "link_standalone_consumer_zero_host_libc"},
            )
            continue
        stdio_tmp = work / f"stdio_{mode}.txt"
        r_run = run_cmd(
            [str(consumer_bin), str(plugin_so), str(stdio_tmp)],
            env={"FRANKENLIBC_MODE": mode},
        )
        expected_line = "UCR10_STANDALONE_PASS maps=clean threads=912 v1=105 v2=205 def=205"
        ok_run = r_run["exit_code"] == 0 and expected_line in r_run["stdout"]
        add_case(
            f"run_standalone_consumer_{mode}",
            f"exit_0_and_{expected_line}",
            f"exit={r_run['exit_code']} stdout={r_run['stdout'].strip()}",
            "pass" if ok_run else "fail",
            r_run["exit_code"],
            r_run["duration_ms"],
            {"mode": mode, "stderr": r_run["stderr"][-400:]},
        )

    # 5. Failing control: static VERNEED wrong symbol version MUST fail BEFORE invocation/constructor
    good_dir = work / "ver_good"
    wrong_dir = work / "ver_wrong"
    good_dir.mkdir()
    wrong_dir.mkdir()
    sentinel = work / "wrong_version_invoked.sentinel"

    # Good provider exports target_fn@VER_GOOD; wrong provider exports target_fn@@VER_BAD + ctor writing sentinel
    (good_dir / "prov.c").write_text(
        """
int target_fn_impl(void) { return 77; }
__asm__(".symver target_fn_impl,target_fn@@VER_GOOD");
""",
        encoding="utf-8",
    )
    (good_dir / "prov.map").write_text("VER_GOOD { global: target_fn; local: *; };\n", encoding="utf-8")
    r_good_so = run_cmd([
        cc, "-std=gnu11", "-O2", "-fPIC", "-shared", "-nostdlib",
        str(good_dir / "prov.c"), f"-Wl,-soname,libucr10_ver.so,--version-script,{good_dir / 'prov.map'}",
        "-o", str(good_dir / "libucr10_ver.so"),
    ])

    # Wrong provider has an observable constructor syscall writing sentinel if loader mistakenly ran it!
    (wrong_dir / "prov.c").write_text(
        f"""
static void write_sentinel(void) {{
    const char *p = "{sentinel}";
#if defined(__x86_64__)
    long fd;
    __asm__ volatile("syscall" : "=a"(fd) : "a"(257L), "D"(-100L), "S"(p), "d"(0101L), "r"((long)0644) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long n __asm__("x8") = 56;
    register long a0 __asm__("x0") = -100;
    register const char *a1 __asm__("x1") = p;
    register long a2 __asm__("x2") = 0101;
    register long a3 __asm__("x3") = 0644;
    __asm__ volatile("svc 0" : "+r"(a0) : "r"(n), "r"(a1), "r"(a2), "r"(a3) : "memory");
#endif
}}
__attribute__((constructor)) static void bad_ctor(void) {{ write_sentinel(); }}
int target_fn_impl(void) {{ write_sentinel(); return 99; }}
__asm__(".symver target_fn_impl,target_fn@@VER_BAD");
""",
        encoding="utf-8",
    )
    (wrong_dir / "prov.map").write_text("VER_BAD { global: target_fn; local: *; };\n", encoding="utf-8")
    r_wrong_so = run_cmd([
        cc, "-std=gnu11", "-O2", "-fPIC", "-shared", "-nostdlib",
        str(wrong_dir / "prov.c"), f"-Wl,-soname,libucr10_ver.so,--version-script,{wrong_dir / 'prov.map'}",
        "-o", str(wrong_dir / "libucr10_ver.so"),
    ])

    ver_consumer_c = work / "ver_consumer.c"
    ver_consumer_bin = work / "ver_consumer"
    ver_consumer_c.write_text(
        f"""
#include <frankenlibc/standalone.h>
extern int target_fn(void);
int main(void) {{
    int fd = open("{sentinel}", O_CREAT | O_WRONLY, 0644);
    if (fd >= 0) close(fd);
    return target_fn() == 77 ? 0 : 1;
}}
""",
        encoding="utf-8",
    )
    ver_consumer_obj = work / "ver_consumer.o"
    r_vcc = run_cmd([
        cc, "-std=gnu11", "-O2", "-fPIE", "-nostdinc", "-isystem", gcc_inc,
        "-I", str(include_dir), "-c", str(ver_consumer_c), "-o", str(ver_consumer_obj),
    ])
    r_vlink = run_cmd([
        "python3", str(link_driver),
        "--interpreter", str(interp_path),
        "--libc", str(libc_path),
        "--library", str(good_dir / "libucr10_ver.so"),
        "-o", str(ver_consumer_bin),
        "--", str(ver_consumer_obj),
    ])
    # Swap good provider for wrong-version provider via loader --library-path (overrides search)
    r_wrong = run_cmd([
        str(interp_path), "--library-path", f"{wrong_dir}:{libc_path.parent}", str(ver_consumer_bin),
    ])
    sentinel_created = sentinel.exists()
    build_helpers_ok = (
        r_good_so["exit_code"] == 0
        and r_wrong_so["exit_code"] == 0
        and r_vcc["exit_code"] == 0
        and r_vlink["exit_code"] == 0
    )
    ok_wrong = build_helpers_ok and (r_wrong["exit_code"] != 0) and (not sentinel_created)
    add_case(
        "negative_wrong_symbol_version_fails_before_invocation",
        "exit_nonzero_and_sentinel_not_created",
        f"exit={r_wrong['exit_code']},sentinel_created={sentinel_created}",
        "pass" if ok_wrong else "fail",
        r_wrong["exit_code"],
        r_wrong["duration_ms"],
        {"stderr_tail": r_wrong["stderr"][-400:], "sentinel_created": sentinel_created},
    )
finally:
    shutil.rmtree(work, ignore_errors=True)

passed = sum(1 for r in records if r["status"] == "pass")
failed = sum(1 for r in records if r["status"] == "fail")
unrun = sum(1 for r in records if r["status"] == "unrun")

with log_path.open("w", encoding="utf-8") as fh:
    for rec in records:
        fh.write(json.dumps(rec, sort_keys=True) + "\n")

report = {
    "schema_version": "ucr10_standalone_abi_loader.v1",
    "bead": "bd-fos-ucr-10-ib7",
    "downstream_ref": "frankenos/fos-cwhvq",
    "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "revision": git_rev,
    "target": f"{arch}-unknown-linux-gnu",
    "features": features.split(","),
    "interpreter_path": str(interp_path),
    "interpreter_sha256": interp_sha,
    "libc_path": str(libc_path),
    "libc_sha256": libc_sha,
    "fixture_path": str(fixture_src.relative_to(repo_root)),
    "fixture_sha256": fixture_sha,
    "headers_dir": "include",
    "case_counts": {
        "total": len(records),
        "passed": passed,
        "failed": failed,
        "unrun": unrun,
    },
    "expected_outcome": "all_standalone_abi_versioned_loader_cases_pass",
    "observed_outcome": "pass" if failed == 0 and unrun == 0 else "fail",
    "first_divergence": first_divergence,
    "replay_command": (
        f"bash scripts/check_ucr10_standalone_abi_loader.sh "
        f"--interpreter {rel_or_abs(interp_path)} "
        f"--libc {rel_or_abs(libc_path)}"
    ),
    "status": "pass" if failed == 0 and unrun == 0 else "fail",
}
report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

print(
    f"UCR-10 standalone ABI & versioned loader gate: "
    f"passed={passed} failed={failed} unrun={unrun} status={report['status']}"
)
if failed > 0:
    print(f"FIRST_DIVERGENCE: {first_divergence}", file=sys.stderr)
    for rec in records:
        if rec["status"] != "pass":
            print(f"  FAIL {rec['case_id']}: {rec['observed_outcome']} {rec['details']}", file=sys.stderr)
    sys.exit(1)
PY
