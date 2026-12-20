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
SOURCE_COMMIT=""

while [ "$#" -gt 0 ]; do
    case "$1" in
        --interpreter) INTERP="$2"; shift 2 ;;
        --libc) LIBC="$2"; shift 2 ;;
        --report) REPORT="$2"; shift 2 ;;
        --log) LOG="$2"; shift 2 ;;
        --features) FEATURES="$2"; shift 2 ;;
        --source-commit) SOURCE_COMMIT="$2"; shift 2 ;;
        -h|--help)
            echo "usage: $0 [--interpreter path] [--libc path] [--report path] [--log path] [--features list] [--source-commit sha]"
            exit 0
            ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
done

mkdir -p "$(dirname "$REPORT")" "$(dirname "$LOG")"

python3 - "$REPO_ROOT" "$INTERP" "$LIBC" "$REPORT" "$LOG" "$FEATURES" "$SOURCE_COMMIT" <<'PY'
from __future__ import annotations

import hashlib
import json
import os
import pathlib
import platform
import re
import shlex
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
    try:
        proc = subprocess.run(argv, cwd=cwd or repo_root, env=cmd_env, capture_output=True,
                              text=True, errors="replace", timeout=timeout, check=False)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return {"exit_code": None, "stdout": "", "stderr": redact(str(exc)),
                "duration_ms": int((time.monotonic() - t0) * 1000)}
    return {
        "exit_code": proc.returncode,
        "stdout": redact(proc.stdout),
        "stderr": redact(proc.stderr),
        "duration_ms": int((time.monotonic() - t0) * 1000),
    }


# An RCH source sync can leave the worker's .git pointing at an older tree.
git_rev = sys.argv[7] or run_cmd(["git", "rev-parse", "HEAD"])["stdout"].strip()
if not re.fullmatch(r"[a-f0-9]{40}", git_rev):
    sys.exit("need a Git checkout or --source-commit with a full commit SHA")

arch = platform.machine()
cc = os.environ.get("CC", "cc")

records: list[dict] = []
first_divergence: str | None = None


def add_case(case_id: str, expected: str, observed: str, status: str, exit_code: int | None, duration_ms: int, details: dict) -> None:
    global first_divergence
    if status != "pass" and first_divergence is None:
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


def finish() -> None:
    counts = {key: sum(r["status"] == status for r in records)
              for key, status in (("passed", "pass"), ("failed", "fail"), ("unrun", "unrun"))}
    outcome = "fail" if counts["failed"] or counts["unrun"] else "pass"
    with log_path.open("w", encoding="utf-8") as fh:
        for rec in records:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
    report = {
        "schema_version": "ucr10_standalone_abi_loader.v1",
        "bead": "bd-fos-ucr-10-ib7",
        "downstream_ref": "frankenos/fos-cwhvq",
        "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
        "revision": git_rev,
        "revision_source": "caller" if sys.argv[7] else "git",
        "target": f"{arch}-unknown-linux-gnu",
        "features": features.split(","),
        "interpreter_path": str(interp_path),
        "libc_path": str(libc_path),
        "fixture_path": str(fixture_src.relative_to(repo_root)),
        "headers_dir": "include",
        "case_counts": {"total": len(records), **counts},
        "expected_outcome": "all_standalone_abi_versioned_loader_cases_pass",
        "observed_outcome": outcome,
        "first_divergence": first_divergence,
        "replay_command": shlex.join([
            "bash", "scripts/check_ucr10_standalone_abi_loader.sh",
            "--interpreter", rel_or_abs(interp_path), "--libc", rel_or_abs(libc_path),
            "--features", features,
        ]),
        "status": outcome,
    }
    for label, path in (("interpreter", interp_path), ("libc", libc_path), ("fixture", fixture_src),
                        ("gate", repo_root / "scripts/check_ucr10_standalone_abi_loader.sh")):
        report[f"{label}_sha256"] = sha256_file(path) if path.is_file() else None
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"UCR-10 standalone ABI & versioned loader gate: passed={counts['passed']} "
          f"failed={counts['failed']} unrun={counts['unrun']} status={outcome}")
    if outcome == "fail":
        print(f"FIRST_DIVERGENCE: {first_divergence}", file=sys.stderr)
        for rec in records:
            if rec["status"] != "pass":
                print(f"  {rec['status'].upper()} {rec['case_id']}: {rec['observed_outcome']} "
                      f"{rec['details']}", file=sys.stderr)
    sys.exit(int(outcome == "fail"))


missing = [f"{label}:{p}" for label, p in (("interpreter", interp_path), ("libc", libc_path),
                                           ("fixture", fixture_src), ("link_driver", link_driver))
           if not p.is_file()]
if not include_dir.is_dir():
    missing.append(f"include_dir:{include_dir}")
inc = run_cmd([cc, "-print-file-name=include"])
gcc_inc = inc["stdout"].strip()
if inc["exit_code"] != 0 or not gcc_inc:
    missing.append(f"compiler_include:{inc['stderr']}")
if missing:
    add_case("artifact_preflight", "all_present", ",".join(missing), "fail", 2, 0, {"missing": missing})
    for name in (
        "standalone_elf_hardening_and_verdef", "reuse_ld_versions_gate", "reuse_ld_c_start_gate",
        "build_versioned_plugin_dso", "compile_consumer_nostdinc_headers",
        "link_standalone_consumer_zero_host_libc", "run_standalone_consumer_strict",
        "run_standalone_consumer_hardened", "build_version_controls",
        "matching_symbol_version_invokes_constructor_main_target",
        "negative_wrong_symbol_version_fails_before_invocation",
        "build_image_companion_controls", "image_companion_startup",
        "image_companion_late_load", "image_companion_wrong_version",
    ):
        add_case(name, "pass", "missing prerequisite", "unrun", None, 0,
                 {"blocked_by": "artifact_preflight"})
    finish()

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
        if not ok_link or not consumer_bin.exists() or r_plug["exit_code"] != 0 or not plugin_so.exists():
            blocker = "link_standalone_consumer_zero_host_libc" if not ok_link else "build_versioned_plugin_dso"
            add_case(
                f"run_standalone_consumer_{mode}",
                "exit_0_and_UCR10_STANDALONE_PASS",
                f"unrun_blocked_by_{blocker}",
                "unrun",
                None,
                0,
                {"mode": mode, "blocked_by": blocker},
            )
            continue
        stdio_tmp = work / f"stdio_{mode}.txt"
        r_run = run_cmd(
            [str(consumer_bin), str(plugin_so), str(stdio_tmp)],
            env={"FRANKENLIBC_MODE": mode},
        )
        expected_line = "UCR10_STANDALONE_PASS maps=clean threads=912 v1=105 v2=205 def=205 wrong_err=present"
        ok_run = r_run["exit_code"] == 0 and r_run["stdout"].splitlines() == [expected_line]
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
    # Keep both providers identical apart from their version script. Write
    # directly to the captured pipe so even a premature constructor before
    # libc initialization leaves a trace. The matching run proves all three
    # markers work with this loader, binary and execution environment.
    provider = work / "prov.c"
    provider.write_text(
        """
static void mark(const char *p) {
#if defined(__x86_64__)
    long result;
    __asm__ volatile("syscall" : "=a"(result) : "a"(1L), "D"(1L), "S"(p), "d"(1L) : "rcx", "r11", "memory");
#elif defined(__aarch64__)
    register long n __asm__("x8") = 64;
    register long a0 __asm__("x0") = 1;
    register const char *a1 __asm__("x1") = p;
    register long a2 __asm__("x2") = 1;
    __asm__ volatile("svc 0" : "+r"(a0) : "r"(n), "r"(a1), "r"(a2) : "memory");
#else
#error Unsupported standalone ABI
#endif
}
__attribute__((constructor)) static void init(void) { mark("C"); }
int target_fn(void) { mark("T"); return 77; }
""",
        encoding="utf-8",
    )
    def build_providers(soname):
        steps = {}
        for directory, version in ((good_dir, "VER_GOOD"), (wrong_dir, "VER_BAD")):
            version_map = directory / f"{soname}.map"
            version_map.write_text(version + " { global: target_fn; local: *; };\n", encoding="utf-8")
            steps[version] = run_cmd([
                cc, "-std=gnu11", "-O2", "-fPIC", "-shared", "-nostdlib",
                str(provider), f"-Wl,-soname,{soname},--version-script,{version_map}",
                "-o", str(directory / soname),
            ])
        return steps

    def check_build(case, steps):
        errors = {name: r["stderr"][-400:] for name, r in steps.items() if r["exit_code"] != 0}
        add_case(case, "providers and consumers linked",
                 f"failed_steps={list(errors)}", "fail" if errors else "pass",
                 next((r["exit_code"] for r in steps.values() if r["exit_code"] != 0), 0),
                 sum(r["duration_ms"] for r in steps.values()), errors)
        return case if errors else None

    def check_markers(case, blocker, binary, library, runtime, code, markers, stderr, *args):
        expected = f"exit={code} markers={markers!r} stderr={stderr!r}"
        if blocker:
            add_case(case, expected, "version control build failed", "unrun", None, 0,
                     {"blocked_by": blocker})
            return
        result = run_cmd([
            str(interp_path), "--library-path", f"{library.parent}:{runtime}", str(binary), *map(str, args),
        ])
        observed = f"exit={result['exit_code']} markers={result['stdout']!r} stderr={result['stderr']!r}"
        ok = (result["exit_code"], result["stdout"], result["stderr"]) == (code, markers, stderr)
        add_case(case, expected, observed, "pass" if ok else "fail", result["exit_code"],
                 result["duration_ms"], {"provider_sha256": sha256_file(library),
                                         "consumer_sha256": sha256_file(binary)})

    builds = build_providers("libucr10_ver.so")
    ver_consumer_c = work / "ver_consumer.c"
    ver_consumer_bin = work / "ver_consumer"
    ver_consumer_c.write_text(
        """
#include <frankenlibc/standalone.h>
extern int target_fn(void);
int main(void) {
    if (write(STDOUT_FILENO, "M", 1) != 1) return 2;
    return target_fn() == 77 ? 0 : 1;
}
""",
        encoding="utf-8",
    )
    ver_consumer_obj = work / "ver_consumer.o"
    builds["compile"] = run_cmd([
        cc, "-std=gnu11", "-O2", "-fPIE", "-nostdinc", "-isystem", gcc_inc,
        "-I", str(include_dir), "-c", str(ver_consumer_c), "-o", str(ver_consumer_obj),
    ])
    builds["link"] = run_cmd([
        "python3", str(link_driver),
        "--interpreter", str(interp_path),
        "--libc", str(libc_path),
        "--library", str(good_dir / "libucr10_ver.so"),
        "-o", str(ver_consumer_bin),
        "--", str(ver_consumer_obj),
    ])
    blocker = check_build("build_version_controls", builds)
    diagnostic = "ld-frankenlibc: missing version VER_GOOD in libucr10_ver.so\n"
    for case, directory, code, markers, stderr in (
        ("matching_symbol_version_invokes_constructor_main_target", good_dir, 0, "CMT", ""),
        ("negative_wrong_symbol_version_fails_before_invocation", wrong_dir, 127, "", diagnostic),
    ):
        check_markers(case, blocker, ver_consumer_bin, directory / "libucr10_ver.so",
                      libc_path.parent, code, markers, stderr)

    # 6. A separate image provider must retain its own handle and versions.
    # Use an isolated directory so a WS8 link beside the input cannot
    # accidentally supply the missing provider in the NOLOAD control.
    runtime = work / "runtime"
    runtime.mkdir()
    replacement = runtime / libc_path.name
    shutil.copy2(libc_path, replacement)
    alias = runtime / "libcrypt.so.2"
    alias.symlink_to(replacement.name)
    companion = "libcrypt.so.1"
    image_c = work / "image.c"
    image_c.write_text(
        """
#include <frankenlibc/standalone.h>
#if STARTUP
extern int target_fn(void);
#endif
int main(int argc, char **argv) {
    if (argc != 3 || write(STDOUT_FILENO, "M", 1) != 1) return 1;
    int probe = RTLD_NOW | RTLD_NOLOAD;
    void *self = dlopen(NULL, RTLD_NOW);
    if (!self || dlopen(argv[2], probe) != self || dlopen("libcrypt.so.2", probe) != self)
        return 2;
    void *handle = dlopen("libcrypt.so.1", probe);
#if STARTUP
    if (!handle || handle == self || dlopen(argv[1], probe) != handle) return 3;
#else
    if (handle) return 4;
    (void)dlerror();
    handle = dlopen(argv[1], RTLD_NOW);
    if (!handle || handle == self || dlopen("libcrypt.so.1", probe) != handle) return 5;
#endif
    void *fn = dlvsym(handle, "target_fn", "VER_GOOD");
    if (!fn || dlsym(handle, "target_fn") != fn) return 6;
    (void)dlerror();
    if (dlvsym(handle, "target_fn", "VER_BAD") || !dlerror()) return 7;
#if STARTUP
    if (fn != (void *)target_fn) return 8;
#endif
    return ((int (*)(void))fn)() == 77 ? 0 : 9;
}
""",
        encoding="utf-8",
    )
    builds = build_providers(companion)
    for name, startup in (("startup", True), ("late_load", False)):
        obj = work / f"{name}.o"
        builds[f"compile_{name}"] = run_cmd([
            cc, "-std=gnu11", "-O2", "-fPIE", "-nostdinc", "-isystem", gcc_inc,
            "-I", str(include_dir), f"-DSTARTUP={int(startup)}", "-c", str(image_c), "-o", str(obj),
        ])
        builds[f"link_{name}"] = run_cmd([
            "python3", str(link_driver), "--interpreter", str(interp_path), "--libc", str(replacement),
            *(["--library", str(good_dir / companion)] if startup else []),
            "-o", str(work / name), "--", str(obj),
        ])
    blocker = check_build("build_image_companion_controls", builds)
    for case, binary, directory, code, markers, stderr in (
        ("image_companion_startup", "startup", good_dir, 0, "CMT", ""),
        ("image_companion_late_load", "late_load", good_dir, 0, "MCT", ""),
        ("image_companion_wrong_version", "startup", wrong_dir, 127, "",
         f"ld-frankenlibc: missing version VER_GOOD in {companion}\n"),
    ):
        check_markers(case, blocker, work / binary, directory / companion, runtime,
                      code, markers, stderr, directory / companion, alias)
finally:
    shutil.rmtree(work, ignore_errors=True)

finish()
PY
