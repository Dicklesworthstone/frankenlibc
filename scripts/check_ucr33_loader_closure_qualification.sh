#!/usr/bin/env bash
# check_ucr33_loader_closure_qualification.sh — FrankenOS UCR-33 qualification gate (bd-fos-ucr-33-xb3)
# Verifies loader-side closure qualification BEFORE any resolver or initializer runs,
# re-execution requests, strict whole-image vs profiled reachable closure contrast,
# exported allocator interposition detection, and runtime dlopen qualify-before-binding /
# deny-and-learn / opt-in Rung 1.5 isolated adapters.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
INTERP="${UCR33_INTERPRETER:-$REPO_ROOT/target/standalone_rc5/ld-frankenlibc.so}"
LIBC="${UCR33_LIBC:-$REPO_ROOT/target/standalone_rc5/libfrankenlibc_replace.so}"
REPORT="${UCR33_REPORT:-$REPO_ROOT/target/conformance/ucr33_loader_closure_qualification.report.json}"
LOG="${UCR33_LOG:-$REPO_ROOT/target/conformance/ucr33_loader_closure_qualification.log.jsonl}"
FEATURES="${UCR33_FEATURES:-standalone,owned-unwind-stub,owned-tls-cache}"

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

python3 - "$REPO_ROOT" "$INTERP" "$LIBC" "$REPORT" "$LOG" "$FEATURES" "$0" <<'PY'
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
script_path = pathlib.Path(sys.argv[7]).resolve()

include_dir = repo_root / "include"
link_driver = repo_root / "scripts" / "link_standalone.py"


def rel_or_abs(p: pathlib.Path) -> str:
    try:
        return str(p.relative_to(repo_root))
    except ValueError:
        return str(p)


def must_build(argv: list[str], label: str) -> None:
    res = run_cmd(argv)
    if res["exit_code"] != 0:
        raise RuntimeError(f"fixture build failed ({label}): exit={res['exit_code']} stderr={res['stderr']}")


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
    for k in list(cmd_env.keys()):
        if k.startswith("FRANKENLIBC_"):
            cmd_env.pop(k, None)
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
        "trace_id": f"ucr33::{case_id}",
        "bead_id": "bd-fos-ucr-33-xb3",
        "downstream_ref": "frankenos/fos-hx9zr",
        "case_id": case_id,
        "expected_outcome": expected,
        "observed_outcome": observed,
        "status": status,
        "exit_code": exit_code,
        "duration_ms": duration_ms,
        "details": details,
    })


def write_sentinel_c_helper(sentinel_path: pathlib.Path) -> str:
    return f"""
static void touch_sentinel(void) {{
    const char *p = "{sentinel_path}";
#if defined(__x86_64__)
    long fd;
    __asm__ volatile("syscall" : "=a"(fd) : "a"(257L), "D"(-100L), "S"(p), "d"(0101L), "r"((long)0644) : "rcx", "r11", "memory");
    if (fd >= 0) {{
        __asm__ volatile("syscall" :: "a"(3L), "D"(fd) : "rcx", "r11", "memory");
    }}
#elif defined(__aarch64__)
    register long n __asm__("x8") = 56;
    register long a0 __asm__("x0") = -100;
    register const char *a1 __asm__("x1") = p;
    register long a2 __asm__("x2") = 0101;
    register long a3 __asm__("x3") = 0644;
    __asm__ volatile("svc 0" : "+r"(a0) : "r"(n), "r"(a1), "r"(a2), "r"(a3) : "memory");
    if (a0 >= 0) {{
        register long cn __asm__("x8") = 57;
        __asm__ volatile("svc 0" : "+r"(a0) : "r"(cn) : "memory");
    }}
#endif
}}
"""


interp_sha = sha256_file(interp_path)
libc_sha = sha256_file(libc_path)
script_sha = sha256_file(script_path)

work = pathlib.Path(tempfile.mkdtemp(prefix="frankenlibc-ucr33-"))
try:
    # Build 1: Unqualified startup plugin with detectable constructor
    s_unqual = work / "unqualified_ctor.sentinel"
    unqual_c = work / "unqual.c"
    unqual_so = work / "libucr33_unqualified.so"
    unqual_c.write_text(
        write_sentinel_c_helper(s_unqual)
        + """
__attribute__((constructor)) static void unqual_init(void) { touch_sentinel(); }
int ucr33_unqual_value(void) { return 42; }
""",
        encoding="utf-8",
    )
    must_build([cc, "-std=gnu11", "-O2", "-fPIC", "-shared", "-nostdlib", str(unqual_c), "-Wl,-soname,libucr33_unqualified.so", "-o", str(unqual_so)], "unqual_so")

    # Build 2: Profiled reachable plugin (allowed only in reachable mode, refused in strict whole-image mode)
    s_prof = work / "profiled_ctor.sentinel"
    prof_c = work / "profiled.c"
    prof_so = work / "libucr33_profiled.so"
    prof_c.write_text(
        write_sentinel_c_helper(s_prof)
        + """
__attribute__((constructor)) static void prof_init(void) { touch_sentinel(); }
int ucr33_profiled_value(void) { return 77; }
""",
        encoding="utf-8",
    )
    must_build([cc, "-std=gnu11", "-O2", "-fPIC", "-shared", "-nostdlib", str(prof_c), "-Wl,-soname,libucr33_profiled.so", "-o", str(prof_so)], "prof_so")

    # Build 3: Interposing allocator DSO exporting malloc/free + detectable constructor
    s_alloc = work / "alloc_ctor.sentinel"
    alloc_c = work / "alloc_interpose.c"
    alloc_so = work / "libucr33_alloc_interpose.so"
    alloc_c.write_text(
        write_sentinel_c_helper(s_alloc)
        + """
static unsigned char bump_arena[65536];
static unsigned long bump_off = 0;
__attribute__((constructor)) static void alloc_init(void) { touch_sentinel(); }
void *malloc(unsigned long sz) {
    unsigned long aligned = (sz + 15UL) & ~15UL;
    if (aligned == 0) aligned = 16;
    if (bump_off + aligned > sizeof(bump_arena)) return (void *)0;
    void *p = &bump_arena[bump_off];
    bump_off += aligned;
    return p;
}
void free(void *ptr) { (void)ptr; }
int ucr33_alloc_tag(void) { return 909; }
""",
        encoding="utf-8",
    )
    must_build([cc, "-std=gnu11", "-O2", "-fPIC", "-shared", "-nostdlib", str(alloc_c), "-Wl,-soname,libucr33_alloc_interpose.so", "-o", str(alloc_so)], "alloc_so")

    # Build 4: Spoofed-SONAME DSO (link against normal SONAME, then replace on disk with DT_SONAME=libc.so.6!)
    s_spoof = work / "spoof_ctor.sentinel"
    spoof_c = work / "spoof.c"
    spoof_so = work / "libucr33_spoof_libc.so"
    spoof_c.write_text(
        write_sentinel_c_helper(s_spoof)
        + """
__attribute__((constructor)) static void spoof_init(void) { touch_sentinel(); }
int ucr33_spoof_value(void) { return 1337; }
""",
        encoding="utf-8",
    )
    must_build([cc, "-std=gnu11", "-O2", "-fPIC", "-shared", "-nostdlib", str(spoof_c), "-Wl,-soname,libucr33_spoof_libc.so", "-o", str(spoof_so)], "spoof_so_link_stub")

    # Helper to build a standalone consumer linking a chosen DSO
    def build_consumer(name: str, sym: str, dso: pathlib.Path) -> pathlib.Path:
        c_path = work / f"{name}.c"
        o_path = work / f"{name}.o"
        b_path = work / name
        c_path.write_text(
            f"""
#include <frankenlibc/standalone.h>
extern int {sym}(void);
int main(void) {{
    int v = {sym}();
    printf("UCR33_OK:%s=%d\\n", "{name}", v);
    fflush(stdout);
    return 0;
}}
""",
            encoding="utf-8",
        )
        must_build([cc, "-std=gnu11", "-O2", "-fPIE", "-nostdinc", "-I", str(include_dir), "-isystem", gcc_inc, "-c", str(c_path), "-o", str(o_path)], f"cc_{name}")
        must_build(["python3", str(link_driver), "--interpreter", str(interp_path), "--libc", str(libc_path), "--library", str(dso), "-o", str(b_path), "--", str(o_path)], f"link_{name}")
        return b_path

    bin_unqual = build_consumer("app_unqual", "ucr33_unqual_value", unqual_so)
    bin_prof = build_consumer("app_prof", "ucr33_profiled_value", prof_so)
    bin_alloc = build_consumer("app_alloc", "ucr33_alloc_tag", alloc_so)
    bin_spoof = build_consumer("app_spoof", "ucr33_spoof_value", spoof_so)
    # Now overwrite spoof_so on disk with DT_SONAME=libc.so.6 so DT_NEEDED loads it while its SONAME spoofs libc.so.6!
    must_build([cc, "-std=gnu11", "-O2", "-fPIC", "-shared", "-nostdlib", str(spoof_c), "-Wl,-soname,libc.so.6", "-o", str(spoof_so)], "spoof_so_soname_libc")

    allowlist = work / "closure.allowlist"
    allowlist.write_text(
        """# UCR-33 closure profile
reachable:libucr33_profiled.so
strict:libucr33_alloc_interpose.so
adapter:libucr33_dl_adapted.so
""",
        encoding="utf-8",
    )

    # Case 1: Startup unqualified plugin refused BEFORE initializer runs + re-exec request emitted (exit 86)
    deny_log_1 = work / "deny_1.jsonl"
    reexec_req_1 = work / "reexec_1.jsonl"
    r1 = run_cmd(
        [str(bin_unqual)],
        env={
            "FRANKENLIBC_CLOSURE_MODE": "reachable",
            "FRANKENLIBC_CLOSURE_ALLOWLIST": str(allowlist),
            "FRANKENLIBC_CLOSURE_DENY_LEARN_LOG": str(deny_log_1),
            "FRANKENLIBC_CLOSURE_REEXEC_REQUEST": str(reexec_req_1),
        },
    )
    deny1_txt = deny_log_1.read_text(encoding="utf-8") if deny_log_1.exists() else ""
    reexec1_txt = reexec_req_1.read_text(encoding="utf-8") if reexec_req_1.exists() else ""
    ok1 = (
        r1["exit_code"] == 86
        and not s_unqual.exists()
        and '"event":"loader_closure_refused"' in deny1_txt
        and '"initializers_run":0' in deny1_txt
        and '"event":"loader_reexec_request"' in reexec1_txt
        and '"resolvers_run":0' in reexec1_txt
    )
    add_case(
        "startup_unqualified_refused_before_init_with_reexec_request",
        "exit=86,sentinel=False,reexec_request_and_deny_logged_with_0_inits",
        f"exit={r1['exit_code']},sentinel={s_unqual.exists()}",
        "pass" if ok1 else "fail",
        r1["exit_code"],
        r1["duration_ms"],
        {"stderr": r1["stderr"][-300:], "deny_log": deny1_txt.strip(), "reexec_req": reexec1_txt.strip()},
    )

    # Case 2: Startup re-execution direct execve handoff BEFORE initializer runs
    reexec_handler = work / "reexec_handler.sh"
    reexec_handler.write_text("#!/usr/bin/env bash\necho UCR33_REEXEC_HANDLER_INVOKED\nexit 0\n", encoding="utf-8")
    reexec_handler.chmod(0o755)
    r2 = run_cmd(
        [str(bin_unqual)],
        env={
            "FRANKENLIBC_CLOSURE_MODE": "strict",
            "FRANKENLIBC_CLOSURE_ALLOWLIST": str(allowlist),
            "FRANKENLIBC_CLOSURE_REEXEC_EXEC": str(reexec_handler),
        },
    )
    ok2 = r2["exit_code"] == 0 and "UCR33_REEXEC_HANDLER_INVOKED" in r2["stdout"] and not s_unqual.exists()
    add_case(
        "startup_reexec_execve_handoff_before_init",
        "exit=0,handler_invoked,sentinel=False",
        f"exit={r2['exit_code']},sentinel={s_unqual.exists()},stdout={r2['stdout'].strip()}",
        "pass" if ok2 else "fail",
        r2["exit_code"],
        r2["duration_ms"],
        {"stderr": r2["stderr"][-300:]},
    )

    # Case 3: Contrast strict whole-image (REFUSED, 0 inits) vs profiled reachable (ADMITTED, init runs)
    r3_strict = run_cmd(
        [str(bin_prof)],
        env={
            "FRANKENLIBC_CLOSURE_MODE": "strict",
            "FRANKENLIBC_CLOSURE_ALLOWLIST": str(allowlist),
        },
    )
    strict_blocked_no_init = (r3_strict["exit_code"] == 127) and (not s_prof.exists())
    r3_reach = run_cmd(
        [str(bin_prof)],
        env={
            "FRANKENLIBC_CLOSURE_MODE": "reachable",
            "FRANKENLIBC_CLOSURE_ALLOWLIST": str(allowlist),
        },
    )
    reach_admitted_and_ran = (r3_reach["exit_code"] == 0) and ("UCR33_OK:app_prof=77" in r3_reach["stdout"]) and s_prof.exists()
    ok3 = strict_blocked_no_init and reach_admitted_and_ran
    add_case(
        "contrast_strict_whole_image_vs_profiled_reachable_closure",
        "strict_exit=127_no_init,reachable_exit=0_init_ran",
        f"strict_exit={r3_strict['exit_code']}_ok={strict_blocked_no_init},reach_exit={r3_reach['exit_code']}_ok={reach_admitted_and_ran}",
        "pass" if ok3 else "fail",
        0 if ok3 else 1,
        r3_strict["duration_ms"] + r3_reach["duration_ms"],
        {"strict_stderr": r3_strict["stderr"][-250:], "reach_stdout": r3_reach["stdout"].strip()},
    )

    # Case 4: Interposing allocator detected and refused under Deny policy (0 inits), detected & allowed under Observe
    alloc_log = work / "alloc_detect.jsonl"
    r4_deny = run_cmd(
        [str(bin_alloc)],
        env={
            "FRANKENLIBC_CLOSURE_MODE": "strict",
            "FRANKENLIBC_CLOSURE_ALLOWLIST": str(allowlist),
            "FRANKENLIBC_ALLOCATOR_INTERPOSE_POLICY": "deny",
            "FRANKENLIBC_CLOSURE_DENY_LEARN_LOG": str(alloc_log),
        },
    )
    alloc_deny_ok = (r4_deny["exit_code"] == 127) and (not s_alloc.exists())
    alloc_log_txt = alloc_log.read_text(encoding="utf-8") if alloc_log.exists() else ""
    alloc_detected_in_log = ('"event":"loader_allocator_interposition"' in alloc_log_txt) and ('"symbol":"malloc"' in alloc_log_txt)

    r4_obs = run_cmd(
        [str(bin_alloc)],
        env={
            "FRANKENLIBC_CLOSURE_MODE": "strict",
            "FRANKENLIBC_CLOSURE_ALLOWLIST": str(allowlist),
            "FRANKENLIBC_ALLOCATOR_INTERPOSE_POLICY": "observe",
            "FRANKENLIBC_CLOSURE_DENY_LEARN_LOG": str(alloc_log),
        },
    )
    alloc_obs_ok = (r4_obs["exit_code"] == 0) and ("UCR33_OK:app_alloc=909" in r4_obs["stdout"]) and s_alloc.exists() and ("allocator_interposition detected" in r4_obs["stderr"])
    ok4 = alloc_deny_ok and alloc_detected_in_log and alloc_obs_ok
    add_case(
        "detect_and_govern_exported_allocator_interposition",
        "deny_exit=127_no_init_logged,observe_exit=0_warned",
        f"deny_ok={alloc_deny_ok},logged={alloc_detected_in_log},observe_ok={alloc_obs_ok}",
        "pass" if ok4 else "fail",
        0 if ok4 else 1,
        r4_deny["duration_ms"] + r4_obs["duration_ms"],
        {"deny_stderr": r4_deny["stderr"][-250:], "obs_stderr": r4_obs["stderr"][-250:]},
    )

    # Case 5: Runtime dlopen qualify-before-binding, deny-and-learn miss (0 inits), and opt-in Rung 1.5 isolated adapter
    s_dl_miss = work / "dl_miss_ctor.sentinel"
    s_dl_adapt = work / "dl_adapt_ctor.sentinel"
    dl_miss_c = work / "dl_miss.c"
    dl_miss_so = work / "libucr33_dl_unqualified.so"
    dl_miss_c.write_text(
        write_sentinel_c_helper(s_dl_miss)
        + """
__attribute__((constructor)) static void dl_miss_init(void) { touch_sentinel(); }
int ucr33_dl_secret(void) { return 666; }
""",
        encoding="utf-8",
    )
    must_build([cc, "-std=gnu11", "-O2", "-fPIC", "-shared", "-nostdlib", str(dl_miss_c), "-Wl,-soname,libucr33_dl_unqualified.so", "-o", str(dl_miss_so)], "dl_miss_so")

    dl_adapt_c = work / "dl_adapt.c"
    dl_adapt_so = work / "libucr33_dl_adapted.so"
    dl_adapt_c.write_text(
        write_sentinel_c_helper(s_dl_adapt)
        + """
__attribute__((constructor)) static void dl_adapt_init(void) { touch_sentinel(); }
int ucr33_adapted_fn(void) { return 315; }
""",
        encoding="utf-8",
    )
    must_build([cc, "-std=gnu11", "-O2", "-fPIC", "-shared", "-nostdlib", str(dl_adapt_c), "-Wl,-soname,libucr33_dl_adapted.so", "-o", str(dl_adapt_so)], "dl_adapt_so")

    dl_host_c = work / "dl_host.c"
    dl_host_o = work / "dl_host.o"
    dl_host_bin = work / "dl_host"
    dl_host_c.write_text(
        """
#include <frankenlibc/standalone.h>
typedef int (*fn_t)(void);
int main(int argc, char **argv) {
    if (argc < 3) return 2;
    const char *miss_so = argv[1];
    const char *adapt_so = argv[2];
    void *h_miss = dlopen(miss_so, RTLD_NOW | RTLD_GLOBAL);
    const char *err_miss = dlerror();
    if (h_miss != NULL) {
        fprintf(stderr, "FAIL: unqualified dlopen was admitted\\n");
        return 10;
    }
    void *h_adapt = dlopen(adapt_so, RTLD_NOW | RTLD_GLOBAL);
    if (!h_adapt) {
        fprintf(stderr, "FAIL: rung15 adapted dlopen failed: %s\\n", dlerror());
        return 11;
    }
    fn_t f = (fn_t)dlsym(h_adapt, "ucr33_adapted_fn");
    if (!f || f() != 315) {
        fprintf(stderr, "FAIL: adapted symbol call failed\\n");
        return 12;
    }
    void *leaked = dlsym(RTLD_DEFAULT, "ucr33_adapted_fn");
    if (leaked != NULL) {
        fprintf(stderr, "FAIL: rung15 isolated symbol leaked into global RTLD_DEFAULT\\n");
        return 13;
    }
    /* Reopening the adapted DSO with RTLD_GLOBAL must NOT promote it into global scope! */
    void *h_reopen = dlopen(adapt_so, RTLD_NOW | RTLD_GLOBAL);
    if (h_reopen != NULL) {
        void *leaked_after = dlsym(RTLD_DEFAULT, "ucr33_adapted_fn");
        dlclose(h_reopen);
        if (leaked_after != NULL) {
            fprintf(stderr, "FAIL: rung15 reopen promoted isolated symbol into RTLD_DEFAULT\\n");
            return 14;
        }
    }
    /* Negative control: spoofing DT_SONAME=libc.so.6 via dlopen must still be denied! */
    if (argc >= 4) {
        void *h_spoof = dlopen(argv[3], RTLD_NOW | RTLD_LOCAL);
        if (h_spoof != NULL) {
            fprintf(stderr, "FAIL: spoofed DT_SONAME=libc.so.6 bypassed dlopen qualification\\n");
            dlclose(h_spoof);
            return 15;
        }
    }
    dlclose(h_adapt);
    printf("UCR33_DLOPEN_PASS miss_err=%s isolated=1\\n", err_miss ? err_miss : "none");
    fflush(stdout);
    return 0;
}
""",
        encoding="utf-8",
    )
    must_build([cc, "-std=gnu11", "-O2", "-fPIE", "-nostdinc", "-I", str(include_dir), "-isystem", gcc_inc, "-c", str(dl_host_c), "-o", str(dl_host_o)], "dl_host_o")
    must_build(["python3", str(link_driver), "--interpreter", str(interp_path), "--libc", str(libc_path), "-o", str(dl_host_bin), "--", str(dl_host_o)], "dl_host_bin")

    dl_log = work / "dl_deny_learn.jsonl"
    r5 = run_cmd(
        [str(dl_host_bin), str(dl_miss_so), str(dl_adapt_so), str(spoof_so)],
        env={
            "FRANKENLIBC_CLOSURE_MODE": "reachable",
            "FRANKENLIBC_CLOSURE_ALLOWLIST": str(allowlist),
            "FRANKENLIBC_CLOSURE_DENY_LEARN_LOG": str(dl_log),
            "FRANKENLIBC_RUNG15_ADAPTER": "1",
        },
    )
    dl_log_txt = dl_log.read_text(encoding="utf-8") if dl_log.exists() else ""
    ok5 = (
        r5["exit_code"] == 0
        and "UCR33_DLOPEN_PASS" in r5["stdout"]
        and not s_dl_miss.exists()
        and not s_spoof.exists()
        and s_dl_adapt.exists()
        and '"event":"dlopen_closure_denied"' in dl_log_txt
        and '"event":"dlopen_rung15_isolated_adapter"' in dl_log_txt
    )
    add_case(
        "dlopen_qualify_before_binding_deny_learn_and_rung15_adapter",
        "miss_and_spoof_denied_0_inits_logged,rung15_adapter_isolated_no_global_leak",
        f"exit={r5['exit_code']},miss_sentinel={s_dl_miss.exists()},spoof_sentinel={s_spoof.exists()},adapt_sentinel={s_dl_adapt.exists()}",
        "pass" if ok5 else "fail",
        r5["exit_code"],
        r5["duration_ms"],
        {"stdout": r5["stdout"].strip(), "stderr": r5["stderr"][-300:], "log": dl_log_txt.strip()},
    )

    # Case 6: Per-action healing policy wired live on ABI boundary (IgnoreDoubleFree=heal vs IgnoreDoubleFree=deny)
    heal_c = work / "heal_policy_probe.c"
    heal_o = work / "heal_policy_probe.o"
    heal_bin = work / "heal_policy_probe"
    heal_c.write_text(
        """
#include <frankenlibc/standalone.h>
int main(void) {
    char *volatile p = (char *)malloc(64);
    if (!p) return 2;
    p[0] = 'x';
    free(p);
    free(p); /* double free: healed under default hardened, aborted under IgnoreDoubleFree=deny */
    printf("UCR33_HEAL_SURVIVED\\n");
    fflush(stdout);
    return 0;
}
""",
        encoding="utf-8",
    )
    must_build([cc, "-std=gnu11", "-O0", "-fno-builtin", "-fPIE", "-nostdinc", "-I", str(include_dir), "-isystem", gcc_inc, "-c", str(heal_c), "-o", str(heal_o)], "heal_o")
    must_build(["python3", str(link_driver), "--interpreter", str(interp_path), "--libc", str(libc_path), "-o", str(heal_bin), "--", str(heal_o)], "heal_bin")

    heal_log_heal = work / "heal_default.jsonl"
    heal_log_deny = work / "heal_deny.jsonl"
    r6_heal = run_cmd(
        [str(heal_bin)],
        env={
            "FRANKENLIBC_MODE": "hardened",
            "FRANKENLIBC_LOG": str(heal_log_heal),
            "FRANKENLIBC_HEALING_ACTION_POLICY": "IgnoreDoubleFree=escalate",
        },
    )
    r6_deny = run_cmd(
        [str(heal_bin)],
        env={
            "FRANKENLIBC_MODE": "hardened",
            "FRANKENLIBC_LOG": str(heal_log_deny),
            "FRANKENLIBC_HEALING_ACTION_POLICY": "IgnoreDoubleFree=deny",
        },
    )
    h_log_txt = heal_log_heal.read_text(encoding="utf-8") if heal_log_heal.exists() else ""
    d_log_txt = heal_log_deny.read_text(encoding="utf-8") if heal_log_deny.exists() else ""
    ok6 = (
        r6_heal["exit_code"] == 0
        and "UCR33_HEAL_SURVIVED" in r6_heal["stdout"]
        and '"action_policy":"escalate"' in h_log_txt
        and '"escalated":true' in h_log_txt
        and r6_deny["exit_code"] != 0
        and "UCR33_HEAL_SURVIVED" not in r6_deny["stdout"]
        and '"action_policy":"deny"' in d_log_txt
        and '"outcome":"deny"' in d_log_txt
    )
    add_case(
        "per_action_healing_policy_escalate_vs_deny_on_abi_boundary",
        "escalate_exit=0_logged_escalated,deny_exit_nonzero_logged_deny",
        f"escalate_exit={r6_heal['exit_code']},deny_exit={r6_deny['exit_code']}",
        "pass" if ok6 else "fail",
        0 if ok6 else 1,
        r6_heal["duration_ms"] + r6_deny["duration_ms"],
        {"escalate_log": h_log_txt.strip()[:400], "deny_log": d_log_txt.strip()[:400]},
    )

    # Case 7: Startup SONAME-spoofing negative control (DT_SONAME=libc.so.6 MUST be refused with 0 inits!)
    spoof_log = work / "spoof_startup.jsonl"
    r7 = run_cmd(
        [str(bin_spoof)],
        env={
            "FRANKENLIBC_CLOSURE_MODE": "strict",
            "FRANKENLIBC_CLOSURE_ALLOWLIST": str(allowlist),
            "FRANKENLIBC_CLOSURE_DENY_LEARN_LOG": str(spoof_log),
        },
    )
    spoof_log_txt = spoof_log.read_text(encoding="utf-8") if spoof_log.exists() else ""
    ok7 = (
        r7["exit_code"] == 127
        and not s_spoof.exists()
        and '"reason":"duplicate_or_spoofed_runtime_dso"' in spoof_log_txt
        and '"initializers_run":0' in spoof_log_txt
    )
    add_case(
        "startup_soname_spoof_libc_refused_before_init",
        "exit=127,sentinel=False,reason=duplicate_or_spoofed_runtime_dso",
        f"exit={r7['exit_code']},sentinel={s_spoof.exists()}",
        "pass" if ok7 else "fail",
        r7["exit_code"],
        r7["duration_ms"],
        {"stderr": r7["stderr"][-300:], "log": spoof_log_txt.strip()},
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
    "schema_version": "ucr33_loader_closure_qualification.v1",
    "bead": "bd-fos-ucr-33-xb3",
    "downstream_ref": "frankenos/fos-hx9zr",
    "generated_at_utc": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
    "revision": git_rev,
    "target": f"{arch}-unknown-linux-gnu",
    "features": features.split(","),
    "interpreter_path": str(interp_path),
    "interpreter_sha256": interp_sha,
    "libc_path": str(libc_path),
    "libc_sha256": libc_sha,
    "fixture_sha256": script_sha,
    "case_counts": {
        "total": len(records),
        "passed": passed,
        "failed": failed,
        "unrun": unrun,
    },
    "expected_outcome": "all_ucr33_loader_closure_qualification_cases_pass",
    "observed_outcome": "pass" if failed == 0 and unrun == 0 else "fail",
    "first_divergence": first_divergence,
    "replay_command": (
        f"bash scripts/check_ucr33_loader_closure_qualification.sh "
        f"--interpreter {rel_or_abs(interp_path)} "
        f"--libc {rel_or_abs(libc_path)}"
    ),
    "status": "pass" if failed == 0 and unrun == 0 else "fail",
}
report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")

print(
    f"UCR-33 loader closure qualification gate: "
    f"passed={passed} failed={failed} unrun={unrun} status={report['status']}"
)
if failed > 0:
    print(f"FIRST_DIVERGENCE: {first_divergence}", file=sys.stderr)
    for rec in records:
        if rec["status"] != "pass":
            print(f"  FAIL {rec['case_id']}: {rec['observed_outcome']} {rec['details']}", file=sys.stderr)
    sys.exit(1)
PY
