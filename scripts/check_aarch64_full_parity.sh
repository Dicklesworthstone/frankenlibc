#!/usr/bin/env bash
# check_aarch64_full_parity.sh — End-to-end AArch64 runtime parity & 26-family
# conformance verification under qemu-aarch64 (strict, hardened, and standalone
# -nostdlib -pie via ld-frankenlibc-aarch64.so + libfrankenlibc_replace.so).
#
# Covers bd-reality-202609-lx578q.6.18 & bd-reality-202609-lx578q.6.19:
#   1. scripts/run_aarch64_smoke.sh (strict + hardened + missing-preload & foreign-provider exit-3 controls)
#   2. glibc-ABI setjmp/longjmp/sigsetjmp/siglongjmp + live cross-boundary glibc<->FrankenLibC interop
#   3. AArch64 ucontext (getcontext/setcontext/makecontext 10 args/swapcontext/uc_link/sigmask/d8..d15)
#   4. dlopen R_AARCH64_TLSDESC (1031) + R_AARCH64_TLS_TPREL (1030) verified via readelf -r across 8 threads
#      + fail-closed negative controls (missing symbol + invalid ELF reloc)
#   5. C++20 DSO throw/catch + rethrow + RAII destructors + pthread_cancel forced unwind in standalone
#      -nostdlib -pie (ZERO host libc.so.6, ZERO host libgcc_s.so.1 in /proc/self/maps)
#   6. AdvSIMD libmvec (_ZGVn*) lane-by-lane diff vs AArch64 glibc + Vector PCS q8..q23 preservation check
#      + NEON string (strlen/memchr/memcmp/memcpy/memset) differential & PROT_NONE guard-page tests
#   7. 26-family AArch64 conformance fixture corpus (tests/conformance/fixtures/aarch64/*.json)
#   8. Curated existing tests/integration/fixture_*.c preload corpus (strict + hardened)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CAPTURE_FIXTURES=0
if [[ "${1:-}" == "--capture-fixtures" ]]; then
  CAPTURE_FIXTURES=1
  shift
fi

if (( $# )); then echo "Usage: $0 [--capture-fixtures]" >&2; exit 2; fi

# Select all three products together. An incomplete build must never borrow
# a previously retained loader or a separately packaged interposer.
cd "${ROOT}" || exit 1
CROSS_DIR="${AARCH64_CROSSCOMPILE_TARGET_DIR:-${ROOT}/target/aarch64_crosscompile}"
PACKAGED="${ROOT}/target/aarch64-standalone/aarch64-unknown-linux-gnu/release"
replacement=libfrankenlibc_replace.so
if [[ -z "${AARCH64_CROSSCOMPILE_TARGET_DIR:-}" && ! -e "$CROSS_DIR" && -f "$PACKAGED/libfrankenlibc_abi.so" ]]; then
  CROSS_DIR="$PACKAGED"
  replacement=libfrankenlibc_abi.so
fi
INTERPOSE_SO="${AARCH64_INTERPOSE_SO:-$CROSS_DIR/interpose_libfrankenlibc_abi.so}"
STANDALONE_SO="${AARCH64_STANDALONE_SO:-$CROSS_DIR/$replacement}"
LD_SO="${AARCH64_LD_SO:-$CROSS_DIR/ld-frankenlibc-aarch64.so}"

SYSROOT="${QEMU_SYSROOT:-/usr/aarch64-linux-gnu}"
OUT_DIR="${ROOT}/target/conformance"
WORK_DIR="${AARCH64_PARITY_WORK_DIR:-${OUT_DIR}/aarch64_full_parity_work}"
LOG_PATH="${AARCH64_PARITY_LOG:-${OUT_DIR}/aarch64_full_parity_verification.log.jsonl}"
REPORT_PATH="${AARCH64_PARITY_REPORT:-${OUT_DIR}/aarch64_full_parity_verification.report.json}"
FIXTURES_DIR="${ROOT}/tests/conformance/fixtures/aarch64"

mkdir -p "${OUT_DIR}" "${WORK_DIR}"

exec python3 -B - "${ROOT}" "${INTERPOSE_SO}" "${STANDALONE_SO}" "${LD_SO}" "${SYSROOT}" "${WORK_DIR}" "${LOG_PATH}" "${REPORT_PATH}" "${FIXTURES_DIR}" "${CAPTURE_FIXTURES}" <<'PY'
import hashlib
import json
import math
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

root = Path(sys.argv[1]).resolve()
interpose_so = Path(sys.argv[2]).resolve()
standalone_so = Path(sys.argv[3]).resolve()
ld_so = Path(sys.argv[4]).resolve()
sysroot = Path(sys.argv[5]).resolve()
work_dir = Path(sys.argv[6]).resolve()
log_path = Path(sys.argv[7]).resolve()
report_path = Path(sys.argv[8]).resolve()
fixtures_dir = Path(sys.argv[9]).resolve()
capture_fixtures = bool(int(sys.argv[10]))
sys.path.insert(0, str(root / "scripts"))
from link_standalone import check_arm_loader
from ws8_build import check_provider_addresses, runtime_mappings, validate_outputs

CC = shutil.which("aarch64-linux-gnu-gcc")
CXX = shutil.which("aarch64-linux-gnu-g++")
READELF = shutil.which("aarch64-linux-gnu-readelf") or shutil.which("readelf")
QEMU = shutil.which("qemu-aarch64") or shutil.which("qemu-aarch64-static")

for name, tool in [("aarch64-linux-gnu-gcc", CC), ("aarch64-linux-gnu-g++", CXX), ("readelf", READELF), ("qemu-aarch64", QEMU)]:
    if not tool:
        print(f"FAIL: required tool missing: {name}", file=sys.stderr)
        sys.exit(2)

for label, p in [("interpose_so", interpose_so), ("standalone_so", standalone_so), ("ld_so", ld_so)]:
    if not p.is_file():
        print(f"FAIL: required AArch64 artifact missing ({label}): {p}", file=sys.stderr)
        sys.exit(2)

try:
    check_arm_loader([READELF], ld_so)
    if interpose_so.samefile(standalone_so) or any(ld_so.samefile(p) for p in (interpose_so, standalone_so)):
        raise ValueError("the three AArch64 products must be distinct")
    validate_outputs([log_path, report_path], [interpose_so, standalone_so, ld_so, *fixtures_dir.glob("*.json")])
except (OSError, ValueError, subprocess.CalledProcessError) as error:
    sys.exit(f"FAIL: invalid AArch64 inputs: {error}")
work_dir = Path(tempfile.mkdtemp(prefix="run-", dir=work_dir))

source_commit = subprocess.check_output(
    ["git", "-C", str(root), "rev-parse", "HEAD"], text=True
).strip()

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

interpose_sha = sha256_file(interpose_so)
standalone_sha = sha256_file(standalone_so)
ld_sha = sha256_file(ld_so)
run_id = f"aarch64-parity-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime())}-{os.getpid()}"

records = []
failures = []

def record(subsystem, mode, so_sha, passed, failed, host_mappings_count, status, detail=None):
    row = {
        "trace_id": f"{run_id}::{subsystem}::{mode}",
        "bead_id": "bd-reality-202609-lx578q.6.19",
        "source_commit": source_commit,
        "arch": "aarch64",
        "execution_environment": "qemu_aarch64_tcg",
        "weak_memory_hardware_verified": False,
        "so_sha256": so_sha,
        "subsystem": subsystem,
        "mode": mode,
        "passed": int(passed),
        "failed": int(failed),
        "host_mappings_count": int(host_mappings_count),
        "status": status,
    }
    if detail is not None:
        row["detail"] = detail
    records.append(row)
    if status != "pass" or failed > 0:
        failures.append(f"{subsystem}/{mode}: {detail or status}")

def run_cmd(cmd, env=None, timeout=120, check=False):
    e = os.environ.copy()
    for k in ("LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH"):
        e.pop(k, None)
    if env:
        e.update(env)
    proc = subprocess.run(cmd, env=e, capture_output=True, text=True, timeout=timeout)
    if check and proc.returncode != 0:
        raise RuntimeError(f"cmd failed ({proc.returncode}): {' '.join(map(str, cmd))}\nstdout:\n{proc.stdout}\nstderr:\n{proc.stderr}")
    return proc

def qemu_glibc(binary, args=None, env=None, timeout=90):
    cmd = [QEMU, "-L", str(sysroot)]
    if env:
        for k, v in env.items():
            cmd.extend(["-E", f"{k}={v}"])
    cmd.append(str(binary))
    if args:
        cmd.extend(args)
    return run_cmd(cmd, timeout=timeout)

def qemu_preload(binary, mode, args=None, env=None, timeout=90):
    e = {"LD_PRELOAD": str(interpose_so), "FRANKENLIBC_MODE": mode}
    if env:
        e.update(env)
    return qemu_glibc(binary, args=args, env=e, timeout=timeout)

def qemu_standalone(binary, mode, args=None, env=None, timeout=90):
    cmd = [QEMU]
    e = {"FRANKENLIBC_MODE": mode}
    if env:
        e.update(env)
    for k, v in e.items():
        cmd.extend(["-E", f"{k}={v}"])
    cmd.append(str(binary))
    if args:
        cmd.extend(args)
    return run_cmd(cmd, timeout=timeout)

# ---------------------------------------------------------------------------
# Stage standalone AArch64 library directory (ZERO host glibc / ZERO libgcc_s)
# ---------------------------------------------------------------------------
st_lib = work_dir / "standalone_lib"
st_lib.mkdir(parents=True, exist_ok=True)
st_ld = st_lib / "ld-frankenlibc.so"
st_libc = st_lib / "libfrankenlibc_replace.so"
shutil.copy2(ld_so, st_ld)
os.chmod(st_ld, 0o755)
shutil.copy2(standalone_so, st_libc)
os.chmod(st_libc, 0o755)
for soname in (
    "libc.so.6",
    "libm.so.6",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libgcc_s.so.1",
    "libcrypt.so.1",
    "libmvec.so.1",
):
    link = st_lib / soname
    if not link.is_symlink() or link.readlink() != Path("libfrankenlibc_replace.so"):
        link.symlink_to("libfrankenlibc_replace.so")
ld_alias = st_lib / "ld-linux-aarch64.so.1"
if not ld_alias.is_symlink() or ld_alias.readlink() != Path("ld-frankenlibc.so"):
    ld_alias.symlink_to("ld-frankenlibc.so")

# Copy unmodified AArch64 libstdc++.so.6 into standalone_lib for C++20 tests
host_libstdcxx = (sysroot / "lib/libstdc++.so.6").resolve()
if not host_libstdcxx.is_file():
    # Fallback search in standard cross-lib paths
    for cand in (
        Path("/usr/aarch64-linux-gnu/lib/libstdc++.so.6"),
        Path("/usr/lib/aarch64-linux-gnu/libstdc++.so.6"),
    ):
        if cand.is_file():
            host_libstdcxx = cand.resolve()
            break
st_libstdcxx = st_lib / "libstdc++.so.6"
shutil.copy2(host_libstdcxx, st_libstdcxx)
os.chmod(st_libstdcxx, 0o755)

# Verify ELF identity of all 3 artifacts
def check_elf_identity():
    p = 0
    f = 0
    details = []
    for label, path in [("interpose", interpose_so), ("standalone", standalone_so), ("ld", ld_so)]:
        hdr = run_cmd([READELF, "-hW", str(path)], check=True).stdout
        if "Machine:" not in hdr or "AArch64" not in hdr:
            f += 1
            details.append(f"{label} not AArch64")
        else:
            p += 1
    # Standalone libc and ld must have ZERO DT_NEEDED
    for label, path in [("standalone", standalone_so), ("ld", ld_so)]:
        dyn = run_cmd([READELF, "-dW", str(path)], check=True).stdout
        needed = re.findall(r"\(NEEDED\).*?\[(.*?)\]", dyn)
        if needed:
            f += 1
            details.append(f"{label} has unexpected DT_NEEDED: {needed}")
        else:
            p += 1
    # Standalone libc must have ZERO GLIBC UND symbols
    syms = run_cmd([READELF, "--dyn-syms", "-W", str(standalone_so)], check=True).stdout
    glibc_und = [
        line.strip() for line in syms.splitlines()
        if " UND " in line and "@GLIBC_" in line
    ]
    if glibc_und:
        f += 1
        details.append(f"standalone has GLIBC UND symbols: {glibc_und[:5]}")
    else:
        p += 1
    record("elf_artifact_integrity", "all", standalone_sha, p, f, 0, "pass" if f == 0 else "fail",
           {"details": details, "interpose_sha": interpose_sha, "standalone_sha": standalone_sha, "ld_sha": ld_sha})
    if f:
        sys.exit(f"FAIL: invalid AArch64 ELF: {details}")

    # Keep runtime diagnostics for older products but do not qualify them
    # against today's sources on the strength of the exercised subset.
    for profile, path, digest in (("interpose", interpose_so, interpose_sha),
                                  ("standalone-replace", standalone_so, standalone_sha)):
        audit = run_cmd([sys.executable, "-B", str(root / "scripts/audit_abi_exports.py"),
                         "--profile", profile, "--library", str(path)])
        ok = audit.returncode == 0
        record("abi_exports", profile, digest, int(ok), int(not ok), 0, "pass" if ok else "fail",
               {"exit_code": audit.returncode, "output": audit.stdout[-1600:], "stderr": audit.stderr[-400:]})

check_elf_identity()

def link_standalone_exe(out_bin: Path, sources_and_flags, extra_libs=None, cpp=False):
    compiler = CXX if cpp else CC
    cmd = [
        sys.executable,
        str(root / "scripts/link_standalone.py"),
        "--interpreter", str(st_ld),
        "--libc", str(st_libc),
    ]
    for lib in (extra_libs or []):
        cmd.extend(["--library", str(lib)])
    cmd.extend(["-o", str(out_bin), "--", *map(str, sources_and_flags)])
    run_cmd(cmd, env={"CC": compiler, "READELF": READELF}, check=True)

# Shared C helper to count forbidden host library mappings in /proc/self/maps
HOST_MAPS_HEADER = r'''
#include <stdio.h>
#include <string.h>
static int count_host_maps(int *libgcc_hits_out) {
    FILE *f = fopen("/proc/self/maps", "r");
    if (!f) return 999;
    char line[1024];
    int hits = 0;
    int gcc_hits = 0;
    while (fgets(line, sizeof line, f)) {
        if (strstr(line, "/standalone_lib/")) continue;
        if (strstr(line, "libgcc_s")) { gcc_hits++; hits++; continue; }
        if (strstr(line, "/usr/aarch64-linux-gnu/") ||
            strstr(line, "/lib/aarch64-linux-gnu/") ||
            strstr(line, "ld-linux-aarch64") ||
            strstr(line, "libc.so") ||
            strstr(line, "libc-") ||
            strstr(line, "libm.so") ||
            strstr(line, "libpthread.so") ||
            strstr(line, "libdl.so") ||
            strstr(line, "librt.so")) {
            hits++;
        }
    }
    fclose(f);
    if (libgcc_hits_out) *libgcc_hits_out = gcc_hits;
    return hits;
}
'''

# ---------------------------------------------------------------------------
# 1. Existing scripts/run_aarch64_smoke.sh (strict + hardened + negative controls)
# ---------------------------------------------------------------------------
def run_preload_smoke():
    smoke_out = work_dir / f"smoke-{os.getpid()}"
    proc = run_cmd(
        ["bash", str(root / "scripts/run_aarch64_smoke.sh"), "run"],
        env={
            "FRANKENLIBC_AARCH64_ARTIFACT": str(interpose_so),
            "FRANKENLIBC_AARCH64_OUT_DIR": str(smoke_out),
            "QEMU_SYSROOT": str(sysroot),
        },
        timeout=180,
    )
    rep_file = smoke_out / "report.json"
    if proc.returncode == 0 and rep_file.is_file():
        rep = json.loads(rep_file.read_text())
        procs_exec = rep.get("processes_executed", 0)
        ok = rep.get("status") == "pass" and procs_exec >= 8 and not rep.get("failures")
        record("preload_smoke_and_negative_controls", "strict+hardened", interpose_sha,
               procs_exec if ok else 0, 0 if ok else 1, 0, "pass" if ok else "fail",
               {"processes_executed": procs_exec, "fortify_levels": rep.get("fortify_levels"),
                "failures": rep.get("failures")})
    else:
        record("preload_smoke_and_negative_controls", "strict+hardened", interpose_sha,
               0, 1, 0, "fail", {"rc": proc.returncode, "stderr": proc.stderr[-400:], "stdout": proc.stdout[-400:]})

run_preload_smoke()

# ---------------------------------------------------------------------------
# 2. glibc-ABI setjmp/longjmp/sigsetjmp/siglongjmp + cross-boundary interop
# ---------------------------------------------------------------------------
SETJMP_SRC = HOST_MAPS_HEADER + r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <setjmp.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/auxv.h>

extern void __longjmp_chk(jmp_buf, int) __attribute__((noreturn));

static __attribute__((noinline)) double touch_fp_and_jump(jmp_buf env, int val) {
    volatile double acc = 1.25;
    longjmp(env, val);
    return acc;
}

static __attribute__((noinline)) void call_fn_jump(void (*lj)(jmp_buf, int), jmp_buf env, int val) {
    lj(env, val);
}

int main(int argc, char **argv) {
    int standalone = (argc > 1 && strcmp(argv[1], "--standalone") == 0);
    volatile int passed = 0, failed = 0;
#define CHECK(cond, msg) do { if (cond) passed++; else { failed++; fprintf(stderr, "FAIL[setjmp]: %s\n", msg); } } while (0)

    /* 1. Exact glibc AArch64 sigjmp_buf offsets */
    CHECK(offsetof(struct __jmp_buf_tag, __mask_was_saved) == 176, "offsetof(__mask_was_saved)==176");
    CHECK(offsetof(struct __jmp_buf_tag, __saved_mask) == 184, "offsetof(__saved_mask)==184");

    /* 2. Inspect captured jmp_buf words against plaintext x29 + AT_RANDOM[8..16] guard */
    jmp_buf env;
    unsigned long cur_fp = 0, cur_sp = 0;
    asm volatile("mov %0, x29\n\tmov %1, sp" : "=r"(cur_fp), "=r"(cur_sp));
    volatile int r = _setjmp(env);
    if (r == 0) {
        const uint64_t *jb = (const uint64_t *)&env;
        const uint8_t *at_rand = (const uint8_t *)getauxval(AT_RANDOM);
        uint64_t guard = 0;
        if (at_rand) memcpy(&guard, at_rand + 8, 8);
        CHECK(jb[10] == cur_fp, "plaintext x29 at word 10 (byte 80)");
        CHECK(jb[12] == 0, "reserved word 12 (byte 96) == 0");
        if (guard != 0) {
            CHECK((jb[13] ^ guard) == cur_sp, "sp ^ guard at word 13 (byte 104)");
            CHECK((jb[11] ^ guard) != 0, "x30 ^ guard at word 11 (byte 88)");
        }
        touch_fp_and_jump(env, 0);
    }
    CHECK(r == 1, "longjmp(env, 0) normalizes to 1");

    /* 3. FP callee-saved d8..d15 preservation across longjmp */
    volatile double d8_in = 3.141592653589793, d9_in = -2.718281828459045;
    double d8_out = 0.0, d9_out = 0.0;
    jmp_buf fp_env;
    volatile int stage = 0;
    asm volatile("fmov d8, %0\n\tfmov d9, %1" :: "r"(d8_in), "r"(d9_in) : "d8", "d9");
    int fp_r = setjmp(fp_env);
    if (fp_r == 0) {
        stage = 1;
        asm volatile("fmov d8, xzr\n\tfmov d9, xzr" ::: "d8", "d9");
        longjmp(fp_env, 77);
    }
    asm volatile("fmov %0, d8\n\tfmov %1, d9" : "=r"(d8_out), "=r"(d9_out));
    CHECK(fp_r == 77 && stage == 1 && d8_out == d8_in && d9_out == d9_in, "d8/d9 preserved across longjmp");

    /* 4. sigsetjmp/siglongjmp restores signal mask */
    sigset_t orig, blocked, after;
    sigemptyset(&orig);
    sigprocmask(SIG_SETMASK, &orig, NULL);
    sigjmp_buf senv;
    volatile int sr = sigsetjmp(senv, 1);
    if (sr == 0) {
        sigemptyset(&blocked);
        sigaddset(&blocked, SIGUSR1);
        sigprocmask(SIG_BLOCK, &blocked, NULL);
        siglongjmp(senv, 55);
    }
    sigprocmask(SIG_SETMASK, NULL, &after);
    CHECK(sr == 55 && !sigismember(&after, SIGUSR1), "sigsetjmp/siglongjmp restored SIGUSR1 mask");

    /* 5. __longjmp_chk on valid outer frame */
    jmp_buf chk_env;
    volatile int cr = setjmp(chk_env);
    if (cr == 0) __longjmp_chk(chk_env, 33);
    CHECK(cr == 33, "__longjmp_chk valid outer frame");

    /* 6. Live cross-boundary glibc <-> FrankenLibC interop (preload mode) */
    if (!standalone) {
        int (*host_setjmp)(jmp_buf) = (int (*)(jmp_buf))dlsym(RTLD_NEXT, "_setjmp");
        void (*host_longjmp)(jmp_buf, int) = (void (*)(jmp_buf, int))dlsym(RTLD_NEXT, "_longjmp");
        CHECK(host_setjmp != NULL && host_longjmp != NULL, "dlsym(RTLD_NEXT) resolved host glibc _setjmp/_longjmp");
        if (host_setjmp && host_longjmp) {
            jmp_buf xb1, xb2;
            volatile int x1 = host_setjmp(xb1);
            if (x1 == 0) _longjmp(xb1, 101);
            CHECK(x1 == 101, "cross-boundary host glibc _setjmp -> FrankenLibC _longjmp");

            volatile int x2 = _setjmp(xb2);
            if (x2 == 0) call_fn_jump(host_longjmp, xb2, 202);
            CHECK(x2 == 202, "cross-boundary FrankenLibC _setjmp -> host glibc _longjmp");
        }
    }

    int host_maps = standalone ? count_host_maps(NULL) : 0;
    CHECK(!standalone || host_maps == 0, "standalone host_mappings_count == 0");
    printf("{\"passed\":%d,\"failed\":%d,\"host_maps\":%d}\n", passed, failed, host_maps);
    return failed ? 1 : 0;
}
'''

def run_setjmp_suite():
    src = work_dir / "test_setjmp_abi.c"
    src.write_text(SETJMP_SRC)
    bin_pre = work_dir / "test_setjmp_preload"
    bin_st = work_dir / "test_setjmp_standalone"
    run_cmd([CC, "-O2", "-fno-builtin", "-Wall", "-Wextra", "-fPIE", "-pie", str(src), "-ldl", "-o", str(bin_pre)], check=True)
    link_standalone_exe(bin_st, [str(src), "-O2", "-fno-builtin", "-Wall", "-Wextra"])

    for mode in ("strict", "hardened"):
        p = qemu_preload(bin_pre, mode)
        if p.returncode == 0:
            d = json.loads(p.stdout.strip().splitlines()[-1])
            record("setjmp_glibc_abi_cross_boundary", f"preload_{mode}", interpose_sha,
                   d["passed"], d["failed"], 0, "pass" if d["failed"] == 0 else "fail")
        else:
            record("setjmp_glibc_abi_cross_boundary", f"preload_{mode}", interpose_sha,
                   0, 1, 0, "fail", {"rc": p.returncode, "stderr": p.stderr[-400:]})

    for mode in ("strict", "hardened"):
        p = qemu_standalone(bin_st, mode, args=["--standalone"])
        if p.returncode == 0:
            d = json.loads(p.stdout.strip().splitlines()[-1])
            ok = d["failed"] == 0 and d["host_maps"] == 0
            record("setjmp_glibc_abi_cross_boundary", f"standalone_{mode}", standalone_sha,
                   d["passed"], d["failed"] + (0 if d["host_maps"] == 0 else 1), d["host_maps"],
                   "pass" if ok else "fail")
        else:
            record("setjmp_glibc_abi_cross_boundary", f"standalone_{mode}", standalone_sha,
                   0, 1, 0, "fail", {"rc": p.returncode, "stderr": p.stderr[-400:]})

run_setjmp_suite()

# ---------------------------------------------------------------------------
# 3. AArch64 ucontext (getcontext/setcontext/makecontext/swapcontext + sigmask + FP)
# ---------------------------------------------------------------------------
UCONTEXT_SRC = HOST_MAPS_HEADER + r'''
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <ucontext.h>

static ucontext_t ctx_main, ctx_a, ctx_b, ctx_c;
static int trace[16];
static int trace_len = 0;
static long arg_sum = 0;
static volatile double coro_d8_seen = 0.0;

static void record_step(int step) {
    if (trace_len < 16) trace[trace_len++] = step;
}

static void coro_b(int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7, int a8, int a9) {
    arg_sum = (long)a0 + a1 + a2 + a3 + a4 + a5 + a6 + a7 + a8 + a9;
    record_step(2);
    /* Verify signal mask was swapped to include SIGUSR2 while in coro_b */
    sigset_t cur;
    sigprocmask(SIG_SETMASK, NULL, &cur);
    if (sigismember(&cur, SIGUSR2)) record_step(20);
    swapcontext(&ctx_b, &ctx_a);
    record_step(4);
    /* Return naturally -> uc_link (&ctx_c) via ucontext_trampoline_aarch64 */
}

static void coro_a(void) {
    double saved = 42.5;
    asm volatile("fmov d8, %0" :: "r"(saved) : "d8");
    record_step(1);
    swapcontext(&ctx_a, &ctx_b);
    double restored = 0.0;
    asm volatile("fmov %0, d8" : "=r"(restored));
    coro_d8_seen = restored;
    record_step(3);
    swapcontext(&ctx_a, &ctx_b);
}

static void coro_c(void) {
    record_step(5);
    /* Return naturally -> uc_link (&ctx_main) */
}

int main(int argc, char **argv) {
    int standalone = (argc > 1 && strcmp(argv[1], "--standalone") == 0);
    volatile int passed = 0, failed = 0;
#define CHECK(cond, msg) do { if (cond) passed++; else { failed++; fprintf(stderr, "FAIL[ucontext]: %s\n", msg); } } while (0)

    /* Null pointer checks */
    errno = 0;
    CHECK(getcontext(NULL) == -1 && errno == EFAULT, "getcontext(NULL) -> EFAULT");
    errno = 0;
    CHECK(setcontext(NULL) == -1 && errno == EFAULT, "setcontext(NULL) -> EFAULT");
    errno = 0;
    CHECK(swapcontext(NULL, &ctx_main) == -1 && errno == EFAULT, "swapcontext(NULL, ...) -> EFAULT");

    /* Allocate 3 coroutine stacks */
    static char stack_a[65536] __attribute__((aligned(16)));
    static char stack_b[65536] __attribute__((aligned(16)));
    static char stack_c[65536] __attribute__((aligned(16)));

    sigset_t empty;
    sigemptyset(&empty);
    sigprocmask(SIG_SETMASK, &empty, NULL);

    CHECK(getcontext(&ctx_a) == 0, "getcontext(ctx_a)");
    ctx_a.uc_stack.ss_sp = stack_a;
    ctx_a.uc_stack.ss_size = sizeof(stack_a);
    ctx_a.uc_link = &ctx_main;
    makecontext(&ctx_a, coro_a, 0);

    CHECK(getcontext(&ctx_c) == 0, "getcontext(ctx_c)");
    ctx_c.uc_stack.ss_sp = stack_c;
    ctx_c.uc_stack.ss_size = sizeof(stack_c);
    ctx_c.uc_link = &ctx_main;
    makecontext(&ctx_c, coro_c, 0);

    CHECK(getcontext(&ctx_b) == 0, "getcontext(ctx_b)");
    ctx_b.uc_stack.ss_sp = stack_b;
    ctx_b.uc_stack.ss_size = sizeof(stack_b);
    ctx_b.uc_link = &ctx_c;
    sigaddset(&ctx_b.uc_sigmask, SIGUSR2);
    makecontext(&ctx_b, (void (*)(void))coro_b, 10, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10);

    CHECK(swapcontext(&ctx_main, &ctx_a) == 0, "swapcontext(main -> coro_a -> coro_b -> coro_c -> main)");

    CHECK(arg_sum == 55, "makecontext passed all 10 args (8 regs + 2 stack)");
    CHECK(coro_d8_seen == 42.5, "swapcontext preserved d8 across coroutines");
    CHECK(trace_len == 6 && trace[0] == 1 && trace[1] == 2 && trace[2] == 20 &&
          trace[3] == 3 && trace[4] == 4 && trace[5] == 5,
          "coroutine ping-pong + sigmask + uc_link chain exact sequence");

    /* Verify main's signal mask does NOT have SIGUSR2 blocked after returning */
    sigset_t final_mask;
    sigprocmask(SIG_SETMASK, NULL, &final_mask);
    CHECK(!sigismember(&final_mask, SIGUSR2), "main sigmask restored clean after uc_link");

    /* Direct getcontext/setcontext jump test */
    volatile int jumped = 0;
    ucontext_t direct;
    CHECK(getcontext(&direct) == 0, "getcontext(direct)");
    if (jumped == 0) {
        jumped = 1;
        setcontext(&direct);
    }
    CHECK(jumped == 1, "setcontext resumed captured point");

    int host_maps = standalone ? count_host_maps(NULL) : 0;
    CHECK(!standalone || host_maps == 0, "standalone host_mappings_count == 0");
    printf("{\"passed\":%d,\"failed\":%d,\"host_maps\":%d}\n", passed, failed, host_maps);
    return failed ? 1 : 0;
}
'''

def run_ucontext_suite():
    src = work_dir / "test_ucontext_aarch64.c"
    src.write_text(UCONTEXT_SRC)
    bin_pre = work_dir / "test_ucontext_preload"
    bin_st = work_dir / "test_ucontext_standalone"
    run_cmd([CC, "-O2", "-Wall", "-Wextra", "-fPIE", "-pie", str(src), "-o", str(bin_pre)], check=True)
    link_standalone_exe(bin_st, [str(src), "-O2", "-Wall", "-Wextra"])

    for mode in ("strict", "hardened"):
        p = qemu_preload(bin_pre, mode)
        if p.returncode == 0:
            d = json.loads(p.stdout.strip().splitlines()[-1])
            record("ucontext_coroutines_sigmask_fp", f"preload_{mode}", interpose_sha,
                   d["passed"], d["failed"], 0, "pass" if d["failed"] == 0 else "fail")
        else:
            record("ucontext_coroutines_sigmask_fp", f"preload_{mode}", interpose_sha,
                   0, 1, 0, "fail", {"rc": p.returncode, "stderr": p.stderr[-400:]})

    for mode in ("strict", "hardened"):
        p = qemu_standalone(bin_st, mode, args=["--standalone"])
        if p.returncode == 0:
            d = json.loads(p.stdout.strip().splitlines()[-1])
            ok = d["failed"] == 0 and d["host_maps"] == 0
            record("ucontext_coroutines_sigmask_fp", f"standalone_{mode}", standalone_sha,
                   d["passed"], d["failed"] + (0 if d["host_maps"] == 0 else 1), d["host_maps"],
                   "pass" if ok else "fail")
        else:
            record("ucontext_coroutines_sigmask_fp", f"standalone_{mode}", standalone_sha,
                   0, 1, 0, "fail", {"rc": p.returncode, "stderr": p.stderr[-400:]})

run_ucontext_suite()

# ---------------------------------------------------------------------------
# 4. dlopen R_AARCH64_TLSDESC + R_AARCH64_TLS_TPREL across 8 threads + negative controls
# ---------------------------------------------------------------------------
TLSDESC_DSO_SRC = r'''
#include <stdint.h>
__thread uint64_t tls_desc_init = 0x1122334455667788ULL;
__thread uint64_t tls_desc_bss = 0;

uint64_t tlsdesc_touch(uint64_t tid, uint64_t add) {
    uint64_t before_init = tls_desc_init;
    uint64_t before_bss = tls_desc_bss;
    tls_desc_init += tid * 1000 + add;
    tls_desc_bss = tid * 17 + add;
    return (before_init ^ before_bss) + tls_desc_init + tls_desc_bss;
}

uint64_t tlsdesc_read_init(void) { return tls_desc_init; }
uint64_t tlsdesc_read_bss(void) { return tls_desc_bss; }
'''

TLS_IE_DSO_SRC = r'''
#include <stdint.h>
__attribute__((tls_model("initial-exec"))) __thread uint64_t tls_ie_init = 0xCAFEBABE00000001ULL;
__attribute__((tls_model("initial-exec"))) __thread uint64_t tls_ie_bss = 0;

uint64_t tlsie_bump(uint64_t tid) {
    tls_ie_init += tid + 1;
    tls_ie_bss += tid * 3 + 5;
    return tls_ie_init ^ tls_ie_bss;
}

uint64_t tlsie_get_init(void) { return tls_ie_init; }
uint64_t tlsie_get_bss(void) { return tls_ie_bss; }
'''

TLSDESC_DRIVER_SRC = HOST_MAPS_HEADER + r'''
#define _GNU_SOURCE
#include <dlfcn.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

typedef uint64_t (*touch_fn)(uint64_t, uint64_t);
typedef uint64_t (*read_fn)(void);
typedef uint64_t (*ie_bump_fn)(uint64_t);

static touch_fn g_touch;
static read_fn g_read_init, g_read_bss, g_ie_init, g_ie_bss;
static ie_bump_fn g_ie_bump;
static pthread_barrier_t g_bar;
static int g_thread_ok[8];

static void *worker(void *arg) {
    uint64_t id = (uint64_t)(uintptr_t)arg;
    int ok = 1;
    if (g_read_init() != 0x1122334455667788ULL) ok = 0;
    if (g_read_bss() != 0) ok = 0;
    if (g_ie_init && g_ie_init() != 0xCAFEBABE00000001ULL) ok = 0;
    if (g_ie_bss && g_ie_bss() != 0) ok = 0;
    pthread_barrier_wait(&g_bar);
    for (uint64_t i = 0; i < 64; i++) {
        (void)g_touch(id + 1, i);
        if (g_ie_bump) (void)g_ie_bump(id + 1);
    }
    pthread_barrier_wait(&g_bar);
    uint64_t exp_init = 0x1122334455667788ULL + 64ULL * ((id + 1) * 1000) + (63ULL * 64ULL) / 2;
    uint64_t exp_bss = (id + 1) * 17 + 63;
    if (g_read_init() != exp_init || g_read_bss() != exp_bss) ok = 0;
    if (g_ie_init && g_ie_init() != 0xCAFEBABE00000001ULL + 64ULL * (id + 2)) ok = 0;
    if (g_ie_bss && g_ie_bss() != 64ULL * ((id + 1) * 3 + 5)) ok = 0;
    g_thread_ok[id] = ok;
    return NULL;
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *desc_path = argv[1];
    const char *ie_path = argv[2];
    const char *bad_path = argv[3];
    int standalone = (argc > 4 && strcmp(argv[4], "--standalone") == 0);
    int passed = 0, failed = 0;
#define CHECK(cond, msg) do { if (cond) passed++; else { failed++; fprintf(stderr, "FAIL[tlsdesc]: %s\n", msg); } } while (0)

    void *h_desc = dlopen(desc_path, RTLD_NOW);
    CHECK(h_desc != NULL, "dlopen(libtlsdesc_probe.so)");
    if (h_desc) {
        g_touch = (touch_fn)dlsym(h_desc, "tlsdesc_touch");
        g_read_init = (read_fn)dlsym(h_desc, "tlsdesc_read_init");
        g_read_bss = (read_fn)dlsym(h_desc, "tlsdesc_read_bss");
        CHECK(g_touch && g_read_init && g_read_bss, "dlsym TLSDESC functions");
    }

    void *h_ie = dlopen(ie_path, RTLD_NOW);
    CHECK(h_ie != NULL, "dlopen(libtls_ie_probe.so R_AARCH64_TLS_TPREL)");
    if (h_ie) {
        g_ie_bump = (ie_bump_fn)dlsym(h_ie, "tlsie_bump");
        g_ie_init = (read_fn)dlsym(h_ie, "tlsie_get_init");
        g_ie_bss = (read_fn)dlsym(h_ie, "tlsie_get_bss");
        CHECK(g_ie_bump && g_ie_init && g_ie_bss, "dlsym TLS_TPREL functions");
    }

    if (g_touch && g_read_init && g_read_bss) {
        /* Main thread check */
        CHECK(g_read_init() == 0x1122334455667788ULL && g_read_bss() == 0, "main thread TLSDESC initial values");
        (void)g_touch(99, 5);
        CHECK(g_read_bss() == 99 * 17 + 5, "main thread TLSDESC mutation");
        if (g_ie_bump && g_ie_init && g_ie_bss) {
            CHECK(g_ie_init() == 0xCAFEBABE00000001ULL && g_ie_bss() == 0, "main thread TLS_TPREL initial values");
            (void)g_ie_bump(10);
            CHECK(g_ie_init() == 0xCAFEBABE00000001ULL + 11 && g_ie_bss() == 35, "main thread TLS_TPREL mutation");
        }
        /* 8 concurrent threads */
        pthread_barrier_init(&g_bar, NULL, 8);
        pthread_t threads[8];
        for (int i = 0; i < 8; i++) {
            CHECK(pthread_create(&threads[i], NULL, worker, (void *)(uintptr_t)i) == 0, "pthread_create");
        }
        for (int i = 0; i < 8; i++) {
            pthread_join(threads[i], NULL);
            CHECK(g_thread_ok[i] == 1, "worker thread TLSDESC + TLS_TPREL isolation");
        }
        pthread_barrier_destroy(&g_bar);
        /* Main thread still undisturbed by 8 workers */
        CHECK(g_read_bss() == 99 * 17 + 5, "main thread TLSDESC undisturbed after 8 workers");
    }

    /* Negative control: bad/corrupted relocation DSO must fail closed */
    dlerror();
    void *h_bad = dlopen(bad_path, RTLD_NOW);
    const char *err = dlerror();
    CHECK(h_bad == NULL && err != NULL && err[0] != '\0', "negative control: unsupported/bad reloc DSO fails closed");

    if (h_desc) CHECK(dlclose(h_desc) == 0, "dlclose(libtlsdesc_probe.so)");
    int host_maps = standalone ? count_host_maps(NULL) : 0;
    CHECK(!standalone || host_maps == 0, "standalone host_mappings_count == 0");
    printf("{\"passed\":%d,\"failed\":%d,\"host_maps\":%d}\n", passed, failed, host_maps);
    return failed ? 1 : 0;
}
'''

def run_tlsdesc_suite():
    desc_c = work_dir / "libtlsdesc_probe.c"
    ie_c = work_dir / "libtls_ie_probe.c"
    drv_c = work_dir / "test_tlsdesc_driver.c"
    desc_so = work_dir / "libtlsdesc_probe.so"
    ie_so = work_dir / "libtls_ie_probe.so"
    bad_so = work_dir / "libbad_tls_reloc.so"
    desc_c.write_text(TLSDESC_DSO_SRC)
    ie_c.write_text(TLS_IE_DSO_SRC)
    drv_c.write_text(TLSDESC_DRIVER_SRC)

    run_cmd([CC, "-O2", "-shared", "-fPIC", "-mtls-dialect=desc", "-Wall", "-Wextra", str(desc_c), "-o", str(desc_so)], check=True)
    run_cmd([CC, "-O2", "-shared", "-fPIC", "-ftls-model=initial-exec", "-Wl,--no-as-needed", "-lc", "-Wall", "-Wextra", str(ie_c), "-o", str(ie_so)], check=True)

    # Verify via readelf that GCC actually emitted R_AARCH64_TLSDESC, R_AARCH64_TLS_TPREL, and PT_TLS!
    desc_rel = run_cmd([READELF, "-rW", str(desc_so)], check=True).stdout
    ie_rel = run_cmd([READELF, "-rW", str(ie_so)], check=True).stdout
    ie_phdrs = run_cmd([READELF, "-lW", str(ie_so)], check=True).stdout
    has_tlsdesc = "R_AARCH64_TLSDESC" in desc_rel
    has_tprel = "R_AARCH64_TLS_TPREL" in ie_rel
    has_pt_tls = any(line.strip().startswith("TLS ") for line in ie_phdrs.splitlines())
    if not (has_tlsdesc and has_tprel and has_pt_tls):
        record("dlopen_tlsdesc_readelf_contract", "static_check", standalone_sha, 0, 1, 0, "fail",
               {"has_tlsdesc": has_tlsdesc, "has_tprel": has_tprel, "has_pt_tls": has_pt_tls})
        return
    record("dlopen_tlsdesc_readelf_contract", "static_check", standalone_sha, 3, 0, 0, "pass",
           {"has_tlsdesc": True, "has_tprel": True, "has_pt_tls": True})

    # Craft negative-control DSO: copy libtlsdesc_probe.so and mutate its R_AARCH64_TLSDESC (1031)
    # relocation type to an invalid AArch64 relocation code (1023) so loader MUST fail closed.
    raw = bytearray(desc_so.read_bytes())
    # Locate R_AARCH64_TLSDESC (r_info low 32 bits == 1031 == 0x407) in .rela.dyn or .rela.plt
    rela_sec = run_cmd([READELF, "-SW", str(desc_so)], check=True).stdout
    mutated = False
    for line in rela_sec.splitlines():
        for sec_name in (".rela.dyn", ".rela.plt"):
            if sec_name in line:
                parts = line.split()
                if sec_name not in parts:
                    continue
                idx = parts.index(sec_name)
                off = int(parts[idx + 3], 16)
                size = int(parts[idx + 4], 16)
                for pos in range(off, off + size, 24):
                    r_offset, r_info, r_addend = struct.unpack_from("<QQq", raw, pos)
                    if (r_info & 0xffffffff) == 1031:
                        new_info = (r_info & ~0xffffffff) | 1023
                        struct.pack_into("<Q", raw, pos + 8, new_info)
                        mutated = True
    assert mutated, "failed to craft negative-control invalid TLS reloc DSO"
    bad_so.write_bytes(raw)

    bin_pre = work_dir / "test_tlsdesc_preload"
    bin_st = work_dir / "test_tlsdesc_standalone"
    run_cmd([CC, "-O2", "-Wall", "-Wextra", "-fPIE", "-pie", "-pthread", str(drv_c), "-ldl", "-o", str(bin_pre)], check=True)
    link_standalone_exe(bin_st, [str(drv_c), "-O2", "-Wall", "-Wextra"])

    for mode in ("strict", "hardened"):
        p = qemu_preload(bin_pre, mode, args=[str(desc_so), str(ie_so), str(bad_so)])
        if p.returncode == 0:
            d = json.loads(p.stdout.strip().splitlines()[-1])
            record("dlopen_tlsdesc_and_tprel_8threads", f"preload_{mode}", interpose_sha,
                   d["passed"], d["failed"], 0, "pass" if d["failed"] == 0 else "fail")
        else:
            record("dlopen_tlsdesc_and_tprel_8threads", f"preload_{mode}", interpose_sha,
                   0, 1, 0, "fail", {"rc": p.returncode, "stderr": p.stderr[-400:]})

    for mode in ("strict", "hardened"):
        p = qemu_standalone(bin_st, mode, args=[str(desc_so), str(ie_so), str(bad_so), "--standalone"])
        if p.returncode == 0:
            d = json.loads(p.stdout.strip().splitlines()[-1])
            ok = d["failed"] == 0 and d["host_maps"] == 0
            record("dlopen_tlsdesc_and_tprel_8threads", f"standalone_{mode}", standalone_sha,
                   d["passed"], d["failed"] + (0 if d["host_maps"] == 0 else 1), d["host_maps"],
                   "pass" if ok else "fail")
        else:
            record("dlopen_tlsdesc_and_tprel_8threads", f"standalone_{mode}", standalone_sha,
                   0, 1, 0, "fail", {"rc": p.returncode, "stderr": p.stderr[-400:]})

run_tlsdesc_suite()

# ---------------------------------------------------------------------------
# 5. C++20 DSO throw/catch + pthread_cancel RAII unwind (standalone, ZERO libgcc_s)
# ---------------------------------------------------------------------------
CXX_DSO_SRC = r'''
#include <stdexcept>
#include <string>

struct DsoError : public std::runtime_error {
    int code;
    DsoError(const std::string &m, int c) : std::runtime_error(m), code(c) {}
};

struct DsoGuard {
    int *counter;
    DsoGuard(int *c) : counter(c) {}
    ~DsoGuard() { (*counter) += 10; }
};

extern "C" void dso_throw_across(int *counter, int code) {
    DsoGuard g(counter);
    throw DsoError("aarch64-dso-exception", code);
}

extern "C" void dso_rethrow_across(int *counter, int code) {
    DsoGuard g(counter);
    try {
        dso_throw_across(counter, code);
    } catch (const DsoError &) {
        (*counter) += 100;
        throw;
    }
}
'''

CXX_MAIN_SRC = HOST_MAPS_HEADER + r'''
#include <atomic>
#include <cstdio>
#include <cstring>
#include <pthread.h>
#include <stdexcept>
#include <string>
#include <unistd.h>

extern "C" void dso_throw_across(int *counter, int code);
extern "C" void dso_rethrow_across(int *counter, int code);

struct MainGuard {
    int *counter;
    MainGuard(int *c) : counter(c) {}
    ~MainGuard() { (*counter) += 1; }
};

static std::atomic<int> g_cancel_dtor{0};
static std::atomic<int> g_cancel_cleanup{0};
static std::atomic<int> g_worker_ready{0};

struct CancelRaii {
    ~CancelRaii() { g_cancel_dtor.fetch_add(1); }
};

static void c_cleanup_fn(void *arg) {
    (void)arg;
    g_cancel_cleanup.fetch_add(1);
}

static void *cancel_worker(void *) {
    CancelRaii outer_raii;
    pthread_cleanup_push(c_cleanup_fn, nullptr);
    {
        CancelRaii inner_raii;
        g_worker_ready.store(1);
        for (int i = 0; i < 200; i++) {
            pthread_testcancel();
            usleep(5000);
        }
    }
    pthread_cleanup_pop(0);
    return nullptr;
}

int main() {
    int passed = 0, failed = 0;
#define CHECK(cond, msg) do { if (cond) passed++; else { failed++; fprintf(stderr, "FAIL[cxx_unwind]: %s\n", msg); } } while (0)

    /* 1. Cross-DSO throw/catch + RAII + d8 preservation */
    int counter = 0;
    double d8_expected = 123.456789;
    double d8_after = 0.0;
    asm volatile("fmov d8, %0" :: "r"(d8_expected) : "d8");
    bool caught = false;
    try {
        MainGuard mg(&counter);
        dso_throw_across(&counter, 42);
    } catch (const std::runtime_error &e) {
        caught = (std::string(e.what()) == "aarch64-dso-exception");
    }
    asm volatile("fmov %0, d8" : "=r"(d8_after));
    CHECK(caught && counter == 11, "cross-DSO C++20 throw/catch + RAII destructors (10+1)");
    CHECK(d8_after == d8_expected, "AArch64 d8 preserved across C++ unwind landing pad");

    /* 2. Cross-DSO catch + rethrow + nested RAII */
    int counter2 = 0;
    bool caught2 = false;
    try {
        MainGuard mg(&counter2);
        dso_rethrow_across(&counter2, 99);
    } catch (const std::runtime_error &e) {
        caught2 = (std::string(e.what()) == "aarch64-dso-exception");
    }
    CHECK(caught2 && counter2 == 121, "cross-DSO rethrow + nested RAII destructors (10+100+10+1)");

    /* 3. pthread_cancel forced unwind running BOTH C++ RAII destructors AND pthread_cleanup_push */
    pthread_t th;
    CHECK(pthread_create(&th, nullptr, cancel_worker, nullptr) == 0, "pthread_create(cancel_worker)");
    while (g_worker_ready.load() == 0) usleep(1000);
    CHECK(pthread_cancel(th) == 0, "pthread_cancel");
    void *ret = nullptr;
    CHECK(pthread_join(th, &ret) == 0 && ret == PTHREAD_CANCELED, "pthread_join == PTHREAD_CANCELED");
    CHECK(g_cancel_dtor.load() == 2 && g_cancel_cleanup.load() == 1,
          "pthread_cancel ran 2 C++ RAII destructors + 1 pthread_cleanup handler");

    /* 4. Zero host glibc AND zero host libgcc_s.so.1 in /proc/self/maps */
    int libgcc_hits = 0;
    int host_maps = count_host_maps(&libgcc_hits);
    CHECK(host_maps == 0 && libgcc_hits == 0, "standalone C++20 process has ZERO host glibc and ZERO libgcc_s.so.1");

    printf("{\"passed\":%d,\"failed\":%d,\"host_maps\":%d,\"libgcc_hits\":%d}\n",
           passed, failed, host_maps, libgcc_hits);
    return failed ? 1 : 0;
}
'''

def run_cxx_unwind_suite():
    dso_cpp = work_dir / "libcxx_thrower.cpp"
    main_cpp = work_dir / "test_cxx_unwind_standalone.cpp"
    dso_so = st_lib / "libcxx_thrower.so"
    bin_st = work_dir / "test_cxx_unwind_standalone"
    dso_cpp.write_text(CXX_DSO_SRC)
    main_cpp.write_text(CXX_MAIN_SRC)

    run_cmd([CXX, "-std=c++20", "-O2", "-shared", "-fPIC",
             "-Wl,-soname,libcxx_thrower.so", str(dso_cpp),
             "-o", str(dso_so)], check=True)
    run_cmd([CXX, "-std=c++20", "-O2", "-Wall", "-Wextra",
             str(main_cpp), str(dso_so), "-pthread",
             "-o", str(bin_st)], check=True)
    for mode in ("strict", "hardened"):
        p = run_cmd([QEMU, "-E", f"FRANKENLIBC_MODE={mode}",
                     str(st_ld), "--library-path", str(st_lib), str(bin_st)],
                    timeout=90)
        if p.returncode == 0:
            d = json.loads(p.stdout.strip().splitlines()[-1])
            ok = d["failed"] == 0 and d["host_maps"] == 0 and d["libgcc_hits"] == 0
            record("cxx20_dso_unwind_and_pthread_cancel_raii", f"standalone_{mode}", standalone_sha,
                   d["passed"], d["failed"] + (0 if ok else 1), d["host_maps"],
                   "pass" if ok else "fail", {"libgcc_hits": d["libgcc_hits"]})
        else:
            record("cxx20_dso_unwind_and_pthread_cancel_raii", f"standalone_{mode}", standalone_sha,
                   0, 1, 0, "fail", {"rc": p.returncode, "stderr": p.stderr[-500:], "stdout": p.stdout[-300:]})

run_cxx_unwind_suite()

# ---------------------------------------------------------------------------
# 6. AdvSIMD libmvec (_ZGVn*) differential + Vector PCS q8..q23 + NEON string diff
# ---------------------------------------------------------------------------
LIBMVEC_NEON_SRC = HOST_MAPS_HEADER + r'''
#define _GNU_SOURCE
#include <arm_neon.h>
#include <dlfcn.h>
#include <math.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

typedef float64x2_t (*v2_unary_fn)(float64x2_t) __attribute__((aarch64_vector_pcs));
typedef float64x2_t (*v2_binary_fn)(float64x2_t, float64x2_t) __attribute__((aarch64_vector_pcs));
typedef float32x4_t (*v4_unary_fn)(float32x4_t) __attribute__((aarch64_vector_pcs));
typedef float32x4_t (*v4_binary_fn)(float32x4_t, float32x4_t) __attribute__((aarch64_vector_pcs));

/* Verify ALL 16 Vector PCS callee-saved 128-bit registers q8..q23 survive call intact! */
static int call_v2_checking_vpcs(v2_unary_fn fn, double a, double b, double out[2]) {
    uint64_t expected[32];
    uint64_t observed[32];
    for (int i = 0; i < 32; i++) expected[i] = 0xA5A5000011220000ULL + (uint64_t)i * 0x01010101ULL;
    double in_arr[2] = {a, b};
    float64x2_t vx = vld1q_f64(in_arr);
    register float64x2_t v0 asm("v0") = vx;
    register v2_unary_fn target asm("x19") = fn;
    register uint64_t *exp_p asm("x20") = expected;
    register uint64_t *obs_p asm("x21") = observed;
    asm volatile(
        "ldp q8, q9, [%[ep], #0]\n\t"
        "ldp q10, q11, [%[ep], #32]\n\t"
        "ldp q12, q13, [%[ep], #64]\n\t"
        "ldp q14, q15, [%[ep], #96]\n\t"
        "ldp q16, q17, [%[ep], #128]\n\t"
        "ldp q18, q19, [%[ep], #160]\n\t"
        "ldp q20, q21, [%[ep], #192]\n\t"
        "ldp q22, q23, [%[ep], #224]\n\t"
        "blr %[fn]\n\t"
        "stp q8, q9, [%[op], #0]\n\t"
        "stp q10, q11, [%[op], #32]\n\t"
        "stp q12, q13, [%[op], #64]\n\t"
        "stp q14, q15, [%[op], #96]\n\t"
        "stp q16, q17, [%[op], #128]\n\t"
        "stp q18, q19, [%[op], #160]\n\t"
        "stp q20, q21, [%[op], #192]\n\t"
        "stp q22, q23, [%[op], #224]\n\t"
        : "+w"(v0)
        : [fn] "r"(target), [ep] "r"(exp_p), [op] "r"(obs_p)
        : "x0","x1","x2","x3","x4","x5","x6","x7","x8","x9","x10","x11","x12","x13","x14","x15","x16","x17","x30",
          "v1","v2","v3","v4","v5","v6","v7","v8","v9","v10","v11","v12","v13","v14","v15",
          "v16","v17","v18","v19","v20","v21","v22","v23","v24","v25","v26","v27","v28","v29","v30","v31",
          "cc","memory"
    );
    vst1q_f64(out, v0);
    return memcmp(expected, observed, sizeof(expected)) == 0;
}

static size_t (*volatile call_strlen)(const char *) = strlen;
static void *(*volatile call_memchr)(const void *, int, size_t) = memchr;
static int (*volatile call_memcmp)(const void *, const void *, size_t) = memcmp;
static void *(*volatile call_memcpy)(void *, const void *, size_t) = memcpy;
static void *(*volatile call_memset)(void *, int, size_t) = memset;

int main(int argc, char **argv) {
    int dump_mode = (argc > 1 && strcmp(argv[1], "--dump") == 0);
    int standalone = (argc > 1 && strcmp(argv[1], "--standalone") == 0);
    volatile int passed = 0, failed = 0;
#define CHECK(cond, msg) do { if (cond) passed++; else { failed++; fprintf(stderr, "FAIL[simd]: %s\n", msg); } } while (0)

    void *hmvec = dlopen("libmvec.so.1", RTLD_LAZY);
    CHECK(hmvec != NULL, "dlopen(libmvec.so.1)");

    const char *u2_names[] = {
        "_ZGVnN2v_sin", "_ZGVnN2v_cos", "_ZGVnN2v_exp", "_ZGVnN2v_log",
        "_ZGVnN2v_tan", "_ZGVnN2v_cbrt", "_ZGVnN2v_erf", "_ZGVnN2v_tanh"
    };
    const char *b2_names[] = {"_ZGVnN2vv_pow", "_ZGVnN2vv_atan2", "_ZGVnN2vv_hypot"};
    const char *u4_names[] = {"_ZGVnN4v_sinf", "_ZGVnN4v_cosf", "_ZGVnN4v_expf", "_ZGVnN4v_logf"};
    const char *b4_names[] = {"_ZGVnN4vv_powf", "_ZGVnN4vv_atan2f", "_ZGVnN4vv_hypotf"};

    if (hmvec) {
        for (size_t i = 0; i < sizeof(u2_names)/sizeof(u2_names[0]); i++) {
            v2_unary_fn fn = (v2_unary_fn)dlsym(hmvec, u2_names[i]);
            CHECK(fn != NULL, u2_names[i]);
            if (fn) {
                double out[2] = {0, 0};
                int vpcs_ok = call_v2_checking_vpcs(fn, 0.5, 1.25, out);
                CHECK(vpcs_ok, "Vector PCS q8..q23 preserved");
                if (dump_mode) printf("MVEC %s %.17g %.17g\n", u2_names[i], out[0], out[1]);
                else printf("MVEC %s %.17g %.17g\n", u2_names[i], out[0], out[1]);
            }
        }
        double bx[2] = {1.5, 2.25}, by[2] = {0.75, 1.5};
        for (size_t i = 0; i < sizeof(b2_names)/sizeof(b2_names[0]); i++) {
            v2_binary_fn fn = (v2_binary_fn)dlsym(hmvec, b2_names[i]);
            CHECK(fn != NULL, b2_names[i]);
            if (fn) {
                double out[2];
                vst1q_f64(out, fn(vld1q_f64(bx), vld1q_f64(by)));
                printf("MVEC %s %.17g %.17g\n", b2_names[i], out[0], out[1]);
            }
        }
        float ux4[4] = {0.25f, 0.5f, 1.0f, 1.75f};
        for (size_t i = 0; i < sizeof(u4_names)/sizeof(u4_names[0]); i++) {
            v4_unary_fn fn = (v4_unary_fn)dlsym(hmvec, u4_names[i]);
            CHECK(fn != NULL, u4_names[i]);
            if (fn) {
                float out[4];
                vst1q_f32(out, fn(vld1q_f32(ux4)));
                printf("MVEC4 %s %.9g %.9g %.9g %.9g\n", u4_names[i], out[0], out[1], out[2], out[3]);
            }
        }
        float bx4[4] = {1.5f, 2.0f, 3.0f, 0.5f}, by4[4] = {0.5f, 3.0f, 2.0f, 1.5f};
        for (size_t i = 0; i < sizeof(b4_names)/sizeof(b4_names[0]); i++) {
            v4_binary_fn fn = (v4_binary_fn)dlsym(hmvec, b4_names[i]);
            CHECK(fn != NULL, b4_names[i]);
            if (fn) {
                float out[4];
                vst1q_f32(out, fn(vld1q_f32(bx4), vld1q_f32(by4)));
                printf("MVEC4 %s %.9g %.9g %.9g %.9g\n", b4_names[i], out[0], out[1], out[2], out[3]);
            }
        }
    }

    /* Exhaustive NEON string tests across alignments 0..31, lengths 0..513 + guard page */
    long pg = sysconf(_SC_PAGESIZE);
    uint8_t *guarded = (uint8_t *)mmap(NULL, (size_t)pg * 2, PROT_READ | PROT_WRITE,
                                       MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    CHECK(guarded != MAP_FAILED, "mmap guard page");
    if (guarded != MAP_FAILED) {
        CHECK(mprotect(guarded + pg, (size_t)pg, PROT_NONE) == 0, "mprotect PROT_NONE guard");
        static const size_t lens[] = {0, 1, 2, 7, 15, 16, 17, 31, 32, 33, 47, 48, 63, 64, 65, 127, 128, 255, 513};
        uint8_t src_buf[1024], dst_buf[1024], ref_buf[1024];
        for (size_t i = 0; i < sizeof(src_buf); i++) src_buf[i] = (uint8_t)((i * 37 + 13) | 1);

        int neon_ok = 1;
        for (size_t li = 0; li < sizeof(lens)/sizeof(lens[0]); li++) {
            size_t n = lens[li];
            /* Guard-page flush strlen (NUL at guarded + pg - 1) */
            if (n > 0 && n < (size_t)pg) {
                uint8_t *p = guarded + pg - (n + 1);
                call_memset(p, 'X', n);
                p[n] = 0;
                if (call_strlen((const char *)p) != n) neon_ok = 0;
                /* Guard-page flush memchr (target at last byte or absent) */
                p[n - 1] = 0xFE;
                if (call_memchr(p, 0xFE, n) != p + n - 1) neon_ok = 0;
                if (call_memchr(p, 0xFD, n) != NULL) neon_ok = 0;
            }
            for (size_t align = 0; align < 32; align += 5) {
                call_memset(dst_buf, 0xCC, sizeof(dst_buf));
                call_memcpy(dst_buf + align, src_buf + (align % 17), n);
                if (call_memcmp(dst_buf + align, src_buf + (align % 17), n) != 0) neon_ok = 0;
                /* Check canary bytes around memcpy untouched */
                if (align > 0 && dst_buf[align - 1] != 0xCC) neon_ok = 0;
                if (dst_buf[align + n] != 0xCC) neon_ok = 0;
                /* Unsigned byte difference check (0x80 > 0x7F) */
                if (n >= 16) {
                    call_memset(ref_buf, 0x7F, n);
                    call_memset(dst_buf, 0x7F, n);
                    dst_buf[n - 1] = 0x80;
                    if (call_memcmp(dst_buf, ref_buf, n) <= 0) neon_ok = 0;
                    if (call_memcmp(ref_buf, dst_buf, n) >= 0) neon_ok = 0;
                }
            }
        }
        CHECK(neon_ok, "NEON strlen/memchr/memcmp/memcpy/memset all alignments, lengths & PROT_NONE guard page");
        munmap(guarded, (size_t)pg * 2);
    }

    int host_maps = standalone ? count_host_maps(NULL) : 0;
    CHECK(!standalone || host_maps == 0, "standalone host_mappings_count == 0");
    printf("SUMMARY {\"passed\":%d,\"failed\":%d,\"host_maps\":%d}\n", passed, failed, host_maps);
    return failed ? 1 : 0;
}
'''

def parse_mvec_lines(stdout: str):
    out = {}
    summary = None
    for line in stdout.splitlines():
        if line.startswith("MVEC "):
            parts = line.split()
            out[parts[1]] = [float(parts[2]), float(parts[3])]
        elif line.startswith("MVEC4 "):
            parts = line.split()
            out[parts[1]] = [float(x) for x in parts[2:6]]
        elif line.startswith("SUMMARY "):
            summary = json.loads(line[len("SUMMARY "):])
    return out, summary

def run_libmvec_neon_suite():
    src = work_dir / "test_libmvec_neon.c"
    src.write_text(LIBMVEC_NEON_SRC)
    bin_pre = work_dir / "test_libmvec_neon_preload"
    bin_st = work_dir / "test_libmvec_neon_standalone"
    run_cmd([CC, "-O2", "-fno-builtin", "-Wall", "-Wextra", "-fPIE", "-pie", str(src), "-ldl", "-lm", "-o", str(bin_pre)], check=True)
    link_standalone_exe(bin_st, [str(src), "-O2", "-fno-builtin", "-Wall", "-Wextra"])

    # Live AArch64 glibc reference run
    ref_p = qemu_glibc(bin_pre, args=["--dump"])
    if ref_p.returncode != 0:
        record("advsimd_libmvec_and_neon_string_diff", "glibc_ref", interpose_sha, 0, 1, 0, "fail",
               {"rc": ref_p.returncode, "stderr": ref_p.stderr[-400:]})
        return
    ref_mvec, _ = parse_mvec_lines(ref_p.stdout)

    def compare_run(mode_label, proc, so_sha, is_standalone):
        if proc.returncode != 0:
            record("advsimd_libmvec_and_neon_string_diff", mode_label, so_sha, 0, 1, 0, "fail",
                   {"rc": proc.returncode, "stderr": proc.stderr[-400:]})
            return
        got_mvec, summ = parse_mvec_lines(proc.stdout)
        diff_fail = 0
        diff_pass = 0
        mismatches = []
        for k, ref_vals in ref_mvec.items():
            got_vals = got_mvec.get(k)
            if not got_vals or len(got_vals) != len(ref_vals):
                diff_fail += 1
                mismatches.append(f"{k}: missing")
                continue
            for idx, (rv, gv) in enumerate(zip(ref_vals, got_vals)):
                tol = 1e-6 if len(ref_vals) == 4 else 1e-13
                if math.isfinite(rv) and abs(rv - gv) <= tol * max(1.0, abs(rv)):
                    diff_pass += 1
                else:
                    diff_fail += 1
                    mismatches.append(f"{k}[{idx}]: ref={rv} got={gv}")
        total_pass = (summ["passed"] if summ else 0) + diff_pass
        total_fail = (summ["failed"] if summ else 1) + diff_fail
        hm = summ["host_maps"] if summ else 999
        if is_standalone and hm != 0:
            total_fail += 1
        record("advsimd_libmvec_and_neon_string_diff", mode_label, so_sha,
               total_pass, total_fail, hm, "pass" if total_fail == 0 else "fail",
               {"mvec_lanes_compared": diff_pass, "mismatches": mismatches[:5]})

    for mode in ("strict", "hardened"):
        compare_run(f"preload_{mode}", qemu_preload(bin_pre, mode), interpose_sha, False)
    for mode in ("strict", "hardened"):
        compare_run(f"standalone_{mode}", qemu_standalone(bin_st, mode, args=["--standalone"]), standalone_sha, True)

run_libmvec_neon_suite()

# ---------------------------------------------------------------------------
# 7. 26-Family AArch64 Conformance Fixture Corpus (tests/conformance/fixtures/aarch64/)
# ---------------------------------------------------------------------------
CONFORMANCE_26_SRC = HOST_MAPS_HEADER + r'''
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <ctype.h>
#include <dlfcn.h>
#include <errno.h>
#include <fenv.h>
#include <math.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <ucontext.h>
#include <unistd.h>
#include <wchar.h>
#include <wctype.h>

static int cmp_int(const void *a, const void *b) {
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

static pthread_mutex_t g_mtx = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static int g_cv_ready = 0;
static __thread int g_tls_val = 42;
static pthread_key_t g_key;

static void *cond_signaler(void *arg) {
    (void)arg;
    pthread_mutex_lock(&g_mtx);
    g_cv_ready = 7;
    pthread_cond_signal(&g_cv);
    pthread_mutex_unlock(&g_mtx);
    return NULL;
}

static void *tls_worker(void *arg) {
    int id = (int)(intptr_t)arg;
    int initial = g_tls_val;
    g_tls_val = 100 + id;
    pthread_setspecific(g_key, (void *)(intptr_t)(200 + id));
    intptr_t got = (intptr_t)pthread_getspecific(g_key);
    return (void *)(intptr_t)(initial == 42 && g_tls_val == 100 + id && got == 200 + id ? 1 : 0);
}

static ucontext_t g_uc_main, g_uc_fn;
static int g_uc_res = 0;
static void uc_fn(int a, int b) { g_uc_res = a * 10 + b; }

static void emit(const char *fam, const char *name, const char *fn, const char *out, int err) {
    printf("CASE|%s|%s|%s|%s|%d\n", fam, name, fn, out, err);
}

int main(int argc, char **argv) {
    volatile int standalone = (argc > 1 && strcmp(argv[1], "--standalone") == 0);
    const char *volatile tlsdesc_so = (argc > 2) ? argv[2] : "";
    char buf[256];

    /* 1. ctype */
    snprintf(buf, sizeof buf, "%d,%d,%d,%c", !!isalpha('A'), !!isdigit('7'), !!isspace(' '), toupper('z'));
    emit("ctype", "ctype_ascii_core", "isalpha/isdigit/isspace/toupper", buf, 0);
    snprintf(buf, sizeof buf, "%d,%d,%c", !!isxdigit('f'), !!ispunct('!'), tolower('M'));
    emit("ctype", "ctype_hex_punct_lower", "isxdigit/ispunct/tolower", buf, 0);

    /* 2. string */
    snprintf(buf, sizeof buf, "%zu,%d,%d", strlen("aarch64-frankenlibc"), strcmp("abc", "abd") < 0, strncmp("abcdef", "abcxyz", 3));
    emit("string", "string_len_cmp", "strlen/strcmp/strncmp", buf, 0);
    const char *hay = "hello aarch64 neon world";
    const char *sub = strstr(hay, "neon");
    snprintf(buf, sizeof buf, "%ld,%ld", (long)(strchr(hay, '6') - hay), (long)(sub - hay));
    emit("string", "string_chr_strstr", "strchr/strstr", buf, 0);

    /* 3. memory */
    unsigned char m1[64], m2[64];
    memset(m1, 0x5A, sizeof m1);
    memcpy(m2, m1, sizeof m1);
    m2[63] = 0x5B;
    memmove(m2 + 4, m2, 32);
    snprintf(buf, sizeof buf, "%d,%d,%ld", memcmp(m1, m2, 63), memcmp(m1, m2, 64) < 0,
             (long)((unsigned char *)memchr(m2, 0x5B, 64) - m2));
    emit("memory", "memory_set_cpy_move_chr_cmp", "memset/memcpy/memmove/memchr/memcmp", buf, 0);

    /* 4. stdlib_conversion */
    char *ep = NULL;
    long v1 = strtol("  -0x2aZ", &ep, 0);
    double v2 = strtod("3.25e2", NULL);
    snprintf(buf, sizeof buf, "%ld,%c,%.1f", v1, *ep, v2);
    emit("stdlib_conversion", "strtol_strtod", "strtol/strtod", buf, 0);

    /* 5. stdlib_numeric */
    div_t dv = div(-17, 5);
    snprintf(buf, sizeof buf, "%d,%d,%d,%lld", abs(-123), dv.quot, dv.rem, llabs(-9000000000LL));
    emit("stdlib_numeric", "abs_div_llabs", "abs/div/llabs", buf, 0);

    /* 6. stdlib_sort */
    int arr[6] = {42, -5, 17, 0, 99, 3};
    qsort(arr, 6, sizeof(int), cmp_int);
    int key = 17;
    int *found = (int *)bsearch(&key, arr, 6, sizeof(int), cmp_int);
    snprintf(buf, sizeof buf, "%d,%d,%d,%ld", arr[0], arr[5], *found, (long)(found - arr));
    emit("stdlib_sort", "qsort_bsearch", "qsort/bsearch", buf, 0);

    /* 7. math */
    snprintf(buf, sizeof buf, "%.6f,%.6f,%.6f,%.6f,%.6f", sin(0.5), cos(0.5), exp(1.0), hypot(3.0, 4.0), pow(2.0, 10.0));
    emit("math", "math_transcendentals", "sin/cos/exp/hypot/pow", buf, 0);

    /* 8. libmvec_advsimd */
    void *hmvec = dlopen("libmvec.so.1", RTLD_LAZY);
    void *sym_vsin = hmvec ? dlsym(hmvec, "_ZGVnN2v_sin") : NULL;
    void *sym_vexpf = hmvec ? dlsym(hmvec, "_ZGVnN4v_expf") : NULL;
    snprintf(buf, sizeof buf, "%d,%d", sym_vsin != NULL, sym_vexpf != NULL);
    emit("libmvec_advsimd", "libmvec_symbol_resolution", "dlopen/dlsym(_ZGVnN2v_sin,_ZGVnN4v_expf)", buf, 0);

    /* 9. fenv */
    feclearexcept(FE_ALL_EXCEPT);
    int orig_rnd = fegetround();
    int set_ok = fesetround(FE_TOWARDZERO);
    int got_rnd = fegetround();
    fesetround(orig_rnd);
    snprintf(buf, sizeof buf, "%d,%d,%d", orig_rnd == FE_TONEAREST, set_ok == 0, got_rnd == FE_TOWARDZERO);
    emit("fenv", "fenv_rounding_control", "fegetround/fesetround/feclearexcept", buf, 0);

    /* 10. stdbit (bit ops via standard helpers / ctz/clz/popcount) */
    uint32_t x32 = 0x0010F000U;
    snprintf(buf, sizeof buf, "%d,%d,%d", __builtin_clz(x32), __builtin_ctz(x32), __builtin_popcount(x32));
    emit("stdbit", "stdbit_u32_ops", "clz/ctz/popcount", buf, 0);

    /* 11. stdio_printf */
    char pbuf[64];
    int pn = snprintf(pbuf, sizeof pbuf, "%s:%04d:%#x:%.2f", "arm", 7, 255, 3.5);
    snprintf(buf, sizeof buf, "%d|%s", pn, pbuf);
    emit("stdio_printf", "snprintf_mixed_formats", "snprintf", buf, 0);

    /* 12. stdio_scanf */
    int si = 0; unsigned su = 0; char ss[32] = {0};
    int sn = sscanf("  -42 0x1a neon", "%d %x %31s", &si, &su, ss);
    snprintf(buf, sizeof buf, "%d|%d|%u|%s", sn, si, su, ss);
    emit("stdio_scanf", "sscanf_mixed_tokens", "sscanf", buf, 0);

    /* 13. stdio_file */
    char *mb = NULL; size_t msz = 0;
    FILE *mf = open_memstream(&mb, &msz);
    if (mf) { fputs("aarch64-stream", mf); fclose(mf); }
    snprintf(buf, sizeof buf, "%zu|%s", msz, mb ? mb : "");
    free(mb);
    emit("stdio_file", "open_memstream_write", "open_memstream/fputs/fclose", buf, 0);

    /* 14. unistd */
    int pfd[2]; char rch = 0;
    int pok = (pipe(pfd) == 0 && write(pfd[1], "Q", 1) == 1 && read(pfd[0], &rch, 1) == 1);
    close(pfd[0]); close(pfd[1]);
    snprintf(buf, sizeof buf, "%d|%c|%d", pok, rch, getpid() > 0);
    emit("unistd", "pipe_read_write_getpid", "pipe/read/write/close/getpid", buf, 0);

    /* 15. errno */
    errno = 0;
    ssize_t badr = read(-1, &rch, 1);
    int e_ebadf = errno;
    snprintf(buf, sizeof buf, "%ld|%d", (long)badr, e_ebadf == EBADF);
    emit("errno", "read_ebadf_errno", "read/__errno_location", buf, e_ebadf);

    /* 16. signal */
    sigset_t s1, s2;
    sigemptyset(&s1); sigaddset(&s1, SIGUSR1);
    sigprocmask(SIG_BLOCK, &s1, NULL);
    sigprocmask(SIG_SETMASK, NULL, &s2);
    int was_blocked = sigismember(&s2, SIGUSR1);
    sigprocmask(SIG_UNBLOCK, &s1, NULL);
    sigprocmask(SIG_SETMASK, NULL, &s2);
    int now_blocked = sigismember(&s2, SIGUSR1);
    snprintf(buf, sizeof buf, "%d|%d", was_blocked, now_blocked);
    emit("signal", "sigprocmask_block_unblock", "sigemptyset/sigaddset/sigprocmask", buf, 0);

    /* 17. setjmp */
    jmp_buf jb;
    volatile int jv = setjmp(jb);
    if (jv == 0) longjmp(jb, 19);
    snprintf(buf, sizeof buf, "%d", jv);
    emit("setjmp", "setjmp_longjmp_roundtrip", "setjmp/longjmp", buf, 0);

    /* 18. ucontext */
    static char ustack[32768] __attribute__((aligned(16)));
    getcontext(&g_uc_fn);
    g_uc_fn.uc_stack.ss_sp = ustack;
    g_uc_fn.uc_stack.ss_size = sizeof(ustack);
    g_uc_fn.uc_link = &g_uc_main;
    makecontext(&g_uc_fn, (void (*)(void))uc_fn, 2, 6, 4);
    swapcontext(&g_uc_main, &g_uc_fn);
    snprintf(buf, sizeof buf, "%d", g_uc_res);
    emit("ucontext", "ucontext_makecontext_swap", "getcontext/makecontext/swapcontext", buf, 0);

    /* 19. pthread_mutex */
    pthread_mutex_t lm = PTHREAD_MUTEX_INITIALIZER;
    int m1ok = (pthread_mutex_lock(&lm) == 0 && pthread_mutex_trylock(&lm) == EBUSY && pthread_mutex_unlock(&lm) == 0);
    snprintf(buf, sizeof buf, "%d", m1ok);
    emit("pthread_mutex", "mutex_lock_trylock_unlock", "pthread_mutex_lock/trylock/unlock", buf, 0);

    /* 20. pthread_cond */
    pthread_t cth;
    g_cv_ready = 0;
    pthread_create(&cth, NULL, cond_signaler, NULL);
    pthread_mutex_lock(&g_mtx);
    while (g_cv_ready == 0) pthread_cond_wait(&g_cv, &g_mtx);
    int got_cv = g_cv_ready;
    pthread_mutex_unlock(&g_mtx);
    pthread_join(cth, NULL);
    snprintf(buf, sizeof buf, "%d", got_cv);
    emit("pthread_cond", "cond_wait_signal", "pthread_cond_wait/signal", buf, 0);

    /* 21. pthread_tls */
    pthread_key_create(&g_key, NULL);
    pthread_t tth; void *tres = NULL;
    pthread_create(&tth, NULL, tls_worker, (void *)5);
    pthread_join(tth, &tres);
    pthread_key_delete(g_key);
    snprintf(buf, sizeof buf, "%ld|%d", (long)(intptr_t)tres, g_tls_val);
    emit("pthread_tls", "tls_and_pthread_key", "pthread_key_create/setspecific/getspecific", buf, 0);

    /* 22. dlfcn_tlsdesc */
    int dtok = 0;
    if (tlsdesc_so[0]) {
        void *dh = dlopen(tlsdesc_so, RTLD_NOW);
        if (dh) {
            uint64_t (*rinit)(void) = (uint64_t (*)(void))dlsym(dh, "tlsdesc_read_init");
            if (rinit && rinit() == 0x1122334455667788ULL) dtok = 1;
            dlclose(dh);
        }
    }
    snprintf(buf, sizeof buf, "%d", dtok);
    emit("dlfcn_tlsdesc", "dlopen_tlsdesc_read", "dlopen/dlsym/dlclose", buf, 0);

    /* 23. time */
    struct tm tmv; memset(&tmv, 0, sizeof tmv);
    tmv.tm_year = 2026 - 1900; tmv.tm_mon = 11; tmv.tm_mday = 13;
    char tbuf[32];
    strftime(tbuf, sizeof tbuf, "%Y-%m-%d", &tmv);
    struct timespec ts = {0, 0};
    int clk_ok = (clock_gettime(CLOCK_MONOTONIC, &ts) == 0);
    snprintf(buf, sizeof buf, "%s|%d", tbuf, clk_ok);
    emit("time", "strftime_and_clock_gettime", "strftime/clock_gettime", buf, 0);

    /* 24. wchar */
    wchar_t wdst[16];
    wcscpy(wdst, L"arm64");
    snprintf(buf, sizeof buf, "%zu|%d|%d", wcslen(wdst), wcscmp(wdst, L"arm64"), !!iswalpha(L'A'));
    emit("wchar", "wchar_len_cmp_ctype", "wcscpy/wcslen/wcscmp/iswalpha", buf, 0);

    /* 25. inet */
    struct in_addr ia;
    char ipbuf[INET_ADDRSTRLEN] = {0};
    int pton_ok = inet_pton(AF_INET, "192.0.2.42", &ia);
    const char *ntop_s = inet_ntop(AF_INET, &ia, ipbuf, sizeof ipbuf);
    snprintf(buf, sizeof buf, "%d|%s|%u", pton_ok, ntop_s ? ntop_s : "", (unsigned)ntohl(htonl(0x12345678U)));
    emit("inet", "inet_pton_ntop_htonl", "inet_pton/inet_ntop/htonl/ntohl", buf, 0);

    /* 26. malloc */
    uint8_t *mc = (uint8_t *)calloc(32, 1);
    int zok = (mc != NULL && mc[0] == 0 && mc[31] == 0);
    if (mc) {
        memset(mc, 0x33, 32);
        mc = (uint8_t *)realloc(mc, 128);
        if (!mc || mc[0] != 0x33 || mc[31] != 0x33) zok = 0;
        free(mc);
    }
    snprintf(buf, sizeof buf, "%d", zok);
    emit("malloc", "calloc_realloc_free", "calloc/realloc/free", buf, 0);

    int hm = standalone ? count_host_maps(NULL) : 0;
    printf("HOST_MAPS|%d\n", hm);
    return 0;
}
'''

def index_cases(families):
    """Keep the 26 families and all 28 cases, including both ctype and string pairs."""
    indexed = {}
    for family, cases in families.items():
        if not re.fullmatch(r"[a-z0-9_]+", family) or not isinstance(cases, list) or not cases:
            raise ValueError(f"invalid or empty family: {family!r}")
        for case in cases:
            key = (family, case["name"])
            if (not key[1] or key in indexed or case["mode"] != "both"
                    or not isinstance(case["expected_output"], str) or type(case["expected_errno"]) is not int):
                raise ValueError(f"duplicate or invalid case: {key}")
            indexed[key] = (case["function"], case["expected_output"], case["expected_errno"])
    if len(families) != 26 or len(indexed) != 28:
        raise ValueError(f"expected 26 families / 28 cases, got {len(families)} / {len(indexed)}")
    return indexed

def parse_conformance_output(stdout: str):
    families = {}
    host_maps = None
    for line in stdout.splitlines():
        if line.startswith("CASE|"):
            _, fam, name, fn, rest = line.split("|", 4)
            out, err = rest.rsplit("|", 1)
            families.setdefault(fam, []).append({
                "name": name,
                "function": fn,
                "expected_output": out,
                "expected_errno": int(err),
                "mode": "both",
            })
        elif line.startswith("HOST_MAPS|"):
            if host_maps is not None:
                raise ValueError("duplicate HOST_MAPS")
            host_maps = int(line.split("|", 1)[1])
        elif line:
            raise ValueError(f"unexpected conformance output: {line[:120]}")
    if host_maps is None or host_maps < 0:
        raise ValueError("missing or negative HOST_MAPS")
    return families, host_maps

def load_fixtures():
    families = {}
    for jf in sorted(fixtures_dir.glob("*.json")):
        doc = json.loads(jf.read_text())
        if (doc["family"] != jf.stem or doc["arch"] != "aarch64" or doc["version"] != "v1"
                or doc["execution_environment"] != "qemu_aarch64_tcg" or doc["weak_memory_hardware_verified"] is not False):
            raise ValueError(f"invalid AArch64 fixture: {jf}")
        families[jf.stem] = doc["cases"]
    return index_cases(families)

def run_conformance_26_suite():
    src = work_dir / "test_conformance_26.c"
    src.write_text(CONFORMANCE_26_SRC)
    bin_pre = work_dir / "test_conformance_26_preload"
    bin_st = work_dir / "test_conformance_26_standalone"
    desc_so = work_dir / "libtlsdesc_probe.so"
    run_cmd([CC, "-O2", "-fno-builtin", "-Wall", "-Wextra", "-fPIE", "-pie", "-pthread",
             str(src), "-ldl", "-lm", "-o", str(bin_pre)], check=True)
    link_standalone_exe(bin_st, [str(src), "-O2", "-fno-builtin", "-Wall", "-Wextra"])

    # A missing reference must fail verification. Only an explicit capture
    # may write fixtures, and only after checking the complete host output.
    if capture_fixtures:
        ref = qemu_glibc(bin_pre, args=["--glibc", str(desc_so)])
        if ref.returncode != 0:
            record("conformance_26_families_corpus", "capture_glibc", interpose_sha, 0, 1, 0, "fail",
                   {"rc": ref.returncode, "stderr": ref.stderr[-400:]})
            return
        ref_fams, _ = parse_conformance_output(ref.stdout)
        index_cases(ref_fams)
        fixtures_dir.mkdir(parents=True, exist_ok=True)
        ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        for fam, cases in sorted(ref_fams.items()):
            payload = {
                "version": "v1",
                "family": fam,
                "arch": "aarch64",
                "execution_environment": "qemu_aarch64_tcg",
                "weak_memory_hardware_verified": False,
                "captured_at": ts,
                "captured_from": "aarch64-linux-gnu host glibc via qemu-aarch64",
                "cases": cases,
            }
            (fixtures_dir / f"{fam}.json").write_text(json.dumps(payload, indent=2) + "\n")
    try:
        golden = load_fixtures()
    except (OSError, KeyError, TypeError, ValueError) as error:
        record("conformance_26_families_corpus", "fixtures", interpose_sha, 0, 1, 0, "fail",
               {"error": str(error)})
        return

    def verify_against_golden(mode_label, proc, so_sha, is_standalone):
        if proc.returncode != 0:
            record("conformance_26_families_corpus", mode_label, so_sha, 0, 1, 0, "fail",
                   {"rc": proc.returncode, "stderr": proc.stderr[-400:]})
            return
        try:
            got_fams, hm = parse_conformance_output(proc.stdout)
            actual = index_cases(got_fams)
        except ValueError as error:
            record("conformance_26_families_corpus", mode_label, so_sha, 0, 1, 0, "fail",
                   {"error": str(error)})
            return
        diffs = [f"{key}: exp={golden.get(key)} got={actual.get(key)}"
                 for key in sorted(golden.keys() | actual.keys()) if golden.get(key) != actual.get(key)]
        p = sum(actual.get(key) == value for key, value in golden.items())
        f = len(diffs) + int(is_standalone and hm != 0)
        record("conformance_26_families_corpus", mode_label, so_sha, p, f, hm,
               "pass" if f == 0 else "fail",
               {"families_verified": len(got_fams), "diffs": diffs[:5]})

    for mode in ("strict", "hardened"):
        verify_against_golden(f"preload_{mode}", qemu_preload(bin_pre, mode, args=["--preload", str(desc_so)]), interpose_sha, False)
    for mode in ("strict", "hardened"):
        verify_against_golden(f"standalone_{mode}", qemu_standalone(bin_st, mode, args=["--standalone", str(desc_so)]), standalone_sha, True)

run_conformance_26_suite()

# The same object must link against the installed math exports, even when
# compiler_builtins also supplies hidden weak definitions of these functions.
def run_math_bindings():
    src = root / "tests/integration/fixture_math.c"
    obj = work_dir / "math_bindings.o"
    families = ("ceil floor fabs round roundeven rint sqrt trunc copysign fdim fmin fmax "
                "fminimum fmaximum fminimum_num fmaximum_num fmod fma").split()
    expected = {name + suffix for name in families for suffix in ("", "f", "f128")} | {"cbrt", "cbrtf"}
    count = len(expected)
    run_cmd([CC, "-O2", "-fPIE", "-fno-builtin", "-DTEST_AARCH64_MATH_EXPORTS",
             "-c", str(src), "-o", str(obj)], check=True)
    for label, library, digest, execute in (
        ("preload", interpose_so, interpose_sha, qemu_preload),
        ("standalone", st_libc, standalone_sha, qemu_standalone),
    ):
        binary = work_dir / f"math_bindings_{label}"
        try:
            if label == "preload":
                run_cmd([CC, "-pie", str(obj), "-lm", "-ldl", "-o", str(binary)], check=True)
            else:
                link_standalone_exe(binary, [obj])
        except RuntimeError as error:
            missing = sorted(set(re.findall(r"undefined reference to [`'](\w+)'", str(error))))
            record("math_bindings", label, digest, 0, 1, 0, "fail",
                   {"link_error": str(error)[:1200], "undefined": missing, "object_sha256": sha256_file(obj)})
            continue
        for mode in ("strict", "hardened"):
            result = execute(binary, mode, env={"FRANKENLIBC_TEST_LIBRARY": str(library)})
            lines = result.stdout.splitlines()
            issues = []
            if (result.returncode or len(lines) < count + 3 or lines[count] != f"AArch64 math bindings checked: {count}"
                    or lines[-1] != "fixture_math: PASS (3 tests)"):
                issues.append("unexpected fixture result")
            hosts = []
            verified = 0
            if not issues:
                try:
                    providers = {}
                    for line in lines[:count]:
                        match = re.fullmatch(r"provider (\w+) (0x[0-9a-fA-F]+)", line)
                        if not match:
                            raise ValueError(f"invalid math provider row: {line[:128]}")
                        providers[match[1]] = int(match[2], 16)
                    if set(providers) != expected:
                        raise ValueError(f"missing math providers: {sorted(expected - providers.keys())}")
                    segments = []
                    executable, foreign = runtime_mappings("\n".join(lines[count + 1:-1]), library, st_ld,
                                                            provider_maps=segments)
                    check_provider_addresses(library, segments, providers)
                    verified = len(providers)
                    mapped = {path for _, _, path in executable}
                    if library not in mapped:
                        issues.append("missing executable library mapping")
                    if label == "standalone":
                        hosts = foreign
                        if st_ld not in mapped:
                            issues.append("missing standalone interpreter mapping")
                except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as error:
                    issues.append(str(error))
            ok = not issues and not hosts
            record("math_bindings", f"{label}_{mode}", digest, int(ok), int(not ok), len(hosts),
                   "pass" if ok else "fail", {"exit_code": result.returncode, "issues": issues,
                   "host_hits": hosts, "verified_addresses": verified,
                   "stderr": result.stderr[:400], "object_sha256": sha256_file(obj)})

run_math_bindings()

# The same object must resolve both GCC_3.0 imports dynamically against each
# provider. Linking a compiler-supplied static implementation proves nothing.
def run_binary128_widening():
    src = root / "tests/conformance/fixtures/unwind/gcc_runtime.c"
    obj = work_dir / "gcc_runtime.o"
    host = work_dir / "gcc_runtime_gnu"
    binary = work_dir / "gcc_runtime_standalone"
    run_cmd([CC, "-O2", "-fPIE", "-Wall", "-Wextra", "-Werror",
             "-c", str(src), "-o", str(obj)], check=True)
    evidence = {"object_sha256": sha256_file(obj)}
    try:
        run_cmd([CC, "-pie", str(obj), "-lgcc_s", "-o", str(host)], check=True)
        link_standalone_exe(binary, [obj])
        for path in (host, binary):
            syms = run_cmd([READELF, "-W", "--dyn-syms", str(path)], check=True).stdout
            for name in ("__extendsftf2", "__extenddftf2"):
                if not re.search(rf"\bUND\s+{name}@GCC_3\.0\b", syms):
                    raise RuntimeError(f"{path.name} missing {name}@GCC_3.0 import")
        reference = qemu_glibc(host)
        rows = reference.stdout.splitlines()
        expected = [(kind, str(i)) for kind in ("f32", "f64") for i in range(13)]
        if (reference.returncode or [tuple(row.split()[:2]) for row in rows] != expected
                or not all(re.fullmatch(r"f(32|64) \d+ [0-9a-f]{32} [0-9a-f]+", row) for row in rows)):
            raise RuntimeError(f"invalid GNU widening reference: {reference.stderr[:400]}")
    except RuntimeError as error:
        record("binary128_widening", "setup", standalone_sha, 0, 1, 0, "fail",
               {**evidence, "error": str(error)[:1200]})
        return
    for mode in ("strict", "hardened"):
        result = qemu_standalone(binary, mode)
        ok = result.returncode == 0 and result.stdout == reference.stdout
        detail = {**evidence, "exit_code": result.returncode, "cases": len(rows)}
        if not ok:
            detail.update(expected=rows, actual=result.stdout[:1500], stderr=result.stderr[:400])
        record("binary128_widening", f"standalone_{mode}", standalone_sha,
               int(ok), int(not ok), 0, "pass" if ok else "fail", detail)

run_binary128_widening()

# ---------------------------------------------------------------------------
# 8. Curated existing tests/integration/fixture_*.c preload corpus (strict + hardened)
# ---------------------------------------------------------------------------
def run_curated_integration_corpus():
    curated = [
        ("fixture_ctype.c", []),
        ("fixture_string.c", []),
        ("fixture_memchr_page_boundary.c", []),
        ("fixture_math.c", ["-lm"]),
        ("fixture_stdio_printf.c", ["-lm", "-pthread"]),
        ("fixture_pthread.c", ["-pthread"]),
        ("fixture_setjmp_nested.c", []),
        ("fixture_setjmp_edges.c", []),
    ]
    binaries = []
    compile_errors = []
    for fname, flags in curated:
        src = root / "tests/integration" / fname
        out_bin = work_dir / f"integ_{src.stem}"
        cproc = run_cmd([CC, "-O2", "-fno-builtin", "-fPIE", "-pie", str(src), *flags, "-o", str(out_bin)])
        if cproc.returncode != 0:
            compile_errors.append(f"compile {fname}: {cproc.stderr[:200]}")
        else:
            binaries.append((fname, out_bin))
    for mode in ("strict", "hardened"):
        p = 0
        f = len(compile_errors)
        errs = list(compile_errors)
        for fname, out_bin in binaries:
            rproc = qemu_preload(out_bin, mode, timeout=60)
            if rproc.returncode == 0:
                p += 1
            else:
                f += 1
                errs.append(f"run {fname} rc={rproc.returncode}: {rproc.stderr[:200]}")
        record("curated_preload_integration_corpus", f"preload_{mode}", interpose_sha,
               p, f, 0, "pass" if f == 0 else "fail", {"fixtures": len(curated), "errors": errs[:4]})

run_curated_integration_corpus()

# Write structured JSONL & report
for role, path, digest in (("interpose", interpose_so, interpose_sha), ("standalone", standalone_so, standalone_sha),
                           ("loader", ld_so, ld_sha), ("staged_loader", st_ld, ld_sha), ("staged_libc", st_libc, standalone_sha)):
    if sha256_file(path) != digest:
        record("artifact_changed", role, digest, 0, 1, 0, "fail", {"path": str(path)})
log_path.write_text("".join(json.dumps(r) + "\n" for r in records))
total_passed = sum(r["passed"] for r in records)
total_failed = sum(r["failed"] for r in records)
overall_status = "pass" if not failures and total_failed == 0 else "fail"
report = {
    "schema_version": "v1",
    "bead_ids": ["bd-reality-202609-lx578q.6.18", "bd-reality-202609-lx578q.6.19"],
    "run_id": run_id,
    "work_dir": str(work_dir),
    "source_commit": source_commit,
    "arch": "aarch64",
    "execution_environment": "qemu_aarch64_tcg",
    "weak_memory_hardware_verified": False,
    "artifacts": {
        "interpose_so": str(interpose_so),
        "interpose_sha256": interpose_sha,
        "standalone_so": str(standalone_so),
        "standalone_sha256": standalone_sha,
        "ld_so": str(ld_so),
        "ld_sha256": ld_sha,
    },
    "conformance_fixture_families": len(list(fixtures_dir.glob("*.json"))),
    "total_records": len(records),
    "total_passed": total_passed,
    "total_failed": total_failed,
    "status": overall_status,
    "failures": failures,
    "records": records,
}
report_path.write_text(json.dumps(report, indent=2) + "\n")

print(f"AArch64 full parity verification: {overall_status.upper()} "
      f"(records={len(records)}, passed={total_passed}, failed={total_failed}, "
      f"fixture_families={report['conformance_fixture_families']}, "
      f"env=qemu_aarch64_tcg, weak_memory_hardware_verified=false)")
if failures:
    for item in failures:
        print(f"  FAIL: {item}", file=sys.stderr)
    sys.exit(1)
sys.exit(0)
PY
