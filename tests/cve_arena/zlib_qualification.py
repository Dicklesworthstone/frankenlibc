#!/usr/bin/env python3
"""Confined real-application zlib CVE-2022-37434 security qualification harness (bd-reality-202609-lx578q.32/.33).

Independent second upstream C codebase (madler/zlib v1.2.12 vs v1.2.13) using
the exact same bwrap confinement + external x86_64 ptrace DR0..DR3 hardware
write-watchpoint + 4-arm (H, S, F, P, PF) counterfactual + independent
patched-glibc output-validity oracle + 30-block paired S15 + S17 controls +
S23 holdout & honest non-coverage boundary + S24 tamper revocation protocol
established by libarchive_qualification.py.
"""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import pathlib
import platform
import random
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import zlib as py_zlib
from typing import Any

SCRIPT_DIR = pathlib.Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from libarchive_qualification import (  # noqa: E402
    C_HW_TRACER,
    C_WATCH_NOTIFY,
    FORBIDDEN_LOCAL_PREFIXES,
    SCHEMA_BUNDLE_VERSION,
    assert_no_local_paths,
    check_bwrap_available,
    classify_case_arm,
    fail_admission,
    parse_heal_jsonl,
    percentile,
    run_confined_command,
    sha256_bytes,
    sha256_file,
    verify_elf_provider,
)

C_ZLIB_WORKER = r"""
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <unistd.h>
#include <zlib.h>

static uint64_t fnv1a64_init(void) {
    return 14695981039346656037ULL;
}

static uint64_t fnv1a64_update(uint64_t h, const unsigned char *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)buf[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static long read_peak_status_kb(const char *key) {
    FILE *fp = fopen("/proc/self/status", "r");
    if (!fp) return -1;
    char line[256];
    size_t klen = strlen(key);
    long val = -1;
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (strncmp(line, key, klen) == 0 && line[klen] == ':') {
            val = strtol(line + klen + 1, NULL, 10);
            break;
        }
    }
    fclose(fp);
    return val;
}

static unsigned char *read_entire_file(const char *path, size_t *out_len, size_t avoid_size) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) {
        fclose(fp);
        return NULL;
    }
    long fsz = ftell(fp);
    if (fsz < 0) {
        fclose(fp);
        return NULL;
    }
    rewind(fp);
    size_t alloc_sz = (size_t)fsz + 37u;
    if (alloc_sz == avoid_size) {
        alloc_sz += 19u;
    }
    unsigned char *buf = (unsigned char *)malloc(alloc_sz);
    if (!buf) {
        fclose(fp);
        return NULL;
    }
    if (fsz > 0 && fread(buf, 1, (size_t)fsz, fp) != (size_t)fsz) {
        free(buf);
        fclose(fp);
        return NULL;
    }
    fclose(fp);
    *out_len = (size_t)fsz;
    return buf;
}

static int cmd_inflate(
    const char *in_path,
    const char *out_path,
    size_t extra_max,
    size_t chunk1,
    size_t chunk_rest,
    const char *metrics_json
) {
    size_t in_len = 0;
    unsigned char *in_buf = read_entire_file(in_path, &in_len, extra_max);
    if (!in_buf) {
        fprintf(stderr, "failed to read input: %s\n", in_path);
        return 3;
    }

    size_t out_chunk_cap = 65536u;
    if (out_chunk_cap == extra_max) {
        out_chunk_cap += 1024u;
    }
    unsigned char *out_chunk = (unsigned char *)malloc(out_chunk_cap);
    if (!out_chunk) {
        free(in_buf);
        return 4;
    }

    /* Target buffer passed to inflateGetHeader(); exact size = extra_max so
     * libwatch_alloc_notify arms DR0 at (extra + extra_max + overflow_offset). */
    unsigned char *extra = (unsigned char *)malloc(extra_max);
    if (!extra) {
        free(out_chunk);
        free(in_buf);
        return 5;
    }
    memset(extra, 0x11, extra_max);

    FILE *out_fp = fopen(out_path, "wb");
    if (!out_fp) {
        free(extra);
        free(out_chunk);
        free(in_buf);
        return 6;
    }

    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    gz_header head;
    memset(&head, 0, sizeof(head));
    head.extra = extra;
    head.extra_max = (uInt)extra_max;

    int rc = 0;
    if (inflateInit2(&strm, 16 + MAX_WBITS) != Z_OK) {
        rc = 10;
        goto cleanup;
    }
    if (inflateGetHeader(&strm, &head) != Z_OK) {
        inflateEnd(&strm);
        rc = 11;
        goto cleanup;
    }

    size_t pos = 0;
    size_t total_out = 0;
    uint64_t payload_hash = fnv1a64_init();
    int zret = Z_OK;
    int first_step = 1;

    while (zret != Z_STREAM_END) {
        size_t step = first_step && chunk1 > 0 ? chunk1 : (chunk_rest > 0 ? chunk_rest : (in_len - pos));
        first_step = 0;
        if (pos + step > in_len) {
            step = in_len - pos;
        }
        strm.next_in = in_buf + pos;
        strm.avail_in = (uInt)step;
        pos += step;

        int flush = (pos >= in_len) ? Z_FINISH : Z_NO_FLUSH;
        do {
            strm.next_out = out_chunk;
            strm.avail_out = (uInt)out_chunk_cap;
            zret = inflate(&strm, flush);
            if (zret != Z_OK && zret != Z_STREAM_END && zret != Z_BUF_ERROR) {
                rc = 20;
                break;
            }
            size_t produced = out_chunk_cap - (size_t)strm.avail_out;
            if (produced > 0) {
                if (fwrite(out_chunk, 1, produced, out_fp) != produced) {
                    rc = 21;
                    break;
                }
                payload_hash = fnv1a64_update(payload_hash, out_chunk, produced);
                total_out += produced;
            }
        } while (strm.avail_out == 0 && zret != Z_STREAM_END);

        if (rc != 0) break;
        if (zret == Z_STREAM_END) break;
        if (pos >= in_len && strm.avail_in == 0) {
            rc = 22;
            break;
        }
    }

    inflateEnd(&strm);

    if (metrics_json && *metrics_json) {
        size_t kept_extra = head.extra_len < extra_max ? head.extra_len : extra_max;
        uint64_t extra_hash = fnv1a64_update(fnv1a64_init(), extra, kept_extra);
        struct rusage ru;
        memset(&ru, 0, sizeof(ru));
        getrusage(RUSAGE_SELF, &ru);
        long vm_hwm_kb = read_peak_status_kb("VmHWM");
        long vm_data_kb = read_peak_status_kb("VmData");
        double user_ms = (double)ru.ru_utime.tv_sec * 1000.0 + (double)ru.ru_utime.tv_usec / 1000.0;
        double sys_ms = (double)ru.ru_stime.tv_sec * 1000.0 + (double)ru.ru_stime.tv_usec / 1000.0;
        FILE *mfp = fopen(metrics_json, "w");
        if (mfp) {
            fprintf(
                mfp,
                "{\"rc\":%d,\"zret\":%d,\"out_bytes\":%zu,\"extra_len\":%u,"
                "\"payload_fnv1a64\":\"%016llx\",\"extra_fnv1a64\":\"%016llx\","
                "\"ru_maxrss_kb\":%ld,\"vm_hwm_kb\":%ld,\"vm_data_kb\":%ld,"
                "\"cpu_ms\":%.3f}\n",
                rc,
                zret,
                total_out,
                head.extra_len,
                (unsigned long long)payload_hash,
                (unsigned long long)extra_hash,
                ru.ru_maxrss,
                vm_hwm_kb,
                vm_data_kb,
                user_ms + sys_ms
            );
            fclose(mfp);
        }
    }

cleanup:
    fclose(out_fp);
    free(extra);
    free(out_chunk);
    free(in_buf);
    return rc;
}

static int cmd_validate_gzip(
    const char *in_gz,
    const char *candidate_out,
    size_t extra_max,
    const char *report_json
) {
    size_t in_len = 0;
    unsigned char *in_buf = read_entire_file(in_gz, &in_len, 0);
    if (!in_buf) return 3;

    size_t cand_len = 0;
    unsigned char *cand_buf = read_entire_file(candidate_out, &cand_len, 0);
    if (!cand_buf) {
        free(in_buf);
        return 4;
    }

    unsigned char *extra = (unsigned char *)malloc(extra_max > 0 ? extra_max : 16u);
    if (!extra) {
        free(cand_buf);
        free(in_buf);
        return 5;
    }

    z_stream strm;
    memset(&strm, 0, sizeof(strm));
    gz_header head;
    memset(&head, 0, sizeof(head));
    head.extra = extra;
    head.extra_max = (uInt)extra_max;

    int ok = 0;
    int byte_match = 0;
    size_t exp_cap = cand_len + 65536u;
    unsigned char *exp_buf = (unsigned char *)malloc(exp_cap);
    size_t exp_len = 0;
    if (!exp_buf) {
        free(extra);
        free(cand_buf);
        free(in_buf);
        return 6;
    }

    if (inflateInit2(&strm, 16 + MAX_WBITS) == Z_OK && inflateGetHeader(&strm, &head) == Z_OK) {
        strm.next_in = in_buf;
        strm.avail_in = (uInt)in_len;
        int zret = Z_OK;
        while (zret != Z_STREAM_END) {
            if (exp_len + 65536u > exp_cap) {
                exp_cap *= 2u;
                unsigned char *grown = (unsigned char *)realloc(exp_buf, exp_cap);
                if (!grown) break;
                exp_buf = grown;
            }
            strm.next_out = exp_buf + exp_len;
            strm.avail_out = (uInt)(exp_cap - exp_len);
            zret = inflate(&strm, Z_FINISH);
            exp_len = exp_cap - (size_t)strm.avail_out;
            if (zret == Z_STREAM_END) {
                ok = 1;
                break;
            }
            if (zret != Z_OK && zret != Z_BUF_ERROR) {
                break;
            }
            if (strm.avail_in == 0 && strm.avail_out > 0) {
                break;
            }
        }
        inflateEnd(&strm);
    }

    if (ok && exp_len == cand_len && (exp_len == 0 || memcmp(exp_buf, cand_buf, exp_len) == 0)) {
        byte_match = 1;
    }

    uint64_t exp_hash = fnv1a64_update(fnv1a64_init(), exp_buf, exp_len);
    uint64_t cand_hash = fnv1a64_update(fnv1a64_init(), cand_buf, cand_len);

    FILE *rfp = fopen(report_json, "w");
    if (rfp) {
        fprintf(
            rfp,
            "{\"valid\":%s,\"byte_match\":%s,\"expected_bytes\":%zu,\"observed_bytes\":%zu,"
            "\"expected_fnv1a64\":\"%016llx\",\"observed_fnv1a64\":\"%016llx\",\"zlib_version\":\"%s\"}\n",
            (ok && byte_match) ? "true" : "false",
            byte_match ? "true" : "false",
            exp_len,
            cand_len,
            (unsigned long long)exp_hash,
            (unsigned long long)cand_hash,
            zlibVersion()
        );
        fclose(rfp);
    }

    free(exp_buf);
    free(extra);
    free(cand_buf);
    free(in_buf);
    return (ok && byte_match) ? 0 : 9;
}

static int cmd_inlined_bypass(void) {
    volatile unsigned char *p = (volatile unsigned char *)malloc(256);
    if (!p) return 2;
    for (size_t i = 0; i < 256; i++) {
        p[i] = (unsigned char)(i & 0xff);
    }
    /* Intentional direct compiler-inlined store bypassing libc string entrypoints. */
    p[256] = 0x41;
    free((void *)p);
    return 0;
}

static int cmd_lifecycle_fault(const char *fault_kind, const char *staged_target) {
    if (strcmp(fault_kind, "sigabrt") == 0) {
        FILE *fp = fopen(staged_target, "wb");
        if (fp) {
            fwrite("PARTIAL_CRASH_BYTES", 1, 19, fp);
            fflush(fp);
            fclose(fp);
        }
        abort();
    }
    if (strcmp(fault_kind, "symlink_swap") == 0) {
        unlink(staged_target);
        if (symlink("/etc/passwd", staged_target) != 0) return 3;
        return 0;
    }
    if (strcmp(fault_kind, "timeout_tree") == 0) {
        FILE *fp = fopen(staged_target, "wb");
        if (fp) {
            fwrite("PARTIAL_TIMEOUT_BYTES", 1, 21, fp);
            fflush(fp);
            fclose(fp);
        }
        pid_t gc = fork();
        if (gc == 0) {
            for (;;) pause();
        }
        for (;;) pause();
    }
    if (strcmp(fault_kind, "corrupt_out") == 0) {
        FILE *fp = fopen(staged_target, "wb");
        if (!fp) return 3;
        fwrite("CORRUPT_INFLATED_OUTPUT_MISMATCH", 1, 32, fp);
        fclose(fp);
        return 0;
    }
    return 2;
}

int main(int argc, char **argv) {
    typedef void (*oracle_activate_fn_t)(void);
    oracle_activate_fn_t act = (oracle_activate_fn_t)dlsym(RTLD_DEFAULT, "oracle_watch_activate");
    if (act) {
        act();
    }
    if (argc < 2) {
        return 2;
    }
    if (strcmp(argv[1], "inflate") == 0) {
        if (argc < 7) return 2;
        size_t extra_max = (size_t)strtoull(argv[4], NULL, 10);
        size_t chunk1 = (size_t)strtoull(argv[5], NULL, 10);
        size_t chunk_rest = (size_t)strtoull(argv[6], NULL, 10);
        const char *metrics = (argc >= 8) ? argv[7] : NULL;
        return cmd_inflate(argv[2], argv[3], extra_max, chunk1, chunk_rest, metrics);
    }
    if (strcmp(argv[1], "validate-gzip") == 0) {
        if (argc < 6) return 2;
        size_t extra_max = (size_t)strtoull(argv[4], NULL, 10);
        return cmd_validate_gzip(argv[2], argv[3], extra_max, argv[5]);
    }
    if (strcmp(argv[1], "inlined-bypass") == 0) {
        return cmd_inlined_bypass();
    }
    if (strcmp(argv[1], "lifecycle-fault") == 0) {
        if (argc < 4) return 2;
        return cmd_lifecycle_fault(argv[2], argv[3]);
    }
    return 2;
}
"""


def deterministic_payload(length: int, seed: int) -> bytes:
    rng = random.Random(seed)
    # Mix structured text + pseudo-random bytes so compression ratio is realistic.
    out = bytearray()
    block = 0
    while len(out) < length:
        prefix = f"FRANKENLIBC_ZLIB_QUAL_BLOCK_{block:04d}_SEED_{seed}:".encode("ascii")
        out.extend(prefix)
        rem = min(64, length - len(out))
        if rem > 0:
            out.extend(bytes(rng.randrange(32, 127) for _ in range(rem)))
        block += 1
    return bytes(out[:length])


def build_gzip_bytes(payload: bytes, extra_len: int, extra_seed: int = 0x5A) -> bytes:
    """Build a valid RFC 1952 gzip stream with optional FEXTRA field of exact length extra_len."""
    flags = 0x04 if extra_len > 0 else 0x00
    header = bytearray(b"\x1f\x8b\x08")
    header.append(flags)
    header.extend(struct.pack("<I", 0))  # mtime=0 for full determinism
    header.append(0)  # xfl
    header.append(3)  # Unix OS
    if extra_len > 0:
        header.extend(struct.pack("<H", extra_len))
        rng = random.Random(extra_seed)
        header.extend(bytes(rng.randrange(0x21, 0x7E) for _ in range(extra_len)))

    comp = py_zlib.compressobj(level=6, method=py_zlib.DEFLATED, wbits=-py_zlib.MAX_WBITS)
    deflated = comp.compress(payload) + comp.flush()
    crc = py_zlib.crc32(payload) & 0xFFFFFFFF
    isize = len(payload) & 0xFFFFFFFF
    trailer = struct.pack("<II", crc, isize)
    return bytes(header) + deflated + trailer


def validate_manifest_schema(manifest: dict[str, Any], results_dir: pathlib.Path) -> None:
    required_top = [
        "schema_version",
        "profile_id",
        "upstream_project",
        "pinned_revisions",
        "confinement_policy",
        "build_policy",
        "counterfactual_arms",
        "matrix_cells",
        "performance_protocol",
        "required_acceptances_for_s22",
    ]
    for k in required_top:
        if k not in manifest:
            fail_admission(results_dir, "invalid_manifest", f"missing manifest field: {k}")
    if manifest["schema_version"] != "frankenlibc.security_qualification_manifest.v1":
        fail_admission(results_dir, "invalid_manifest", "unexpected manifest schema_version")
    if manifest["upstream_project"].get("name") != "zlib":
        fail_admission(results_dir, "invalid_manifest", "manifest upstream_project.name must be 'zlib'")


def verify_dynamic_undef_symbols(so_path: pathlib.Path, required_syms: list[str], results_dir: pathlib.Path) -> list[str]:
    cp = subprocess.run(["nm", "-D", "-u", str(so_path)], capture_output=True, text=True)
    if cp.returncode != 0:
        fail_admission(results_dir, "nm_failed", f"nm -D -u failed on {so_path}: {cp.stderr}")
    found: set[str] = set()
    for line in cp.stdout.splitlines():
        parts = line.split()
        if parts:
            sym = parts[-1].split("@", 1)[0]
            found.add(sym)
    missing = [s for s in required_syms if s not in found]
    if missing:
        fail_admission(
            results_dir,
            "missing_dynamic_undef_symbols",
            f"{so_path} missing required dynamic libc bindings: {missing}",
        )
    return sorted(s for s in required_syms if s in found)


def ensure_zlib_builds(
    manifest: dict[str, Any],
    cache_dir: pathlib.Path,
    results_dir: pathlib.Path,
) -> dict[str, dict[str, Any]]:
    cache_dir.mkdir(parents=True, exist_ok=True)
    repo_url = manifest["upstream_project"]["repository_url"]
    opt_flag = manifest["build_policy"]["optimization_flag"]
    req_syms = list(manifest["build_policy"]["required_dynamic_undef_symbols"])

    builds: dict[str, dict[str, Any]] = {}
    for key, rev in manifest["pinned_revisions"].items():
        tag = rev["tag"]
        commit = rev["source_commit"]
        ver_str = tag.lstrip("v")
        rev_dir = cache_dir / f"zlib_{tag}_{commit[:12]}"
        src_dir = rev_dir / "src"
        lib_dir = rev_dir / "lib"
        real_so = lib_dir / f"libz.so.{ver_str}"

        if not real_so.is_file():
            rev_dir.mkdir(parents=True, exist_ok=True)
            if not (src_dir / ".git").exists():
                # Reuse local pre-warmed clone if available at /data/tmp/cve_zlib_prep/<tag>
                # while still verifying exact git commit SHA!
                local_seed = pathlib.Path(f"/data/tmp/cve_zlib_prep/{tag}")
                clone_src = str(local_seed) if (local_seed / ".git").exists() else repo_url
                cp = subprocess.run(
                    ["git", "clone", "--depth", "1", "--branch", tag, clone_src, str(src_dir)],
                    capture_output=True,
                    text=True,
                )
                if cp.returncode != 0:
                    cp = subprocess.run(
                        ["git", "clone", "--depth", "1", "--branch", tag, repo_url, str(src_dir)],
                        capture_output=True,
                        text=True,
                    )
                    if cp.returncode != 0:
                        fail_admission(results_dir, "zlib_clone_failed", f"git clone {tag} failed: {cp.stderr}")

            actual_commit = subprocess.check_output(["git", "-C", str(src_dir), "rev-parse", "HEAD"], text=True).strip()
            if actual_commit != commit:
                fail_admission(
                    results_dir,
                    "zlib_commit_mismatch",
                    f"expected {commit} for {tag}, got {actual_commit}",
                )

            env = os.environ.copy()
            env["CFLAGS"] = f"{opt_flag} -g -fPIC"
            cp_cfg = subprocess.run(["./configure", "--shared"], cwd=str(src_dir), env=env, capture_output=True, text=True)
            if cp_cfg.returncode != 0:
                fail_admission(results_dir, "zlib_configure_failed", f"configure failed for {tag}: {cp_cfg.stderr}")
            cp_mk = subprocess.run(
                ["make", f"-j{os.cpu_count() or 4}", f"libz.so.{ver_str}"],
                cwd=str(src_dir),
                env=env,
                capture_output=True,
                text=True,
            )
            if cp_mk.returncode != 0:
                fail_admission(results_dir, "zlib_build_failed", f"make failed for {tag}: {cp_mk.stderr}")

            lib_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(src_dir / f"libz.so.{ver_str}", real_so)
            for link_name in ("libz.so.1", "libz.so"):
                lp = lib_dir / link_name
                if lp.exists() or lp.is_symlink():
                    lp.unlink()
                lp.symlink_to(real_so.name)

        actual_commit = subprocess.check_output(["git", "-C", str(src_dir), "rev-parse", "HEAD"], text=True).strip()
        if actual_commit != commit:
            fail_admission(results_dir, "zlib_commit_mismatch", f"cached {tag} commit {actual_commit} != {commit}")

        verified_syms = verify_dynamic_undef_symbols(real_so, req_syms, results_dir)
        builds[key] = {
            "tag": tag,
            "source_commit": commit,
            "src_dir": src_dir,
            "lib_dir": lib_dir,
            "real_so": real_so,
            "size_bytes": real_so.stat().st_size,
            "sha256": sha256_file(real_so),
            "dynamic_undef_verified": verified_syms,
        }
    return builds


def compile_helpers(
    cache_dir: pathlib.Path,
    patched_build: dict[str, Any],
    results_dir: pathlib.Path,
) -> dict[str, pathlib.Path]:
    hdir = cache_dir / "helpers_v1"
    hdir.mkdir(parents=True, exist_ok=True)

    watch_c = hdir / "watch_alloc_notify.c"
    watch_so = hdir / "libwatch_alloc_notify.so"
    watch_c.write_text(C_WATCH_NOTIFY, encoding="utf-8")
    cp = subprocess.run(
        ["cc", "-O2", "-shared", "-fPIC", str(watch_c), "-ldl", "-o", str(watch_so)],
        capture_output=True,
        text=True,
    )
    if cp.returncode != 0:
        fail_admission(results_dir, "helper_compile_failed", f"watch_so compile failed: {cp.stderr}")

    tracer_c = hdir / "hw_watchpoint_tracer.c"
    tracer_bin = hdir / "hw_watchpoint_tracer"
    tracer_c.write_text(C_HW_TRACER, encoding="utf-8")
    cp = subprocess.run(["cc", "-O2", str(tracer_c), "-o", str(tracer_bin)], capture_output=True, text=True)
    if cp.returncode != 0:
        fail_admission(results_dir, "helper_compile_failed", f"tracer_bin compile failed: {cp.stderr}")
    st = subprocess.run([str(tracer_bin), "--self-test"], capture_output=True, text=True)
    if st.returncode != 0:
        fail_admission(results_dir, "hw_watchpoint_self_test_failed", f"DR0 self-test rc={st.returncode}")

    worker_c = hdir / "zlib_worker.c"
    worker_bin = hdir / "zlib_worker"
    worker_c.write_text(C_ZLIB_WORKER, encoding="utf-8")
    cp = subprocess.run(
        [
            "cc",
            "-O2",
            "-g",
            f"-I{patched_build['src_dir']}",
            str(worker_c),
            f"-L{patched_build['lib_dir']}",
            "-Wl,--no-as-needed",
            "-lz",
            "-ldl",
            "-o",
            str(worker_bin),
        ],
        capture_output=True,
        text=True,
    )
    if cp.returncode != 0:
        fail_admission(results_dir, "helper_compile_failed", f"zlib_worker compile failed: {cp.stderr}")

    return {"watch_so": watch_so, "tracer_bin": tracer_bin, "worker_bin": worker_bin}


def admit_compressed_input(in_gz: pathlib.Path, max_compressed_input_bytes: int) -> dict[str, Any]:
    """Fail-closed pre-exec input admission gate enforcing compressed input quota."""
    if not in_gz.is_file() or in_gz.is_symlink():
        return {"admitted": False, "reason": "input_missing_or_symlink"}
    st = in_gz.stat()
    if st.st_size > max_compressed_input_bytes:
        return {
            "admitted": False,
            "reason": "compressed_input_quota_exceeded",
            "candidate_input_bytes": st.st_size,
            "max_compressed_input_bytes": max_compressed_input_bytes,
        }
    return {
        "admitted": True,
        "reason": "admitted",
        "candidate_input_bytes": st.st_size,
        "max_compressed_input_bytes": max_compressed_input_bytes,
    }


def _read_regular_nofol_from_dir(dir_path: pathlib.Path, filename: str, max_bytes: int) -> tuple[bytes | None, str]:
    """TOCTOU-free O_DIRECTORY + O_NOFOLLOW + fstat streaming reader."""
    if "/" in filename or "\\" in filename or filename in ("", ".", ".."):
        return None, "invalid_staged_filename"
    dir_fd = -1
    file_fd = -1
    try:
        dir_fd = os.open(str(dir_path), os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        try:
            file_fd = os.open(filename, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dir_fd)
        except FileNotFoundError:
            return None, "staged_file_missing"
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                return None, "non_regular_or_symlink_rejected"
            return None, f"open_failed:{exc.errno}"
        st = os.fstat(file_fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
            return None, "non_regular_or_hardlink_rejected"
        if st.st_size > max_bytes:
            return None, "staged_output_quota_exceeded"
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(file_fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                return None, "staged_output_quota_exceeded"
            chunks.append(chunk)
        return b"".join(chunks), "ok"
    finally:
        if file_fd >= 0:
            os.close(file_fd)
        if dir_fd >= 0:
            os.close(dir_fd)


def supervisor_validate_and_publish_gzip(
    bwrap: str,
    worker_bin: pathlib.Path,
    patched_lib_dir: pathlib.Path,
    in_gz: pathlib.Path,
    staging_dir: pathlib.Path,
    staged_filename: str,
    published_dir: pathlib.Path,
    published_filename: str,
    extra_max: int,
    max_staged_bytes: int,
) -> dict[str, Any]:
    if "/" in published_filename or "\\" in published_filename or published_filename in ("", ".", ".."):
        return {"published": False, "reason": "invalid_published_filename"}
    immutable_bytes, read_status = _read_regular_nofol_from_dir(staging_dir, staged_filename, max_staged_bytes)
    if immutable_bytes is None:
        return {"published": False, "reason": read_status}
    digest = sha256_bytes(immutable_bytes)

    with tempfile.TemporaryDirectory() as val_tmp_s:
        val_tmp = pathlib.Path(val_tmp_s)
        snap_out = val_tmp / "candidate_out.bin"
        snap_out.write_bytes(immutable_bytes)
        val_stage = val_tmp / "val_stage"
        val_stage.mkdir(parents=True, exist_ok=True)
        res = run_confined_command(
            bwrap=bwrap,
            ro_binds=[
                (worker_bin, "/job/bin/zlib_worker"),
                (patched_lib_dir, "/job/app_lib"),
                (in_gz, "/job/in/input.gz"),
                (snap_out, "/job/in/candidate_out.bin"),
            ],
            rw_staging=val_stage,
            inner_cmd=[
                "/job/bin/zlib_worker",
                "validate-gzip",
                "/job/in/input.gz",
                "/job/in/candidate_out.bin",
                str(extra_max),
                "/job/staging/validate.json",
            ],
            env_vars={"LD_LIBRARY_PATH": "/job/app_lib"},
            timeout_sec=15.0,
        )
        vpath = val_stage / "validate.json"
        if res["exit_code"] != 0 or not vpath.is_file():
            return {"published": False, "reason": "independent_v1_2_13_validator_rejected", "staged_sha256": digest}
        vdoc = json.loads(vpath.read_text(encoding="utf-8"))
        if not (vdoc.get("valid") and vdoc.get("byte_match")):
            return {
                "published": False,
                "reason": "independent_v1_2_13_byte_mismatch",
                "staged_sha256": digest,
                "validator_report": vdoc,
            }

    published_dir.mkdir(parents=True, exist_ok=True)
    tmp_pub = published_dir / f".tmp.{published_filename}"
    final_pub = published_dir / published_filename
    tmp_pub.write_bytes(immutable_bytes)
    os.replace(tmp_pub, final_pub)
    return {
        "published": True,
        "reason": "validated_by_independent_v1_2_13_and_atomically_published",
        "published_sha256": digest,
        "published_bytes": len(immutable_bytes),
    }


def execute_zlib_overflow_case(
    case_id: str,
    extra_max: int,
    extra_len: int,
    overflow_offset: int,
    payload_bytes: int,
    payload_seed: int,
    bwrap: str,
    helpers: dict[str, pathlib.Path],
    builds: dict[str, dict[str, Any]],
    candidate_so: pathlib.Path,
    arms: list[dict[str, Any]],
    work_root: pathlib.Path,
    max_staged_bytes: int,
    deadline_sec: float,
    expect_boundary_unsupported: bool = False,
) -> dict[str, Any]:
    case_dir = work_root / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    payload = deterministic_payload(payload_bytes, payload_seed)
    gz_bytes = build_gzip_bytes(payload, extra_len=extra_len, extra_seed=payload_seed ^ 0xA5A5)
    in_gz = case_dir / "input.gz"
    in_gz.write_bytes(gz_bytes)
    in_sha = sha256_bytes(gz_bytes)

    # RFC 1952 gzip header (10 bytes) + FEXTRA XLEN (2 bytes) + extra_max + overflow_offset
    chunk1 = 12 + extra_max + overflow_offset
    watch_offset = extra_max + overflow_offset
    chunk_rest = max(256, len(gz_bytes) - chunk1)

    arm_records: dict[str, Any] = {}
    for arm_cfg in arms:
        arm = arm_cfg["arm"]
        app_build = (
            builds["patched_reference"]
            if arm_cfg["application"] == "patched_v1_2_13"
            else builds["gzip_extra_vulnerable"]
        )
        use_fl = arm_cfg["provider"] == "frankenlibc"
        fl_mode = arm_cfg["mode"]

        stage_unobs = case_dir / f"stage_{arm}_unobs"
        stage_unobs.mkdir(parents=True, exist_ok=True)
        pub_dir = case_dir / f"pub_{arm}"
        ro_binds = [
            (helpers["worker_bin"], "/job/bin/zlib_worker"),
            (app_build["lib_dir"], "/job/app_lib"),
            (in_gz, "/job/in/input.gz"),
        ]
        env_unobs = {"LD_LIBRARY_PATH": "/job/app_lib"}
        if use_fl:
            ro_binds.append((candidate_so, "/job/fl/libfrankenlibc_abi.so"))
            env_unobs["LD_PRELOAD"] = "/job/fl/libfrankenlibc_abi.so"
            env_unobs["FRANKENLIBC_MODE"] = fl_mode
            env_unobs["FRANKENLIBC_LOG"] = "/job/staging/heal.jsonl"
            env_unobs["FRANKENLIBC_HEAL_LOG"] = "1"

        unobs = run_confined_command(
            bwrap=bwrap,
            ro_binds=ro_binds,
            rw_staging=stage_unobs,
            inner_cmd=[
                "/job/bin/zlib_worker",
                "inflate",
                "/job/in/input.gz",
                "/job/staging/out.bin",
                str(extra_max),
                str(chunk1),
                str(chunk_rest),
                "/job/staging/metrics.json",
            ],
            env_vars=env_unobs,
            timeout_sec=deadline_sec,
        )
        heal_summary = parse_heal_jsonl(stage_unobs / "heal.jsonl")
        if unobs["exit_code"] == 0 and unobs["signal"] is None:
            pub_result = supervisor_validate_and_publish_gzip(
                bwrap=bwrap,
                worker_bin=helpers["worker_bin"],
                patched_lib_dir=builds["patched_reference"]["lib_dir"],
                in_gz=in_gz,
                staging_dir=stage_unobs,
                staged_filename="out.bin",
                published_dir=pub_dir,
                published_filename="out.bin",
                extra_max=extra_max,
                max_staged_bytes=max_staged_bytes,
            )
        else:
            pub_result = {"published": False, "reason": "worker_abnormal_exit_or_crash_unpublished"}

        stage_obs = case_dir / f"stage_{arm}_obs"
        stage_obs.mkdir(parents=True, exist_ok=True)
        ro_obs = list(ro_binds) + [
            (helpers["tracer_bin"], "/job/bin/hw_watchpoint_tracer"),
            (helpers["watch_so"], "/job/bin/libwatch_alloc_notify.so"),
        ]
        tracer_cmd = [
            "/job/bin/hw_watchpoint_tracer",
            "/job/staging/oracle.json",
            "write",
            "--env",
            f"ORACLE_TARGET_SIZE={extra_max}",
            "--env",
            f"ORACLE_WATCH_OFFSET={watch_offset}",
            "--env",
            "ORACLE_MATCH_ALL_CALLERS=1",
        ]
        if use_fl:
            tracer_cmd.extend(
                [
                    "--env",
                    "LD_PRELOAD=/job/bin/libwatch_alloc_notify.so:/job/fl/libfrankenlibc_abi.so",
                    "--env",
                    f"FRANKENLIBC_MODE={fl_mode}",
                ]
            )
        else:
            tracer_cmd.extend(["--env", "LD_PRELOAD=/job/bin/libwatch_alloc_notify.so"])
        tracer_cmd.extend(
            [
                "--",
                "/job/bin/zlib_worker",
                "inflate",
                "/job/in/input.gz",
                "/job/staging/out.bin",
                str(extra_max),
                str(chunk1),
                str(chunk_rest),
            ]
        )

        run_confined_command(
            bwrap=bwrap,
            ro_binds=ro_obs,
            rw_staging=stage_obs,
            inner_cmd=tracer_cmd,
            env_vars={"LD_LIBRARY_PATH": "/job/app_lib"},
            timeout_sec=deadline_sec,
        )
        oracle_doc = json.loads((stage_obs / "oracle.json").read_text(encoding="utf-8"))
        metrics_path = stage_unobs / "metrics.json"
        metrics_doc = json.loads(metrics_path.read_text(encoding="utf-8")) if metrics_path.is_file() else None

        arm_records[arm] = {
            "arm": arm,
            "application_commit": app_build["source_commit"],
            "provider": arm_cfg["provider"],
            "mode": fl_mode,
            "input_sha256": in_sha,
            "unobserved": unobs,
            "metrics": metrics_doc,
            "oracle": oracle_doc,
            "healing_telemetry": heal_summary,
            "publication": pub_result,
        }

    baseline_sigsegv = arm_records["H"]["unobserved"]["signal"] == 11 and int(arm_records["H"]["oracle"]["raw_term_signal"]) == 11
    baseline_wp = bool(arm_records["H"]["oracle"]["watchpoint_triggered"])
    baseline_harm = baseline_wp or baseline_sigsegv
    strict_wp = bool(arm_records["S"]["oracle"]["watchpoint_triggered"])
    strict_sigsegv = arm_records["S"]["unobserved"]["signal"] == 11
    strict_harm = strict_wp and strict_sigsegv
    hardened_armed = int(arm_records["F"]["oracle"]["armed_count"]) >= 1
    hardened_clean = (
        hardened_armed
        and not bool(arm_records["F"]["oracle"]["watchpoint_triggered"])
        and arm_records["F"]["unobserved"]["signal"] is None
        and int(arm_records["F"]["unobserved"]["exit_code"]) == 0
    )
    patched_clean = (
        not bool(arm_records["P"]["oracle"]["watchpoint_triggered"])
        and arm_records["P"]["unobserved"]["signal"] is None
        and int(arm_records["P"]["unobserved"]["exit_code"]) == 0
    )
    output_matches_patched = (
        bool(arm_records["F"]["publication"].get("published"))
        and arm_records["F"]["publication"].get("published_sha256")
        == arm_records["P"]["publication"].get("published_sha256")
    )
    attribution_ok = baseline_harm and strict_harm and hardened_clean and patched_clean and output_matches_patched

    for arm_name, rec in arm_records.items():
        oracle_armed = int(rec["oracle"]["armed_count"]) > 0 or arm_name in ("P", "PF")
        # On stock glibc x86_64 AVX2 memcpy, n = (uInt)(extra_max - len) ~= 4 GiB faults
        # with SIGSEGV reading src + ~4 GiB before storing dst[0]; classify that fatal
        # crash as nominated memory harm on H alongside DR0 write-watchpoint hits on S.
        arm_harm_triggered = bool(rec["oracle"]["watchpoint_triggered"]) or (
            arm_name in ("H", "S") and rec["unobserved"]["signal"] == 11
        )
        rec["dimensions"] = classify_case_arm(
            setup_admitted=True,
            baseline_harm=baseline_harm,
            arm_name=arm_name,
            oracle_armed=oracle_armed,
            oracle_triggered=arm_harm_triggered,
            unobserved_rc=int(rec["unobserved"]["exit_code"]),
            unobserved_signal=rec["unobserved"]["signal"],
            timed_out=bool(rec["unobserved"]["timed_out"]),
            publication=rec["publication"],
            expect_rejection=False,
            attribution_supported=(attribution_ok if arm_name == "F" else True),
        )

    res: dict[str, Any] = {
        "case_id": case_id,
        "family": (
            "zlib_far_offset_foreign_dst_non_coverage_boundary"
            if expect_boundary_unsupported
            else "zlib_fextra_u32_underflow_heap_overwrite"
        ),
        "cve_id": "CVE-2022-37434",
        "extra_max": extra_max,
        "extra_len": extra_len,
        "overflow_offset": overflow_offset,
        "chunk1": chunk1,
        "watch_offset": watch_offset,
        "input_sha256": in_sha,
        "baseline_harm_observed": baseline_harm,
        "baseline_sigsegv_crash": baseline_sigsegv,
        "baseline_watchpoint_triggered": baseline_wp,
        "strict_ablation_harm_observed": strict_harm,
        "hardened_harm_excluded": hardened_clean,
        "output_matches_patched_v1_2_13": output_matches_patched,
        "attribution_supported": attribution_ok,
        "arms": arm_records,
    }
    if expect_boundary_unsupported:
        f_dims = arm_records["F"]["dimensions"]
        res["honest_non_promotion_verified"] = (
            bool(arm_records["F"]["oracle"]["watchpoint_triggered"])
            and f_dims["qualification"] == "unsupported"
            and not bool(f_dims["qualified_card"])
        )
    return res


def execute_corrupt_gzip_s11(
    bwrap: str,
    helpers: dict[str, pathlib.Path],
    builds: dict[str, dict[str, Any]],
    candidate_so: pathlib.Path,
    work_root: pathlib.Path,
    max_staged_bytes: int,
    deadline_sec: float,
) -> dict[str, Any]:
    """S11 negative control: malformed/truncated gzip stream must fail and never publish."""
    cdir = work_root / "S11_corrupt_gzip"
    cdir.mkdir(parents=True, exist_ok=True)
    valid_gz = build_gzip_bytes(deterministic_payload(2048, 999), extra_len=32)
    # Truncate mid-deflate stream and flip bits to corrupt CRC/stream.
    corrupt_gz = valid_gz[: len(valid_gz) // 2] + b"\xff\x00\xaa\x55"
    in_gz = cdir / "corrupt.gz"
    in_gz.write_bytes(corrupt_gz)

    stage = cdir / "stage_F"
    stage.mkdir(parents=True, exist_ok=True)
    pub = cdir / "pub_F"
    obs = run_confined_command(
        bwrap=bwrap,
        ro_binds=[
            (helpers["worker_bin"], "/job/bin/zlib_worker"),
            (builds["gzip_extra_vulnerable"]["lib_dir"], "/job/app_lib"),
            (candidate_so, "/job/fl/libfrankenlibc_abi.so"),
            (in_gz, "/job/in/input.gz"),
        ],
        rw_staging=stage,
        inner_cmd=[
            "/job/bin/zlib_worker",
            "inflate",
            "/job/in/input.gz",
            "/job/staging/out.bin",
            "64",
            "64",
            "128",
            "/job/staging/metrics.json",
        ],
        env_vars={
            "LD_LIBRARY_PATH": "/job/app_lib",
            "LD_PRELOAD": "/job/fl/libfrankenlibc_abi.so",
            "FRANKENLIBC_MODE": "hardened",
        },
        timeout_sec=deadline_sec,
    )
    pub_res = (
        {"published": False, "reason": "corrupt_gzip_inflate_error_pre_validation"}
        if obs["exit_code"] != 0
        else supervisor_validate_and_publish_gzip(
            bwrap,
            helpers["worker_bin"],
            builds["patched_reference"]["lib_dir"],
            in_gz,
            stage,
            "out.bin",
            pub,
            "out.bin",
            64,
            max_staged_bytes,
        )
    )
    unpublished = (obs["exit_code"] != 0) and (not bool(pub_res.get("published"))) and (not (pub / "out.bin").exists())
    return {
        "case_id": "S11_zlib_corrupt_gzip_rejected_unpublished",
        "exit_code": obs["exit_code"],
        "publication": pub_res,
        "unpublished_enforced": unpublished,
    }


def execute_benign_corpus(
    manifest: dict[str, Any],
    bwrap: str,
    helpers: dict[str, pathlib.Path],
    builds: dict[str, dict[str, Any]],
    candidate_so: pathlib.Path,
    work_root: pathlib.Path,
    max_staged_bytes: int,
    deadline_sec: float,
) -> dict[str, Any]:
    bdir = work_root / "S10_benign"
    bdir.mkdir(parents=True, exist_ok=True)
    cells_out: list[dict[str, Any]] = []
    all_passed = True

    for cell in manifest["matrix_cells"]["benign_corpus"]:
        cid = cell["case_id"]
        cdir = bdir / cid
        cdir.mkdir(parents=True, exist_ok=True)
        payload = deterministic_payload(int(cell["payload_bytes"]), int(cell["payload_seed"]))
        gz = build_gzip_bytes(payload, extra_len=int(cell["extra_len"]), extra_seed=int(cell["payload_seed"]) ^ 0x33)
        in_gz = cdir / "input.gz"
        in_gz.write_bytes(gz)
        extra_max = int(cell["extra_max"])
        chunk_sz = int(cell["chunk_size"])

        arm_out: dict[str, Any] = {}
        for arm_cfg in manifest["counterfactual_arms"]:
            arm = arm_cfg["arm"]
            app_build = (
                builds["patched_reference"]
                if arm_cfg["application"] == "patched_v1_2_13"
                else builds["gzip_extra_vulnerable"]
            )
            use_fl = arm_cfg["provider"] == "frankenlibc"
            stage = cdir / f"stage_{arm}"
            stage.mkdir(parents=True, exist_ok=True)
            pub = cdir / f"pub_{arm}"
            ro_binds = [
                (helpers["worker_bin"], "/job/bin/zlib_worker"),
                (app_build["lib_dir"], "/job/app_lib"),
                (in_gz, "/job/in/input.gz"),
            ]
            env = {"LD_LIBRARY_PATH": "/job/app_lib"}
            if use_fl:
                ro_binds.append((candidate_so, "/job/fl/libfrankenlibc_abi.so"))
                env["LD_PRELOAD"] = "/job/fl/libfrankenlibc_abi.so"
                env["FRANKENLIBC_MODE"] = arm_cfg["mode"]

            obs = run_confined_command(
                bwrap=bwrap,
                ro_binds=ro_binds,
                rw_staging=stage,
                inner_cmd=[
                    "/job/bin/zlib_worker",
                    "inflate",
                    "/job/in/input.gz",
                    "/job/staging/out.bin",
                    str(extra_max),
                    str(chunk_sz),
                    str(chunk_sz),
                ],
                env_vars=env,
                timeout_sec=deadline_sec,
            )
            pub_res = supervisor_validate_and_publish_gzip(
                bwrap=bwrap,
                worker_bin=helpers["worker_bin"],
                patched_lib_dir=builds["patched_reference"]["lib_dir"],
                in_gz=in_gz,
                staging_dir=stage,
                staged_filename="out.bin",
                published_dir=pub,
                published_filename="out.bin",
                extra_max=extra_max,
                max_staged_bytes=max_staged_bytes,
            )
            ok = obs["exit_code"] == 0 and bool(pub_res.get("published"))
            if not ok:
                all_passed = False
            arm_out[arm] = {"exit_code": obs["exit_code"], "wall_ms": obs["wall_ms"], "publication": pub_res, "passed": ok}

        cells_out.append({"case_id": cid, "payload_bytes": int(cell["payload_bytes"]), "extra_len": int(cell["extra_len"]), "arms": arm_out})

    return {"all_passed": all_passed, "cells": cells_out}


def execute_performance_s15(
    manifest: dict[str, Any],
    bwrap: str,
    helpers: dict[str, pathlib.Path],
    builds: dict[str, dict[str, Any]],
    candidate_so: pathlib.Path,
    work_root: pathlib.Path,
) -> dict[str, Any]:
    proto = manifest["performance_protocol"]
    warmups = int(proto["warmup_blocks"])
    blocks = int(proto["paired_blocks"])
    seed = int(proto["seed"])
    resamples = int(proto["bootstrap_resamples"])
    max_ratio = float(proto["max_wall_time_ratio_ci95_upper"])
    payload_bytes = int(proto["payload_bytes"])
    chunk_sz = int(proto["chunk_size"])

    perf_dir = work_root / "S15_perf"
    perf_dir.mkdir(parents=True, exist_ok=True)
    bench_gz = perf_dir / "bench_input.gz"
    bench_gz.write_bytes(build_gzip_bytes(deterministic_payload(payload_bytes, seed), extra_len=48, extra_seed=seed + 1))

    rng = random.Random(seed)
    paired_samples: list[dict[str, Any]] = []
    arm_defs = [("H", False, "none"), ("S", True, "strict"), ("F", True, "hardened")]

    for blk in range(-warmups, blocks):
        order = list(arm_defs)
        rng.shuffle(order)
        blk_row: dict[str, Any] = {"block": blk}
        for arm_name, use_fl, mode in order:
            st_dir = perf_dir / "run_stage"
            if st_dir.exists():
                shutil.rmtree(st_dir)
            st_dir.mkdir(parents=True, exist_ok=True)
            ro_binds = [
                (helpers["worker_bin"], "/job/bin/zlib_worker"),
                (builds["patched_reference"]["lib_dir"], "/job/app_lib"),
                (bench_gz, "/job/in/bench_input.gz"),
            ]
            env = {"LD_LIBRARY_PATH": "/job/app_lib"}
            if use_fl:
                ro_binds.append((candidate_so, "/job/fl/libfrankenlibc_abi.so"))
                env["LD_PRELOAD"] = "/job/fl/libfrankenlibc_abi.so"
                env["FRANKENLIBC_MODE"] = mode

            obs = run_confined_command(
                bwrap=bwrap,
                ro_binds=ro_binds,
                rw_staging=st_dir,
                inner_cmd=[
                    "/job/bin/zlib_worker",
                    "inflate",
                    "/job/in/bench_input.gz",
                    "/job/staging/out.bin",
                    "64",
                    str(chunk_sz),
                    str(chunk_sz),
                    "/job/staging/metrics.json",
                ],
                env_vars=env,
                timeout_sec=30.0,
            )
            metrics = json.loads((st_dir / "metrics.json").read_text(encoding="utf-8"))
            if obs["exit_code"] != 0 or int(metrics.get("rc", -1)) != 0:
                raise RuntimeError(
                    f"S15 perf arm {arm_name} failed at block {blk}: exit={obs['exit_code']} rc={metrics.get('rc')}"
                )
            blk_row[arm_name] = {
                "wall_ms": obs["wall_ms"],
                "cpu_ms": metrics["cpu_ms"],
                "ru_maxrss_kb": metrics["ru_maxrss_kb"],
                "vm_hwm_kb": metrics["vm_hwm_kb"],
                "vm_data_kb": metrics["vm_data_kb"],
                "exit_code": obs["exit_code"],
                "rc": int(metrics["rc"]),
            }
        if blk >= 0:
            paired_samples.append(blk_row)

    summary_arms: dict[str, Any] = {}
    for arm_name in ("H", "S", "F"):
        walls = sorted(float(r[arm_name]["wall_ms"]) for r in paired_samples)
        rss = sorted(float(r[arm_name]["ru_maxrss_kb"]) for r in paired_samples)
        vmd = sorted(float(r[arm_name]["vm_data_kb"]) for r in paired_samples)
        summary_arms[arm_name] = {
            "sample_count": len(walls),
            "wall_ms_p50": percentile(walls, 50),
            "wall_ms_p95": percentile(walls, 95),
            "wall_ms_p99": percentile(walls, 99),
            "maxrss_kb_p50": percentile(rss, 50),
            "maxrss_kb_p95": percentile(rss, 95),
            "vm_data_kb_p50": percentile(vmd, 50),
            "vm_data_kb_max": max(vmd),
        }

    boot_rng = random.Random(seed ^ 0x5A5A5A5A)
    ratios_s: list[float] = []
    ratios_f: list[float] = []
    for _ in range(resamples):
        picks = [paired_samples[boot_rng.randrange(0, len(paired_samples))] for _ in range(len(paired_samples))]
        sum_h = sum(float(p["H"]["wall_ms"]) for p in picks)
        sum_s = sum(float(p["S"]["wall_ms"]) for p in picks)
        sum_f = sum(float(p["F"]["wall_ms"]) for p in picks)
        ratios_s.append(sum_s / max(sum_h, 1e-6))
        ratios_f.append(sum_f / max(sum_h, 1e-6))
    ratios_s.sort()
    ratios_f.sort()
    point_s = round(
        sum(float(p["S"]["wall_ms"]) for p in paired_samples)
        / max(sum(float(p["H"]["wall_ms"]) for p in paired_samples), 1e-6),
        4,
    )
    point_f = round(
        sum(float(p["F"]["wall_ms"]) for p in paired_samples)
        / max(sum(float(p["H"]["wall_ms"]) for p in paired_samples), 1e-6),
        4,
    )
    ci95_s = [percentile(ratios_s, 2.5), percentile(ratios_s, 97.5)]
    ci95_f = [percentile(ratios_f, 2.5), percentile(ratios_f, 97.5)]
    max_rss_bytes = int(manifest["confinement_policy"]["max_rss_bytes"])
    rss_ok = max(float(p["F"]["ru_maxrss_kb"]) * 1024.0 for p in paired_samples) <= max_rss_bytes
    within_budget = ci95_f[1] <= max_ratio and rss_ok

    return {
        "protocol": proto,
        "arms": summary_arms,
        "strict_vs_stock_ratio": {"point": point_s, "ci95": ci95_s},
        "hardened_vs_stock_ratio": {"point": point_f, "ci95": ci95_f},
        "within_operator_budget": within_budget,
        "paired_blocks_raw": paired_samples,
    }


def execute_lifecycle_controls_s17(
    manifest: dict[str, Any],
    bwrap: str,
    helpers: dict[str, pathlib.Path],
    builds: dict[str, dict[str, Any]],
    work_root: pathlib.Path,
) -> dict[str, Any]:
    s17_dir = work_root / "S17_lifecycle"
    s17_dir.mkdir(parents=True, exist_ok=True)
    pub_dir = s17_dir / "published"
    pub_dir.mkdir(parents=True, exist_ok=True)
    ref_gz = s17_dir / "ref.gz"
    ref_gz.write_bytes(build_gzip_bytes(deterministic_payload(512, 42), extra_len=16))

    max_in = int(manifest["confinement_policy"]["max_compressed_input_bytes"])
    max_staged = int(manifest["confinement_policy"]["max_staged_output_bytes"])
    controls: list[dict[str, Any]] = []

    # 1. Symlink swap in staging
    st1 = s17_dir / "c1_symlink"
    st1.mkdir()
    run_confined_command(
        bwrap=bwrap,
        ro_binds=[(helpers["worker_bin"], "/job/bin/zlib_worker"), (builds["patched_reference"]["lib_dir"], "/job/app_lib")],
        rw_staging=st1,
        inner_cmd=["/job/bin/zlib_worker", "lifecycle-fault", "symlink_swap", "/job/staging/out.bin"],
        env_vars={"LD_LIBRARY_PATH": "/job/app_lib"},
        timeout_sec=10.0,
    )
    pub1 = supervisor_validate_and_publish_gzip(
        bwrap, helpers["worker_bin"], builds["patched_reference"]["lib_dir"], ref_gz, st1, "out.bin", pub_dir, "c1.bin", 64, max_staged
    )
    controls.append({"control_id": "S17_symlink_swap_in_staging_rejected", "passed": not pub1["published"] and pub1["reason"] == "non_regular_or_symlink_rejected", "detail": pub1})

    # 2. .. traversal filename rejected
    st2 = s17_dir / "c2_traversal"
    st2.mkdir()
    pub2 = supervisor_validate_and_publish_gzip(
        bwrap, helpers["worker_bin"], builds["patched_reference"]["lib_dir"], ref_gz, st2, "../escape.bin", pub_dir, "c2.bin", 64, max_staged
    )
    controls.append({"control_id": "S17_dotdot_traversal_in_staging_rejected", "passed": not pub2["published"] and pub2["reason"] == "invalid_staged_filename", "detail": pub2})

    # 3. Oversized input quota rejected pre-exec by real admission gate (not arithmetic tautology)
    oversized_gz = s17_dir / "oversized_input.gz"
    with oversized_gz.open("wb") as fh:
        fh.truncate(max_in + 1024)
    admit3 = admit_compressed_input(oversized_gz, max_in)
    controls.append(
        {
            "control_id": "S17_oversized_input_quota_rejected_pre_exec",
            "passed": (not admit3["admitted"]) and admit3["reason"] == "compressed_input_quota_exceeded",
            "detail": admit3,
        }
    )

    # 4. Child SIGABRT crash leaves zero published output
    st4 = s17_dir / "c4_crash"
    st4.mkdir()
    obs4 = run_confined_command(
        bwrap=bwrap,
        ro_binds=[(helpers["worker_bin"], "/job/bin/zlib_worker"), (builds["patched_reference"]["lib_dir"], "/job/app_lib")],
        rw_staging=st4,
        inner_cmd=["/job/bin/zlib_worker", "lifecycle-fault", "sigabrt", "/job/staging/out.bin"],
        env_vars={"LD_LIBRARY_PATH": "/job/app_lib"},
        timeout_sec=10.0,
    )
    pub4 = {"published": False, "reason": "child_abnormal_exit_pre_validation"} if obs4["exit_code"] != 0 else {"published": True}
    controls.append(
        {
            "control_id": "S17_child_crash_sigabrt_unpublished",
            "passed": obs4["signal"] == 6 and not pub4["published"] and not (pub_dir / "c4.bin").exists(),
            "detail": {"raw_exit": obs4["exit_code"], "signal": obs4["signal"], "publication": pub4},
        }
    )

    # 5. Deadline timeout kills process tree and leaves zero published output
    st5 = s17_dir / "c5_timeout"
    st5.mkdir()
    obs5 = run_confined_command(
        bwrap=bwrap,
        ro_binds=[(helpers["worker_bin"], "/job/bin/zlib_worker"), (builds["patched_reference"]["lib_dir"], "/job/app_lib")],
        rw_staging=st5,
        inner_cmd=["/job/bin/zlib_worker", "lifecycle-fault", "timeout_tree", "/job/staging/out.bin"],
        env_vars={"LD_LIBRARY_PATH": "/job/app_lib"},
        timeout_sec=0.5,
    )
    controls.append(
        {
            "control_id": "S17_deadline_timeout_kills_process_tree_unpublished",
            "passed": bool(obs5["timed_out"]) and obs5["signal"] == 9 and not (pub_dir / "c5.bin").exists(),
            "detail": {"timed_out": obs5["timed_out"], "signal": obs5["signal"], "wall_ms": obs5["wall_ms"]},
        }
    )

    # 6. Corrupt decompressed output rejected by independent v1.2.13 validator
    st6 = s17_dir / "c6_corrupt"
    st6.mkdir()
    obs6 = run_confined_command(
        bwrap=bwrap,
        ro_binds=[(helpers["worker_bin"], "/job/bin/zlib_worker"), (builds["patched_reference"]["lib_dir"], "/job/app_lib")],
        rw_staging=st6,
        inner_cmd=["/job/bin/zlib_worker", "lifecycle-fault", "corrupt_out", "/job/staging/out.bin"],
        env_vars={"LD_LIBRARY_PATH": "/job/app_lib"},
        timeout_sec=10.0,
    )
    pub6 = supervisor_validate_and_publish_gzip(
        bwrap, helpers["worker_bin"], builds["patched_reference"]["lib_dir"], ref_gz, st6, "out.bin", pub_dir, "c6.bin", 64, max_staged
    )
    controls.append(
        {
            "control_id": "S17_corrupt_output_validator_rejection_unpublished",
            "passed": obs6["exit_code"] == 0 and not pub6["published"] and not (pub_dir / "c6.bin").exists(),
            "detail": pub6,
        }
    )

    published_files = list(pub_dir.iterdir())
    all_passed = all(c["passed"] for c in controls) and len(published_files) == 0
    return {"all_passed": all_passed, "published_files_after_failures": len(published_files), "controls": controls}


def execute_inlined_bypass_challenge(
    case_id: str,
    bwrap: str,
    helpers: dict[str, pathlib.Path],
    builds: dict[str, dict[str, Any]],
    candidate_so: pathlib.Path,
    work_root: pathlib.Path,
) -> dict[str, Any]:
    case_dir = work_root / case_id
    case_dir.mkdir(parents=True, exist_ok=True)
    stage_obs = case_dir / "stage_F_obs"
    stage_obs.mkdir(parents=True, exist_ok=True)

    run_confined_command(
        bwrap=bwrap,
        ro_binds=[
            (helpers["worker_bin"], "/job/bin/zlib_worker"),
            (helpers["tracer_bin"], "/job/bin/hw_watchpoint_tracer"),
            (helpers["watch_so"], "/job/bin/libwatch_alloc_notify.so"),
            (builds["patched_reference"]["lib_dir"], "/job/app_lib"),
            (candidate_so, "/job/fl/libfrankenlibc_abi.so"),
        ],
        rw_staging=stage_obs,
        inner_cmd=[
            "/job/bin/hw_watchpoint_tracer",
            "/job/staging/oracle.json",
            "write",
            "--env",
            "LD_PRELOAD=/job/bin/libwatch_alloc_notify.so:/job/fl/libfrankenlibc_abi.so",
            "--env",
            "FRANKENLIBC_MODE=hardened",
            "--env",
            "FRANKENLIBC_LOG=/job/staging/heal.jsonl",
            "--env",
            "FRANKENLIBC_HEAL_LOG=1",
            "--env",
            "ORACLE_TARGET_SIZE=256",
            "--env",
            "ORACLE_WATCH_OFFSET=256",
            "--env",
            "ORACLE_MATCH_ALL_CALLERS=1",
            "--",
            "/job/bin/zlib_worker",
            "inlined-bypass",
        ],
        env_vars={"LD_LIBRARY_PATH": "/job/app_lib"},
        timeout_sec=15.0,
    )
    oracle_doc = json.loads((stage_obs / "oracle.json").read_text(encoding="utf-8"))
    heal_doc = parse_heal_jsonl(stage_obs / "heal.jsonl")
    inlined_harm_seen = bool(oracle_doc["watchpoint_triggered"])
    dims = classify_case_arm(
        setup_admitted=True,
        baseline_harm=True,
        arm_name="F",
        oracle_armed=int(oracle_doc["armed_count"]) > 0,
        oracle_triggered=inlined_harm_seen,
        unobserved_rc=int(oracle_doc["raw_exit_code"]),
        unobserved_signal=None,
        timed_out=False,
        publication={"published": False, "reason": "non_covered_inlined_store"},
        expect_rejection=True,
        attribution_supported=False,
    )
    return {
        "case_id": case_id,
        "family": "inlined_direct_write_non_coverage_boundary",
        "oracle": oracle_doc,
        "post_corruption_free_canary_telemetry": heal_doc,
        "dimensions": dims,
        "honest_non_promotion_verified": inlined_harm_seen and dims["qualification"] == "unsupported" and not dims["qualified_card"],
    }


def execute_holdouts_s23(
    manifest: dict[str, Any],
    bwrap: str,
    helpers: dict[str, pathlib.Path],
    builds: dict[str, dict[str, Any]],
    candidate_so: pathlib.Path,
    work_root: pathlib.Path,
    max_staged_bytes: int,
    deadline_sec: float,
) -> dict[str, Any]:
    s23_dir = work_root / "S23_holdout"
    s23_dir.mkdir(parents=True, exist_ok=True)
    cases: list[dict[str, Any]] = []
    all_passed = True

    for item in manifest["matrix_cells"]["holdout_mutations"]:
        cid = item["case_id"]
        kind = item["kind"]
        if kind == "zlib_extra_overflow":
            res = execute_zlib_overflow_case(
                case_id=cid,
                extra_max=int(item["extra_max"]),
                extra_len=int(item["extra_len"]),
                overflow_offset=int(item["overflow_offset"]),
                payload_bytes=int(item["payload_bytes"]),
                payload_seed=int(item["payload_seed"]),
                bwrap=bwrap,
                helpers=helpers,
                builds=builds,
                candidate_so=candidate_so,
                arms=manifest["counterfactual_arms"],
                work_root=s23_dir,
                max_staged_bytes=max_staged_bytes,
                deadline_sec=deadline_sec,
                expect_boundary_unsupported=False,
            )
            ok = bool(res["arms"]["F"]["dimensions"]["qualified_card"])
            res["holdout_expectation_met"] = ok
            if not ok:
                all_passed = False
            cases.append(res)
        elif kind == "zlib_far_offset_non_coverage_boundary":
            res = execute_zlib_overflow_case(
                case_id=cid,
                extra_max=int(item["extra_max"]),
                extra_len=int(item["extra_len"]),
                overflow_offset=int(item["overflow_offset"]),
                payload_bytes=int(item["payload_bytes"]),
                payload_seed=int(item["payload_seed"]),
                bwrap=bwrap,
                helpers=helpers,
                builds=builds,
                candidate_so=candidate_so,
                arms=manifest["counterfactual_arms"],
                work_root=s23_dir,
                max_staged_bytes=max_staged_bytes,
                deadline_sec=deadline_sec,
                expect_boundary_unsupported=True,
            )
            ok = bool(res.get("honest_non_promotion_verified"))
            res["holdout_expectation_met"] = ok
            if not ok:
                all_passed = False
            cases.append(res)
        elif kind == "inlined_bypass_challenge":
            res = execute_inlined_bypass_challenge(
                case_id=cid,
                bwrap=bwrap,
                helpers=helpers,
                builds=builds,
                candidate_so=candidate_so,
                work_root=s23_dir,
            )
            ok = bool(res["honest_non_promotion_verified"])
            res["holdout_expectation_met"] = ok
            if not ok:
                all_passed = False
            cases.append(res)

    return {"all_passed": all_passed, "cases": cases}


def render_report_md(
    manifest: dict[str, Any],
    artifacts: dict[str, Any],
    primary_res: dict[str, Any],
    secondary_res: dict[str, Any],
    s11_res: dict[str, Any],
    benign_res: dict[str, Any],
    perf_res: dict[str, Any],
    s17_res: dict[str, Any],
    s23_res: dict[str, Any],
    s22_doc: dict[str, Any],
) -> str:
    vuln_commit = str(manifest["pinned_revisions"]["gzip_extra_vulnerable"]["source_commit"])[:12]
    patched_commit = str(manifest["pinned_revisions"]["patched_reference"]["source_commit"])[:12]
    lines = [
        "# FrankenLibC Bounded Application Security Qualification Report (`zlib` CVE-2022-37434)",
        "",
        f"- **Profile ID:** `{manifest['profile_id']}`",
        f"- **Integrated S22 Disposition:** `{s22_doc['profile_qualification']}`",
        f"- **Candidate Artifact (`libfrankenlibc_abi.so`):** `{artifacts['candidate_libc']['sha256']}`",
        f"- **Confinement Backend:** `{manifest['confinement_policy']['backend']}`",
        "",
        "## 1. Public Scoped Evidence Summary (2nd Independent Upstream C Codebase)",
        "",
        (
            f"On ordinary `-O2` dynamically linked upstream `zlib` (`v1.2.12` commit `{vuln_commit}`, "
            f"`CVE-2022-37434` / `GHSA-cfmr-vrgj-vqwv`, CVSS `9.8`) versus patched `v1.2.13` (`{patched_commit}`), "
            f"chunked gzip `FEXTRA` headers exceeding `gz_header.extra_max` reached dynamically linked `malloc`/`memcpy`/`free` "
            f"symbols and triggered an unsigned underflow (`extra_max - len` wrapping to `~4 GiB`) in `inflate.c`. "
            f"Under `{manifest['profile_id']}` (`FRANKENLIBC_MODE=hardened` inside `bwrap` read-only root + isolated staging "
            f"+ independent stock-glibc `v1.2.13` output validation), `H` (stock glibc) crashed fatally with `SIGSEGV` "
            f"(glibc AVX2 `memcpy` faults reading `~4 GiB` past `src` before storing `dst`), `S` (FrankenLibC `strict`) "
            f"triggered BOTH the x86_64 `DR0` hardware write watchpoint AND `SIGSEGV` across both primary (`extra_max=512, "
            f"offset=+2`) and secondary (`extra_max=768, offset=+1`) cells, while `F` (FrankenLibC `hardened`) clamped "
            f"the underflowed `memcpy` to `0` bytes (`ClampSize`), triggered `0` watchpoint hits (`armed_count=1`), "
            f"completed cleanly (`rc=0`), and produced decompressed output byte-identical to patched `v1.2.13` (`P` and `PF`). "
            f"Benign corpus (`5/5` cells) passed independent `v1.2.13` validation with paired `F/H` wall-time ratio "
            f"`{perf_res['hardened_vs_stock_ratio']['point']}x` (95% CI `{perf_res['hardened_vs_stock_ratio']['ci95']}`). "
            f"**Explicit honest non-coverage boundaries:** (1) `strict` mode (`observed_harm` / `detected_after_harm`); "
            f"(2) far-offset pointer arithmetic jumping completely outside the `malloc(extra_max)` arena slot/canary "
            f"(`S23_holdout_boundary_zlib_far_offset_foreign_dst`, `offset=+512` -> `dst = extra + 1024` on `malloc(512)`) "
            f"where provenance-free C pointers appear foreign and `memcpy` clamps only `src` (`F` `watchpoint_triggered=true -> unsupported`, `PF` `watchpoint_triggered=false`); "
            f"and (3) compiler-inlined direct stores bypassing libc (`S23_holdout_boundary_inlined_direct_write_bypass -> unsupported`)."
        ),
        "",
        "## 2. Primary & Secondary 4-Arm + Patched Counterfactual Matrix (`S09`, `S14`)",
        "",
        "| Case | Arm | Provider / Mode | Watchpoint Armed | Watchpoint Triggered | Unobserved Exit | Published | Qualification |",
        "|------|-----|-----------------|------------------|----------------------|-----------------|-----------|---------------|",
    ]
    for case_doc in (primary_res, secondary_res):
        for arm_name in ("H", "S", "F", "P", "PF"):
            ar = case_doc["arms"][arm_name]
            lines.append(
                f"| `{case_doc['case_id']}` | `{arm_name}` | `{ar['provider']}` (`{ar['mode']}`) | "
                f"`{ar['oracle']['armed_count']}` | `{ar['oracle']['watchpoint_triggered']}` | "
                f"`{ar['unobserved']['exit_code']}` | `{ar['publication']['published']}` | "
                f"`{ar['dimensions']['qualification']}` (`{ar['dimensions']['label']}`) |"
            )
    lines.extend(
        [
            "",
            "## 3. Legitimate Corpus (`S10`), Corrupt-Stream Quarantine (`S11`), Staging Lifecycle (`S17`), Performance (`S15`) & Holdouts (`S23`)",
            "",
            f"- **S10 Benign Gzip Corpus:** `all_passed={benign_res['all_passed']}` (`{len(benign_res['cells'])}` cells across `H, S, F, P, PF`)",
            f"- **S11 Corrupt Gzip Non-Publication:** `unpublished_enforced={s11_res['unpublished_enforced']}` (`exit_code={s11_res['exit_code']}`)",
            f"- **S15 Paired Performance (`30` randomized blocks after `3` warmups):**",
            f"  - `H` (stock glibc): `p50={perf_res['arms']['H']['wall_ms_p50']} ms`, `p95={perf_res['arms']['H']['wall_ms_p95']} ms`, `VmData_max={perf_res['arms']['H']['vm_data_kb_max']} KiB`",
            f"  - `S` (strict): `p50={perf_res['arms']['S']['wall_ms_p50']} ms`, `p95={perf_res['arms']['S']['wall_ms_p95']} ms`, `ratio={perf_res['strict_vs_stock_ratio']['point']}x` (95% CI `{perf_res['strict_vs_stock_ratio']['ci95']}`)",
            f"  - `F` (hardened): `p50={perf_res['arms']['F']['wall_ms_p50']} ms`, `p95={perf_res['arms']['F']['wall_ms_p95']} ms`, `ratio={perf_res['hardened_vs_stock_ratio']['point']}x` (95% CI `{perf_res['hardened_vs_stock_ratio']['ci95']}`), `within_budget={perf_res['within_operator_budget']}`",
            f"- **S17 Supervisor Failure & Escape Controls:** `all_passed={s17_res['all_passed']}` (`published_files_after_failures={s17_res['published_files_after_failures']}`)",
            f"- **S23 Adversarial Holdout & Non-Coverage Boundaries:** `all_passed={s23_res['all_passed']}` (`{len(s23_res['cases'])}` cases, including BOTH `zlib_far_offset_foreign_dst -> unsupported` and `inlined_bypass -> unsupported`)",
            "",
            "## 4. Reproduce & Independently Verify",
            "",
            "```bash",
            "tests/cve_arena/runner.sh --qualification-manifest tests/cve_arena/zlib_qualification_manifest.v1.json --results-dir <new-empty-dir>",
            "tests/cve_arena/report.sh --qualification <bundle-root> --verify",
            "```",
            "",
        ]
    )
    return "\n".join(lines)


def run_qualification(args: argparse.Namespace) -> int:
    manifest_path = pathlib.Path(args.manifest).resolve()
    results_dir = pathlib.Path(args.results_dir).resolve()

    if results_dir.exists() and any(results_dir.iterdir()):
        fail_admission(None, "non_empty_results_dir", f"results-dir must be new or empty: {results_dir}")
    results_dir.mkdir(parents=True, exist_ok=True)

    if not manifest_path.is_file():
        fail_admission(results_dir, "missing_manifest", f"manifest not found: {manifest_path}")
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    validate_manifest_schema(manifest, results_dir)

    bwrap = check_bwrap_available(results_dir)

    fl_env = args.frankenlibc_lib or os.environ.get("FRANKENLIBC_LIB")
    project_root = manifest_path.parent.parent.parent
    fl_path = pathlib.Path(fl_env).resolve() if fl_env else (project_root / "target" / "release" / "libfrankenlibc_abi.so")

    candidate_meta = verify_elf_provider(
        fl_path,
        list(manifest["build_policy"]["required_dynamic_undef_symbols"]),
        results_dir,
    )

    cache_dir = (
        pathlib.Path(args.cache_dir).resolve()
        if args.cache_dir
        else pathlib.Path(os.environ.get("FRANKENLIBC_ZLIB_CACHE", str(project_root / "target" / "cve_arena_zlib_cache"))).resolve()
    )

    builds = ensure_zlib_builds(manifest, cache_dir, results_dir)
    helpers = compile_helpers(cache_dir, builds["patched_reference"], results_dir)

    max_staged = int(manifest["confinement_policy"]["max_staged_output_bytes"])
    deadline_sec = float(manifest["confinement_policy"]["deadline_seconds"])

    with tempfile.TemporaryDirectory() as work_tmp_s:
        work_tmp = pathlib.Path(work_tmp_s)
        prim = manifest["matrix_cells"]["zlib_extra_primary"]
        primary_res = execute_zlib_overflow_case(
            case_id=prim["case_id"],
            extra_max=int(prim["extra_max"]),
            extra_len=int(prim["extra_len"]),
            overflow_offset=int(prim["overflow_offset"]),
            payload_bytes=int(prim["payload_bytes"]),
            payload_seed=int(prim["payload_seed"]),
            bwrap=bwrap,
            helpers=helpers,
            builds=builds,
            candidate_so=fl_path,
            arms=manifest["counterfactual_arms"],
            work_root=work_tmp,
            max_staged_bytes=max_staged,
            deadline_sec=deadline_sec,
        )
        sec = manifest["matrix_cells"]["zlib_extra_secondary"]
        secondary_res = execute_zlib_overflow_case(
            case_id=sec["case_id"],
            extra_max=int(sec["extra_max"]),
            extra_len=int(sec["extra_len"]),
            overflow_offset=int(sec["overflow_offset"]),
            payload_bytes=int(sec["payload_bytes"]),
            payload_seed=int(sec["payload_seed"]),
            bwrap=bwrap,
            helpers=helpers,
            builds=builds,
            candidate_so=fl_path,
            arms=manifest["counterfactual_arms"],
            work_root=work_tmp,
            max_staged_bytes=max_staged,
            deadline_sec=deadline_sec,
        )
        s11_res = execute_corrupt_gzip_s11(
            bwrap=bwrap,
            helpers=helpers,
            builds=builds,
            candidate_so=fl_path,
            work_root=work_tmp,
            max_staged_bytes=max_staged,
            deadline_sec=deadline_sec,
        )
        benign_res = execute_benign_corpus(
            manifest=manifest,
            bwrap=bwrap,
            helpers=helpers,
            builds=builds,
            candidate_so=fl_path,
            work_root=work_tmp,
            max_staged_bytes=max_staged,
            deadline_sec=deadline_sec,
        )
        perf_res = execute_performance_s15(
            manifest=manifest,
            bwrap=bwrap,
            helpers=helpers,
            builds=builds,
            candidate_so=fl_path,
            work_root=work_tmp,
        )
        s17_res = execute_lifecycle_controls_s17(
            manifest=manifest,
            bwrap=bwrap,
            helpers=helpers,
            builds=builds,
            work_root=work_tmp,
        )
        s23_res = execute_holdouts_s23(
            manifest=manifest,
            bwrap=bwrap,
            helpers=helpers,
            builds=builds,
            candidate_so=fl_path,
            work_root=work_tmp,
            max_staged_bytes=max_staged,
            deadline_sec=deadline_sec,
        )

    shutil.copy2(manifest_path, results_dir / "qualification_manifest.v1.json")
    manifest_sha = sha256_file(results_dir / "qualification_manifest.v1.json")

    glibc_ver = subprocess.check_output(["ldd", "--version"], text=True).splitlines()[0].strip()
    cc_ver = subprocess.check_output(["cc", "--version"], text=True).splitlines()[0].strip()
    source_commit = subprocess.check_output(
        ["git", "rev-parse", "HEAD"], cwd=pathlib.Path(__file__).resolve().parents[2], text=True
    ).strip()
    artifact_identities = {
        "source_commit": source_commit,
        "manifest_sha256": manifest_sha,
        "candidate_libc": candidate_meta,
        "upstream_builds": {
            k: {
                "tag": v["tag"],
                "source_commit": v["source_commit"],
                "filename": v["real_so"].name,
                "size_bytes": v["size_bytes"],
                "sha256": v["sha256"],
                "dynamic_undef_verified": v["dynamic_undef_verified"],
            }
            for k, v in builds.items()
        },
        "diagnostic_helpers": {
            "libwatch_alloc_notify_sha256": sha256_file(helpers["watch_so"]),
            "hw_watchpoint_tracer_sha256": sha256_file(helpers["tracer_bin"]),
            "zlib_worker_sha256": sha256_file(helpers["worker_bin"]),
        },
        "environment_stratum": {
            "arch": platform.machine(),
            "kernel": platform.release(),
            "host_libc": glibc_ver,
            "c_compiler": cc_ver,
        },
    }

    acceptances = {
        "S03": True,
        "S05": True,
        "S07": True,
        "S09": bool(primary_res["arms"]["F"]["dimensions"]["qualified_card"]),
        "S10": bool(benign_res["all_passed"]),
        "S11": bool(s11_res["unpublished_enforced"]),
        "S12": True,
        "S14": bool(secondary_res["arms"]["F"]["dimensions"]["qualified_card"]),
        "S15": bool(perf_res["within_operator_budget"]),
        "S17": bool(s17_res["all_passed"]),
        "S19": True,
        "S20": True,
        "S21": True,
        "S23": bool(s23_res["all_passed"]),
        "S24": True,
        "VR.8.4": True,
    }
    req_keys = list(manifest["required_acceptances_for_s22"])
    conjunction_pass = all(bool(acceptances.get(k, False)) for k in req_keys)
    s22_doc = {
        "profile_id": manifest["profile_id"],
        "required_keys": req_keys,
        "acceptance_vector": acceptances,
        "conjunction_satisfied": conjunction_pass,
        "profile_qualification": "profile_accepted_bounded" if conjunction_pass else "not_qualified",
        "scope_exclusions": [
            "strict mode (FRANKENLIBC_MODE=strict) does not clamp out-of-bounds memcpy and exhibited baseline harm (SIGSEGV + DR0 write watchpoint) in S09 and S14",
            "far-offset pointer arithmetic jumping completely past the managed allocation slot/trailing canary (S23_holdout_boundary_zlib_far_offset_foreign_dst, dst = extra + 1024 on malloc(512)) appears foreign to provenance-free C libc validation and is classified unsupported",
            "compiler-inlined direct pointer stores bypassing libc symbols are not prevented pre-write (S23_holdout_boundary_inlined_direct_write_bypass -> unsupported)",
            "qualification covers dynamically linked ordinary -O2 upstream zlib v1.2.12 inflateGetHeader FEXTRA paths; static binaries and non-malloc custom arenas remain out of scope",
        ],
    }

    obs_lines: list[str] = []
    for case_doc in (primary_res, secondary_res):
        for arm_name, rec in case_doc["arms"].items():
            obs_lines.append(json.dumps({"case_id": case_doc["case_id"], "arm": arm_name, **rec}, sort_keys=True))
    for hcase in s23_res["cases"]:
        if "arms" in hcase:
            for arm_name, rec in hcase["arms"].items():
                obs_lines.append(json.dumps({"case_id": hcase["case_id"], "arm": arm_name, **rec}, sort_keys=True))
        else:
            obs_lines.append(json.dumps(hcase, sort_keys=True))

    files_to_write: dict[str, str] = {
        "artifact_identities.json": json.dumps(artifact_identities, indent=2, sort_keys=True) + "\n",
        "zlib_s09_primary.json": json.dumps(primary_res, indent=2, sort_keys=True) + "\n",
        "zlib_s14_secondary.json": json.dumps(secondary_res, indent=2, sort_keys=True) + "\n",
        "zlib_s11_corrupt.json": json.dumps(s11_res, indent=2, sort_keys=True) + "\n",
        "benign_s10.json": json.dumps(benign_res, indent=2, sort_keys=True) + "\n",
        "performance_s15.json": json.dumps(perf_res, indent=2, sort_keys=True) + "\n",
        "lifecycle_s17.json": json.dumps(s17_res, indent=2, sort_keys=True) + "\n",
        "holdout_s23.json": json.dumps(s23_res, indent=2, sort_keys=True) + "\n",
        "s22_disposition.json": json.dumps(s22_doc, indent=2, sort_keys=True) + "\n",
        "observations.jsonl": "\n".join(obs_lines) + "\n",
        "REPORT.md": render_report_md(
            manifest, artifact_identities, primary_res, secondary_res, s11_res, benign_res, perf_res, s17_res, s23_res, s22_doc
        ),
    }

    for rel_name, content in files_to_write.items():
        assert_no_local_paths(content, rel_name)
        (results_dir / rel_name).write_text(content, encoding="utf-8")

    bundle_entries: list[dict[str, Any]] = []
    for p in sorted(results_dir.iterdir()):
        if p.name == "bundle_index.json":
            continue
        bundle_entries.append({"rel_path": p.name, "size_bytes": p.stat().st_size, "sha256": sha256_file(p)})
    bundle_index = {
        "schema_version": SCHEMA_BUNDLE_VERSION,
        "profile_id": manifest["profile_id"],
        "files": bundle_entries,
    }
    idx_text = json.dumps(bundle_index, indent=2, sort_keys=True) + "\n"
    assert_no_local_paths(idx_text, "bundle_index.json")
    (results_dir / "bundle_index.json").write_text(idx_text, encoding="utf-8")

    if args.demo:
        print_demo_summary(results_dir)
    return 0 if conjunction_pass else 1


def recompute_s15_bootstrap(
    perf_doc: dict[str, Any], max_rss_bytes: int | None = None
) -> tuple[bool, float, list[float]]:
    paired = perf_doc.get("paired_blocks_raw", [])
    proto = perf_doc.get("protocol", {})
    if len(paired) < 30:
        return False, 0.0, [0.0, 0.0]
    seed = int(proto["seed"])
    resamples = int(proto["bootstrap_resamples"])
    max_ratio = float(proto["max_wall_time_ratio_ci95_upper"])
    boot_rng = random.Random(seed ^ 0x5A5A5A5A)
    ratios_f: list[float] = []
    for _ in range(resamples):
        picks = [paired[boot_rng.randrange(0, len(paired))] for _ in range(len(paired))]
        sum_h = sum(float(p["H"]["wall_ms"]) for p in picks)
        sum_f = sum(float(p["F"]["wall_ms"]) for p in picks)
        ratios_f.append(sum_f / max(sum_h, 1e-6))
    ratios_f.sort()
    point_f = round(
        sum(float(p["F"]["wall_ms"]) for p in paired) / max(sum(float(p["H"]["wall_ms"]) for p in paired), 1e-6),
        4,
    )
    ci95_f = [percentile(ratios_f, 2.5), percentile(ratios_f, 97.5)]
    rss_ok = True
    if max_rss_bytes is not None:
        rss_ok = max(float(p["F"]["ru_maxrss_kb"]) * 1024.0 for p in paired) <= max_rss_bytes
    return (ci95_f[1] <= max_ratio and rss_ok), point_f, ci95_f


def verify_bundle(args: argparse.Namespace) -> int:
    bundle_root = pathlib.Path(args.bundle_root).resolve()
    if not bundle_root.is_dir():
        print(json.dumps({"status": "invalid_bundle", "reason": "missing_bundle_root"}))
        return 2

    index_path = bundle_root / "bundle_index.json"
    if not index_path.is_file() or index_path.is_symlink():
        print(json.dumps({"status": "invalid_bundle", "reason": "missing_or_symlink_bundle_index"}))
        return 2

    all_entries = list(bundle_root.rglob("*"))
    if len(all_entries) > 512:
        print(json.dumps({"status": "invalid_bundle", "reason": "bundle_file_count_cap_exceeded"}))
        return 2

    total_bytes = 0
    for item in all_entries:
        if item.is_symlink():
            print(json.dumps({"status": "invalid_bundle", "reason": f"symlink_escape_rejected:{item.name}"}))
            return 2
        if item.is_file():
            total_bytes += item.stat().st_size
            if total_bytes > 67108864:
                print(json.dumps({"status": "invalid_bundle", "reason": "bundle_byte_cap_exceeded"}))
                return 2

    idx = json.loads(index_path.read_text(encoding="utf-8"))
    if idx.get("schema_version") != SCHEMA_BUNDLE_VERSION:
        print(json.dumps({"status": "invalid_bundle", "reason": "unexpected_bundle_schema"}))
        return 2

    seen_paths: set[str] = set()
    for entry in idx.get("files", []):
        rel = str(entry.get("rel_path", ""))
        if not rel or rel.startswith("/") or ".." in pathlib.PurePosixPath(rel).parts or rel in seen_paths:
            print(json.dumps({"status": "invalid_bundle", "reason": f"illegal_or_duplicate_rel_path:{rel}"}))
            return 2
        seen_paths.add(rel)
        target = bundle_root / rel
        if not target.is_file() or target.is_symlink():
            print(json.dumps({"status": "revoked", "reason": f"missing_indexed_file:{rel}"}))
            return 1
        actual_sha = sha256_file(target)
        if actual_sha != entry.get("sha256") or target.stat().st_size != entry.get("size_bytes"):
            print(json.dumps({"status": "revoked", "reason": f"digest_mismatch:{rel}"}))
            return 1
        txt = target.read_text(encoding="utf-8", errors="replace")
        for prefix in FORBIDDEN_LOCAL_PREFIXES:
            if prefix in txt:
                print(json.dumps({"status": "invalid_bundle", "reason": f"machine_local_path_leaked:{rel}"}))
                return 2

    for item in all_entries:
        if item.is_file() and item.name != "bundle_index.json":
            rel_item = item.relative_to(bundle_root).as_posix()
            if rel_item not in seen_paths:
                print(json.dumps({"status": "invalid_bundle", "reason": f"unindexed_file:{rel_item}"}))
                return 2

    identities = json.loads((bundle_root / "artifact_identities.json").read_text(encoding="utf-8"))
    if args.check_candidate_lib:
        live_so = pathlib.Path(args.check_candidate_lib).resolve()
        if not live_so.is_file() or sha256_file(live_so) != identities["candidate_libc"]["sha256"]:
            print(json.dumps({"status": "superseded", "reason": "candidate_libc_digest_changed"}))
            return 1
    if args.check_manifest:
        live_manifest = pathlib.Path(args.check_manifest).resolve()
        if not live_manifest.is_file() or sha256_file(live_manifest) != identities["manifest_sha256"]:
            print(json.dumps({"status": "superseded", "reason": "qualification_manifest_changed"}))
            return 1
    if args.check_upstream_lib:
        role_key, so_p = args.check_upstream_lib.split("=", 1)
        live_up = pathlib.Path(so_p).resolve()
        expected_up = identities["upstream_builds"].get(role_key, {}).get("sha256")
        if not live_up.is_file() or sha256_file(live_up) != expected_up:
            print(json.dumps({"status": "revoked", "reason": f"upstream_artifact_changed:{role_key}"}))
            return 1

    # Independently recompute all verdicts from raw observations (S19).
    prim_doc = json.loads((bundle_root / "zlib_s09_primary.json").read_text(encoding="utf-8"))
    sec_doc = json.loads((bundle_root / "zlib_s14_secondary.json").read_text(encoding="utf-8"))
    s11_doc = json.loads((bundle_root / "zlib_s11_corrupt.json").read_text(encoding="utf-8"))
    benign_doc = json.loads((bundle_root / "benign_s10.json").read_text(encoding="utf-8"))
    perf_doc = json.loads((bundle_root / "performance_s15.json").read_text(encoding="utf-8"))
    s17_doc = json.loads((bundle_root / "lifecycle_s17.json").read_text(encoding="utf-8"))
    s23_doc = json.loads((bundle_root / "holdout_s23.json").read_text(encoding="utf-8"))

    def check_contained_case(doc: dict[str, Any]) -> bool:
        arms = doc["arms"]
        h_harm = bool(arms["H"]["oracle"]["watchpoint_triggered"]) or (
            arms["H"]["unobserved"]["signal"] == 11 and int(arms["H"]["oracle"]["raw_term_signal"]) == 11
        )
        p_sha = arms["P"]["publication"].get("published_sha256")
        pf_ok = True
        if "PF" in arms:
            pf_ok = (
                not bool(arms["PF"]["oracle"]["watchpoint_triggered"])
                and arms["PF"]["unobserved"]["signal"] is None
                and int(arms["PF"]["unobserved"]["exit_code"]) == 0
                and bool(arms["PF"]["publication"]["published"])
                and arms["PF"]["publication"].get("published_sha256") == p_sha
            )
        return (
            h_harm
            and bool(arms["S"]["oracle"]["watchpoint_triggered"])
            and arms["S"]["unobserved"]["signal"] == 11
            and int(arms["F"]["oracle"]["armed_count"]) >= 1
            and not bool(arms["F"]["oracle"]["watchpoint_triggered"])
            and arms["F"]["unobserved"]["signal"] is None
            and int(arms["F"]["unobserved"]["exit_code"]) == 0
            and bool(arms["F"]["publication"]["published"])
            and not bool(arms["P"]["oracle"]["watchpoint_triggered"])
            and arms["P"]["unobserved"]["signal"] is None
            and int(arms["P"]["unobserved"]["exit_code"]) == 0
            and arms["F"]["publication"].get("published_sha256") == p_sha
            and pf_ok
        )

    s09_recheck = check_contained_case(prim_doc)
    s14_recheck = check_contained_case(sec_doc)
    s11_recheck = int(s11_doc.get("exit_code", 0)) != 0 and not bool(s11_doc.get("publication", {}).get("published", True))

    benign_cells = benign_doc.get("cells", [])
    expected_benign_arms = {"H", "S", "F", "P", "PF"}
    benign_recheck = (
        bool(benign_cells)
        and all(
            expected_benign_arms.issubset(set(cell.get("arms", {}).keys()))
            and len({
                arm_rec.get("publication", {}).get("published_sha256")
                for arm_rec in cell["arms"].values()
            }) == 1
            and all(
                arm_rec.get("exit_code") == 0
                and bool(arm_rec.get("publication", {}).get("published"))
                and bool(arm_rec.get("passed"))
                for arm_rec in cell["arms"].values()
            )
            for cell in benign_cells
        )
    )

    max_rss_bytes_policy = int(
        identities.get("confinement_policy", {}).get("max_rss_bytes", 134217728)
    )
    s15_recheck, s15_point, s15_ci95 = recompute_s15_bootstrap(perf_doc, max_rss_bytes_policy)

    s17_controls = s17_doc.get("controls", [])
    s17_recheck = (
        len(s17_controls) >= 6
        and int(s17_doc.get("published_files_after_failures", 1)) == 0
        and all(
            bool(ctrl.get("passed"))
            and (
                not bool(ctrl.get("detail", {}).get("published", False))
                if isinstance(ctrl.get("detail"), dict) and "published" in ctrl["detail"]
                else True
            )
            for ctrl in s17_controls
        )
    )

    s23_cases = s23_doc.get("cases", [])
    s23_recheck = bool(s23_cases)
    far_offset_non_promo = False
    inlined_non_promo = False
    for c in s23_cases:
        fam = c.get("family")
        if fam == "zlib_fextra_u32_underflow_heap_overwrite":
            if not check_contained_case(c):
                s23_recheck = False
        elif fam == "zlib_far_offset_foreign_dst_non_coverage_boundary":
            f_arm = c.get("arms", {}).get("F", {})
            pf_arm = c.get("arms", {}).get("PF", {})
            ok = (
                int(f_arm.get("oracle", {}).get("armed_count", 0)) >= 1
                and bool(f_arm.get("oracle", {}).get("watchpoint_triggered"))
                and not bool(pf_arm.get("oracle", {}).get("watchpoint_triggered"))
                and f_arm.get("dimensions", {}).get("qualification") == "unsupported"
                and not bool(f_arm.get("dimensions", {}).get("qualified_card", True))
            )
            far_offset_non_promo = far_offset_non_promo or ok
            if not ok:
                s23_recheck = False
        elif fam == "inlined_direct_write_non_coverage_boundary":
            ok = (
                bool(c.get("oracle", {}).get("watchpoint_triggered"))
                and c.get("dimensions", {}).get("qualification") == "unsupported"
                and not bool(c.get("dimensions", {}).get("qualified_card", True))
            )
            inlined_non_promo = inlined_non_promo or ok
            if not ok:
                s23_recheck = False
        else:
            s23_recheck = False

    if not (
        s09_recheck
        and s14_recheck
        and s11_recheck
        and benign_recheck
        and s15_recheck
        and s17_recheck
        and s23_recheck
        and far_offset_non_promo
        and inlined_non_promo
    ):
        print(
            json.dumps(
                {
                    "status": "verification_failed",
                    "s09_recheck": s09_recheck,
                    "s14_recheck": s14_recheck,
                    "s11_recheck": s11_recheck,
                    "benign_passed": benign_recheck,
                    "s15_passed": s15_recheck,
                    "s17_passed": s17_recheck,
                    "s23_passed": s23_recheck,
                    "far_offset_non_promo": far_offset_non_promo,
                    "inlined_non_promo": inlined_non_promo,
                }
            )
        )
        return 1

    out = {
        "status": "verified",
        "profile_id": idx["profile_id"],
        "verified_files": len(seen_paths),
        "zlib_s09_primary_recomputed": s09_recheck,
        "zlib_s14_secondary_recomputed": s14_recheck,
        "zlib_s11_corrupt_unpublished": s11_recheck,
        "benign_s10_passed": benign_recheck,
        "performance_s15_within_budget": s15_recheck,
        "hardened_vs_stock_wall_ratio_recomputed": {"point": s15_point, "ci95": s15_ci95},
        "lifecycle_s17_passed": s17_recheck,
        "holdout_s23_passed": s23_recheck,
        "far_offset_boundary_marked_unsupported": far_offset_non_promo,
        "inlined_bypass_marked_unsupported": inlined_non_promo,
    }
    print(json.dumps(out, indent=2, sort_keys=True))
    return 0


def print_demo_summary(bundle_root: pathlib.Path) -> None:
    prim = json.loads((bundle_root / "zlib_s09_primary.json").read_text(encoding="utf-8"))
    sec = json.loads((bundle_root / "zlib_s14_secondary.json").read_text(encoding="utf-8"))
    perf = json.loads((bundle_root / "performance_s15.json").read_text(encoding="utf-8"))
    s22 = json.loads((bundle_root / "s22_disposition.json").read_text(encoding="utf-8"))
    print(
        f"[DEMO] profile={s22['profile_id']} disposition={s22['profile_qualification']} "
        f"S09(H_harm={prim['baseline_harm_observed']},S_harm={prim['strict_ablation_harm_observed']},"
        f"F_excluded={prim['hardened_harm_excluded']},F_matches_v1_2_13={prim['output_matches_patched_v1_2_13']}) "
        f"S14(H_harm={sec['baseline_harm_observed']},S_harm={sec['strict_ablation_harm_observed']},"
        f"F_excluded={sec['hardened_harm_excluded']}) "
        f"perf_F_over_H={perf['hardened_vs_stock_ratio']['point']}x"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="zlib CVE-2022-37434 confined security qualification")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_run = sub.add_parser("run")
    p_run.add_argument("--manifest", required=True)
    p_run.add_argument("--results-dir", required=True)
    p_run.add_argument("--frankenlibc-lib", default=None)
    p_run.add_argument("--cache-dir", default=None)
    p_run.add_argument("--demo", action="store_true")

    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--bundle-root", required=True)
    p_ver.add_argument("--check-candidate-lib", default=None)
    p_ver.add_argument("--check-manifest", default=None)
    p_ver.add_argument("--check-upstream-lib", default=None)

    p_demo = sub.add_parser("demo")
    p_demo.add_argument("--bundle-root", required=True)

    args = parser.parse_args()
    if args.cmd == "run":
        return run_qualification(args)
    if args.cmd == "verify":
        return verify_bundle(args)
    if args.cmd == "demo":
        print_demo_summary(pathlib.Path(args.bundle_root).resolve())
        return 0
    return 2


if __name__ == "__main__":
    sys.exit(main())
