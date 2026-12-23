#!/usr/bin/env python3
"""Verify the build and executed strict/hardened evidence behind semantic claims."""

import argparse
import errno
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
RECEIPTS = Path("tests/conformance/semantic_promotion_receipts.v1.json")
SCHEMA = ROOT / "tests/conformance/build_provenance_envelope.schema.v1.json"
MODES = ("strict", "hardened")
# Kept independent of the caller's ctypes signatures. A skipped probe must
# leave a hole in the comparison, even if the C fixture printed a match.
MULTIBYTE_SYMBOLS = {
    "mbrtowc", "mbrlen", "mbrtoc8", "mbrtoc16", "mbrtoc32", "mbsinit",
    "wcrtomb", "c8rtomb", "c16rtomb", "c32rtomb", "mbsrtowcs", "mbsnrtowcs", "wcsrtombs", "wcsnrtombs",
}
POSIX_FILE_SYMBOLS = {"posix_fadvise", "posix_fadvise64", "posix_fallocate", "posix_fallocate64"}
SIGNAL_SET_SYMBOLS = {
    "sigemptyset", "sigfillset", "sigaddset", "sigdelset", "sigismember", "sigandset", "sigorset", "sigisemptyset",
}
SIGNAL_MASK_SYMBOLS = {"sigprocmask", "pthread_sigmask"}
SIGNAL_ATTR_SYMBOLS = {"pthread_attr_setsigmask_np", "pthread_attr_getsigmask_np"}
FENV_SYMBOLS = {
    "fegetround", "fesetround", "feclearexcept", "feraiseexcept", "fetestexcept", "fesetexcept",
    "fegetexceptflag", "fetestexceptflag", "fesetexceptflag", "feenableexcept", "fedisableexcept",
    "fegetexcept", "fegetenv", "feholdexcept", "fesetenv", "feupdateenv", "fegetmode", "fesetmode",
}
CALENDAR_SYMBOLS = {
    "gmtime", "gmtime_r", "__gmtime_r", "localtime", "localtime_r", "mktime", "timelocal", "timegm",
    "difftime", "asctime", "asctime_r", "ctime", "ctime_r",
}
STDIO_SYMBOLS = {
    "fdopen", "fclose", "rewind", "ungetc", "fseek", "fseeko", "fseeko64", "ftell", "ftello", "ftello64",
    "fileno", "fileno_unlocked", "fgetc", "fgetc_unlocked", "getc", "getc_unlocked",
    "fputc", "fputc_unlocked", "putc", "putc_unlocked", "fflush", "fflush_unlocked",
    "fread", "fread_unlocked", "fwrite", "fwrite_unlocked", "feof", "feof_unlocked",
    "ferror", "ferror_unlocked", "clearerr", "clearerr_unlocked",
}
SCALAR_IO = {"read", "write", "pread", "pwrite", "pread64", "pwrite64"}
VECTOR_IO = {"readv", "writev", "preadv", "pwritev", "preadv64", "pwritev64",
             "preadv2", "pwritev2", "preadv64v2", "pwritev64v2"}
ADDRESS_SYMBOLS = {
    "htons", "htonl", "ntohs", "ntohl", "inet_pton", "inet_ntop", "inet_aton", "inet_addr", "inet_ntoa",
    "inet_network", "inet_netof", "inet_lnaof", "inet_makeaddr", "inet_nsap_addr", "inet_nsap_ntoa",
}
STRING_SYMBOLS = {
    "memcpy", "mempcpy", "memmove", "memset", "memchr", "memrchr", "memccpy", "memmem", "memcmp",
    "bcopy", "bzero", "explicit_bzero", "bcmp", "wmemcpy", "wmempcpy", "wmemmove", "wmemset", "wmemchr", "wmemcmp",
    "strlen", "strnlen", "strcpy", "stpcpy", "strncpy", "stpncpy", "strlcpy", "strcat", "strncat", "strlcat",
    "strcmp", "strncmp", "strchr", "strrchr", "strchrnul", "strstr", "strpbrk", "strspn", "strcspn",
    "wcslen", "wcsnlen", "wcscpy", "wcpcpy", "wcsncpy", "wcpncpy", "wcslcpy", "wcscat", "wcsncat", "wcslcat",
    "wcscmp", "wcsncmp", "wcschr", "wcsrchr", "wcschrnul", "wcsstr", "wcspbrk", "wcsspn", "wcscspn",
}
PTHREAD_ATTR_SYMBOLS = {
    "pthread_attr_init", "pthread_attr_destroy", "pthread_attr_getdetachstate", "pthread_attr_setdetachstate",
    "pthread_attr_getinheritsched", "pthread_attr_setinheritsched", "pthread_attr_getschedpolicy",
    "pthread_attr_setschedpolicy", "pthread_attr_getscope", "pthread_attr_setscope",
    "pthread_mutexattr_init", "pthread_mutexattr_destroy", "pthread_mutexattr_gettype", "pthread_mutexattr_settype",
    "pthread_mutexattr_getprotocol", "pthread_mutexattr_setprotocol", "pthread_mutexattr_getprioceiling",
    "pthread_mutexattr_setprioceiling", "pthread_mutexattr_getpshared", "pthread_mutexattr_setpshared",
    "pthread_mutexattr_getrobust", "pthread_mutexattr_setrobust",
    "pthread_rwlockattr_init", "pthread_rwlockattr_destroy", "pthread_rwlockattr_getkind_np",
    "pthread_rwlockattr_setkind_np", "pthread_rwlockattr_getpshared", "pthread_rwlockattr_setpshared",
    "pthread_condattr_init", "pthread_condattr_destroy", "pthread_condattr_getclock", "pthread_condattr_setclock",
    "pthread_condattr_getpshared", "pthread_condattr_setpshared", "pthread_barrierattr_init",
    "pthread_barrierattr_destroy", "pthread_barrierattr_getpshared", "pthread_barrierattr_setpshared",
}
PTHREAD_BARRIER_SYMBOLS = {"pthread_barrier_init", "pthread_barrier_wait", "pthread_barrier_destroy"}
PTHREAD_SYNC_SYMBOLS = {
    "pthread_mutex_init", "pthread_mutex_lock", "pthread_mutex_trylock", "pthread_mutex_timedlock",
    "pthread_mutex_clocklock", "pthread_mutex_unlock", "pthread_mutex_destroy",
    "pthread_rwlock_init", "pthread_rwlock_rdlock", "pthread_rwlock_tryrdlock", "pthread_rwlock_wrlock",
    "pthread_rwlock_trywrlock", "pthread_rwlock_timedrdlock", "pthread_rwlock_timedwrlock",
    "pthread_rwlock_clockrdlock", "pthread_rwlock_clockwrlock", "pthread_rwlock_unlock", "pthread_rwlock_destroy",
    "pthread_cond_init", "pthread_cond_signal", "pthread_cond_broadcast", "pthread_cond_timedwait",
    "pthread_cond_clockwait", "pthread_cond_destroy", "pthread_spin_init", "pthread_spin_lock",
    "pthread_spin_trylock", "pthread_spin_unlock", "pthread_spin_destroy",
}
ERRNO_SYMBOLS = (MULTIBYTE_SYMBOLS | POSIX_FILE_SYMBOLS | STDIO_SYMBOLS | SCALAR_IO | VECTOR_IO
                 | SIGNAL_SET_SYMBOLS | SIGNAL_MASK_SYMBOLS | SIGNAL_ATTR_SYMBOLS | FENV_SYMBOLS
                 | ADDRESS_SYMBOLS | STRING_SYMBOLS | PTHREAD_ATTR_SYMBOLS | CALENDAR_SYMBOLS
                 | PTHREAD_BARRIER_SYMBOLS | PTHREAD_SYNC_SYMBOLS) | {
    "lseek", "lseek64", "iconv_open", "iconv", "iconv_close",
    "__isoc23_strtol", "__isoc23_strtoul", "__isoc23_strtoll", "__isoc23_strtoull",
    "__isoc23_strtol_l", "__isoc23_strtoul_l", "__isoc23_strtoll_l", "__isoc23_strtoull_l",
    "__isoc23_strtoimax", "__isoc23_strtoumax", "__isoc23_wcstoimax", "__isoc23_wcstoumax",
    "__isoc23_wcstol", "__isoc23_wcstoul", "__isoc23_wcstoll", "__isoc23_wcstoull",
    "__isoc23_wcstol_l", "__isoc23_wcstoul_l", "__isoc23_wcstoll_l", "__isoc23_wcstoull_l",
    "strtol", "strtoul", "strtoll", "strtoull", "strtoimax", "strtoumax", "strtoq", "strtouq",
    "wcstol", "wcstoul", "wcstoll", "wcstoull", "wcstoimax", "wcstoumax", "wcstoq", "wcstouq",
    "strtol_l", "strtoul_l", "strtoll_l", "strtoull_l", "wcstol_l", "wcstoul_l", "wcstoll_l", "wcstoull_l",
    "strtof", "strtod", "strtof_l", "strtod_l", "wcstof", "wcstod", "wcstof_l", "wcstod_l",
    "strfromf", "strfromd", "posix_madvise",
}
LIVE = re.compile(r"host_(?:glibc_exact_live|(?:glibc_wave3|libm(?:_x87)?)_ulp_le_[0-3])")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        require(key not in result, f"duplicate JSON field {key}")
        result[key] = value
    return result


def parse(data):
    result = json.loads(data, object_pairs_hook=unique_fields)
    require(isinstance(result, dict), "expected a JSON object")
    return result


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def artifact(root, envelope, key):
    name = envelope[key + "_path"]
    require(isinstance(name, str) and name and not Path(name).is_absolute(), f"invalid {key} path")
    path = (root / name).resolve(strict=True)
    require(path.is_relative_to(root) and path.is_file(), f"{key} outside workspace")
    expected = envelope[key + "_sha256"]
    require(isinstance(expected, str) and re.fullmatch("[0-9a-f]{64}", expected)
            and hmac.compare_digest(digest(path), expected), f"{key} digest mismatch")
    return path


def check_build(root, doc, env):
    schema = parse(SCHEMA.read_bytes())
    allowed = schema["properties"]
    required = set(schema["required"])
    standalone = env.get("standalone")
    require(type(standalone) is bool, "missing build kind")
    if standalone:
        required.update(schema["then"]["required"])
    require(set(env) == required, "missing or unexpected build provenance fields")
    require(env["cargo_profile"] == allowed["cargo_profile"]["const"]
            and env["oracle_kind"] == allowed["oracle_kind"]["const"],
            "expected a release build and live host oracle")
    require(env["target_triple"] in allowed["target_triple"]["enum"], "unsupported target")
    head = env["git_head_sha"]
    require(isinstance(head, str) and re.fullmatch("[0-9a-f]{40}", head)
            and head == doc.get("source_commit"), "source commit mismatch")
    require(env["elf_sha256"] == doc.get("candidate_libc_sha256")
            and env["elf_path"] == doc.get("candidate_libc_path"), "candidate ELF mismatch")
    git = ["git", "-C", str(root)]
    tree = subprocess.check_output([*git, "rev-parse", "--verify", head + "^{tree}"], text=True)
    require(tree.strip() == env["git_tree_sha"], "git tree mismatch")
    # Evidence-only descendants may retain a build. A change to a build input
    # or the differential fixtures invalidates it, including unstaged changes.
    subprocess.run([*git, "merge-base", "--is-ancestor", head, "HEAD"], check=True)
    inputs = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml", ".cargo", "build.rs",
              "crates", "tests/integration", "scripts/run_live_differential_promotion.py",
              "scripts/probe_errno_channels.py"]
    subprocess.run([*git, "diff", "--quiet", head, "--", *inputs], check=True)
    require(not subprocess.check_output([*git, "ls-files", "--others", "--exclude-standard",
                                         "--", *inputs]), "untracked build inputs")
    manifest = parse(artifact(root, env, "binary_build_manifest").read_bytes())
    require(type(manifest.get("exit_code")) is int and manifest["exit_code"] == 0,
            "unsuccessful build")
    require(manifest.get("standalone") is standalone, "manifest build kind mismatch")
    fields = ["git_head_sha", "git_tree_sha", "cargo_profile", "target_triple", "elf_sha256"]
    if standalone:
        fields.append("loader_sha256")
        require(env["loader_sha256"] != env["elf_sha256"], "loader aliases libc")
    for field in fields:
        require(manifest.get(field) == env[field], f"build manifest {field} mismatch")
    if manifest.get("event") == "interpose_build" or (not standalone and "codegen_units" in manifest):
        from ws8_build import matches_digest, release_measurement_ok

        require(not standalone and manifest.get("event") == "interpose_build"
                and manifest.get("status") == "pass" and manifest.get("source_commit") == head
                and manifest.get("profile") == env["cargo_profile"]
                and manifest.get("target") == env["target_triple"] == "x86_64-unknown-linux-gnu"
                and manifest.get("features") == [] and type(manifest.get("codegen_units")) is int
                and manifest["codegen_units"] == 1 and type(manifest.get("compiler_exit_code")) is int
                and manifest["compiler_exit_code"] == 0, "experimental or invalid interpose build")
        require(release_measurement_ok(manifest.get("peak_rss_kib"), manifest.get("wall_ms"))
                and manifest.get("artifact_sha256") == env["elf_sha256"]
                and manifest.get("artifact_bytes") == artifact(root, env, "elf").stat().st_size,
                "interpose measurement mismatch")
        # Check the measured inputs too, including the compiler wrapper,
        # which isn't part of the generic source comparison above.
        for key, path in (("cargo_lock_sha256", "Cargo.lock"), ("wrapper_sha256", "scripts/rch_build_preflight.sh")):
            require((root / path).is_file() and matches_digest(manifest.get(key), digest(root / path)),
                    f"interpose {path} mismatch")
    for key in (("elf", "loader") if standalone else ("elf",)):
        with artifact(root, env, key).open("rb") as stream:
            header = stream.read(64)
        machine = 62 if env["target_triple"].startswith("x86_64") else 183
        require(len(header) == 64 and header.startswith(b"\x7fELF\x02\x01")
                and int.from_bytes(header[16:18], "little") == 3
                and int.from_bytes(header[18:20], "little") == machine, f"invalid {key} ELF")


def validate_logs(root, env, receipts):
    expected = {(symbol, mode) for symbol in receipts for mode in MODES}
    host_by_symbol = {}
    for key in ("oracle_provider_dladdr", "execution_log_jsonl"):
        seen = set()
        with artifact(root, env, key).open("rb") as stream:
            for line in stream:
                row = parse(line)
                symbol, mode = row.get("symbol"), row.get("mode")
                require(isinstance(symbol, str) and mode in MODES, f"{key} invalid identity")
                identity = (symbol, mode)
                require(identity in expected and identity not in seen, f"{key} unexpected {identity}")
                seen.add(identity)
                rec = receipts[symbol]
                require(row.get("source_commit") == env["git_head_sha"]
                        and row.get("artifact_sha256") == env["elf_sha256"]
                        and row.get("trace_id") == rec["trace_id"], f"{identity} mixed run")
                if key == "oracle_provider_dladdr":
                    host = row.get("host_provider_sha256")
                    require(row.get("dladdr_verified") is True
                            and row.get("candidate_provider_sha256") == env["elf_sha256"]
                            and isinstance(host, str) and re.fullmatch("[0-9a-f]{64}", host)
                            and host != env["elf_sha256"], f"{identity} invalid providers")
                    require(host_by_symbol.setdefault(symbol, host) == host,
                            f"{identity} inconsistent host provider across modes")
                else:
                    require(row.get("oracle_provider_dladdr_sha256") == env["oracle_provider_dladdr_sha256"]
                            and row.get("fixture_id") == rec["fixture_id"]
                            and row.get("oracle") == rec["oracle"]
                            and row.get("status") == "PASS" and row.get("errno_match") is True
                            and type(row.get("passed")) is int and row["passed"] == rec[mode + "_passed"]
                            and all(type(row.get(k)) is int and row[k] == 0
                                    for k in ("failed", "skipped", "errors")),
                            f"{identity} incomplete live execution")
        require(seen == expected, f"{key} missing {len(expected - seen)} mode results")
    return host_by_symbol


def expected_multibyte_cases(symbol, mode):
    """Replay raw GNU LP64 return values, state transitions and little-endian writes."""
    identity = dict(symbol=symbol, mode=mode, locale="C.UTF-8")
    if symbol == "mbsinit":
        return [dict(**identity, input=state, seed=seed, result=result, errno=seed)
                for seed in (0, 7777) for state, result in (("null", 1), ("zero", 1), ("e2", 0))]

    cases = []
    for seed in (0, 7777):
        def step(result, initial, written, **operands):
            # Preserve the unsigned size_t sentinels (-1, -2, -3). A null
            # destination differs from an untouched guarded destination.
            buffer = None if written is None else (b"\xa5" * 4 + bytes.fromhex(written)).ljust(24, b"\xa5").hex()
            cases.append(dict(**identity, **operands, seed=seed, result=result % (1 << 64),
                              errno=errno.EILSEQ if result == -1 else seed,
                              initial=initial, buffer=buffer))

        if symbol.startswith("mbr"):
            # U+1F30D split into two input windows. A pending code unit
            # does not consume the 'x' supplied on the continuation call.
            units = {
                "mbrtowc": ("0df30100",), "mbrtoc32": ("0df30100",),
                "mbrtoc16": ("3cd8", "0ddf"), "mbrtoc8": ("f0", "9f", "8c", "8d"),
                "mbrlen": (None,),
            }[symbol]
            untouched = None if symbol == "mbrlen" else ""
            step(-2, 1, untouched, input="")
            step(-2, 0, untouched, input="f09f")
            step(2, int(len(units) == 1), units[0], input="8c8d")
            for index in range(1, len(units)):
                step(-3, int(index == len(units) - 1), units[index], input="78")
            step(0, 1, None if units[0] is None else "0" * len(units[0]), input="00")
            step(-1, None, untouched, input="ff")
        elif symbol in {"wcrtomb", "c32rtomb", "c16rtomb", "c8rtomb"}:
            units, invalid = {
                "c16rtomb": ((0xd83c, 0xdf0d), 0xdf0d),
                "c8rtomb": ((0xf0, 0x9f, 0x8c, 0x8d), 0xff),
            }.get(symbol, ((0x1f30d,), 0xd800))
            for unit in units[:-1]:
                step(0, 0, "", unit=unit)
            step(4, 1, "f09f8c8d", unit=units[-1])
            step(1, 1, "00", unit=0)
            step(-1, None, "", unit=invalid)
        else:
            # Offsets are bytes from the original source. None means the
            # function consumed the terminator and stored a null pointer.
            narrow = "41e282ac5a00"
            wide = "41000000ac2000005a00000000000000"
            if symbol in {"mbsrtowcs", "mbsnrtowcs"}:
                limited = symbol == "mbsnrtowcs"
                source = dict(input=narrow, limit=6 if limited else None)
                step(3, 1, None, capacity=None, end=0, **source)
                step(0, 1, "", capacity=0, end=0, **source)
                step(2, 1, wide[:16], capacity=2, end=4, **source)
                step(3, 1, wide, capacity=4, end=None, **source)
                step(-1, None, wide[:8], capacity=4, end=1, input="41ff00", limit=3 if limited else None)
                if limited:
                    step(1, 0, wide[:8], capacity=4, end=2, input=narrow, limit=2)
            else:
                limited = symbol == "wcsnrtombs"
                source = dict(input=wide, limit=4 if limited else None)
                step(5, 1, None, capacity=None, end=0, **source)
                step(0, 1, "", capacity=0, end=0, **source)
                step(1, 1, "41", capacity=2, end=4, **source)
                step(5, 1, narrow, capacity=16, end=None, **source)
                step(-1, None, "41", capacity=16, end=4, input="4100000000d8000000000000",
                     limit=3 if limited else None)
                if limited:
                    step(4, 1, narrow[:8], capacity=16, end=8, input=wide, limit=2)
    return cases


def expected_file_cases(symbol, mode):
    """Direct error codes. Only successful allocation extends the four-byte file."""
    allocate = symbol in {"posix_fallocate", "posix_fallocate64"}
    cases = []

    def operation(fd, offset, length, result, advice=0):
        fields = dict(symbol=symbol, mode=mode, fd=fd, offset=offset, length=length, result=result)
        if not allocate:
            fields["advice"] = advice
        if fd == "memfd":
            size = 8 if allocate and result == 0 else 4
            fields.update(position=2, size=size, buffer="4100c55a".ljust(2 * size, "0"))
        for seed in (0, 7777):
            cases.append(dict(**fields, seed=seed, errno=seed))

    operation(-1, 0, 0, errno.EBADF)
    operation("memfd", 1, 7, 0)
    operation("pipe", 0, 4, errno.ESPIPE)
    if allocate:
        operation("memfd", -4294967295, 7, errno.EINVAL)
        operation("memfd", 0, 0, errno.EINVAL)
        operation(-1, -1, -1, errno.EBADF)  # descriptor check precedes range checks
    else:
        operation("memfd", 0, 0, errno.EINVAL, advice=-1)
        operation("memfd", 0, 0, 0, advice=4)
    return cases


def expected_transfer_cases(symbol, mode):
    """Four input bytes at cursor two. Preserve the guards even across short reads."""
    vector = symbol in VECTOR_IO
    extended = symbol in {"preadv2", "preadv64v2", "pwritev2", "pwritev64v2"}
    positioned = symbol not in {"read", "write", "readv", "writev"}
    writing = "write" in symbol
    count = 2 if vector else 4
    initial = b"A\0\xc5Z"
    payload = b"u\0v\xfe"
    cases = []

    def operation(fd, requested, offset, *, error=None, flags=0):
        data = payload if writing else b"\xa5" * 4
        content = initial
        position = 2
        result = -1 if error else 0
        if not error and requested:
            sequential = offset in (None, -1)
            start = position if sequential else offset
            if writing:
                # RWF_APPEND overrides the destination, but an explicit
                # offset still leaves the shared file cursor unchanged.
                content = initial[:len(initial) if flags else start] + payload
                result = len(payload)
            else:
                result = len(initial) - start
                data = initial[start:] + data[result:]
            if sequential:
                position += result
        fields = dict(symbol=symbol, mode=mode, fd=fd, count=requested, offset=offset, result=result)
        if vector:
            fields.update(first_length=1, second_length=3)
            data = data[:1] + b"\xa5" + data[1:]
        if extended:
            fields["flags"] = flags
        if fd == "memfd":
            fields.update(position=position, size=len(content), buffer=content.hex())
        fields["data"] = (b"\xa5" + data + b"\xa5").hex()
        for seed in (0, 7777):
            cases.append(dict(**fields, seed=seed, errno=error if error else seed))

    offset = 1 if positioned else None
    for fd, error in (("memfd", None), (-1, errno.EBADF)):
        operation(fd, count, offset, error=error)
        operation(fd, 0, offset, error=error)
    if positioned:
        operation("memfd", count, -4294967295, error=errno.EINVAL)
    if extended:
        operation("memfd", count, -1)
        if writing:
            operation("memfd", count, 1, flags=16)
    return cases


def expected_seeks(symbol, mode):
    cases = []
    for fd, offset, whence, result, error in (
        ("memfd", 4294967297, 0, 4294967297, None),
        ("memfd", -1, 1, 1, None), ("memfd", -1, 2, 3, None),
        ("memfd", -1, 0, -1, errno.EINVAL), ("memfd", 1, -1, -1, errno.EINVAL),
        (-1, 1, -1, -1, errno.EBADF), ("pipe", 0, 1, -1, errno.ESPIPE),
    ):
        fields = dict(symbol=symbol, mode=mode, fd=fd, offset=offset, whence=whence, result=result)
        if fd == "memfd":
            fields.update(position=2 if error else result, size=4, buffer="4100c55a")
        for seed in (0, 7777):
            cases.append(dict(**fields, seed=seed, errno=error if error else seed))
    return cases


def expected_stdio_cases(symbol, mode):
    """Replay the GNU LP64 stream transitions without using the measured FILE or its descriptor."""
    op = symbol.removesuffix("_unlocked")
    suffix = symbol[len(op):]
    rows = []

    def expect(result, stream="memfd", *, failure=None, **fields):
        rows.append(dict(result=result, stream=stream, failure=failure, **fields))

    # The file initially contains 41 00 c5 5a. fdopen starts at byte two.
    # Pointer and descriptor identities are process-local success predicates.
    if op == "fdopen":
        expect(0, "invalid", access="r", failure=errno.EBADF)
        expect(1, access="r+")
        expect(1, "pipe", access="r")
        expect(1, "full_flush", access="w")
        expect(1, "full_close", access="w")
    elif op == "fileno":
        expect(1)
    elif op == "fgetc":
        expect(197, step="high_byte")
        expect(-1, step="eof")
        expect(-1, "pipe", failure=errno.EAGAIN, step="empty")
    elif op == "getc":
        expect(90, step="last_byte")
        expect(255, step="pushback")
        expect(88, "pipe", step="retry")
    elif op == "ungetc":
        expect(255, byte=255, readback=255)
    elif op == "feof":
        for step, value in (("eof", 1), ("pushback", 0), ("short", 1), ("cleared", 0)):
            expect(value, step=step)
        expect(0, "pipe", step="empty")
    elif op == "ferror":
        expect(0, step="eof")
        expect(1, "pipe", step="empty")
        expect(0, "pipe", step="cleared")
        expect(1, "full_flush", step="failed_flush")
    elif op == "clearerr":
        expect(None, eof=0)
        expect(None, "pipe", error=0)
    elif op == "fread":
        expect(0, size=2, count=0, buffer="a5" * 8)
        expect(2, size=2, count=3, buffer="a54100c55aa5a5a5")
    elif op == "ftell":
        expect(2, step="opened")
        expect(0, step="seek")
        expect(0, step="rewind")
        expect(0, step="write", count=0)
        expect(4, step="write", count=2)
        expect(-1, "pipe", step="pipe", failure=errno.ESPIPE)
    elif op == "fseek":
        expect(0, offset=0, whence=0, position=0)
        expect(-1, "pipe", offset=0, whence=0, failure=errno.ESPIPE)
    elif op == "fseeko":
        expect(0, offset=-2, whence=2, position=2)
    elif op == "fseeko64":
        expect(0, offset=4294967299, whence=0, position=4294967299)
    elif op in ("ftello", "ftello64"):
        expect(2 if op == "ftello" else 4294967299)
    elif op == "rewind":
        expect(None, position=0)
    elif op == "fwrite":
        expect(0, count=0, size=2, source="a500ff510aa5", position=0, flushed="4100c55a")
        expect(2, count=2, size=2, source="a500ff510aa5", position=4, flushed="00ff510a")
    elif op == "fputc":
        expect(197, byte=197, flushed="00ff510ac5")
        expect(88, "full_flush", byte=88)
        expect(88, "full_close", byte=88)
    elif op == "putc":
        expect(90, byte=346, flushed="00ff510ac55a")
        expect(33, byte=33)
    elif op == "fflush":
        for after, count, position, data in (
            ("fwrite", 0, 0, "4100c55a"), ("fwrite", 2, 4, "00ff510a"),
            ("fputc", 1, 5, "00ff510ac5"), ("putc", 1, 6, "00ff510ac55a"),
        ):
            expect(0, after=after + suffix, count=count, position=position, size=len(data) // 2, buffer=data)
        expect(-1, "full_flush", failure=errno.EAGAIN, after="fputc" + suffix, count=1, error=1)
    elif op == "fclose":
        expect(0, closed=1, position=7, size=7, buffer="00ff510ac55a21")
        expect(0, "pipe", closed=1)
        expect(0, "full_flush", closed=1)
        expect(-1, "full_close", failure=errno.EAGAIN, closed=1)
    else:
        raise ValueError(f"unreviewed stream symbol {symbol}")

    # Stream lifecycle and positioning calls run in both sequences.
    variants = (int(bool(suffix)),) if op + "_unlocked" in STDIO_SYMBOLS else (0, 1)
    cases = []
    for seed in (0, 7777):
        for unlocked in variants:
            for row in rows:
                case = dict(row, symbol=symbol, mode=mode, seed=seed, unlocked=unlocked)
                case["errno"] = case.pop("failure") or seed
                cases.append(case)
    return cases


def expected_address_cases(symbol, mode):
    """Replay network bytes and host integers without calling the local resolver or libc."""
    cases = []

    def expect(result, *, written=None, error=None, **fields):
        if written is not None:
            fields["buffer"] = (b"\xa5" * 4 + written).ljust(72, b"\xa5").hex()
        for seed in (0, 7777):
            cases.append(dict(symbol=symbol, mode=mode, **fields, seed=seed, result=result,
                              errno=seed if error is None else error))

    if symbol in ("htons", "ntohs"):
        for value, swapped in ((0, 0), (0x80f1, 0xf180), (0xffff, 0xffff)):
            expect(swapped, input=value)
    elif symbol in ("htonl", "ntohl"):
        for value, swapped in ((0, 0), (0x80f10203, 0x0302f180), (0xffffffff, 0xffffffff)):
            expect(swapped, input=value)
    elif symbol in ("inet_addr", "inet_aton", "inet_network"):
        # inet_network packs one octet per component in a host integer.
        # inet_aton and inet_addr expand the last component to fill IPv4.
        for text, address, network in (
            ("192.0.2.1", "c0000201", 0xc0000201), ("127.1", "7f000001", 0x7f01),
            ("0x7f.01", "7f000001", 0x7f01), ("010.0.0.1", "08000001", 0x08000001),
            ("1.2.65535", "0102ffff", 0xffffffff), ("255.255.255.255", "ffffffff", 0xffffffff),
            ("256.0.0.1", "", 0xffffffff), ("", "", 0xffffffff),
        ):
            if symbol == "inet_aton":
                expect(int(bool(address)), input=text, written=bytes.fromhex(address))
            elif symbol == "inet_addr":
                expect(address or "ffffffff", input=text)
            else:
                expect(network, input=text)
    elif symbol == "inet_pton":
        for family, text, address in (
            (2, "192.0.2.1", "c0000201"), (2, "127.1", ""), (2, "010.0.0.1", ""), (2, "256.0.0.1", ""),
            (10, "2001:DB8::1", "20010db8000000000000000000000001"),
            (10, "::ffff:192.0.2.1", "00000000000000000000ffffc0000201"), (10, "1::2::3", ""),
        ):
            expect(int(bool(address)), family=family, input=text, written=bytes.fromhex(address))
        expect(-1, family=0, input="::", written=b"", error=errno.EAFNOSUPPORT)
    elif symbol == "inet_ntop":
        # Success returns the destination (byte offset zero). A short
        # buffer must hold neither a partial address nor a terminator.
        for family, address, text, sizes in (
            (2, "c0000201", "192.0.2.1", (0, 9, 10, 16)), (2, "ffffffff", "255.255.255.255", (16,)),
            (10, "20010db8000000000000000000000001", "2001:db8::1", (11, 12, 46)),
            (10, "20010000000000010000000000020003", "2001::1:0:0:2:3", (46,)),
            (10, "00000000000000000000ffffc0000201", "::ffff:192.0.2.1", (16, 17, 46)),
            (10, "00" * 16, "::", (46,)),
        ):
            for size in sizes:
                fits = size > len(text)
                expect(0 if fits else None, family=family, input=address, capacity=size,
                       written=text.encode("ascii") + b"\0" if fits else b"", error=None if fits else errno.ENOSPC)
        expect(None, family=0, input="00" * 16, capacity=46, written=b"", error=errno.EAFNOSUPPORT)
    elif symbol in ("inet_ntoa", "inet_netof", "inet_lnaof"):
        for address, text, net, host in (
            ("7f010203", "127.1.2.3", 127, 0x010203), ("80010203", "128.1.2.3", 0x8001, 0x0203),
            ("bf010203", "191.1.2.3", 0xbf01, 0x0203), ("c0010203", "192.1.2.3", 0xc00102, 3),
            ("ffffffff", "255.255.255.255", 0xffffff, 255),
        ):
            expect({"inet_ntoa": text, "inet_netof": net, "inet_lnaof": host}[symbol], input=address)
    elif symbol == "inet_makeaddr":
        for net, address in ((127, "7f123405"), (128, "00803405"), (65535, "ffff3405"),
                             (65536, "01000005"), (0xffffff, "ffffff05"), (0xc0000200, "eb123605")):
            expect(address, network=net, host=0xab123405)
    elif symbol == "inet_nsap_addr":
        # GNU reports a short successful prefix at capacity, but a malformed
        # trailing nibble returns zero even after writing a complete byte.
        for text, size, count, data in (("47.0005+80/00ab", 20, 6, "4700058000ab"), ("47.0005", 2, 2, "4700"),
                                        ("47.0", 20, 0, "47"), ("zz", 20, 0, ""), ("", 20, 0, "")):
            expect(count, input=text, capacity=size, written=bytes.fromhex(data))
    elif symbol == "inet_nsap_ntoa":
        for data, text in (("4700058000ab", "47.0005.8000.AB"), ("ff", "FF"), ("00" * 20, "00" + ".0000" * 9 + ".00")):
            expect(0, input=data, written=text.encode("ascii") + b"\0")
    require(cases, f"unreviewed address symbol {symbol}")
    return cases


def expected_iconv_cases(symbol, mode):
    """Replay call boundaries independently of the probe and without opening any codecs."""
    def guarded(data):
        return "a5" * 8 + data + "a5" * (16 - len(data) // 2)

    # Each step names the output capacity, absolute input cursor, complete
    # written bytes and error. The cursor survives E2BIG. A reset has no input.
    cases = []
    for source, target, data, steps in (
        ("UTF-8", "UTF-16LE", "4142", [("convert", 8, 2, "41004200", 0)]),
        ("ISO-8859-1", "UTF-8", "48e9", [("convert", 4, 2, "48c3a9", 0)]),
        ("UTF-16LE", "UTF-8", "ac20", [("convert", 4, 2, "e282ac", 0)]),
        ("UTF-8", "UTF-16LE", "4142", [
            ("convert", 3, 1, "4100", errno.E2BIG), ("retry", 8, 2, "4200", 0)]),
        ("UTF-8", "UTF-16LE", "41f09f8c8d", [
            ("convert", 5, 1, "4100", errno.E2BIG), ("retry", 4, 5, "3cd80ddf", 0)]),
        ("UTF-8", "UTF-16LE", "41c328", [("convert", 8, 1, "4100", errno.EILSEQ)]),
        ("UTF-8", "UTF-16LE", "41e282", [("convert", 8, 1, "4100", errno.EINVAL)]),
        ("UTF-8", "UTF-32", "41", [
            ("convert", 4, 0, "fffe0000", errno.E2BIG), ("retry", 4, 1, "41000000", 0),
            ("flush", 8, None, "", 0), ("restart", 8, 1, "fffe000041000000", 0)]),
        ("CP932", "UTF-8", "b1", [("convert", 8, 1, "efbdb1", 0)]),
        ("EUC-JP", "UTF-8", "8eb1", [("convert", 8, 2, "efbdb1", 0)]),
        ("BIG5", "UTF-8", "484b", [("convert", 4, 2, "484b", 0)]),
        ("KOI8-R", "UTF-8", "c1", [("convert", 4, 1, "d0b0", 0)]),
        ("NONEXISTENT-ENCODING", "UTF-8", "", []),
        ("ISO-2022-JP", "UTF-8", "1b24422422", [("convert", 8, 5, "e38182", 0)]),
        ("UTF-8", "ISO-2022-JP", "e38182", [
            ("convert", 8, 3, "1b24422422", 0), ("flush", 8, None, "1b2842", 0)]),
        ("UTF-7", "UTF-8", "2b414b4d2d", [("convert", 8, 5, "c2a3", 0)]),
        ("UTF-8", "UTF-7", "c2a3", [
            ("convert", 8, 2, "2b414b", 0), ("flush", 8, None, "4d2d", 0)]),
        ("UTF-8", "UTF-7-IMAP", "c2a3", [
            ("convert", 8, 2, "26414b", 0), ("flush", 1, None, "", errno.E2BIG),
            ("flush", 2, None, "4d2d", 0)]),
    ):
        # A deliberate refusal is a policy observation. The host actually
        # opens and runs these pairs, so a refusal cannot count as parity.
        denied = mode == "hardened" and bool({source, target} & {"UTF-7", "ISO-2022-JP"})
        invalid = denied or source == "NONEXISTENT-ENCODING"
        for seed in (0, 7777):
            context = dict(symbol=symbol, mode=mode, seed=seed, fromcode=source, tocode=target,
                           input=data, basis="policy" if denied else "host")
            if symbol == "iconv_open":
                cases.append(dict(context, result="error" if invalid else "descriptor",
                                  errno=errno.EINVAL if invalid else seed))
            elif not invalid and symbol == "iconv_close":
                cases.append(dict(context, result=0, errno=seed))
            elif not invalid:
                for step, capacity, cursor, output, error in steps:
                    written = len(output) // 2
                    cases.append(dict(context, step=step, capacity=capacity,
                                      result=(1 << 64) - 1 if error else 0, errno=error or seed,
                                      in_cursor=cursor, in_left=None if cursor is None else len(data) // 2 - cursor,
                                      source=guarded(data), out_cursor=written, out_left=capacity - written,
                                      buffer=guarded(output)))
    return cases


def expected_string_cases(symbol, mode):
    """Reconstruct storage and byte offsets independently of the live caller."""
    width = 4 if symbol.startswith("w") else 1
    high = 0x1f642 if width == 4 else 0xe9
    source = (65, high, 65, 0, 66, 0)
    prefix = (88, 89, 0)
    second = 16 * width
    boundary = 32 // width
    pattern = (*range(boundary), high, 0)
    rows = []

    def expect(args, result, *, left=source, right=(), write=(), at=0):
        # Pointer arguments and returns are in bytes from the first operand.
        # Counts stay in elements, including when wchar_t is four bytes.
        offset = 48 if len(left) > 16 or len(right) > 16 else 16
        image = bytearray([0xa5] * (2 * offset * width))

        def place(index, values):
            start = (1 + index) * width
            image[start:start + len(values) * width] = b"".join(v.to_bytes(width, "little") for v in values)

        place(0, left)
        place(offset, right)
        before = image.hex()
        place(at, write)
        operands = {f"arg{i}": value for i, value in enumerate(args)}
        for seed in (0, 7777):
            rows.append(dict(symbol=symbol, mode=mode, seed=seed, errno=seed, width=width,
                             result=result, input=before, buffer=image.hex(), **operands))

    if symbol in {"memcpy", "mempcpy", "wmemcpy", "wmempcpy"}:
        sizes = (boundary - 1, boundary, boundary + 1)
        for data, start, lengths in ((source, second, (0, 5)), (pattern, 48 if width == 1 else second, sizes)):
            for n in lengths:
                end = n * width if symbol.endswith("pcpy") else 0
                expect((0, start, n), end, left=(), right=data, write=data[:n])
    elif symbol in {"memmove", "wmemmove", "bcopy"}:
        for data, dst, src, n in ((source, 1, 0, 5), (source, 0, 1, 5), (source, 0, 0, 6), (source, 0, 1, 0),
                                  (pattern, 1, 0, boundary + 1), (pattern, 0, 1, boundary + 1)):
            args = (src, dst, n) if symbol == "bcopy" else (dst * width, src * width, n)
            expect(args, None if symbol == "bcopy" else dst * width, left=data, write=data[src:src + n], at=dst)
    elif symbol in {"memset", "wmemset", "bzero", "explicit_bzero"}:
        for n in (0, 4):
            if symbol.endswith("memset"):
                expect((width, 489, n), width, write=(233 if width == 1 else 489,) * n, at=1)
            else:
                expect((1, n), None, write=(0,) * n, at=1)
    elif symbol in {"memchr", "memrchr", "wmemchr"}:
        for value, n, index in ((65, 0, None), (65, 5, 2 if symbol == "memrchr" else 0), (high, 2, 1),
                                (66, 4, None), (66, 5, 4)):
            expect((0, value, n), None if index is None else index * width)
        expect((0, high, boundary), None, left=pattern)
        expect((0, high, boundary + 1), 32, left=pattern)
    elif symbol == "memccpy":
        for stop, n, copied, end in ((65, 0, 0, None), (0, 5, 4, 4), (88, 5, 5, None)):
            expect((0, 16, stop, n), end, left=(), right=source, write=source[:copied])
    elif symbol == "memmem":
        for n, length, found in ((5, 0, 0), (5, 3, 2), (4, 3, None)):
            expect((0, n, 16, length), found, right=(65, 0, 66))
    elif symbol in {"memcmp", "wmemcmp", "bcmp", "strcmp", "wcscmp", "strncmp", "wcsncmp"}:
        binary = symbol in {"memcmp", "wmemcmp", "bcmp"}
        for n in ((None,) if symbol in {"strcmp", "wcscmp"} else (0, 1, 2, 5)):
            args = (0, second) if n is None else (0, second, n)
            expect(args, 0, right=source)
            expect(args, int(n is None or n >= 2), right=(65, 66, 65, 0, 66))
            # Only a binary comparison can see the difference after the NUL.
            unequal = 1 if symbol == "bcmp" else -1
            expect(args, unequal if binary and n == 5 else 0, right=(65, high, 65, 0, 90))
            expect(args, unequal if n != 0 else 0, right=(66, high, 65, 0, 66))
    elif symbol in {"strlen", "wcslen"}:
        expect((0,), 3)
        expect((3 * width,), 0)
    elif symbol in {"strnlen", "wcsnlen"}:
        for n, length in ((0, 0), (2, 2), (5, 3)):
            expect((0, n), length)
    elif symbol in {"strcpy", "wcscpy", "stpcpy", "wcpcpy", "strcat", "wcscat"}:
        for data, length in ((source, 3), ((0,), 0)):
            result = length * width if symbol in {"stpcpy", "wcpcpy"} else 0
            expect((0, second), result, left=prefix, right=data, write=data[:length + 1],
                   at=2 if symbol.endswith("cat") else 0)
    elif symbol in {"strncpy", "wcsncpy", "stpncpy", "wcpncpy", "strncat", "wcsncat",
                    "strlcpy", "wcslcpy", "strlcat", "wcslcat"}:
        for n in (0, 2, 4, 8):
            args = (0, second, n)
            if symbol.endswith("lcat"):
                # With no NUL in the first n units, strlcat leaves dst alone.
                data = source[:min(3, n - 3)] + (0,) if n > 2 else ()
                result = min(2, n) + 3
            elif symbol.endswith("lcpy"):
                data = source[:min(3, n - 1)] + (0,) if n else ()
                result = 3
            elif symbol.endswith("ncat"):
                data = source[:min(n, 3)] + (0,)
                result = 0
            else:
                data = source[:min(n, 3)] + (0,) * max(0, n - 3)
                result = min(n, 3) * width if symbol in {"stpncpy", "wcpncpy"} else 0
            expect(args, result, left=prefix, right=source, write=data, at=2 if symbol.endswith("cat") else 0)
    elif symbol in {"strchr", "wcschr", "strrchr", "wcsrchr", "strchrnul", "wcschrnul"}:
        expect((0, 65), 2 * width if symbol in {"strrchr", "wcsrchr"} else 0)
        expect((0, high), width)
        expect((0, 0), 3 * width)
        expect((0, 66), 3 * width if symbol.endswith("nul") else None)
    else:
        results = {
            "str": (0, width, None, width), "pbrk": (None, 0, None, width),
            "spn": (0, 3, 0, 0), "cspn": (3, 0, 3, 1),
        }[symbol[3:]]
        for key, result in zip(((0,), (high, 65, 0), (66, 0), (high, 0)), results, strict=True):
            expect((0, second), result, right=key)
    return rows


def expected_barrier_cases(symbol, mode):
    """Linux GNU barriers return errors and the serial-thread token directly."""
    cases = []
    for seed in (0, 7777):
        base = dict(symbol=symbol, mode=mode, seed=seed, errno=seed, guard="a5" * 16)
        if symbol == "pthread_barrier_init":
            for count, result in ((0, errno.EINVAL), (1, 0), (2, 0), (2147483646, 0),
                                  (2147483647, errno.EINVAL), (2147483648, errno.EINVAL),
                                  (4294967295, errno.EINVAL)):
                cases.append(dict(base, count=count, result=result, changed=int(result == 0)))
        elif symbol == "pthread_barrier_wait":
            cases.extend(dict(base, count=1, cycle=cycle, result=-1) for cycle in (1, 2))
        else:
            cases.extend(dict(base, count=count, result=0) for count in (1, 2, 2147483646))
    return cases


def expected_sync_cases(symbol, mode):
    """Direct errors, object boundaries and observable state transitions on GNU LP64."""
    _, family, op = symbol.split("_", 2)
    rows = []

    def expect(result=0, **inputs):
        rows.append(dict(result=result, **inputs))

    def timed(result, clock, nanos=0, **inputs):
        expect(result, clock=clock, sec=0, nsec=nanos, deadline_changed=0, **inputs)

    if family == "mutex":
        if op in ("init", "lock", "destroy"):
            for kind in (0, 1, 2):
                expect(kind=kind)
        elif op == "unlock":
            # Only the recursive mutex acquires an extra level while owned.
            for kind, after in ((0, "lock"), (0, "trylock"), (0, "timedlock"), (0, "clocklock"),
                                (1, "trylock"), (1, "timedlock"), (1, "clocklock"), (1, "lock"),
                                (2, "lock")):
                expect(kind=kind, after=after)
            expect(errno.EPERM, kind=2, after="released")
        elif op == "trylock":
            expect(errno.EBUSY, kind=0, held=1)
            expect(errno.EBUSY, kind=0, held=1, peer=1)
            expect(kind=0, held=0)
            expect(kind=1, held=1)
            expect(errno.EBUSY, kind=1, held=1, peer=1)
            expect(errno.EBUSY, kind=2, held=1)
            expect(errno.EBUSY, kind=2, held=1, peer=1)
        else:
            clock = 1 if op == "clocklock" else None
            timed(errno.ETIMEDOUT, clock, kind=0, held=1)
            timed(0, clock, kind=0, held=0)
            if op == "clocklock":
                timed(errno.EINVAL, 2, kind=0, held=0)
            timed(0, clock, kind=1, held=1)
            timed(errno.EDEADLK, clock, kind=2, held=1)
    elif family == "rwlock":
        if op in ("rdlock", "wrlock"):
            expect(state="free")
        elif op == "tryrdlock":
            expect(state="one_reader")
            expect(errno.EBUSY, state="writer", peer=1)
        elif op == "trywrlock":
            expect(errno.EBUSY, state="two_readers", peer=1)
            expect(errno.EBUSY, state="one_reader", peer=1)
            expect(state="free")
        elif op == "unlock":
            for state in ("two_readers", "one_reader", "trywrlock", "wrlock",
                          "timedrdlock", "clockrdlock", "timedwrlock", "clockwrlock"):
                expect(state=state)
        elif op.startswith("timed"):
            timed(0, None)
            timed(errno.EINVAL, None, 1_000_000_000)
        elif op.startswith("clock"):
            timed(0, 1)
            timed(errno.EINVAL, 2)
        else:
            expect()
    elif family == "cond" and op in ("timedwait", "clockwait"):
        # A successful ERRORCHECK unlock proves the wait returned owning
        # its mutex even on timeout or rejection of an invalid deadline.
        post = dict(kind=2, post_unlock=0, mutex_guard="a5" * 16)
        if op == "timedwait":
            timed(errno.ETIMEDOUT, None, **post)
            timed(errno.EINVAL, None, 1_000_000_000, **post)
        else:
            timed(errno.ETIMEDOUT, 1, **post)
            timed(errno.EINVAL, 2, **post)
            timed(errno.EINVAL, 0, 1_000_000_000, **post)
    elif family == "spin" and op == "init":
        expect(pshared=0)
    elif family == "spin" and op == "trylock":
        expect()
        expect(errno.EBUSY, after="trylock", peer=1)
        expect(errno.EBUSY, after="lock", peer=1)
    elif family == "spin" and op == "unlock":
        expect(after="trylock")
        expect(after="lock")
    else:
        expect()
    return [dict(symbol=symbol, mode=mode, seed=seed, errno=seed, guard="a5" * 16, **row)
            for seed in (0, 7777) for row in rows]


def expected_pthread_attr_cases(symbol, mode):
    """Direct POSIX errors leave errno and the last accepted setting intact."""
    op = symbol.split("attr_", 1)[1]
    identity = dict(symbol=symbol, mode=mode, guard="a5" * 16)
    if op in ("init", "destroy"):
        return [dict(identity, seed=seed, result=0, errno=seed) for seed in (0, 7777)]

    field = op[3:]
    # Linux scheduling priorities range from 1 to 99. Kind 3 is the GNU
    # adaptive mutex. PROCESS scope is recognized but unsupported on Linux.
    low = 1 if field == "prioceiling" else 0
    high = {"scope": 0, "prioceiling": 99, "type": 3, "protocol": 2, "kind_np": 2, "schedpolicy": 2}.get(field, 1)
    getter = op.startswith("get")
    cases = []
    for seed in (0, 7777):
        state = low
        base = dict(identity, seed=seed, errno=seed)
        read = dict(base, result=0, output_guard="a5" * 8)
        if getter:
            cases.append(dict(read, step="default", input=None, value=state))
        for value in (1, 2, 3, 99, 32767, 0):
            if getter and value == 0:
                cases.append(dict(read, step="combined", input=None, value=state))
            if low <= value <= high:
                state, result = value, 0
            else:
                result = errno.ENOTSUP if field == "scope" and value == 1 else errno.EINVAL
            if getter:
                cases.append(dict(read, step="after", input=value, value=state))
            else:
                cases.append(dict(base, input=value, result=result, readback=state))
    return cases


def expected_signal_attr_cases(symbol, mode):
    cases = []
    for seed in (0, 7777):
        base = dict(symbol=symbol, mode=mode, seed=seed, errno=seed, guard="a5" * 16)
        for step, word, stored in (("default", None, None), ("set", (1 << 63) | 0x180000200, (1 << 63) | 512),
                                   ("empty", 0, 0), ("clear", None, None)):
            row = dict(base, step=step, input=word)
            if symbol == "pthread_attr_getsigmask_np":
                # GNU empties the output on PTHREAD_ATTR_NO_SIGMASK_NP.
                # For a configured mask, even an empty one, it copies the tail.
                cases.append(dict(row, result=-1 if stored is None else 0, mask_output=stored or 0,
                                  mask_guard="a5" * 16, mask_tail=("a5" if stored is None else "33") * 120))
            elif step == "clear":
                cases.append(dict(row, result=0, readback_result=-1))
            elif step != "default":
                cases.append(dict(row, result=0, input_intact=1, readback_result=0,
                                  readback=stored, readback_tail="33" * 120))
    return cases


def expected_signal_cases(symbol, mode):
    """Linux LP64. The 15 spare words of sigset_t retain the caller's fill."""
    high = 1 << 63
    untouched = dict(guard="a5" * 16, tail="a5" * 120)
    cases = []

    def add(word, output, result=0, **operands):
        for seed in (0, 7777):
            cases.append(dict(symbol=symbol, mode=mode, seed=seed, input=word, **operands,
                              result=result, errno=errno.EINVAL if result == -1 else seed,
                              inputs_intact=1, output=output, **untouched))

    if symbol in SIGNAL_MASK_SYMBOLS:
        # SIGKILL and SIGSTOP are unmaskable. GNU also filters 32 and 33.
        requested = high | 0x180040300
        allowed = high | 0x200
        for seed in (0, 7777):
            for how, word, before, after in (
                (0, requested, 0, allowed), (-1, None, allowed, allowed),
                (1, 0x200, allowed, high), (-1, 1, high, high), (2, 0, high, 0),
            ):
                failed = how == -1 and word is not None
                direct = symbol == "pthread_sigmask"
                result = (errno.EINVAL if direct else -1) if failed else 0
                cases.append(dict(symbol=symbol, mode=mode, seed=seed, how=how, input=word,
                                  before=before, blocked=after, inputs_intact=1, result=result,
                                  errno=errno.EINVAL if result == -1 else seed,
                                  **({} if failed else dict(output=before, **untouched))))
    elif symbol == "sigemptyset":
        add(high, 0)
    elif symbol == "sigfillset":
        add(0, 0xfffffffe7fffffff)
    elif symbol == "sigisemptyset":
        add(high, high)
        add(0, 0, 1)
    elif symbol in ("sigandset", "sigorset"):
        union = symbol == "sigorset"
        add(0x55, 3 if union else 0, left=1, right=2)
        add(0x55, high + 12 if union else high, left=high + 4, right=high + 8)
    else:
        word = {"sigaddset": 0x200, "sigdelset": 0xfffffffffffffdff, "sigismember": high | 0x180000001}[symbol]
        for n in (-1, 0, 1, 31, 32, 33, 34, 64, 65):
            if not 1 <= n <= 64 or (n in (32, 33) and symbol != "sigismember"):
                add(word, word, -1, signum=n)
            elif symbol == "sigismember":
                add(word, word, int(n in (1, 32, 33, 64)), signum=n)
            else:
                bit = 1 << (n - 1)
                add(word, word | bit if symbol == "sigaddset" else word & ~bit, signum=n)
        if symbol == "sigismember":
            add(0, 0, signum=64)
    return cases


def expected_calendar_cases(symbol, mode):
    """Fixed civil dates on Linux LP64. Replay never consults the machine's time zone."""
    eastern = "EST5EDT,M3.2.0/2,M11.1.0/2"
    guard = "a5" * 16
    cases = []

    def add(result, *, tz="UTC0", error=None, **fields):
        if symbol.endswith("_r") or symbol in ("mktime", "timelocal", "timegm"):
            fields["guard"] = guard
        if symbol != "difftime":
            fields["tz"] = tz
        for seed in (0, 7777):
            cases.append(dict(symbol=symbol, mode=mode, seed=seed, result=result,
                              errno=seed if error is None else error, **fields))

    def tm(year, mon, mday, hour, minute, sec, wday, yday, zone=None, dst=0):
        return dict(year=year, mon=mon, mday=mday, hour=hour, min=minute, sec=sec, wday=wday, yday=yday,
                    zone=zone, isdst=dst, gmtoff={"EST": -18000, "EDT": -14400}.get(zone, 0))

    def inputs(*args, **kwargs):
        return {"in_" + k: v for k, v in tm(*args, **kwargs).items()}

    def formatted(text, **fields):
        data = (text + "\n\0").encode("ascii")
        if symbol.endswith("_r") and len(data) > 26:
            add(0, error=errno.EOVERFLOW, **fields)
        else:
            add(1, text=data.hex(), **fields)

    if symbol == "difftime":
        # IEEE-754 encodings of +0, +1, -1, +2^64 and -2^64. The last two
        # round only after subtracting the full signed time_t endpoints.
        add(0, end=0, start=0)
        add(0x3ff0000000000000, end=2**53 + 1, start=2**53)
        add(0xbff0000000000000, end=-2**53 - 1, start=-2**53)
        add(0x43f0000000000000, end=2**63 - 1, start=-(2**63))
        add(0xc3f0000000000000, end=-(2**63), start=2**63 - 1)
    elif symbol.startswith("asctime"):
        for year in (1970, 10000, 2147483647):
            formatted(f"Thu Jan  1 00:00:00 {year}", **inputs(year - 1900, 0, 1, 0, 0, 0, 4, 0))
        add(0, error=errno.EOVERFLOW, **inputs(2147483648 - 1900, 0, 1, 0, 0, 0, 4, 0))
    elif symbol.startswith("ctime"):
        formatted("Thu Jan  1 00:00:00 1970", epoch=0)
        formatted("Wed Dec 31 23:59:59 1969", epoch=-1)
        formatted("Tue Feb 29 00:00:00 2000", epoch=951782400)
        # glibc's asctime sees a null tm on localtime failure. A calendar
        # year overflowing int after adding 1900 fails at formatting instead.
        for epoch in (2**63 - 1, -(2**63)):
            add(0, error=errno.EINVAL, epoch=epoch)
        formatted("Sat Jan  1 00:00:00 10000", epoch=253402300800)
        add(0, error=errno.EOVERFLOW, epoch=67767976233532800)
        formatted("Sun Mar 10 01:59:59 2024", tz=eastern, epoch=1710053999)
        formatted("Sun Mar 10 03:00:00 2024", tz=eastern, epoch=1710054000)
    elif symbol in ("mktime", "timelocal", "timegm"):
        utc = symbol == "timegm"
        zone = "GMT" if utc else "UTC"
        add(-1, **inputs(69, 11, 31, 23, 59, 59, -1, -1, dst=-1),
            **tm(69, 11, 31, 23, 59, 59, 3, 364, zone))
        add(951868800, **inputs(100, 1, 30, 0, 0, 0, -1, -1, dst=-1),
            **tm(100, 2, 1, 0, 0, 0, 3, 60, zone))
        for dst, abbr, epoch in ((1, "EDT", 1730611800), (0, "EST", 1730615400)):
            add(1730597400 if utc else epoch, tz=eastern, **inputs(124, 10, 3, 1, 30, 0, -1, -1, dst=dst),
                **tm(124, 10, 3, 1, 30, 0, 0, 307, "GMT" if utc else abbr, 0 if utc else dst))
    else:
        utc = "gmtime" in symbol
        zone = "GMT" if utc else "UTC"
        add(1, epoch=0, **tm(70, 0, 1, 0, 0, 0, 4, 0, zone))
        add(1, epoch=-1, **tm(69, 11, 31, 23, 59, 59, 3, 364, zone))
        add(1, epoch=951782400, **tm(100, 1, 29, 0, 0, 0, 2, 59, zone))
        for epoch in (2**63 - 1, -(2**63)):
            add(0, epoch=epoch, error=errno.EOVERFLOW)
        add(1, epoch=1710053999, tz=eastern, **tm(124, 2, 10, 6 if utc else 1, 59, 59, 0, 69,
                                                  "GMT" if utc else "EST"))
        add(1, epoch=1710054000, tz=eastern, **tm(124, 2, 10, 7 if utc else 3, 0, 0, 0, 69,
                                                  "GMT" if utc else "EDT", 0 if utc else 1))
    return cases


def expected_fenv_cases(symbol, mode):
    """GNU x86-64 results and thread state, independent of the live probe."""
    nearest, down, up, zero = 0, 0x400, 0x800, 0xc00
    invalid, div, overflow, underflow, inexact = 1, 4, 8, 16, 32

    def state(prefix, rounding, traps, flags=None):
        fields = {"round": rounding, "sse_round": rounding, "traps": traps, "sse_traps": traps}
        if flags is not None:
            fields["flags"] = flags
        return {prefix + key: value for key, value in fields.items()}

    cases = []
    for seed in (0, 7777):
        def case(arg, result, *, rounding=down, flags=0, traps=0, new_round=None,
                 new_flags=None, new_traps=None, width=0, **memory):
            before = state("before_", rounding, traps, flags)
            after = state("after_", rounding if new_round is None else new_round,
                          traps if new_traps is None else new_traps,
                          flags if new_flags is None else new_flags)
            if width:
                memory.update(width=width, guards="a5" * (48 - width))
            cases.append(dict(symbol=symbol, mode=mode, seed=seed, arg=arg, result=result,
                              errno=seed, **before, **after, **memory))

        if symbol == "fegetround":
            for direction in (nearest, down, up, zero):
                case(None, direction, rounding=direction, flags=invalid)
        elif symbol == "fesetround":
            for old, new in ((down, nearest), (up, down), (down, up), (down, zero)):
                case(new, 0, rounding=old, flags=invalid, new_round=new)
            for bad in (1, -1, 0x401, 0x1000):
                case(bad, 1, flags=invalid)
        elif symbol in ("feraiseexcept", "fesetexcept"):
            for flag in (invalid, div, overflow, underflow, inexact):
                old = div if flag == invalid else invalid
                case(flag, 0, flags=old, new_flags=old | flag)
        elif symbol == "feclearexcept":
            case(div | overflow, 0, flags=invalid | div, new_flags=invalid)
        elif symbol == "fetestexcept":
            case(div | overflow, div, flags=invalid | div)
        elif symbol == "fegetexceptflag":
            case(div | overflow, 0, flags=invalid | div, width=2, output_flags=div)
        elif symbol == "fesetexceptflag":
            case(invalid | overflow, 0, flags=invalid | div, new_flags=overflow | div,
                 width=2, input_flags=overflow, unchanged=1)
        elif symbol == "fetestexceptflag":
            case(invalid | overflow, overflow, flags=invalid | div, width=2, input_flags=overflow, unchanged=1)
        elif symbol == "feenableexcept":
            case(div, 0, new_traps=div)
        elif symbol == "fedisableexcept":
            case(div, div, traps=div, new_traps=0)
        elif symbol == "fegetexcept":
            case(None, div, traps=div)
        elif symbol in ("fegetenv", "feholdexcept", "fegetmode"):
            hold = symbol == "feholdexcept"
            controls = symbol == "fegetmode"
            case(None, 0, flags=invalid, traps=div, new_flags=0 if hold else invalid,
                 new_traps=0 if hold else div, width=8 if controls else 32,
                 **state("output_", down, div, None if controls else invalid))
        else:
            # fesetmode preserves sticky flags. fesetenv replaces them and
            # feupdateenv re-raises the exceptions from before the restore.
            restored = {"fesetmode": div, "fesetenv": overflow, "feupdateenv": div | overflow}
            controls = symbol == "fesetmode"
            case(None, 0, flags=div, new_round=up, new_flags=restored[symbol],
                 width=8 if controls else 32, unchanged=1,
                 **state("input_", up, 0, None if controls else overflow))
    return cases


def expected_errno_cases(symbol, mode):
    """Linux LP64 outcomes, with byte offsets and big-endian IEEE bit strings."""
    require(symbol in ERRNO_SYMBOLS, f"unreviewed errno symbol {symbol}")
    if symbol in FENV_SYMBOLS:
        return expected_fenv_cases(symbol, mode)
    if symbol in SIGNAL_ATTR_SYMBOLS:
        return expected_signal_attr_cases(symbol, mode)
    if symbol in SIGNAL_SET_SYMBOLS or symbol in SIGNAL_MASK_SYMBOLS:
        return expected_signal_cases(symbol, mode)
    if symbol in CALENDAR_SYMBOLS:
        return expected_calendar_cases(symbol, mode)
    if symbol in PTHREAD_ATTR_SYMBOLS:
        return expected_pthread_attr_cases(symbol, mode)
    if symbol in PTHREAD_BARRIER_SYMBOLS:
        return expected_barrier_cases(symbol, mode)
    if symbol in PTHREAD_SYNC_SYMBOLS:
        return expected_sync_cases(symbol, mode)
    if symbol in STRING_SYMBOLS:
        return expected_string_cases(symbol, mode)
    if symbol in {"iconv_open", "iconv", "iconv_close"}:
        return expected_iconv_cases(symbol, mode)
    if symbol in MULTIBYTE_SYMBOLS:
        return expected_multibyte_cases(symbol, mode)
    if symbol in ADDRESS_SYMBOLS:
        return expected_address_cases(symbol, mode)
    if symbol in POSIX_FILE_SYMBOLS:
        return expected_file_cases(symbol, mode)
    if symbol in STDIO_SYMBOLS:
        return expected_stdio_cases(symbol, mode)
    if symbol in SCALAR_IO or symbol in VECTOR_IO:
        return expected_transfer_cases(symbol, mode)
    if symbol in {"lseek", "lseek64"}:
        return expected_seeks(symbol, mode)
    seeds = (0, 7777)
    if symbol == "posix_madvise":
        intact = hashlib.sha256(b"\xa5" * 4096).hexdigest()
        return [
            dict(symbol=symbol, mode=mode, offset=offset, length=4096 - offset, advice=advice,
                 seed=seed, result=result, errno=seed, buffer_sha256=intact)
            for offset, advice, result in ((0, 0, 0), (0, 4, 0), (1, 0, errno.EINVAL),
                                           (1, 4, 0), (0, 32767, errno.EINVAL))
            for seed in seeds
        ]
    if symbol in {"strfromd", "strfromf"}:
        # snprintf-style length excludes the NUL even when the result does
        # not fit. The caller pre-fills nine bytes and starts at offset one.
        return [
            dict(symbol=symbol, mode=mode, seed=seed, input="-12.5", format="%.2f", capacity=size,
                 result=6, errno=seed, buffer=(b"\xa5" + data).ljust(9, b"\xa5").hex())
            for size, data in ((0, b""), (4, b"-12\0"), (7, b"-12.50\0"))
            for seed in seeds
        ]
    identity = dict(symbol=symbol, mode=mode)
    if symbol.endswith("_l"):
        identity["locale"] = "C"
    c23 = symbol.startswith("__isoc23_")
    name = symbol.removeprefix("__isoc23_").removesuffix("_l")
    width = 4 if name.startswith("wcs") else 1
    if name.endswith(("tof", "tod")):
        # 1 + 2^-24 is exactly halfway to the next binary32 and exact
        # in binary64. Decimal formatting would hide the difference.
        return [
            dict(**identity, input=data, seed=seed, result_bits=f32 if name.endswith("f") else f64,
                 end=consumed * width, errno=errno.ERANGE if ranged else seed)
            for data, consumed, f32, f64, ranged in (
                (" -0!", 3, "80000000", "8000000000000000", False),
                ("0x1.000001p0!", 12, "3f800000", "3ff0000010000000", False),
                ("-1e999!", 6, "ff800000", "fff0000000000000", True),
                ("1e-999!", 6, "00000000", "0000000000000000", True),
            )
            for seed in seeds
        ]
    unsigned = name.startswith(("strtou", "wcstou"))
    limit = (1 << (64 if unsigned else 63)) - 1
    # Legacy base 0/2 consumes just the leading zero of a binary prefix.
    # C23 requires a following binary digit. At base 16 both parse 0xb11.
    # Applying a minus sign to an in-range unsigned magnitude wraps.
    cases = (
        (" -42!", 10, (1 << 64) - 42 if unsigned else -42, 4, False),
        ("18446744073709551616!", 10, limit, 20, True),
        ("0b10101!", 0, 21 if c23 else 0, 7 if c23 else 1, False),
        (" -0B1012", 2, ((1 << 64) - 5 if unsigned else -5) if c23 else 0, 7 if c23 else 3, False),
        ("0b1" + "0" * 64 + "!", 0, limit if c23 else 0, 67 if c23 else 1, c23),
        ("0b2!", 0, 0, 1, False),
        ("0b11!", 16, 0xb11, 4, False),
        ("017!", 0, 15, 3, False),
        ("18446744073709551615!", 10, limit, 20, not unsigned),
        (" -9223372036854775808!", 10, 1 << 63 if unsigned else -(1 << 63), 21, False),
        ("-9223372036854775809!", 10, (1 << 63) - 1 if unsigned else -(1 << 63), 20, not unsigned),
    )
    return [
        dict(**identity, input=data, base=base, seed=seed, result=result, end=consumed * width,
             errno=errno.ERANGE if ranged else seed)
        for data, base, result, consumed, ranged in cases
        for seed in seeds
    ]


def errno_case_error(symbol, mode, cases):
    expected = expected_errno_cases(symbol, mode)
    if not isinstance(cases, list) or len(cases) != len(expected):
        return "missing or extra cases"
    for i, (actual, wanted) in enumerate(zip(cases, expected)):
        if not isinstance(actual, dict) or actual.keys() != wanted.keys():
            return f"case {i} has missing or extra fields"
        for field, value in wanted.items():
            # A JSON boolean can compare equal to a Python integer.
            observed = actual[field]
            if isinstance(observed, bool) or not isinstance(observed, type(value)) or observed != value:
                return f"case {i} {field} mismatch"
    return None


def errno_failures(arms, candidate_sha, hosts, *, arch=None):
    """Replay the measured outcomes without loading any library from the report."""
    require(isinstance(arms, dict) and set(arms) == {"glibc", *MODES}, "missing errno probe arms")
    if arch is None:
        arch = os.uname().machine
    host = arms["glibc"]
    require(isinstance(host, dict), "glibc invalid errno probe identity")
    host_libc = host.get("errno_provider_sha256")
    require(isinstance(host_libc, str) and re.fullmatch("[0-9a-f]{64}", host_libc)
            and host_libc != candidate_sha, "invalid host errno provider")
    host_libm = host.get("libm_provider_sha256")
    valid_libm = (isinstance(host_libm, str) and re.fullmatch("[0-9a-f]{64}", host_libm)
                  and host_libm not in (candidate_sha, host_libc))
    failures = {}
    pids = set()
    for mode, arm in arms.items():
        require(isinstance(arm, dict) and arm.get("mode") == mode
                and type(arm.get("pid")) is int and arm["pid"] > 0 and arm["pid"] not in pids
                and isinstance(arm.get("symbols"), dict) and arm["symbols"].keys() <= ERRNO_SYMBOLS,
                f"{mode} invalid errno probe identity")
        pids.add(arm["pid"])
        for symbol in sorted(ERRNO_SYMBOLS):
            row = arm["symbols"].get(symbol)
            reason = None
            if symbol in FENV_SYMBOLS and arch != "x86_64":
                reason = "unreviewed floating-point environment layout"
            elif not isinstance(row, dict) or set(row) != {"provider_sha256", "cases"}:
                reason = "absent or incomplete execution"
            elif symbol in FENV_SYMBOLS and (not valid_libm or arm.get("libm_provider_sha256") != host_libm):
                reason = "wrong libm state provider"
            elif mode == "glibc":
                # Selection precedes the retained dladdr logs. Check each
                # mapping independently, then require both sources on replay.
                digest = row["provider_sha256"]
                expected = host_libm if symbol in FENV_SYMBOLS else host_libc
                if digest != expected or (symbol in hosts and digest != hosts[symbol]):
                    reason = "wrong host provider"
            elif row["provider_sha256"] != candidate_sha:
                reason = "wrong candidate provider"
            if not reason:
                reason = errno_case_error(symbol, mode, row["cases"])
            if reason:
                failures.setdefault(symbol, {})[mode] = reason
    return failures


def comparison_exclusions(suites):
    """A match in one fixture cannot cancel a failure in another."""
    require(isinstance(suites, list), "invalid comparison suites")
    excluded = set()
    for suite in suites:
        require(isinstance(suite, dict), "invalid comparison suite")
        count = suite.get("symbols_diverged_excluded", 0)
        rows = suite.get("excluded", [])
        require(isinstance(rows, list) and type(count) is int and count == len(rows),
                "incomplete comparison exclusions")
        seen = set()
        for row in rows:
            require(isinstance(row, dict) and isinstance(row.get("symbol"), str)
                    and row["symbol"] and row["symbol"] not in seen
                    and isinstance(row.get("reason"), str) and row["reason"].strip(),
                    "invalid comparison exclusion")
            seen.add(row["symbol"])
        excluded.update(seen)
    return excluded


def validate(root, doc, *, require_live=True):
    require(doc.get("schema_version") == "semantic_promotion_receipts.v1", "wrong receipt schema")
    receipts = doc.get("receipts")
    require(isinstance(receipts, dict), "invalid receipt map")
    wraps = doc.get("wraps_host_promoted_symbols", [])
    require(isinstance(wraps, list) and all(isinstance(s, str) and s in receipts for s in wraps)
            and len(wraps) == len(set(wraps)), "invalid promoted symbol list")
    if "summary" in doc:
        summary = doc["summary"]
        require(isinstance(summary, dict) and summary.get("total_receipt_symbols") == len(receipts)
                and summary.get("wraps_host_promoted_count") == len(wraps), "incorrect promotion totals")
    if not receipts:
        require(not require_live, "no live promotion evidence, historical results quarantined")
        require(isinstance(doc.get("quarantined_receipts"), dict) and doc["quarantined_receipts"]
                and "build_provenance" not in doc, "expected explicit quarantine")
        return receipts
    conflicts = comparison_exclusions(doc.get("suites", [])) & receipts.keys()
    require(not conflicts, f"receipts for divergent symbols {sorted(conflicts)}")
    for sym, rec in receipts.items():
        require(isinstance(rec, dict) and rec.get("dladdr_verified") is True
                and isinstance(rec.get("oracle"), str) and LIVE.fullmatch(rec["oracle"])
                and isinstance(rec.get("fixture_id"), str) and rec["fixture_id"].strip()
                and "conformance_matrix" not in rec["fixture_id"],
                f"{sym} missing live oracle or provider")
        require(rec.get("source_commit") == doc.get("source_commit")
                and isinstance(rec.get("trace_id"), str) and rec["trace_id"].strip(),
                f"{sym} missing or mixed run identity")
        for mode in MODES:
            passed, failed = rec.get(mode + "_passed"), rec.get(mode + "_failed")
            require(type(passed) is int and passed > 0 and type(failed) is int and failed == 0,
                    f"{sym} invalid {mode} totals")
    env = doc.get("build_provenance")
    require(isinstance(env, dict), "missing build provenance envelope")
    require(len({rec["trace_id"] for rec in receipts.values()}) == 1, "mixed execution traces")
    check_build(root, doc, env)
    hosts = validate_logs(root, env, receipts)
    if ERRNO_SYMBOLS.intersection(receipts) or "errno_observations" in doc:
        failures = errno_failures(doc.get("errno_observations"), env["elf_sha256"], hosts,
                                  arch=env["target_triple"].split("-")[0])
        invalid = failures.keys() & receipts.keys()
        require(not invalid, f"invalid errno comparisons {sorted(invalid)}")
        require(doc.get("errno_failures", {}) == failures, "incorrect errno failure report")
    return receipts


def read_receipts(root, path, *, require_live=False):
    return validate(root, parse(path.read_bytes()), require_live=require_live)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipts", type=Path, default=ROOT / RECEIPTS)
    parser.add_argument("--inventory", action="store_true",
                        help="allow explicitly quarantined history with zero active promotions")
    args = parser.parse_args()
    try:
        rows = read_receipts(ROOT, args.receipts, require_live=not args.inventory)
    except (ValueError, OSError, subprocess.CalledProcessError) as exc:
        print(f"FAIL promotion provenance: {exc}", file=sys.stderr)
        return 1
    print(f"PASS promotion provenance: live_receipts={len(rows)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
