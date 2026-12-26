"""Linux release checks. Set FRANKENLIBC_TEST_LIBRARY to the exact interposer.

Run each workload in a new process. Preloading the pytest process would also
interpose on the observer, and loading a DSO after startup misses constructors.
"""

import ctypes as c
import errno
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys


ROOT = Path(__file__).resolve().parents[2]
EXPORTS = ROOT / "crates/frankenlibc-abi/version_scripts/libc.map"
MODES = ("strict", "hardened")
BASE = {"PATH": "/usr/bin:/bin", "LC_ALL": "C"}


def host_libc():
    return next(Path(line.split(maxsplit=5)[5]) for line in Path("/proc/self/maps").read_text().splitlines()
                if line.endswith("/libc.so.6"))


def candidate():
    path = Path(os.environ["FRANKENLIBC_TEST_LIBRARY"]).resolve(strict=True)
    assert path.is_file() and not any(ch in str(path) for ch in " :$\t\n"), path
    # A renamed copy has a different inode and can pass per-call mapping
    # checks. Compare contents only for files the same size as the reference.
    host = host_libc()
    if path.samefile(host) or (path.stat().st_size == host.stat().st_size and path.read_bytes() == host.read_bytes()):
        raise ValueError(f"release candidate is the host libc or an identical copy: {path}")
    return str(path)


def run_latency_gate(root, gate, **settings):
    # Keep even a failed run away from the latest published reports.
    scripts = root / "scripts"
    scripts.mkdir(parents=True)
    reports = root / "tests/conformance"
    reports.mkdir(parents=True)
    for name in (f"check_{gate}.sh", "rch_build_preflight.sh", "ws8_build.py", "startup_workload.py",
                 "link_standalone.py", "audit_abi_exports.py"):
        shutil.copy2(ROOT / "scripts" / name, scripts / name)
    env = dict(BASE, FRANKENLIBC_TEST_LIBRARY=candidate(), SAMPLE_COUNT="1", WARMUP_RUNS="0")
    result = subprocess.run(["bash", scripts / f"check_{gate}.sh"], cwd=root, env={**env, **settings},
                            capture_output=True, text=True, timeout=60)
    return result, reports / f"{gate}.v1.json"


def latency_report(summary):
    try:
        report = json.loads(summary.read_bytes())
        if "results_jsonl" in report:
            lines = Path(report["results_jsonl"]).read_bytes().splitlines()
            report["results"] = [json.loads(line) for line in lines]
    except (OSError, ValueError) as exc:
        raise AssertionError(f"unreadable latency results for {summary}: {exc}") from exc
    assert report["lib_sha256"] == hashlib.sha256(Path(candidate()).read_bytes()).hexdigest()
    return report


def test_latency_gates_require_samples(tmp_path):
    for gate in ("preload_e2e_battery", "heavyweight_runtime_perf"):
        result, summary = run_latency_gate(tmp_path / gate, gate, SAMPLE_COUNT="0")
        assert result.returncode == 2 and "SAMPLE_COUNT" in result.stderr, result
        assert not summary.exists()


def test_latency_rejects_invalid_settings_before_library_selection(tmp_path):
    for key, value in (("NODE_BUDGET_PPM", "3000001"), ("PYTHON3_BUDGET_PPM", "1+2"),
                       ("PERL_BUDGET_PPM", "0"), ("TIMEOUT_SEC", "0.0"), ("WARMUP_RUNS", "-1")):
        result, summary = run_latency_gate(tmp_path / key, "heavyweight_runtime_perf",
                                           FRANKENLIBC_TEST_LIBRARY="/missing.so", **{key: value})
        assert result.returncode == 2 and key in result.stderr and "missing.so" not in result.stderr
        assert not summary.exists()


def test_latency_rejects_wrong_output_and_missing_preload(tmp_path):
    # The last hook starts the real interpreter on glibc. It preserves the
    # expected bytes and exit code and bypasses the shell environment check.
    for name, action, reason in (
        ("wrong", "echo unexpected", "stdout mismatch"),
        ("stderr", "echo warning >&2", "unexpected stderr"),
        ("unloaded", "unset LD_PRELOAD", "exit 125"),
        ("unexported", "export -n LD_PRELOAD", "exit 125"),
        ("fallback", 'exec /usr/bin/env -u LD_PRELOAD "${@:3}"', "provider mismatch"),
    ):
        startup = tmp_path / f"{name}.bash"
        startup.write_text('if [[ -n ${LD_PRELOAD:-} ]]; then ' + action + '; fi\n')
        result, summary = run_latency_gate(tmp_path / name, "heavyweight_runtime_perf", BASH_ENV=str(startup))
        assert result.returncode == 1 and reason in result.stderr, result
        rows = latency_report(summary)["results"]
        assert rows and all(row["status"] == "FAIL" and row["phase"] == "preload"
                            and row["ratio_p999_ppm"] is None for row in rows)


def test_latency_rejects_one_failed_warmup(tmp_path):
    startup = tmp_path / "warmup.bash"
    startup.write_text('if [[ -n ${LD_PRELOAD:-} && ! -e $MARKER ]]; then : > "$MARKER"; exit 43; fi\n')
    for gate in ("heavyweight_runtime_perf", "preload_e2e_battery"):
        marker = tmp_path / f"{gate}.marker"
        result, summary = run_latency_gate(tmp_path / gate, gate, BASH_ENV=str(startup),
                                           MARKER=str(marker), WARMUP_RUNS="1")
        assert marker.exists() and result.returncode == 1 and "preload failed (exit 43)" in result.stderr
        report = latency_report(summary)
        assert report["overall_status"] == "fail"
        if gate == "heavyweight_runtime_perf":
            assert report["results"][0]["ratio_p999_ppm"] is None
        else:
            rows = report["results"]
            assert rows[0]["ratio_ppm"] is None
            nodes = [row for row in rows if row["binary"] == "node"]
            if shutil.which("node", path=BASE["PATH"]):
                assert {row["mode"] for row in nodes} == set(MODES)
                for row in nodes:
                    assert row["output_sha256"] == hashlib.sha256(b"7,14,21\n").hexdigest()
                    assert row["bindings"]["preload"]["malloc"] == candidate()
                    assert row["bindings"]["baseline"]["malloc"] == str(host_libc())


def test_preload_timeout_cannot_be_a_zero_latency_pass(tmp_path):
    result, summary = run_latency_gate(tmp_path, "preload_e2e_battery", TIMEOUT_SEC="0.000001")
    assert result.returncode == 1, result
    report = latency_report(summary)
    assert report["overall_status"] == "fail" and report["lib_path"] == candidate()
    rows = report["results"]
    failed = [row for row in rows if row["status"] == "FAIL"]
    assert report["failures"] == len(failed) > 0
    timeouts = [row for row in failed if row.get("exit_code") == 124]
    assert {row["mode"] for row in timeouts} == set(MODES)
    assert all(row["latency_ns"] is None and row["ratio_ppm"] is None for row in timeouts)
    assert all(row["latency_ns"] > 0 for row in rows if row["status"] == "PASS")
    missing = [row for row in rows if row["case_type"] == "missing_binary"]
    assert len(missing) == 1 and missing[0]["status"] == "EXPECTED_FAIL" and missing[0]["exit_code"] == 127


def test_heavyweight_rejects_failed_runtime(tmp_path):
    if not shutil.which("perl", path=BASE["PATH"]):
        import pytest
        pytest.skip("Perl startup failure requires Perl")
    # A real load error in the interpreter, independent of the timing budget.
    result, summary = run_latency_gate(tmp_path, "heavyweight_runtime_perf", PERL5OPT="-MFrankenLibcAbsentModule")
    assert result.returncode == 1, result
    report = latency_report(summary)
    assert report["overall_status"] == "fail" and report["lib_path"] == candidate()
    perl, = [row for row in report["results"] if row["runtime"] == "perl"]
    assert perl["status"] == "FAIL" and perl["exit_code"] != 0
    assert perl["ratio_p999_ppm"] is None


def test_heavyweight_records_successful_runs_over_budget(tmp_path):
    if not shutil.which("perl", path=BASE["PATH"]):
        import pytest
        pytest.skip("Heavyweight latency comparison requires Perl")
    # A limit of one part per million forces a budget miss even on a quiet
    # worker. The first miss must not abort the loop before writing the report.
    result, summary = run_latency_gate(tmp_path, "heavyweight_runtime_perf", WARMUP_RUNS="1",
                                       PYTHON3_BUDGET_PPM="1", PERL_BUDGET_PPM="1", NODE_BUDGET_PPM="1")
    assert result.returncode == 1, result
    report = latency_report(summary)
    assert report["overall_status"] == "fail"
    expected = {"python3", "perl"}
    if shutil.which("node", path=BASE["PATH"]):
        expected.add("node")
    else:
        assert report["unavailable_runtimes"] == ["node"]
    assert {row["runtime"] for row in report["results"]} == expected
    for row in report["results"]:
        for symbol in ("malloc", "free"):
            assert row["bindings"]["baseline"][symbol] == str(host_libc())
            assert row["bindings"]["preload"][symbol] == candidate()
        for phase in ("baseline", "preload"):
            assert row["samples_ns"][phase] == [row[f"{phase}_p999_ns"]]
        assert row["exit_code"] == 0 and row["status"] == "FAIL"
        assert row["baseline_p999_ns"] > 0 and row["preload_p999_ns"] > 0
        assert row["ratio_p999_ppm"] > row["budget_ppm"] == 1


def test_preload_phase_lifecycle(tmp_path):
    """Source the shipped phase hook, run ls, then verify the next child is clean."""
    hook = ROOT / "scripts/gentoo/frankenlibc-ebuild-hooks.sh"
    package = tmp_path / "package"
    package.mkdir()
    names = ["Manifest", "release notes.txt", "résumé.patch"]
    for name in names:
        (package / name).write_text(name, encoding="utf-8")
    library = candidate()
    for mode in MODES:
        log = tmp_path / f"{mode}.jsonl"
        env = dict(BASE, FRANKENLIBC_LIB=library, FRANKENLIBC_MODE=mode,
                   FRANKENLIBC_LOG_DIR=str(tmp_path), FRANKENLIBC_PORTAGE_LOG=str(log),
                   CATEGORY="sys-apps", PN="coreutils", PF="coreutils-9.5")
        # Inspect the dynamic loader's bindings in the child. ld.so can print
        # an error and still run the utility successfully on the host library.
        result = subprocess.run(
            ["/bin/bash", "-ec", """
                source "$1"
                export EBUILD_PHASE=compile
                pre_src_compile
                [[ ! -v LD_PRELOAD ]]
                post_src_compile
                [[ ! -v LD_PRELOAD ]]
                # Only an enabled phase owns state for the post-hook to restore.
                FRANKENLIBC_PHASE_ALLOWLIST=src_compile pre_src_compile
                [[ "$LD_PRELOAD" == "$FRANKENLIBC_LIB" ]]
                post_src_compile
                [[ ! -v LD_PRELOAD ]]
                export EBUILD_PHASE=test
                pre_src_test
                LD_DEBUG=bindings /usr/bin/ls -1N -- "$2"
                post_src_test
                [[ ! -v LD_PRELOAD ]]
                /usr/bin/env
            """, "phase", str(hook), str(package)],
            env=env, cwd=tmp_path, capture_output=True, timeout=15,
        )
        assert result.returncode == 0, (mode, result.stderr[-2048:])
        lines = result.stdout.splitlines()
        assert lines[:len(names)] == sorted(os.fsencode(n) for n in names), (mode, lines)
        assert not any(line.startswith(b"LD_PRELOAD=") for line in lines[len(names):]), mode
        assert any(b"binding file /usr/bin/ls " in line and b" to " + os.fsencode(library) + b" " in line
                   and b"symbol `readdir" in line for line in result.stderr.splitlines()), mode
        try:
            events = [json.loads(row) for row in log.read_text().splitlines()]
        except ValueError as exc:
            raise AssertionError(f"invalid {mode} phase log {log}: {exc}") from exc
        assert [(row["phase"], row["event"], row["effective"], row["ld_preload"]) for row in events] == [
            ("compile", "skip", 0, ""),
            ("compile", "enable", 1, library),
            ("compile", "disable", 0, ""),
            ("test", "enable", 1, library),
            ("test", "disable", 0, ""),
        ]
        for row in events:
            assert row["mode"] == mode and row["requested"] == "unset"
            phase_log = tmp_path / "sys-apps__coreutils-9.5" / (row["phase"] + ".jsonl")
            assert row["log_file"] == (str(phase_log) if row["effective"] else "")


def test_reject_host_libc(tmp_path):
    """Inspect an actual wrong library. A usage error is not a drift verdict."""
    host = host_libc()
    command = [str(ROOT / "scripts/abi_audit.sh"), "--json-only", "--library"]
    missing = subprocess.run([*command, str(tmp_path / host.name)], cwd=tmp_path,
                             env=BASE, capture_output=True, timeout=15)
    assert missing.returncode == 2 and not missing.stdout, missing.stderr
    audit = subprocess.run([*command, str(host)], cwd=tmp_path, env=BASE,
                           text=True, capture_output=True, timeout=30)
    assert audit.returncode == 3, (audit.returncode, audit.stderr)
    report_path = Path(audit.stdout.strip())
    try:
        report = json.loads(report_path.read_bytes())
    except ValueError as exc:
        raise AssertionError(f"invalid host ABI audit {report_path}: {exc}") from exc
    assert report["library_sha256"] == hashlib.sha256(host.read_bytes()).hexdigest()
    assert report["summary"]["errors"] == len(report["errors"]) > 0
    assert "__frankenlibc_healing_action_count" in report["name_drift"]["missing"]
    assert any(row["name"] == "malloc" and row["default"] and row["version"].startswith("GLIBC_")
               for row in report["exports"])


def run_child(work, operation, mode, *, trace=None):
    library = candidate()
    command = [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()), operation]
    env = dict(BASE, LD_PRELOAD=library, FRANKENLIBC_MODE=mode)
    if trace is not None:
        # Only the caller should load the candidate. Keep strace independent.
        command = ["strace", "-fqq", "-o", str(trace), "-E", "LD_PRELOAD=" + env.pop("LD_PRELOAD"),
                   "-e", "trace=%file,%network,%process,uname,read,readv,pread64,write,writev", "--", *command]
    result = subprocess.run(command, cwd=work, env=env, capture_output=True, timeout=20)
    assert result.returncode == 0, (mode, operation, result.returncode, result.stderr[-2048:])
    assert result.stdout == f"{operation} {mode} passed\n".encode(), (result.stdout, result.stderr)


def test_grow_allocation(tmp_path):
    for mode in MODES:
        run_child(tmp_path, "grow", mode)


def test_hardened_copy(tmp_path):
    run_child(tmp_path, "clamp", "hardened")


def test_persist_stdio(tmp_path):
    for mode in MODES:
        run_child(tmp_path, "persist", mode)
        assert (tmp_path / mode).read_bytes() == EXPORTS.read_bytes()


def test_join_worker(tmp_path):
    for mode in MODES:
        run_child(tmp_path, "join", mode)


def test_move_record(tmp_path):
    for mode in MODES:
        run_child(tmp_path, "move", mode)


def test_child_environment(tmp_path):
    for mode in MODES:
        run_child(tmp_path, "inherit", mode)


def test_convert_record(tmp_path):
    for mode in MODES:
        run_child(tmp_path, "convert", mode)


def test_math_domain(tmp_path):
    for mode in MODES:
        run_child(tmp_path, "domain", mode)


def test_versioned_fromfp_calls(tmp_path):
    if os.uname().machine != "x86_64":
        import pytest

        pytest.skip("the dual integer/C23 fromfp ABI is specific to x86-64")
    for mode in MODES:
        run_child(tmp_path, "fromfp", mode)


# Resolve through the caller's global scope, never by opening the library
# directly. Match kernel mapping identity even when a symbol also exists in
# glibc. A host fallback must fail before any deliberate hardened fault.
P, S, N, I = c.c_void_p, c.c_char_p, c.c_size_t, c.c_int


def mapping(maps, address, size=1):
    for line in maps:
        bounds, perms, _, device, inode, *_ = line.split()
        low, high = (int(value, 16) for value in bounds.split("-"))
        if low <= address and address + size <= high:
            major, minor = (int(value, 16) for value in device.split(":"))
            return (os.makedev(major, minor), int(inode)), perms, line
    raise AssertionError(f"unmapped address {address:#x}")


def check_provider(name, address, library):
    maps = Path("/proc/self/maps").read_text().splitlines()
    owner, perms, line = mapping(maps, address)
    exe = os.stat("/proc/self/exe")
    if owner == (exe.st_dev, exe.st_ino):
        # A non-PIE executable may supply the canonical function address for
        # an imported symbol. Its PLT entry is not itself the implementation.
        # Require the exact named relocation and inspect the live slot. An
        # unresolved slot pointing back into the executable also fails below.
        assert "x" in perms and os.path.samefile(sys.executable, "/proc/self/exe"), (name, line)
        relocations = subprocess.check_output(["readelf", "-rW", sys.executable],
                                              text=True, env=BASE, timeout=5)
        slots = []
        for row in relocations.splitlines():
            fields = row.split()
            if (len(fields) >= 5 and fields[2] == "R_X86_64_JUMP_SLOT"
                    and fields[4].split("@")[0] == name and int(fields[3], 16) == address):
                slots.append(int(fields[0], 16))
        assert len(slots) == 1, (name, "missing or ambiguous PLT binding", line)
        slot_owner, slot_perms, slot_line = mapping(maps, slots[0], c.sizeof(P))
        assert slot_owner == owner and "r" in slot_perms, (name, "invalid jump slot", slot_line)
        target = P.from_address(slots[0]).value
        assert target, (name, "unresolved jump slot")
        owner, perms, line = mapping(maps, target)
    expected = os.stat(library)
    assert "x" in perms and owner == (expected.st_dev, expected.st_ino), (name, "wrong provider", line)


def test_release_candidate_rejects_host_and_copies(tmp_path, monkeypatch):
    import pytest

    host = host_libc()
    alias = tmp_path / "alias.so"
    alias.symlink_to(host)
    copy = tmp_path / "libfrankenlibc_abi.so"
    shutil.copyfile(host, copy)
    assert not copy.samefile(host)
    for path in (host, alias, copy):
        monkeypatch.setenv("FRANKENLIBC_TEST_LIBRARY", str(path))
        with pytest.raises(ValueError, match="host libc"):
            candidate()


def test_unpreloaded_host_bindings_cannot_qualify_the_candidate():
    # This observer runs without the candidate. Exercise ordinary function
    # addresses and, on non-PIE Python builds, canonical allocator PLT entries.
    import pytest

    library = candidate()
    scope = c.CDLL(None)
    exe = os.stat("/proc/self/exe")
    maps = Path("/proc/self/maps").read_text().splitlines()
    for name in ("malloc", "free", "memcpy"):
        address = c.cast(getattr(scope, name), P).value
        with pytest.raises(AssertionError, match="wrong provider"):
            check_provider(name, address, library)
        if mapping(maps, address)[0] == (exe.st_dev, exe.st_ino):
            with pytest.raises(AssertionError, match="missing or ambiguous PLT binding"):
                check_provider("not_the_requested_symbol", address, library)


def abi(name, returns, *arguments, provider=None):
    fn = getattr(c.CDLL(None, use_errno=True), name)
    check_provider(name, c.cast(fn, P).value, provider or os.environ["LD_PRELOAD"])
    fn.argtypes, fn.restype = arguments, returns
    return fn


def grow():
    data = EXPORTS.read_bytes()
    malloc, realloc, free = abi("malloc", P, N), abi("realloc", P, P, N), abi("free", None, P)
    copy = abi("memcpy", P, P, P, N)
    block = malloc(4096)
    assert block and copy(block, data, 4096) == block
    block = realloc(block, len(data))
    assert block and c.string_at(block, 4096) == data[:4096]
    assert copy(block + 4096, data[4096:], len(data) - 4096) == block + 4096
    assert c.string_at(block, len(data)) == data
    free(block)


def clamp():
    assert os.environ["FRANKENLIBC_MODE"] == "hardened"
    assert abi("__frankenlibc_is_runtime_ready", I)() == 1
    count = abi("__frankenlibc_healing_action_count", c.c_uint64, c.c_uint)
    copy, free = abi("memcpy", P, P, P, N), abi("free", None, P)
    data = EXPORTS.read_bytes()[:33]
    block = abi("malloc", P, N)(32)
    assert block
    # The same ClampSize action as fixture_malloc.c. This child alone makes
    # the oversized request. Never read past the 32-byte destination.
    before = count(1)
    assert copy(block, data, len(data)) == block
    assert count(1) == before + 1
    assert c.string_at(block, 32) == data[:32]
    free(block)


def persist():
    fopen, fclose = abi("fopen", P, S, S), abi("fclose", I, P)
    write, read = abi("fwrite", N, P, N, N, P), abi("fread", N, P, N, N, P)
    flush, eof = abi("fflush", I, P), abi("feof", I, P)
    data = EXPORTS.read_bytes()
    name = os.fsencode(os.environ["FRANKENLIBC_MODE"])
    c.set_errno(0)
    assert not fopen(name, b"rb") and c.get_errno() == errno.ENOENT
    stream = fopen(name, b"wb")
    assert stream and write(data, 1, len(data), stream) == len(data)
    assert flush(stream) == 0 and fclose(stream) == 0
    stream = fopen(name, b"rb")
    buf = c.create_string_buffer(len(data) + 1)
    assert stream and read(buf, 1, len(buf), stream) == len(data)
    assert eof(stream) and buf.raw[:-1] == data
    assert fclose(stream) == 0


def join():
    entry = c.CFUNCTYPE(P, P)
    create = abi("pthread_create", I, c.POINTER(c.c_ulong), P, entry, P)
    wait = abi("pthread_join", I, c.c_ulong, c.POINTER(P))

    @entry
    def worker(address):
        data = c.string_at(address)
        c.memmove(address, data.upper(), len(data))
        return address

    payload = os.fsencode(EXPORTS)
    name = c.create_string_buffer(payload)
    thread, result = c.c_ulong(), P()
    assert create(c.byref(thread), None, worker, name) == 0
    assert wait(thread, c.byref(result)) == 0
    assert result.value == c.addressof(name) and name.value == payload.upper()


def move():
    search, shift = abi("memchr", P, P, I, N), abi("memmove", P, P, P, N)
    record = EXPORTS.read_bytes()[:8192] + b"\x00\xff"
    block = c.create_string_buffer(record, len(record) + 8)
    start = c.addressof(block)
    assert not search(start, 255, len(record) - 1)
    assert search(start, 255, len(record)) == start + len(record) - 1
    assert shift(start + 8, start, len(record)) == start + 8
    assert block.raw == record[:8] + record


def inherit():
    key, value = b"PACKAGE_LABEL", b"sys-apps/coreutils build=release"
    assert abi("setenv", I, S, S, I)(key, value, 1) == 0
    assert abi("getenv", S, S)(key) == value
    assert subprocess.check_output(["/usr/bin/printenv", key], timeout=5) == value + b"\n"
    assert abi("unsetenv", I, S)(key) == 0
    assert subprocess.run(["/usr/bin/printenv", key], timeout=5).returncode == 1


def convert():
    descriptor = abi("iconv_open", P, S, S)(b"UTF-16LE", b"UTF-8")
    assert descriptor != P(-1).value
    cursor, length = c.POINTER(P), c.POINTER(N)
    iconv = abi("iconv", N, P, cursor, length, cursor, length)
    text = "Montréal → 東京 📦"
    encoded = text.encode("utf-16le")
    raw = text.encode() + b"\xe2\x82"
    src, dst = c.create_string_buffer(raw), c.create_string_buffer(128)
    inp, out = P(c.addressof(src)), P(c.addressof(dst))
    left, space = N(len(raw)), N(len(dst))
    c.set_errno(0)
    assert iconv(descriptor, c.byref(inp), c.byref(left), c.byref(out), c.byref(space)) == N(-1).value
    assert c.get_errno() == errno.EINVAL and left.value == 2
    assert inp.value == c.addressof(src) + len(raw) - 2
    assert out.value == c.addressof(dst) + len(encoded)
    assert space.value == len(dst) - len(encoded) and dst.raw[:len(encoded)] == encoded
    assert abi("iconv_close", I, P)(descriptor) == 0


def domain():
    sqrt = abi("sqrt", c.c_double, c.c_double)
    assert sqrt(2.0) == 2.0 ** 0.5
    assert sqrt(float.fromhex("0x1p-1074")) == float.fromhex("0x1p-537")
    c.set_errno(0)
    result = sqrt(-1.0)
    assert result != result and c.get_errno() == errno.EDOM


def versioned_function_offsets(library, prefixes):
    """Translate ELF symbol values to file offsets, independent of the loader."""
    table = subprocess.check_output(["readelf", "-Wl", "--dyn-syms", library],
                                    text=True, env=BASE, timeout=10)
    segments = []
    offsets = {}
    for row in table.splitlines():
        fields = row.split()
        if fields[:1] == ["LOAD"] and "E" in "".join(fields[6:-1]):
            segments.append(tuple(int(fields[i], 16) for i in (1, 2, 4)))
        if (len(fields) != 8 or fields[3] != "FUNC" or not fields[6].isdigit()
                or not fields[7].startswith(prefixes)):
            continue
        value = int(fields[1], 16)
        matches = [offset + value - base for offset, base, size in segments if base <= value < base + size]
        assert len(matches) == 1 and fields[7] not in offsets, row
        offsets[fields[7]] = matches[0]
    return offsets


def versioned_pair(library, offsets, name, baseline, current):
    """Match both global lookups to the exact versioned entry in the loaded ELF."""
    scope = c.CDLL(None)
    resolve = scope.dlvsym
    resolve.argtypes, resolve.restype = (P, S, S), P
    old = resolve(None, name.encode(), baseline.encode())
    new = resolve(None, name.encode(), current.encode())
    assert old and new and old != new, (name, old, new)
    assert c.cast(getattr(scope, name), P).value == new, name
    for address, symbol in ((old, name + "@" + baseline), (new, name + "@@" + current)):
        check_provider(name, address, library)
        # ThinLTO can import a private copy of a function into the resolver.
        # Both pointers can be in the right DSO but point at different code.
        _, _, line = mapping(Path("/proc/self/maps").read_text().splitlines(), address)
        bounds, _, offset, *_ = line.split()
        actual = int(offset, 16) + address - int(bounds.split("-")[0], 16)
        assert offsets.get(symbol) == actual, (symbol, actual, offsets.get(symbol))
    return old, new


def fromfp():
    """Exercise versioned global lookup even on hosts without a C23 libm oracle."""
    library = os.environ["LD_PRELOAD"]
    offsets = versioned_function_offsets(library, ("fromfp", "ufromfp"))
    for suffix, version, scalar in (
        ("", b"2.25", c.c_double), ("f", b"2.25", c.c_float), ("l", b"2.25", c.c_longdouble),
        ("f128", b"2.26", None), ("f32", b"2.27", c.c_float), ("f64", b"2.27", c.c_double),
        ("f32x", b"2.27", c.c_double), ("f64x", b"2.27", c.c_longdouble),
    ):
        for stem in ("fromfp", "fromfpx", "ufromfp", "ufromfpx"):
            name = stem + suffix
            old, new = versioned_pair(library, offsets, name, "GLIBC_" + version.decode(), "GLIBC_2.43")
            if scalar is None:
                # ctypes has no binary128 calling convention. The full C
                # fixture calls these entries with the native _Float128 type.
                continue
            unsigned = stem.startswith("u")
            integer = c.c_uint64 if unsigned else c.c_int64
            args = (scalar, I, c.c_uint)
            legacy = c.CFUNCTYPE(integer, *args)(old)
            current = c.CFUNCTYPE(scalar, *args)(new)
            x, expected = (7.5, 8) if unsigned else (-7.5, -8)
            assert legacy(x, 4, 16) == expected and current(x, 4, 16) == expected, name
            assert current(2.0 ** 100, 2, 128) == 2.0 ** 100, name


def speeds():
    """Use one opaque termios record across legacy B* codes and numeric baud rates."""
    library = os.environ["LD_PRELOAD"]
    baseline = {"x86_64": "GLIBC_2.2.5", "aarch64": "GLIBC_2.17"}[os.uname().machine]
    names = ("cfgetispeed", "cfgetospeed", "cfsetispeed", "cfsetospeed", "cfsetspeed")
    offsets = versioned_function_offsets(library, names)
    legacy, numeric = {}, {}
    for name in names:
        old, new = versioned_pair(library, offsets, name, baseline, "GLIBC_2.42")
        signature = (c.c_uint, P) if name.startswith("cfget") else (I, P, c.c_uint)
        call = c.CFUNCTYPE(*signature, use_errno=True)
        legacy[name], numeric[name] = call(old), call(new)

    # Aligned, zeroed storage larger than struct termios on both supported targets.
    record = (c.c_uint64 * 32)()

    def rates(table):
        return table["cfgetispeed"](record), table["cfgetospeed"](record)

    assert legacy["cfsetispeed"](record, 13) == 0
    assert legacy["cfsetospeed"](record, 0x1002) == 0
    assert rates(legacy) == (13, 0x1002) and rates(numeric) == (9600, 115200)
    c.set_errno(0)
    assert legacy["cfsetspeed"](record, 9600) == -1 and c.get_errno() == errno.EINVAL
    assert rates(legacy) == (13, 0x1002) and rates(numeric) == (9600, 115200)
    assert numeric["cfsetispeed"](record, 115200) == 0
    assert numeric["cfsetospeed"](record, 9600) == 0
    assert rates(legacy) == (0x1002, 13) and rates(numeric) == (115200, 9600)
    assert legacy["cfsetspeed"](record, 15) == 0 and rates(numeric) == (38400, 38400)
    assert numeric["cfsetspeed"](record, 9600) == 0 and rates(legacy) == (13, 13)
    assert legacy["cfsetspeed"](record, 0) == 0
    assert rates(legacy) == rates(numeric) == (0, 0)


def test_versioned_terminal_speeds(tmp_path):
    for mode in MODES:
        run_child(tmp_path, "speeds", mode)


def no_nis():
    """Files-and-DNS callers get no service, callbacks or owned output buffers."""
    import socket

    # Resolve and check each provider before measuring the calls. The provider
    # checks themselves read /proc/self/maps.
    slot, length = c.POINTER(P), c.POINTER(I)
    default = abi("yp_get_default_domain", I, slot)
    check = abi("__yp_check", I, slot)
    bind = abi("yp_bind", I, S)
    unbind = abi("yp_unbind", None, S)
    match = abi("yp_match", I, S, S, S, I, slot, length)
    first = abi("yp_first", I, S, S, slot, length, slot, length)
    next_key = abi("yp_next", I, S, S, S, I, slot, length, slot, length)
    master = abi("yp_master", I, S, S, slot)
    order = abi("yp_order", I, S, S, c.POINTER(c.c_uint))
    maps = abi("yp_maplist", I, S, slot)
    update = abi("yp_update", I, S, S, c.c_uint, S, I, S, I)
    translate = abi("ypprot_err", I, c.c_uint)
    describe = abi("yperr_string", P, I)
    binding_error = abi("ypbinderr_string", P, I)
    lookup = abi("nis_lookup", P, S, c.c_uint)
    member = abi("nis_ismember", I, S, S)
    read_cold = abi("readColdStartFile", P)
    write_cold = abi("writeColdStartFile", I, P)

    calls = []

    @c.CFUNCTYPE(I, I, P, I, P, I, P)
    def count(*args):
        calls.append(args)
        return 1

    class Callback(c.Structure):
        _fields_ = [("foreach", type(count)), ("data", P)]

    class Directory(c.Structure):
        # rpcsvc/nis.h directory_obj with empty server and access mask arrays.
        _fields_ = [("name", S), ("kind", I), ("nservers", c.c_uint), ("servers", P),
                    ("ttl", c.c_uint), ("nmasks", c.c_uint), ("masks", P)]

    enumerate_map = abi("yp_all", I, S, S, c.POINTER(Callback))
    domain, table, key = b"example.invalid", b"passwd.byname", b"a\0b"
    record = Directory(b"example.invalid.", 1, 0, None, 60, 0, None)
    original = bytes(record)
    buffer = c.create_string_buffer(b"untouched")
    sentinel = c.addressof(buffer)
    callback = Callback(count, sentinel)
    out, size = P(sentinel), I(-1)
    serial = c.c_uint(-1)
    yperr_domain, yperr_nodom = 3, 12

    os.write(2, b"nis-begin")
    assert check(out) == 0 and out.value == sentinel
    assert default(out) == yperr_nodom and out.value is None
    assert bind(domain) == yperr_domain
    out.value = sentinel
    assert match(domain, table, key, len(key), out, size) == yperr_domain
    assert (out.value, size.value) == (None, 0)
    for fn, args in ((first, ()), (next_key, (key, len(key)))):
        k, nk, v, nv = P(sentinel), I(-1), P(sentinel), I(-1)
        assert fn(domain, table, *args, k, nk, v, nv) == yperr_domain, fn.__name__
        assert (k.value, nk.value, v.value, nv.value) == (None, 0, None, 0), fn.__name__
    assert enumerate_map(domain, table, callback) == yperr_domain
    out.value = sentinel
    assert master(domain, table, out) == yperr_domain and out.value is None
    assert order(domain, table, serial) == yperr_domain and serial.value == 0
    out.value = sentinel
    assert maps(domain, out) == yperr_domain and out.value is None
    assert update(domain, table, 1, key, len(key), b"value", 5) == yperr_domain
    unbind(domain)
    assert not calls and callback.data == sentinel and buffer.value == b"untouched"
    assert lookup(record.name, 0) is None
    assert member(b"user.example.invalid.", b"group.example.invalid.") == 0
    assert read_cold() is None
    assert write_cold(c.byref(record)) == 0 and bytes(record) == original
    assert describe(translate(-3)) and binding_error(2)
    os.write(2, b"nis-end")
    # Positive controls outside the calls. No packets leave the process.
    os.stat("/proc/self/exe")
    left, right = socket.socketpair()
    left.close()
    right.close()
    os.write(2, b"nis-control")


def test_no_nis_service_or_ambient_lookup(tmp_path):
    for mode in MODES:
        trace = tmp_path / f"nis-{mode}.trace"
        run_child(tmp_path, "no_nis", mode, trace=trace)
        rows = trace.read_bytes().splitlines()

        def marker(label):
            token = f'write(2, "nis-{label}"'.encode()
            hits = [i for i, row in enumerate(rows) if token in row]
            assert len(hits) == 1, (mode, label, hits)
            return hits[0]

        begin, end, control = map(marker, ("begin", "end", "control"))
        assert begin < end < control, mode
        controls = rows[end + 1:control]
        assert any(b'"/proc/self/exe"' in row for row in controls), (mode, controls)
        assert any(b"socketpair(" in row for row in controls), (mode, controls)
        assert end == begin + 1, (mode, rows[begin:end + 1])


class Addrinfo(c.Structure):
    _fields_ = [("flags", I), ("family", I), ("socktype", I), ("protocol", I),
                ("length", c.c_uint), ("address", P), ("canonname", P), ("next", P)]


def resolver_call(bind, operation, *, name=b"image.test", address="192.0.2.81"):
    import socket

    if operation == "missing":
        name = b"absent.test"
    ip = socket.inet_aton(address)
    if operation.startswith("context_"):
        return resolver_context_call(bind, operation, name)
    if operation == "direct_query":
        query = bind("res_query", I, S, I, I, P, I)
        herr = bind("__h_errno_location", c.POINTER(I))()
        answer = c.create_string_buffer(512)
        herr[0] = 898
        c.set_errno(897)
        rc = query(name, 1, 1, answer, len(answer))  # IN A
        return [rc, c.get_errno(), herr[0]]
    if operation in ("forward", "forward6", "missing"):
        lookup = bind("getaddrinfo", I, S, S, P, P)
        free = bind("freeaddrinfo", None, P)
        family = socket.AF_INET6 if operation == "forward6" else socket.AF_INET
        hints = Addrinfo(0, family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        out = c.POINTER(Addrinfo)()
        rc = lookup(name, None, c.byref(hints), c.byref(out))
        if rc:
            return [rc, None]
        try:
            row = out.contents
            size, offset, width = (28, 8, 16) if family == socket.AF_INET6 else (16, 4, 4)
            assert row.family == family and row.length == size and row.address and not row.next
            assert (row.socktype, row.protocol) == (socket.SOCK_STREAM, socket.IPPROTO_TCP)
            return [rc, socket.inet_ntop(family, c.string_at(row.address + offset, width))]
        finally:
            free(out)
    if operation == "reverse":
        lookup = bind("getnameinfo", I, P, c.c_uint, P, c.c_uint, P, c.c_uint, I)
        addr = c.create_string_buffer(socket.AF_INET.to_bytes(2, sys.byteorder) + b"\0\0" + ip, 16)
        host = c.create_string_buffer(1025)
        rc = lookup(addr, 16, host, len(host), None, 0, socket.NI_NAMEREQD | socket.NI_NUMERICSERV)
        return [rc, None if rc else host.value.decode("ascii")]

    # Inspect the actual NSS status and both output slots independently of
    # the public lookup's fallback decision. The PTR callback preserves err.
    hostent, buf = (P * 8)(), c.create_string_buffer(4096)
    err, herr = I(897), I(898)
    args = (hostent, buf, len(buf), c.byref(err), c.byref(herr), None)
    if operation == "module_forward":
        lookup = bind("_nss_dns_gethostbyname3_r", I, S, I, P, P, N, P, P, P, P)
        status = lookup(name, socket.AF_INET, *args, None)
    else:
        assert operation == "module_reverse"
        lookup = bind("_nss_dns_gethostbyaddr2_r", I, P, c.c_uint, I, P, P, N, P, P, P)
        status = lookup(ip, len(ip), socket.AF_INET, *args)
    return [status, err.value, herr.value]


def interface_snapshot(bind):
    class Interface(c.Structure):
        _fields_ = [("index", c.c_uint), ("name", S)]

    enumerate_links = bind("if_nameindex", c.POINTER(Interface))
    release = bind("if_freenameindex", None, c.POINTER(Interface))
    by_name = bind("if_nametoindex", c.c_uint, S)
    by_index = bind("if_indextoname", P, c.c_uint, P)
    links = enumerate_links()
    if not links:
        return [None, c.get_errno()]
    try:
        # Only loopback exists. Check the first entry before reading the
        # sentinel so even an empty array produces a bounded failure.
        first = links[0]
        assert first.index and first.name
        name = c.create_string_buffer(16)
        assert by_index(first.index, name) == c.addressof(name)
        assert name.value == first.name and by_name(first.name) == first.index
        assert links[1].index == 0 and links[1].name is None
        c.set_errno(0)
        absent = by_name(b"flc-absent")
        error = c.get_errno()
        return [first.index, first.name.decode("ascii"), absent, error]
    finally:
        release(links)


def resolver_state(bind):
    # GNU struct __res_state through _u._ext.nsaddrs. IPv6 servers use
    # pointers in the extension at the same indices as IPv4 inline slots.
    class Server(c.Structure):
        _fields_ = [("family", c.c_ushort), ("port", c.c_ushort), ("ip", c.c_ubyte * 4),
                    ("padding", c.c_ubyte * 8)]

    class Server6(c.Structure):
        _fields_ = [("family", c.c_ushort), ("port", c.c_ushort), ("flow", c.c_uint),
                    ("ip", c.c_ubyte * 16), ("scope", c.c_uint)]

    class Extension(c.Structure):
        _fields_ = [("count", c.c_ushort), ("mapping", c.c_ushort * 3), ("sockets", I * 3),
                    ("count6", c.c_ushort), ("init", c.c_ushort), ("servers", c.POINTER(Server6) * 3)]

    class State(c.Structure):
        _fields_ = [("retrans", I), ("retry", I), ("options", c.c_ulong), ("count", I),
                    ("servers", Server * 3), ("id", c.c_ushort), ("search", P * 7), ("domain", c.c_char * 256),
                    ("pfcode", c.c_ulong), ("bits", c.c_uint), ("sort_list", c.c_uint * 20),
                    ("qhook", P), ("rhook", P), ("herr", I), ("vcsock", I), ("flags", c.c_uint),
                    ("extension", Extension)]

    assert bind("__res_init", I)() == 0
    return bind("__res_state", c.POINTER(State))().contents


def nameserver_scope_probe(provider):
    import socket
    from functools import partial

    state = resolver_state(partial(abi, provider=provider))
    assert 0 < state.count <= 3
    servers = []
    for index in range(state.count):
        server = state.extension.servers[index].contents
        assert server.family == socket.AF_INET6 and socket.ntohs(server.port) == 53
        servers.append([socket.inet_ntop(server.family, bytes(server.ip)), server.scope])
    return servers


def test_image_nameserver_scope(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    from audit_abi_exports import image_configuration

    # Only loopback exists in the fresh namespace. A name missing there
    # falls back to scope zero, even if it exists on the audit host.
    ips = ["fe80::53", "fe80::53", "2001:db8::53"]
    for i, (zones, scopes, reported, blocked) in enumerate((
        (("lo", "00003", "4294967295"), [1, 3, 4294967295],
         ["fe80::53%lo", "fe80::53%3", "2001:db8::53%4294967295"], False),
        (("missing0", "4294967296", "lo"), [0, 0, 0],
         ["fe80::53%missing0", "fe80::53", "2001:db8::53"], True),
    )):
        root = tmp_path / str(i)
        etc = root / "etc"
        etc.mkdir(parents=True)
        (etc / "nsswitch.conf").write_text("hosts: dns\n")
        lines = [f"nameserver {ip}%{zone}\n" for ip, zone in zip(ips, zones, strict=True)]
        (etc / "resolv.conf").write_text("".join(lines) + "nameserver 2001:db8::54\n")
        image = image_configuration(root, None)
        assert image["blocked"] is blocked and image["nameserver_interfaces"] == [zones[0]], image
        assert image["nameservers"] == reported, image
        results = image_results("nameserver_scope", ["--ro-bind", str(etc), "/etc"])
        assert results["glibc"] == [[ip, n] for ip, n in zip(ips, scopes, strict=True)], results
        assert all(results[mode] == results["glibc"] for mode in MODES), results


def image_resolver_state(bind):
    import socket

    state = resolver_state(bind)
    assert (state.retrans, state.retry, state.count) == (1, 1, 1)
    server = state.servers[0]
    assert server.family == socket.AF_INET and bytes(server.ip) == socket.inet_aton("127.0.0.1")
    return state


def resolver_probe(provider, operation):
    import socket
    import time
    from functools import partial

    # Check the kernel's view of this namespace independently of the DSO's
    # if_nameindex and the inherited mount of /sys/class/net.
    links = Path("/proc/self/net/dev").read_text().splitlines()[2:]
    assert [line.partition(":")[0].strip() for line in links] == ["lo"], links
    bind = partial(abi, provider=provider)
    if operation == "interfaces":
        return [interface_snapshot(bind), 0]
    # Read the image settings first, then change only the port to avoid privileges.
    server = image_resolver_state(bind).servers[0]
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as silent:
        silent.bind(("127.0.0.1", 0))
        silent.setblocking(False)
        server.port = socket.htons(silent.getsockname()[1])
        start = time.monotonic()
        answer = resolver_call(bind, operation)
        elapsed = time.monotonic() - start
        questions = []
        while True:
            try:
                packet = silent.recv(4096)
            except BlockingIOError:
                break
            assert packet[2] & 0x80 == 0 and packet[4:6] == b"\0\1", packet
            questions.append(packet[12:])
        if questions:
            # A silent socket forces a real timeout, unlike a closed port.
            assert elapsed >= 0.5, elapsed
            question = (b"\x0281\x012\x010\x03192\x07in-addr\x04arpa\0\0\x0c\0\1"
                        if operation.endswith("reverse") else b"\x05image\x04test\0\0\1\0\1")
            assert questions == [question], questions
        return [answer, len(questions)]


def image_results(workload, mounts, *arguments):
    """Run the same caller in three fresh processes with identical image files."""
    library = candidate()
    host = str(host_libc())
    results = {}
    for mode in ("glibc", *MODES):
        provider = host if mode == "glibc" else library
        command = ["--die-with-parent", "--ro-bind", "/", "/", "--unshare-net",
                   "--tmpfs", "/run", *mounts]
        args = arguments
        if workload == "dns_image":
            # Only the caller launched by this peer should be interposed.
            args = (mode, *arguments)
        elif mode != "glibc":
            command.extend(["--setenv", "LD_PRELOAD", provider, "--setenv", "FRANKENLIBC_MODE", mode])
        command.extend(["--", sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
                        workload, provider, *args])
        run = subprocess.run(["bwrap", *command], env=BASE, capture_output=True, timeout=10)
        assert run.returncode == 0, (mode, workload, arguments, mounts, run.returncode, run.stderr[-2048:])
        try:
            results[mode] = json.loads(run.stdout)
        except ValueError as exc:
            raise AssertionError((mode, workload, arguments, mounts, run.stdout, run.stderr)) from exc
    return results


def dns_image_probe(provider, mode, *arguments):
    # Python -I excludes even the script directory from imports.
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from native_dns_fixture import nameserver

    assert "LD_PRELOAD" not in os.environ
    env = BASE if mode == "glibc" else dict(BASE, LD_PRELOAD=provider, FRANKENLIBC_MODE=mode)
    with nameserver(0) as (port, _, events):
        output = subprocess.check_output(
            [sys.executable, "-I", "-S", "-B", str(Path(__file__).resolve()),
             "dns_client", provider, str(port), *arguments], env=env, timeout=6)
    try:
        return [json.loads(output), events]
    except ValueError as exc:
        raise AssertionError((mode, arguments, events, output[-512:])) from exc


def dns_client_probe(provider, port, operation, target):
    import socket
    from functools import partial

    bind = partial(abi, provider=provider)
    state = image_resolver_state(bind)
    state.servers[0].port = socket.htons(int(port))
    if operation == "reverse":
        return resolver_call(bind, operation, address=target)
    if operation in ("forward", "forward6"):
        return resolver_call(bind, operation, name=target.encode("ascii"))

    assert operation == "wire"
    name = target.encode("ascii")
    label, domain = name.split(b".", 1)
    question = b"\xaa\xbb\x01\x00\x00\x01" + bytes(6) + dns_question(target)
    herr = bind("__h_errno_location", c.POINTER(I))()
    rows = {}
    for prefix, types, args in (("res_", (), ()), ("res_n", (P,), (c.byref(state),))):
        for suffix, signature, inputs in (
            ("send", (P, I), (question, len(question))),
            ("query", (S, I, I), (name, 1, 1)),
            ("querydomain", (S, S, I, I), (label, domain, 1, 1)),
            ("search", (S, I, I), (label if domain == b"first.test" else name, 1, 1)),
        ):
            symbol = prefix + suffix
            query = bind(symbol, I, *types, *signature, P, I)
            for seed in (0, errno.EDOM):
                storage = (c.c_ubyte * 514)()
                c.memset(storage, 0xa5, len(storage))
                herr[0], state.herr = 898, 897
                c.set_errno(seed)
                rc = query(*args, *inputs, c.byref(storage, 1), 512)
                saved, host_error, state_error = c.get_errno(), herr[0], state.herr
                assert storage[0] == storage[-1] == 0xa5
                # Only generated IDs vary. Raw sends must copy our own ID,
                # even when the last response was a rejected UDP packet.
                start = 1 if suffix == "send" else 3
                body = bytes(storage[start:-1]).rstrip(b"\xa5")
                rows[f"{symbol}/{seed}"] = [rc, saved, host_error, state_error, body.hex()]
    return rows


def dns_question(target):
    return b"".join(bytes([len(part)]) + part.encode("ascii") for part in target.split(".")) + b"\0\0\1\0\1"


def dns_image(tmp_path, policy, operation, target, *, tcp=False):
    etc = tmp_path / "etc"
    etc.mkdir(exist_ok=True)
    (etc / "hosts").write_text("192.0.2.81 dual.test missing.test refused.test temporary.test\n"
                               "2001:db8::81 dual.test\n192.0.2.10 files.test\n")
    (etc / "nsswitch.conf").write_text(f"hosts: {policy}\n")
    options = "timeout:1 attempts:1" + (" use-vc" if tcp else "")
    search = "search first.test\n" if target.endswith(".first.test") else ""
    (etc / "resolv.conf").write_text(f"nameserver 127.0.0.1\noptions {options}\n{search}")
    return image_results("dns_image", ["--ro-bind", str(etc), "/etc"], operation, target)


def test_resolver_live_image_precedence(tmp_path):
    import socket

    for policy, operation, target, expected, kind in (
        ("files dns", "forward", "dual.test", [0, "192.0.2.81"], None),
        ("dns files", "forward", "dual.test", [0, "192.0.2.17"], 1),
        ("files dns", "forward6", "dual.test", [0, "2001:db8::81"], None),
        ("dns files", "forward6", "dual.test", [0, "2001:db8::17"], 28),
        ("files dns", "reverse", "192.0.2.10", [0, "files.test"], None),
        ("dns files", "reverse", "192.0.2.10", [0, "peer.foreign.test"], 12),
        ("dns files", "forward", "missing.test", [0, "192.0.2.81"], 1),
        ("dns [NOTFOUND=return] files", "forward", "missing.test", [socket.EAI_NONAME, None], 1),
    ):
        results = dns_image(tmp_path, policy, operation, target)
        name = "10.2.0.192.in-addr.arpa" if kind == 12 else target
        events = [[name, kind, "udp"]] if kind else []
        assert results["glibc"] == [expected, events], (policy, operation, results)
        assert all(results[m] == results["glibc"] for m in MODES), (policy, operation, results)


def test_resolver_live_rejection_actions(tmp_path):
    import socket

    failures = []
    for target in ("refused.test", "temporary.test"):
        for status, expected in (("UNAVAIL", [socket.EAI_AGAIN, None]), ("TRYAGAIN", [0, "192.0.2.81"])):
            policy = f"dns [{status}=return] files"
            results = dns_image(tmp_path, policy, "forward", target)
            assert results["glibc"] == [expected, [[target, 1, "udp"]]], (policy, results)
            if any(results[m] != results["glibc"] for m in MODES):
                failures.append((target, policy, results))
    assert not failures, failures


def test_resolver_live_wire_replies(tmp_path):
    failures = []
    for tcp in (False, True):
        for target, code in (("dual.test", 0), ("search-only.first.test", 0), ("missing.test", 3),
                             ("temporary.test", 2), ("not-implemented.test", 4), ("refused.test", 5)):
            results = dns_image(tmp_path, "files", "wire", target, tcp=tcp)
            reference, events = results["glibc"]
            assert events == [[target, 1, "tcp" if tcp else "udp"]] * 16, (target, events)
            body = bytes([0x81, 0x80 | code, 0, 1, 0, int(code == 0)]) + bytes(4) + dns_question(target)
            if not code:
                body += bytes.fromhex("c00c000100010000001e0004c0000211")
            rejected = not tcp and code in (2, 4, 5)
            for prefix in ("res_", "res_n"):
                for suffix in ("send", "query", "querydomain", "search"):
                    raw = suffix == "send"
                    length = -1 if rejected or (code and not raw) else len(body) + 2
                    error = errno.ETIMEDOUT if rejected else 0
                    host = 2 if rejected else {0: 1, 2: 2, 3: 1, 4: 3, 5: 3}[code]
                    slots = [898, 897] if raw or (not code and suffix != "search") else [host, host]
                    packet = b"\xaa\xbb" + body if raw else body
                    for seed in (0, errno.EDOM):
                        key = f"{prefix}{suffix}/{seed}"
                        assert reference[key] == [length, error, *slots, packet.hex()], (target, tcp, key, reference[key])
            for mode in MODES:
                actual, questions = results[mode]
                assert questions == events and actual.keys() == reference.keys(), (target, mode, questions)
                for key, expected in reference.items():
                    if actual[key] != expected:
                        failures.append((target, tcp, mode, key, expected, actual[key]))
    assert not failures, (len(failures), failures[:5])


def compare_resolver(tmp_path, cases):
    failures = []
    for index, (policy, operation, expected, packets) in enumerate(cases):
        etc = tmp_path / str(index)
        etc.mkdir()
        (etc / "hosts").write_text("192.0.2.81 image.test\n")
        (etc / "nsswitch.conf").write_text(f"hosts: {policy}\n")
        (etc / "resolv.conf").write_text("nameserver 127.0.0.1\noptions timeout:1 attempts:1\n")
        mounts = ["--ro-bind", str(etc), "/etc"]
        if operation == "interfaces":
            mounts.extend(["--tmpfs", "/sys"])
        results = image_results("resolver", mounts, operation)
        if results["glibc"] != [expected, packets] or any(results[m] != results["glibc"] for m in MODES):
            failures.append((policy, operation, results))
    assert not failures, failures


def hosts_multi_probe(provider):
    import socket

    class Hostent(c.Structure):
        _fields_ = [("name", S), ("aliases", P), ("family", I), ("length", I),
                    ("addresses", c.POINTER(P))]

    lookup = abi("getaddrinfo", I, S, S, P, P, provider=provider)
    free = abi("freeaddrinfo", None, P, provider=provider)
    by_name = abi("gethostbyname2", c.POINTER(Hostent), S, I, provider=provider)
    herr = abi("__h_errno_location", c.POINTER(I), provider=provider)()
    rows = []
    for family, offset, size, length in ((socket.AF_INET, 4, 4, 16), (socket.AF_INET6, 8, 16, 28)):
        hints = Addrinfo(0, family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
        out = c.POINTER(Addrinfo)()
        rc = lookup(b"image.test", None, c.byref(hints), c.byref(out))
        error = c.get_errno()
        assert rc == 0 and out, (family, rc, error)
        addresses = []
        try:
            current = out
            while current:
                row = current.contents
                assert row.family == family and row.length == length and row.address
                assert len(addresses) < 2, "unexpected or cyclic addrinfo list"
                addresses.append(socket.inet_ntop(family, c.string_at(row.address + offset, size)))
                current = c.cast(row.next, c.POINTER(Addrinfo))
        finally:
            free(out)
        rows.append(addresses)

        for seed in (0, 897):
            for name in (b"image.test", b"absent.test"):
                herr[0] = seed
                c.set_errno(seed)
                answer = by_name(name, family)
                saved, host_error = c.get_errno(), herr[0]
                # The error channel for a failed lookup is h_errno. Neither
                # errno nor h_errno after success is an address oracle.
                if name == b"absent.test":
                    assert not answer and host_error == 1, (family, seed, saved, host_error)
                    continue
                assert answer, (family, seed, saved, host_error)
                host = answer.contents
                assert host.name == name and host.family == family and host.length == size
                values = []
                while host.addresses[len(values)]:
                    assert len(values) < 2, "unexpected hostent address count"
                    values.append(socket.inet_ntop(family, c.string_at(host.addresses[len(values)], size)))
                assert values == addresses, (family, seed, values, addresses)
    return rows


def test_image_host_conf_multi(tmp_path, monkeypatch):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    from audit_abi_exports import image_configuration

    for index, (config, multi) in enumerate(((None, False), ("multi off", False), ("multi on", True),
                                             ("multi on\nmulti off", False), ("MULTI ON # enabled", True))):
        root = tmp_path / str(index)
        etc = root / "etc"
        etc.mkdir(parents=True)
        (etc / "nsswitch.conf").write_text("hosts: files\n")
        (etc / "hosts").write_text("192.0.2.81 image.test\n2001:db8::81 image.test\n"
                                   "192.0.2.82 image.test\n2001:db8::82 image.test\n")
        if config is not None:
            (etc / "host.conf").write_text(config + "\n")
        image = image_configuration(root, None)
        assert not image["blocked"] and image["hosts_multi"] is multi, image
        results = image_results("hosts_multi", ["--ro-bind", str(etc), "/etc"])
        count = 2 if multi else 1
        assert results["glibc"] == [["192.0.2.81", "192.0.2.82"][:count],
                                    ["2001:db8::81", "2001:db8::82"][:count]], (config, results)
        assert all(results[mode] == results["glibc"] for mode in MODES), (config, results)


def test_resolver_interfaces_without_sysfs(tmp_path):
    compare_resolver(tmp_path, [("files", "interfaces", [1, "lo", 0, errno.ENODEV], 0)])


def test_resolver_image_sources(tmp_path):
    import socket

    compare_resolver(tmp_path, [
        ("files dns", "forward", [0, "192.0.2.81"], 0),
        ("files [NOTFOUND=return] dns", "missing", [socket.EAI_NONAME, None], 0),
        ("dns", "forward", [socket.EAI_AGAIN, None], 1),
        ("dns files", "forward", [0, "192.0.2.81"], 1),
    ])


def test_resolver_direct_query_under_files_only(tmp_path):
    # The same name is present in /etc/hosts. An explicit res_query still
    # sends an A question and the silent nameserver yields TRY_AGAIN.
    compare_resolver(tmp_path, [
        ("files", "forward", [0, "192.0.2.81"], 0),
        ("files", "direct_query", [-1, errno.ETIMEDOUT, 2], 1),
    ])


def resolver_context_call(bind, operation, name):
    acquire = bind("__resolv_context_get", P)
    release = bind("__resolv_context_put", None, P)
    answer = c.create_string_buffer(512)
    # GNU's private context calls accept optional dynamic and secondary
    # answers. Use a single IN A question with caller-owned storage.
    optional = (None,) * 5
    ctx = acquire()
    assert ctx
    try:
        if operation == "context_mkquery":
            # The private builder omits datalen and newrr. The only variable
            # bytes in this image's IN A question are its transaction ID.
            build = bind("__res_context_mkquery", I, P, I, S, I, I, P, P, I)
            rows = []
            for capacity in (27, 28):
                storage = (c.c_ubyte * (capacity + 2))()
                c.memset(storage, 0xa5, len(storage))
                c.set_errno(897)
                size = build(ctx, 0, name, 1, 1, None, c.byref(storage, 1), capacity)
                saved = c.get_errno()
                assert storage[0] == storage[-1] == 0xa5
                assert size <= capacity
                rows.append([size, saved if size < 0 else bytes(storage[3:size + 1]).hex()])
            return rows
        if operation in ("context_only", "context_send"):
            # Use the public packet builder so the send check depends only
            # on a real context and a well-formed wire question.
            make = bind("res_mkquery", I, I, S, I, I, P, I, P, P, I)
            packet = c.create_string_buffer(512)
            size = make(0, name, 1, 1, None, 0, None, packet, len(packet))
            assert size == 28 and packet.raw[12:size] == b"\x05image\x04test\0\0\1\0\1"
            if operation == "context_only":
                return [size]
            send = bind("__res_context_send", I, P, P, I, P, I, P, I, P, P, P, P, P)
            c.set_errno(897)
            rc = send(ctx, packet, size, None, 0, answer, len(answer), *optional)
            return [rc, c.get_errno()]
        assert operation in ("context_query", "context_search")
        query = bind("__res_" + operation, I, P, S, I, I, P, I, P, P, P, P, P)
        herr = bind("__h_errno_location", c.POINTER(I))()
        herr[0] = 898
        c.set_errno(897)
        rc = query(ctx, name, 1, 1, answer, len(answer), *optional)
        return [rc, c.get_errno(), herr[0]]
    finally:
        release(ctx)


def test_resolver_context_packet_builder(tmp_path):
    wire = b"\x01\x00\x00\x01" + bytes(6) + b"\x05image\x04test\0\0\1\0\1"
    compare_resolver(tmp_path, [
        ("files", "context_mkquery", [[-1, errno.EMSGSIZE], [28, wire.hex()]], 0),
    ])


def test_resolver_context_under_files_only(tmp_path):
    compare_resolver(tmp_path, [
        ("files", "context_only", [28], 0),
        ("files", "context_query", [-1, errno.ETIMEDOUT, 2], 1),
        ("files", "context_search", [-1, errno.ETIMEDOUT, 2], 1),
        ("files", "context_send", [-1, errno.ETIMEDOUT], 1),
    ])


def test_resolver_timeout_actions(tmp_path):
    import socket

    compare_resolver(tmp_path, [
        ("dns [UNAVAIL=return] files", "forward", [socket.EAI_AGAIN, None], 1),
        ("dns [TRYAGAIN=return] files", "forward", [0, "192.0.2.81"], 1),
        ("dns [NOTFOUND=return] files", "reverse", [socket.EAI_AGAIN, None], 1),
        ("dns [TRYAGAIN=return] files", "reverse", [0, "image.test"], 1),
        ("files", "module_forward", [-1, errno.EAGAIN, 2], 1),
        ("files", "module_reverse", [0, 897, 2], 1),
    ])


def locale_probe(provider, present, absent):
    import _locale
    from functools import partial

    bind = partial(abi, provider=provider)
    select = bind("setlocale", S, I, S)
    info = bind("nl_langinfo", S, I)
    width = bind("__ctype_get_mb_cur_max", N)
    # decimal_point is the first field of struct lconv.
    conventions = bind("localeconv", c.POINTER(S))
    parse = bind("strtod", c.c_double, S, c.POINTER(P))
    number = c.create_string_buffer(b"12,5end")
    rows = []
    for seed in (0, 897):
        for request in ("C", "POSIX", "C.UTF-8", "C.utf8", present, absent, "C"):
            c.set_errno(seed)
            result = select(_locale.LC_ALL, request.encode("ascii"))
            error = c.get_errno()
            # A successful setlocale may leave errno from directory probes.
            # Only a failed selection has an error to compare.
            current = select(_locale.LC_ALL, None)
            end = P()
            c.set_errno(seed)
            value = parse(number, c.byref(end))
            parse_error = c.get_errno()
            rows.append([result.decode() if result is not None else None, error if result is None else None,
                         current.decode(), info(_locale.CODESET).decode(), width(), info(_locale.RADIXCHAR).decode(),
                         conventions()[0].decode(), value, end.value - c.addressof(number), parse_error])
    return rows


def test_locale_image_archives(tmp_path):
    import struct

    for present, absent, radix in (("qt_QT", "qz_QZ", ","), ("qz_QZ", "qt_QT", ".")):
        root = tmp_path / present
        locales = root / "usr/lib/locale"
        source = root / (present + ".utf8")
        # Package the host's compiled categories under a private name. Supply
        # both narrow and wide radix items so the first image differs from C.
        shutil.copytree("/usr/lib/locale/C.utf8", locales / "C.utf8")
        shutil.copytree(locales / "C.utf8", source)
        numeric = source / "LC_NUMERIC"
        data = bytearray(numeric.read_bytes())
        narrow, _, _, wide = struct.unpack_from("<4I", data, 8)
        assert data[narrow:narrow + 2] == b".\0" and data[wide:wide + 4] == b".\0\0\0"
        data[narrow] = data[wide] = ord(radix)
        numeric.write_bytes(data)
        subprocess.run(["localedef", f"--prefix={root}", "--add-to-archive", source],
                       env=BASE, check=True, capture_output=True, timeout=15)
        name = present + ".UTF-8"
        results = image_results("locale", ["--ro-bind", str(locales), "/usr/lib/locale"],
                                name, absent + ".UTF-8")
        expected = []
        for seed in (0, 897):
            basic = ["C", None, "C", "ANSI_X3.4-1968", 1, ".", ".", 12, 2, seed]
            utf8 = ["C.UTF-8", None, "C.UTF-8", "UTF-8", 6, ".", ".", 12, 2, seed]
            compact = ["C.utf8", None, "C.utf8", *utf8[3:]]
            parsed = [12.5, 4] if radix == "," else [12, 2]
            selected = [name, None, name, "UTF-8", 6, radix, radix, *parsed, seed]
            # Missing data must fail without changing any of the active categories.
            expected.extend([basic, basic, utf8, compact, selected, [None, errno.ENOENT, *selected[2:]], basic])
        assert results["glibc"] == expected, (name, results)
        for mode in MODES:
            assert results[mode] == results["glibc"], (mode, name, results)


def locale_width_probe(provider):
    import _locale

    select = abi("setlocale", S, I, S, provider=provider)
    width = abi("wcwidth", I, c.c_wchar, provider=provider)
    assert select(_locale.LC_CTYPE, b"C.UTF-8") == b"C.UTF-8"
    return width("\u20ac")


def test_locale_image_builtin_ctype(tmp_path, monkeypatch):
    import struct

    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    from audit_abi_exports import image_configuration

    # Locate U+20AC in GNU LC_CTYPE item 12, the three-level width table.
    relative = "usr/lib/locale/C.utf8/LC_CTYPE"
    data = bytearray(Path("/", relative).read_bytes())

    def word(at):
        return struct.unpack_from("<I", data, at)[0]

    wc = 0x20AC
    table = word(8 + 12 * 4)
    shift1, bound, shift2, mask2, mask3 = struct.unpack_from("<5I", data, table)
    assert wc >> shift1 < bound
    first = word(table + 20 + 4 * (wc >> shift1))
    second = word(table + first + 4 * ((wc >> shift2) & mask2))
    cell = table + second + (wc & mask3)
    assert first and second and data[cell] == 1
    reports = []
    for expected in (1, 2):
        root = tmp_path / str(expected)
        path = root / relative
        path.parent.mkdir(parents=True)
        data[cell] = expected
        path.write_bytes(data)
        (root / "etc").mkdir()
        (root / "etc/nsswitch.conf").write_text("hosts: files\n")
        (root / "etc/hosts").write_text("127.0.0.1 localhost\n")
        mounts = ["--ro-bind", str(root / "usr/lib/locale"), "/usr/lib/locale"]
        widths = image_results("locale_width", mounts)
        assert widths == dict.fromkeys(("glibc", *MODES), expected), widths
        reports.append(image_configuration(root, None))
    assert reports[0] != reports[1], reports
    for report, expected in zip(reports, (1, 2)):
        assert not report["blocked"], report
        assert report["builtin_utf8_ctype"] == "directory"
        assert report["files_sha256"][relative] == hashlib.sha256(
            (tmp_path / str(expected) / relative).read_bytes()).hexdigest()

    # Give the second image an archive with width 1 over the directory with width 2.
    root = tmp_path / "2"
    source = tmp_path / "C.utf8"
    shutil.copytree("/usr/lib/locale/C.utf8", source)
    subprocess.run(["localedef", f"--prefix={root}", "--add-to-archive", source],
                   env=BASE, check=True, capture_output=True, timeout=15)
    widths = image_results("locale_width", ["--ro-bind", str(root / "usr/lib/locale"), "/usr/lib/locale"])
    assert widths == dict.fromkeys(("glibc", *MODES), 1), widths
    report = image_configuration(root, None)
    assert not report["blocked"] and report["builtin_utf8_ctype"] == "archive", report
    assert relative not in report["files_sha256"]


def locale_names_probe(provider):
    import _locale
    from functools import partial

    bind = partial(abi, provider=provider)
    select = bind("setlocale", S, I, S)
    info = bind("nl_langinfo", S, I)
    explicit = bind("nl_langinfo_l", S, I, P)
    create = bind("newlocale", P, I, S, P)
    duplicate = bind("duplocale", P, P)
    use = bind("uselocale", P, P)
    release = bind("freelocale", None, P)
    width = bind("__ctype_get_mb_cur_max", N)
    decode = bind("mbrtowc", N, c.POINTER(c.c_wchar), S, N, P)
    all_categories, numeric = _locale.LC_ALL, _locale.LC_NUMERIC
    # GNU _NL_LOCALE_NAME(category).
    items = [(cat << 16) | 0xffff for cat in (_locale.LC_CTYPE, numeric, _locale.LC_MESSAGES)]
    assert select(all_categories, b"C") == b"C"
    chosen = select(all_categories, b"C.utf8")
    if chosen is None:
        return {"error": c.get_errno()}
    assert select(numeric, b"C.UTF-8") == b"C.UTF-8"
    composite = select(all_categories, None)
    assert select(all_categories, b"qz_QZ.UTF-8") is None
    assert c.get_errno() == errno.ENOENT and select(all_categories, None) == composite
    snapshot = duplicate(P(-1))  # LC_GLOBAL_LOCALE
    assert snapshot
    assert select(all_categories, b"POSIX") == b"C"
    assert select(all_categories, composite) == composite
    assert select(all_categories, b"C") == b"C"
    uniform = create(1 << all_categories, b"C.utf8", None)
    assert uniform
    base = duplicate(uniform)
    assert base
    mixed = create(1 << numeric, b"C.UTF-8", base)  # consumes base on success
    assert mixed
    rows = []
    for handle in (snapshot, uniform, mixed):
        names = [explicit(item, handle).decode() for item in items]
        previous = use(handle)
        assert previous
        assert select(all_categories, None) == b"C"
        assert [info(item).decode() for item in items] == names
        wide = c.c_wchar()
        consumed = decode(c.byref(wide), b"\xe2\x82\xac", 3, None)
        rows.append([names, info(_locale.CODESET).decode(), width(), consumed, ord(wide.value)])
        assert use(previous) == handle
        release(handle)
    return {"selected": chosen.decode(), "composite": composite.decode(), "handles": rows}


def test_locale_builtin_names(tmp_path):
    locales = tmp_path / "locale"
    shutil.copytree("/usr/lib/locale/C.utf8", locales / "C.utf8")
    installed = image_results("locale_names", ["--ro-bind", str(locales), "/usr/lib/locale"])
    empty = image_results("locale_names", ["--tmpfs", "/usr/lib/locale"])
    # glibc needs compiled data. FrankenLibC ships both spellings internally.
    assert empty["glibc"] == {"error": errno.ENOENT}
    reference = installed["glibc"]
    assert reference["selected"] == "C.utf8"
    assert reference["composite"].startswith("LC_CTYPE=C.utf8;LC_NUMERIC=C.UTF-8;LC_TIME=C.utf8;")
    utf8 = ["UTF-8", 6, 3, 0x20AC]
    mixed = [["C.utf8", "C.UTF-8", "C.utf8"], *utf8]
    assert reference["handles"] == [mixed, [["C.utf8"] * 3, *utf8], mixed]
    for mode in MODES:
        assert installed[mode] == empty[mode] == reference, (mode, installed, empty)


def files_host_probe(provider):
    import socket

    name = b"image.test"
    v4 = socket.inet_pton(socket.AF_INET, "192.0.2.81")
    v6 = socket.inet_pton(socket.AF_INET6, "2001:db8::81")
    calls = [
        ("gethostbyname_r", (S,), (name,)),
        ("gethostbyname2_r", (S, I), (name, socket.AF_INET)),
        ("gethostbyname2_r", (S, I), (name, socket.AF_INET6)),
        ("gethostbyname3_r", (S, I), (name, socket.AF_INET)),
        ("gethostbyaddr_r", (P, c.c_uint, I), (v4, len(v4), socket.AF_INET)),
        ("gethostbyaddr_r", (P, c.c_uint, I), (v6, len(v6), socket.AF_INET6)),
    ]
    rows = []
    for symbol, types, key in calls:
        extended = symbol == "gethostbyname3_r"
        fn = abi("_nss_files_" + symbol, I, *types, P, P, N, P, P, *((P, P) if extended else ()),
                 provider=provider)
        for capacity in (1, 34, 4096):
            for seed in (0, 897):
                entry, buf = (P * 8)(), c.create_string_buffer(capacity)
                err, herr, ttl = I(seed), I(seed + 1), I(899)
                canon = P(c.addressof(buf))
                extra = (c.byref(ttl), c.byref(canon)) if extended else ()
                c.set_errno(seed)
                status = fn(*key, entry, buf, capacity, c.byref(err), c.byref(herr), *extra)
                saved = c.get_errno()
                canonical_ok = not extended or canon.value == (entry[0] if status == 1 else c.addressof(buf))
                answer = c.string_at(entry[0]).decode("ascii") if status == 1 and entry[0] else None
                rows.append([symbol, key[-1] if len(key) > 1 else 0, capacity, seed,
                             status, err.value, herr.value, saved, answer, ttl.value, canonical_ok])
    return rows


def test_direct_files_host_status(tmp_path):
    failures = []
    for case, data in (("unavailable", None), ("miss", "192.0.2.99 other.test\n"),
                       ("hit", "192.0.2.81 image.test\n2001:db8::81 image.test\n")):
        etc = tmp_path / case
        etc.mkdir()
        (etc / "nsswitch.conf").write_text("hosts: dns\n")
        if data is not None:
            (etc / "hosts").write_text(data)
        results = image_results("files_host", ["--ro-bind", str(etc), "/etc"])
        assert all(len(rows) == 36 for rows in results.values())
        for index, row in enumerate(results["glibc"]):
            capacity, seed = row[2:4]
            if case == "unavailable":
                expected = [-1, seed, seed + 1, errno.ENOENT, None]
            elif capacity < 4096:
                expected = [-2, errno.ERANGE, -1, seed if capacity == 1 else errno.ERANGE, None]
            elif case == "miss":
                expected = [0, seed, 1, seed, None]
            else:
                expected = [1, seed, seed + 1, seed, "image.test"]
            assert row[4:] == [*expected, 899, True], (case, row, expected)
            for mode in MODES:
                if results[mode][index] != row:
                    failures.append((case, mode, row, results[mode][index]))
    assert not failures, (len(failures), failures[:8])


NETDB_RECORDS = {
    "services": "flc-demo 45231/tcp flc-alias",
    "protocols": "flc-protocol 218 flc-p",
    "networks": "flc-network 198.51.100.0",
    "rpc": "flc-rpc 55219",
    "ethers": "02:00:00:00:00:19 flc-host",
    "netgroup": "flc-group (flc-host,flc-user,flc.test)",
    "passwd": "flc-account:x:23231:23232:Test user:/nonexistent:/bin/false",
    "group": "flc-group:x:23232:flc-account",
    "aliases": "flc-alias: person@example.invalid",
    "shadow": "flc-account:!:17500:0:99999:7:::",
    "gshadow": "flc-group:!::flc-account",
}


def netdb_probe(provider, initial):
    """Check direct files opens and named lookups in the same private image."""
    seed = int(initial)
    rows = {}

    def call(name, returns, types, *args):
        fn = abi(name, returns, *types, provider=provider)
        c.set_errno(seed)
        result = fn(*args)
        saved = c.get_errno()
        return [result, saved]

    for db in ("serv", "proto", "net", "rpc", "ether", "pw", "gr", "sp", "sg", "alias"):
        name = f"_nss_files_set{db}ent"
        rows[name] = call(name, I, ()) if db == "alias" else call(name, I, (I,), 0)
        if rows[name][0] == 1:
            abi(f"_nss_files_end{db}ent", I, provider=provider)()
    # The private netgroup cursor is caller-owned, pointer-aligned storage.
    # Only the matching provider may inspect it or release its contents.
    state = (P * 128)()
    opened = call("_nss_files_setnetgrent", I, (S, P), b"flc-group", state)
    rows["_nss_files_setnetgrent"] = opened
    if opened[0] == 1:
        abi("_nss_files_endnetgrent", I, P, provider=provider)(state)

    # All four result structs start with a pointer to the canonical name.
    # Copy it before the next lookup can reuse the non-reentrant storage.
    for name, args in (("getservbyname", (b"flc-alias", b"tcp")), ("getprotobyname", (b"flc-p",)),
                       ("getnetbyname", (b"flc-network",)), ("getrpcbyname", (b"flc-rpc",))):
        result, saved = call(name, c.POINTER(S), (S,) * len(args), *args)
        rows[name] = [result[0].decode("ascii") if result else None, saved]
    address = (c.c_ubyte * 6)()
    rows["ether_hostton"] = call("ether_hostton", I, (S, P), b"flc-host", address) + [bytes(address).hex()]
    rows["innetgr"] = call("innetgr", I, (S,) * 4, b"flc-group", b"flc-host", b"flc-user", b"flc.test")
    # A missing group file can still yield a positive count for the base
    # group alone. Check membership and untouched slots past the result.
    groups = (c.c_uint * 4)(99, 99, 99, 99)
    count = I(len(groups))
    result = call("getgrouplist", I, (S, c.c_uint, P, P), b"flc-account", 45001, groups, c.byref(count))
    rows["getgrouplist"] = [*result, count.value, list(groups)]
    return rows


def netdb_mounts(tmp_path, present):
    etc = tmp_path / ("complete" if present else "missing")
    etc.mkdir()
    (etc / "nsswitch.conf").write_text("".join(f"{db}: files\n" for db in NETDB_RECORDS))
    if present:
        for db, record in NETDB_RECORDS.items():
            (etc / db).write_text(record + "\n")
    return ["--ro-bind", str(etc), "/etc"]


def test_netdb_image_files(tmp_path):
    for present in (False, True):
        mounts = netdb_mounts(tmp_path, present)
        for seed in (0, 7777):
            results = image_results("netdb", mounts, str(seed))
            expected = {f"_nss_files_set{db}ent": [1, seed] if present else [-1, errno.ENOENT]
                        for db in ("serv", "proto", "net", "rpc", "ether", "netgr", "pw", "gr", "sp", "sg", "alias")}
            for name, canonical in (("getservbyname", "flc-demo"), ("getprotobyname", "flc-protocol"),
                                    ("getnetbyname", "flc-network"), ("getrpcbyname", "flc-rpc")):
                expected[name] = [canonical, 0] if present else [None, errno.ENOENT]
            expected["ether_hostton"] = [0, seed, "020000000019"] if present else [-1, errno.ENOENT, "000000000000"]
            expected["innetgr"] = [1, seed] if present else [0, errno.ENOENT]
            expected["getgrouplist"] = ([2, seed, 2, [45001, 23232, 99, 99]] if present else
                                        [1, errno.ENOENT, 1, [45001, 99, 99, 99]])
            assert results["glibc"] == expected, (present, seed, results)
            for mode in MODES:
                assert results[mode] == results["glibc"], (mode, present, seed, results)


def account_probe(provider):
    rows = []
    for symbol, known in (("getpwnam", b"flc-account"), ("getpwuid", 23231),
                          ("getgrnam", b"flc-group"), ("getgrgid", 23232), ("getspnam", b"flc-account")):
        arg = S if isinstance(known, bytes) else c.c_uint
        missing = b"flc-absent" if arg is S else 99999
        lookup = abi(symbol, c.POINTER(S), arg, provider=provider)
        reentrant = abi(symbol + "_r", I, arg, P, P, N, P, provider=provider)
        for seed in (0, 7777):
            for key in (known, missing, known):
                c.set_errno(seed)
                result = lookup(key)
                saved = c.get_errno()
                # The first field of passwd, group and spwd is the name.
                name = result[0].decode("ascii") if result else None
                entry, buf = (P * 16)(), c.create_string_buffer(1024)
                out = P(c.addressof(buf))  # require an explicit NULL on misses
                c.set_errno(seed)
                rc = reentrant(key, entry, buf, len(buf), c.byref(out))
                r_errno = c.get_errno()
                assert out.value in (None, c.addressof(entry)), (symbol, rc, out.value)
                r_name = c.string_at(entry[0]).decode("ascii") if out.value else None
                rows.append([symbol, seed, key == known, name, saved, rc, r_name, r_errno])
    return rows


def test_account_lookup_errno(tmp_path):
    failures = []
    for present in (False, True):
        results = image_results("accounts", netdb_mounts(tmp_path, present))
        assert all(len(rows) == 30 for rows in results.values())
        error = 0 if present else errno.ENOENT
        for idx, row in enumerate(results["glibc"]):
            symbol, seed, hit = row[:3]
            canonical = "flc-group" if symbol in ("getgrnam", "getgrgid") else "flc-account"
            name = canonical if present and hit else None
            assert row[3:] == [name, error, error, name, error], (present, row)
            for mode in MODES:
                if results[mode][idx] != row:
                    failures.append((mode, present, row, results[mode][idx]))
    assert not failures, (len(failures), failures[:5])


def nis_xdr_records():
    """GNU rpcsvc fields and independent, big-endian XDR words for each record."""
    U = c.c_uint

    class Blob(c.Structure):
        _fields_ = [("length", U), ("data", P)]

    class Binding(c.Structure):
        _fields_ = [("address", U), ("port", c.c_ushort)]

    class KeyValue(c.Structure):
        _fields_ = [("status", I), ("value", Blob), ("key", Blob)]

    class Map(c.Structure):
        pass

    Map._fields_ = [("name", S), ("next", c.POINTER(Map))]

    class PrivateObject(c.Structure):
        # nis_object through the private-data arm of the tagged union.
        _fields_ = [("created", U), ("modified", U), ("name", S), ("owner", S),
                    ("group", S), ("domain", S), ("access", U), ("ttl", U),
                    ("kind", U), ("payload", Blob)]

    class Objects(c.Structure):
        _fields_ = [("length", U), ("items", c.POINTER(c.POINTER(PrivateObject)))]

    def fields(value):
        if isinstance(value, Blob):
            assert value.length <= 8 and (value.data or not value.length)
            return c.string_at(value.data, value.length) if value.length else b""
        if isinstance(value, Binding):
            return bytes(value)[:6]  # network order, excluding C padding
        if isinstance(value, Objects):
            assert value.length == 2 and value.items
            return tuple(fields(value.items[i]) for i in range(value.length))
        if isinstance(value, (c.POINTER(Map), c.POINTER(PrivateObject))):
            return fields(value.contents) if value else None
        if isinstance(value, c.Structure):
            return tuple(fields(getattr(value, name)) for name, _ in value._fields_)
        return value

    def case(name, types, expected, *words):
        class Record(c.Structure):
            _fields_ = [(f"field{i}", kind) for i, kind in enumerate(types)]

            def decoded(self):
                return fields(self)

        wire = b"".join(word.to_bytes(4, "big") for word in words)
        return "xdr_" + name, Record, expected, wire

    a, b, key, val, neg = 0x61000000, 0x62000000, 0x6B007900, 0x76000000, 0xFFFFFFFE
    binding = bytes.fromhex("c0000201abcd")
    pair = (1, b"v", b"k\0y")
    params = (b"a", b"b", 0x80000001, b"")
    obj = (8, 9, b"a", b"b", b"", b"", 3, 4, 7, b"k\0y")
    obj_words = (1, 8, 9, 1, a, 1, b, 0, 0, 3, 4, 7, 3, key)
    for name in ("domainname", "mapname", "peername"):
        yield case(name, (S,), (b"a",), 1, a)
        yield case(name, (S,), (b"",), 0)
    for name in ("keydat", "valdat", "yp_buf"):
        yield case(name, (Blob,), (b"k\0y",), 3, key)
    for name in ("ypstat", "ypxfrstat", "yppush_status"):
        yield case(name, (I,), (-2,), neg)
    yield case("ypbind_resptype", (I,), (1,), 1)
    yield case("ypbind_binding", (Binding,), (binding,), 0xC0000201, 0xABCD0000)
    yield case("ypbind_resp", (I, Binding), (1, binding), 1, 0xC0000201, 0xABCD0000)
    yield case("ypbind_setdom", (S, Binding, U), (b"a", binding, 2), 1, a, 0xC0000201, 0xABCD0000, 2)
    yield case("ypdelete_args", (S, Blob), (b"a", b"k\0y"), 1, a, 3, key)
    yield case("ypupdate_args", (S, Blob, Blob), (b"a", b"k\0y", b"v"), 1, a, 3, key, 1, val)
    yield case("ypmap_parms", (S, S, U, S), params, 1, a, 1, b, 0x80000001, 0)
    yield case("ypreq_xfr", (S, S, U, S, U, U, U), (*params, 4, 5, 6), 1, a, 1, b, 0x80000001, 0, 4, 5, 6)
    yield case("ypreq_nokey", (S, S), (b"a", b"b"), 1, a, 1, b)
    yield case("ypreq_key", (S, S, Blob), (b"a", b"b", b"k\0y"), 1, a, 1, b, 3, key)
    yield case("ypresp_all", (I, KeyValue), (1, pair), 1, 1, 1, val, 3, key)
    yield case("ypresp_key_val", (I, Blob, Blob), pair, 1, 1, val, 3, key)
    yield case("ypresp_val", (I, Blob), (1, b"v"), 1, 1, val)
    yield case("ypresp_master", (I, S), (1, b"a"), 1, 1, a)
    yield case("ypresp_order", (I, U), (-2, 42), neg, 42)
    for name in ("ypresp_xfr", "yppushresp_xfr"):
        yield case(name, (U, I), (42, -2), 42, neg)
    yield case("ypmaplist", (Map,), ((b"a", (b"b", None)),), 1, a, 1, 1, b, 0)
    yield case("ypresp_maplist", (I, c.POINTER(Map)), (1, (b"a", None)), 1, 1, 1, a, 0)
    yield case("obj_p", (c.POINTER(PrivateObject),), (obj,), *obj_words)
    yield case("cback_data", (Objects,), ((None, obj),), 2, 0, *obj_words)


def nis_bindings(provider):
    """Resolve GNU's version-only libnsl exports only in the reference child."""
    preloaded = "LD_PRELOAD" in os.environ
    if not preloaded:
        version = {"x86_64": b"GLIBC_2.2.5", "aarch64": b"GLIBC_2.17"}[os.uname().machine]
        libc = c.CDLL(provider)
        nsl = c.CDLL("libnsl.so.1")
        nsl_path = next(line.split(maxsplit=5)[5] for line in Path("/proc/self/maps").read_text().splitlines()
                        if line.endswith("/libnsl.so.1"))
        resolve = libc.dlvsym
        resolve.argtypes, resolve.restype = (P, S, S), P

    def bind(name, result, *args, from_nsl=False):
        if preloaded:
            return abi(name, result, *args, provider=provider)
        handle = nsl if from_nsl else libc
        address = resolve(handle._handle, name.encode(), version)
        assert address, (name, version)
        check_provider(name, address, nsl_path if from_nsl else provider)
        return c.CFUNCTYPE(result, *args, use_errno=True)(address)

    libraries = [provider] if preloaded else [provider, nsl_path]
    return bind, {path: hashlib.sha256(Path(path).read_bytes()).hexdigest() for path in libraries}


def nis_errors_probe(provider):
    bind, digests = nis_bindings(provider)
    rows, borrowed = [], []
    for symbol, last in (("ypprot_err", 3), ("yperr_string", 17), ("ypbinderr_string", 4)):
        numeric = symbol == "ypprot_err"
        fn = bind(symbol, I if numeric else P, c.c_uint if numeric else I, from_nsl=True)
        for code in (-(2**31), *range(-9 if numeric else -1, last + 1), 2**31 - 1):
            for seed in (0, 7777):
                c.set_errno(seed)
                result = fn(code)
                saved = c.get_errno()
                if not numeric:
                    assert result, (symbol, code, seed)
                    text = c.string_at(result)
                    borrowed.append((result, text))
                    result = text.decode("ascii")
                rows.append([symbol, code, seed, result, saved])
    # A single scratch buffer can pass immediate comparisons while overwriting
    # the caller's earlier descriptions. These are borrowed, never freed.
    for address, original in borrowed:
        assert original and c.string_at(address) == original
    return {"rows": rows, "libraries": digests}


def nis_xdr_probe(provider):
    """Keep the stream vtable, codec, allocator and free operation in one provider."""
    preloaded = "LD_PRELOAD" in os.environ
    bind, digests = nis_bindings(provider)

    class Stream(c.Structure):
        _fields_ = [("op", I), ("ops", P), ("public", P), ("cursor", P), ("base", P), ("left", c.c_uint)]

    create = bind("xdrmem_create", None, P, P, c.c_uint, I)
    size = bind("xdr_sizeof", c.c_ulong, P, P)
    release = bind("xdr_free", None, P, P)

    def transfer(fn, op, record, data):
        stream = Stream()
        guard = b"\xa5" * 8
        buf = c.create_string_buffer(guard + data + guard, len(data) + 2 * len(guard))
        base = c.addressof(buf) + len(guard)
        create(c.byref(stream), base, len(data), op)
        assert stream.op == op and stream.ops and stream.base == stream.cursor == base
        status = fn(c.byref(stream), c.byref(record))
        position = stream.cursor - base
        assert 0 <= position <= len(data) and stream.left == len(data) - position
        assert buf[:8] == guard and buf[-8:] == guard
        output = buf[8:-8]
        if op == 1:
            assert output == data
        return status, position, output

    def check_released(record):
        # Inspect the owning slots themselves, without dereferencing any
        # former allocation (including automatic c_char_p conversion).
        for field, kind in record._fields_:
            if issubclass(kind, c.Structure):
                check_released(getattr(record, field))
            elif kind not in (I, c.c_uint, c.c_ushort):
                offset = getattr(type(record), field).offset
                assert P.from_buffer(record, offset).value is None, (symbol, field)

    rows = []
    for symbol, record_type, expected, wire in nis_xdr_records():
        fn = bind(symbol, I, P, P, from_nsl=True)
        record = record_type()
        n = len(wire)
        if preloaded:
            # The native decoder guarantees rollback even inside final padding.
            status, _, _ = transfer(fn, 1, record, wire[:-1])
            assert status == 0 and not any(bytes(record)), (symbol, "partial decode")
            if symbol == "xdr_cback_data":
                # Supply the entire payload so the bound, not a short read,
                # decides whether the array of absent objects can be decoded.
                for length in (4097, 4096):
                    array = length.to_bytes(4, "big") + bytes(4 * length)
                    result = transfer(fn, 1, record, array)
                    if length == 4097:
                        assert result[:2] == (0, 4) and not any(bytes(record))
                    else:
                        assert result[:2] == (1, len(array)) and record.field0.length == length
                        assert not any(record.field0.items[:length])
                        release(fn, c.byref(record))
                        check_released(record)
        status, position, _ = transfer(fn, 1, record, wire)
        assert (status, position) == (1, n), (symbol, "decode", status, position)
        try:
            decoded = record.decoded()
            assert decoded == expected, (symbol, decoded, expected)
            count = size(fn, c.byref(record))
            encoded = transfer(fn, 0, record, b"\xa5" * n)
            assert count == n and encoded == (1, n, wire), (symbol, count, encoded)
            assert record.decoded() == expected, (symbol, "encode modified input")
            rows.append([symbol, status, position, count, encoded[0], encoded[1], encoded[2].hex()])
        finally:
            release(fn, c.byref(record))
        if preloaded:
            check_released(record)
            release(fn, c.byref(record))

    # xdr_ypall is a callback reader. Values precede keys on the wire and
    # follow them in the callback. A stop leaves subsequent rows unread.
    fn = bind("xdr_ypall", I, P, P, from_nsl=True)
    foreach = c.CFUNCTYPE(I, I, P, I, P, I, P)

    class Callback(c.Structure):
        _fields_ = [("foreach", foreach), ("data", P)]

    context = I(42)
    wire = bytes.fromhex("00000001 00000001 00000001 76000000 00000003 6b007900"
                         "00000001 00000001 00000000 00000000 00000000")
    for stop in (0, 1):
        calls = []

        @foreach
        def collect(status, key, klen, value, vlen, arg):
            if not (key and value and arg == c.addressof(context) and 0 <= klen <= 3 and 0 <= vlen <= 1):
                calls.append(None)
                return 1
            calls.append([status, c.string_at(key, klen).hex(), c.string_at(value, vlen).hex()])
            return stop

        callback = Callback(collect, c.addressof(context))
        if preloaded:
            assert transfer(fn, 1, callback, wire[:23])[0] == 0 and not calls
        status, position, _ = transfer(fn, 1, callback, wire)
        assert (status, position) == (1, 24 if stop else len(wire)), (status, position)
        assert calls == [[1, "6b0079", "76"], [1, "", ""]][:2 - stop], calls
        rows.append(["xdr_ypall", stop, status, position, calls])
    return {"rows": rows, "libraries": digests}


def nis_reports(workload, record_testsuite_property):
    reports = image_results(workload, [])
    library = candidate()
    digest = hashlib.sha256(Path(library).read_bytes()).hexdigest()
    for mode in MODES:
        assert reports[mode]["libraries"] == {library: digest}
    record_testsuite_property(workload + "_candidate", digest)
    assert {Path(p).name for p in reports["glibc"]["libraries"]} == {"libc.so.6", "libnsl.so.1"}
    for path, actual in reports["glibc"]["libraries"].items():
        assert not os.path.samefile(path, library)
        assert hashlib.sha256(Path(path).read_bytes()).hexdigest() == actual
        record_testsuite_property(workload + "_" + Path(path).name, actual)
    return {mode: report["rows"] for mode, report in reports.items()}


def test_nis_xdr_release(monkeypatch, record_testsuite_property):
    monkeypatch.syspath_prepend(str(ROOT / "scripts"))
    from link_standalone import RESTRICTED_NIS

    rows = nis_reports("nis_xdr", record_testsuite_property)
    assert {row[0] for row in rows["glibc"]} == RESTRICTED_NIS["nis_xdr"]
    for mode in MODES:
        assert rows[mode] == rows["glibc"]


def test_nis_errors_release(record_testsuite_property):
    rows = nis_reports("nis_errors", record_testsuite_property)
    reference = rows["glibc"]
    assert len(reference) == 88
    assert all(seed == saved for _, _, seed, _, saved in reference)
    assert {code: result for name, code, _, result, _ in reference if name == "ypprot_err"} == {
        -(2**31): 6, -9: 6, -8: 14, -7: 1, -6: 6, -5: 13, -4: 6, -3: 5, -2: 3,
        -1: 4, 0: 6, 1: 0, 2: 8, 3: 6, 2**31 - 1: 6,
    }
    differences = [(mode, expected, actual) for mode in MODES
                   for expected, actual in zip(reference, rows[mode], strict=True) if expected != actual]
    assert not differences, differences


if __name__ == "__main__":
    workload = sys.argv[1]
    probes = {"resolver": resolver_probe, "locale": locale_probe, "files_host": files_host_probe,
              "dns_image": dns_image_probe, "dns_client": dns_client_probe,
              "hosts_multi": hosts_multi_probe,
              "nameserver_scope": nameserver_scope_probe,
              "locale_names": locale_names_probe, "locale_width": locale_width_probe,
              "netdb": netdb_probe, "accounts": account_probe, "nis_xdr": nis_xdr_probe,
              "nis_errors": nis_errors_probe}
    if workload in probes:
        probe = probes[workload]
        print(json.dumps(probe(*sys.argv[2:])))
        sys.exit(0)
    operations = {fn.__name__: fn for fn in (grow, clamp, persist, join, move, inherit, convert,
                                             domain, fromfp, speeds, no_nis)}
    operations[workload]()
    print(workload, os.environ["FRANKENLIBC_MODE"], "passed")
