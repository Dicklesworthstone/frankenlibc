"""Execute libc-free ELF cache/search probes in an isolated filesystem.

Run: python3 tools/ld_frankenlibc/tests/search.py /path/to/ld-frankenlibc.so
The same fixtures run with the live GNU interpreter as the behavioral oracle.
`--oracle-only` checks fixture construction when a candidate is not available;
it does not claim that FrankenLibC has passed. User namespaces must be enabled.
"""

import argparse
import os
from pathlib import Path
import platform
import re
import shlex
import shutil
import struct
import subprocess
import sys
import tempfile


def cache_image(entries, names=(), layout="new"):
    """Serialize the public cache format, without copying a loader algorithm."""
    if layout == "old":
        start = 16 + 12 * len(entries)
        image = bytearray(start)
        image[:11] = b"ld.so-1.7.0"
        struct.pack_into("<I", image, 12, len(entries))
    else:
        start = 48 + 24 * len(entries)
        image = bytearray(start)
        image[:20] = b"glibc-ld.so.cache1.1"
        struct.pack_into("<I", image, 20, len(entries))
        image[28] = 2  # Little-endian, as on both supported Linux targets.
    for index, (path, flags, hwcap) in enumerate(entries):
        key = len(image)
        image.extend(b"libchoice.so\0")
        value = len(image)
        image.extend(path.encode() + b"\0")
        if layout == "old":
            struct.pack_into("<III", image, 16 + 12 * index, flags, key - start, value - start)
        else:
            struct.pack_into("<IIIIQ", image, 48 + 24 * index, flags, key, value, 0, hwcap)
    offsets = []
    for name in names:
        offsets.append(len(image))
        image.extend(name.encode() + b"\0")
    if layout != "old":
        struct.pack_into("<I", image, 24, len(image) - start)
    if names:
        assert layout != "old"
        extension = (len(image) + 3) & ~3
        image.extend(bytes(extension + 24 + 4 * len(offsets) - len(image)))
        struct.pack_into("<I", image, 32, extension)
        struct.pack_into("<IIIIII", image, extension, 0xEAA42174, 1, 1, 0,
                         extension + 24, 4 * len(offsets))
        for index, value in enumerate(offsets):
            struct.pack_into("<I", image, extension + 24 + 4 * index, value)
    if layout == "compat":
        # The old table is 8-byte aligned. Modern strings retain their
        # header-relative offsets; extension section addresses are file-absolute.
        old_end = 16 + 12 * len(entries)
        base = (old_end + 7) & ~7
        if names:
            struct.pack_into("<I", image, 32, extension + base)
            struct.pack_into("<I", image, extension + 16, extension + 24 + base)
        old = bytearray(base)
        old[:11] = b"ld.so-1.7.0"
        struct.pack_into("<I", old, 12, len(entries))
        for index in range(len(entries)):
            flags, key, value = struct.unpack_from("<III", image, 48 + 24 * index)
            struct.pack_into("<III", old, 16 + 12 * index, flags,
                             base + key - old_end, base + value - old_end)
        image = old + image
    return image


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("candidate", nargs="?", type=Path)
    parser.add_argument("--oracle-only", action="store_true")
    args = parser.parse_args()
    if args.candidate is None and not args.oracle_only:
        parser.error("provide the candidate interpreter or explicitly select --oracle-only")
    if args.candidate is not None and args.oracle_only:
        parser.error("--oracle-only does not accept a candidate")

    architecture = platform.machine()
    if architecture not in ("x86_64", "aarch64"):
        parser.error("the loader currently supports x86_64 and aarch64")
    flags = 0x0303 if architecture == "x86_64" else 0x0A03
    multiarch = f"/lib/{architecture}-linux-gnu"
    headers = subprocess.check_output(["readelf", "-lW", sys.executable], text=True)
    match = re.search(r"Requesting program interpreter: ([^\]]+)", headers)
    if not match:
        raise RuntimeError("could not identify the live GNU interpreter")
    system = Path(match.group(1)).resolve(strict=True)
    candidate = args.candidate.resolve(strict=True) if args.candidate else None
    unshare = shutil.which("unshare")
    chroot = shutil.which("chroot")
    if not unshare or not chroot:
        raise RuntimeError("unshare and chroot are required; no search cases were executed")
    subprocess.run([unshare, "--user", "--map-root-user", "true"], check=True)
    cc = shlex.split(os.environ.get("CC", "cc"))
    source = Path(__file__).with_suffix(".c").resolve()

    # Each entry is a complete cached pathname; cache search is not a new
    # directory search and must not append the requested SONAME to that path.
    vendor = ("/vendor/libchoice.so", flags, 0)
    default = (f"{multiarch}/libchoice.so", flags, 0)
    cases = [
        dict(name="cache-before-default", dirs={"/vendor": 44, multiarch: 55},
             cache=[vendor], expected=44),
        dict(name="environment-before-cache", dirs={"/env": 22, "/vendor": 44},
             cache=[vendor], env="/env", expected=22),
        dict(name="runpath-before-cache", dirs={"/runpath": 33, "/vendor": 44},
             cache=[vendor], runpath="/runpath", expected=33),
        dict(name="environment-before-runpath", dirs={"/env": 22, "/runpath": 33, "/vendor": 44},
             cache=[vendor], runpath="/runpath", env="/env", expected=22),
        dict(name="rpath-before-environment", dirs={"/rpath": 11, "/env": 22, "/vendor": 44},
             cache=[vendor], rpath="/rpath", env="/env", expected=11),
        dict(name="cache-foreign-abi-filter", dirs={"/alien": 11, "/vendor": 44},
             cache=[("/alien/libchoice.so", 0x0803, 0), vendor], expected=44),
        dict(name="default-after-missing-cache", dirs={multiarch: 55, "/lib64": 55},
             cache=[], missing_cache=True, expected=55),
        dict(name="default-after-stale-cache", dirs={multiarch: 55, "/lib64": 55},
             cache=[("/absent/libchoice.so", flags, 0)], expected=55),
        dict(name="nodeflib-rejects-default-cache", dirs={multiarch: 55},
             cache=[default], nodeflib=True, expected=127),
        dict(name="nodeflib-retains-vendor-cache", dirs={"/vendor": 44, multiarch: 55},
             cache=[vendor], nodeflib=True, expected=44),
        dict(name="legacy-cache", dirs={"/vendor": 44}, cache=[vendor],
             layout="old", expected=44),
        dict(name="combined-cache", dirs={"/vendor": 44}, cache=[vendor],
             layout="compat", expected=44),
        dict(name="real-ldconfig-cache", dirs={"/vendor": 44}, cache=[vendor],
             ldconfig=True, expected=44),
        # FrankenLibC has an intentional additional installation prefix. The
        # GNU oracle does not search it without configuration, so name both
        # expected outcomes instead of claiming a false differential match.
        dict(name="frankenlibc-prefix-before-distro", dirs={"/lib/frankenlibc": 11,
             multiarch: 55, "/lib64": 55}, cache=[], missing_cache=True,
             expected=55, candidate_expected=11),
    ]
    if architecture == "x86_64":
        for layout in ("new", "compat"):
            cases.append(dict(
                name=f"hwcaps-rank-{layout}", layout=layout,
                dirs={"/vendor": 44, "/v2": 62, "/v3": 63, "/v4": 64},
                cache=[("/v2/libchoice.so", flags, 1 << 62),
                       ("/v4/libchoice.so", flags, (1 << 62) | 2),
                       ("/v3/libchoice.so", flags, (1 << 62) | 1), vendor],
                names=("x86-64-v2", "x86-64-v3", "x86-64-v4"), expected=None))
        cases.append(dict(
            name="real-ldconfig-hwcaps", ldconfig=True, expected=None,
            dirs={"/vendor": 44, "/vendor/glibc-hwcaps/x86-64-v2": 62,
                  "/vendor/glibc-hwcaps/x86-64-v3": 63, "/vendor/glibc-hwcaps/x86-64-v4": 64},
            cache=[vendor]))
        cases.append(dict(
            name="real-ldconfig-combined-hwcaps", ldconfig=True, layout="compat", expected=None,
            dirs={"/vendor": 44, "/vendor/glibc-hwcaps/x86-64-v2": 62,
                  "/vendor/glibc-hwcaps/x86-64-v3": 63, "/vendor/glibc-hwcaps/x86-64-v4": 64},
            cache=[vendor]))

    with tempfile.TemporaryDirectory(prefix="ld-frankenlibc-search-") as temporary:
        work = Path(temporary)
        objects = work / "objects"
        objects.mkdir()
        common = [*cc, "-O2", "-nostdlib", "-ffreestanding", "-fno-stack-protector"]
        for value in (11, 22, 33, 44, 55, 62, 63, 64):
            subprocess.run([*common, "-shared", "-fPIC", f"-DPROVIDER={value}", str(source),
                            "-Wl,-soname,libchoice.so", "-o", str(objects / f"{value}.so")], check=True)

        for case in cases:
            root = work / case["name"]
            (root / "etc").mkdir(parents=True)
            for directory, value in case["dirs"].items():
                target = root / directory.lstrip("/")
                target.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(objects / f"{value}.so", target / "libchoice.so")
            if case.get("ldconfig"):
                ldconfig = shutil.which("ldconfig")
                if not ldconfig:
                    raise RuntimeError("ldconfig is required for the real cache fixture")
                (root / "etc/ld.so.conf").write_text("/vendor\n")
                subprocess.run([unshare, "--user", "--map-root-user", ldconfig,
                                "-r", str(root), "-X", "-c", case.get("layout", "new")], check=True)
                assert b"glibc-ld.so.cache1.1" in (root / "etc/ld.so.cache").read_bytes()
            elif not case.get("missing_cache"):
                (root / "etc/ld.so.cache").write_bytes(cache_image(
                    case["cache"], case.get("names", ()), case.get("layout", "new")))

            link = []
            if "runpath" in case:
                link.append("-Wl,--enable-new-dtags,-rpath," + case["runpath"])
            if "rpath" in case:
                link.append("-Wl,--disable-new-dtags,-rpath," + case["rpath"])
            if case.get("nodeflib"):
                link.append("-Wl,-z,nodefaultlib")
            subprocess.run([*common, "-fPIE", "-pie", str(source), str(objects / "44.so"),
                            "-Wl,--dynamic-linker,/loader.so", *link, "-o", str(root / "program")],
                           check=True)
            dynamic = subprocess.check_output(["readelf", "-dW", str(root / "program")], text=True)
            assert re.findall(r"Shared library: \[([^]]+)\]", dynamic) == ["libchoice.so"], dynamic
            assert ("NODEFLIB" in dynamic) == bool(case.get("nodeflib")), dynamic

            oracle = None
            for label, interpreter in [("GNU", system), ("FrankenLibC", candidate)]:
                if interpreter is None:
                    continue
                shutil.copyfile(interpreter, root / "loader.so")
                (root / "loader.so").chmod(0o755)
                env = {"LD_LIBRARY_PATH": case["env"]} if "env" in case else {}
                result = subprocess.run([unshare, "--user", "--map-root-user", chroot,
                                         str(root), "/program"], env=env, capture_output=True, timeout=5)
                if label == "GNU":
                    oracle = result.returncode
                    expected = case["expected"]
                    if expected is None:
                        assert oracle in (44, 62, 63, 64), (case["name"], oracle, result.stderr)
                        expected = oracle
                else:
                    expected = case.get("candidate_expected", oracle)
                assert result.returncode == expected, (
                    case["name"], label, result.returncode, expected, result.stderr.decode(errors="replace"))
                print(f"{label}: {case['name']}: status={result.returncode}", flush=True)

    if args.oracle_only:
        print(f"Oracle fixture validation: {len(cases)} cases passed; candidate was NOT executed.")
    else:
        print(f"Candidate and live GNU oracle: {len(cases)} search/cache cases passed.")


if __name__ == "__main__":
    main()
