"""One process per provider and mode for Linux LP64 numeric and error-channel checks."""

from contextlib import contextmanager, nullcontext
import ctypes as c
import hashlib
import json
import locale
import os
from pathlib import Path
import struct


def provider(function, candidate):
    """Bind the resolved address to the inode actually mapped by this process."""
    address = c.cast(function, c.c_void_p).value
    for line in Path("/proc/self/maps").read_text().splitlines():
        span, permissions, _, device, inode, *paths = line.split(maxsplit=5)
        lo, hi = (int(value, 16) for value in span.split("-"))
        if not lo <= address < hi:
            continue
        if "x" not in permissions or not paths:
            break
        path = Path(paths[0])
        if candidate is None:
            if path.name != "libc.so.6":
                break
        elif not path.samefile(candidate):
            break
        with path.open("rb") as stream:
            stat = os.fstat(stream.fileno())
            major, minor = (int(value, 16) for value in device.split(":"))
            if stat.st_ino != int(inode) or stat.st_dev != os.makedev(major, minor):
                break
            return hashlib.file_digest(stream, "sha256").hexdigest()
    raise ValueError("unexpected function provider")


@contextmanager
def numeric_locale(process, candidate, digest):
    """Never pass an opaque locale handle between different libraries."""
    create, release = process.newlocale, process.freelocale
    if any(provider(fn, candidate) != digest for fn in (create, release)):
        raise ValueError("unexpected locale provider")
    create.argtypes = (c.c_int, c.c_char_p, c.c_void_p)
    create.restype = c.c_void_p
    release.argtypes, release.restype = (c.c_void_p,), None
    handle = create((1 << locale.LC_CTYPE) | (1 << locale.LC_NUMERIC), b"C", None)
    if not handle:
        raise ValueError("newlocale failed")
    try:
        yield handle
    finally:
        release(handle)


def conversions(function, result_type, handle):
    wide = function.__name__.startswith("wcs")
    floating = result_type in (c.c_float, c.c_double)
    arguments = [c.c_wchar_p if wide else c.c_char_p, c.POINTER(c.c_void_p)]
    extra = []
    if not floating:
        arguments.append(c.c_int)
        extra.append(10)
    if handle is not None:
        arguments.append(c.c_void_p)
        extra.append(handle)
    function.argtypes = arguments
    function.restype = result_type
    inputs = ((" -0!", "0x1.000001p0!", "-1e999!", "1e-999!") if floating
              else (" -42!", "18446744073709551616!"))
    cases = []
    for data in inputs:
        for seed in (0, 7777):
            source = c.create_unicode_buffer(data) if wide else c.create_string_buffer(data.encode("ascii"))
            end = c.c_void_p()
            c.set_errno(seed)
            value = function(source, c.byref(end), *extra)
            saved = c.get_errno()
            # Keep byte offsets even for wchar_t. Rounding to elements could
            # conceal an end pointer in the middle of a character.
            offset = None if end.value is None else end.value - c.addressof(source)
            case = dict(input=data, seed=seed, end=offset, errno=saved)
            if floating:
                case["result_bits"] = struct.pack("!f" if result_type is c.c_float else "!d", value).hex()
            else:
                case.update(base=10, result=value)
            if handle is not None:
                case["locale"] = "C"
            cases.append(case)
    return cases


def formatting(function, scalar):
    function.argtypes = (c.c_void_p, c.c_size_t, c.c_char_p, scalar)
    function.restype = c.c_int
    number, fmt = -12.5, b"%.2f"
    cases = []
    for capacity in (0, 4, 7):
        for seed in (0, 7777):
            # One guard on either side of the largest permitted output.
            dest = c.create_string_buffer(b"\xa5" * 9, 9)
            c.set_errno(seed)
            value = function(c.byref(dest, 1), capacity, fmt, number)
            saved = c.get_errno()
            cases.append(dict(input=str(number), format=fmt.decode("ascii"), capacity=capacity, seed=seed,
                              result=value, errno=saved, buffer=bytes(dest).hex()))
    return cases


def advice(function):
    # posix_fadvise returns EBADF directly. errno must keep its incoming value.
    function.argtypes = (c.c_int, c.c_int64, c.c_int64, c.c_int)
    function.restype = c.c_int
    cases = []
    for seed in (0, 7777):
        c.set_errno(seed)
        value = function(-1, 0, 0, 0)
        saved = c.get_errno()
        cases.append(dict(fd=-1, offset=0, length=0, advice=0, seed=seed, result=value, errno=saved))
    return cases


def signatures():
    for stem in ("strto", "wcsto"):
        for suffix, result in (("l", c.c_long), ("ul", c.c_ulong), ("ll", c.c_longlong),
                               ("ull", c.c_ulonglong), ("f", c.c_float), ("d", c.c_double)):
            yield stem + suffix, result
            yield stem + suffix + "_l", result
        for suffix, result in (("imax", c.c_int64), ("umax", c.c_uint64),
                               ("q", c.c_longlong), ("uq", c.c_ulonglong)):
            yield stem + suffix, result
    yield "strfromf", c.c_float
    yield "strfromd", c.c_double
    yield "posix_fadvise", None


def main():
    mode = os.environ.get("FRANKENLIBC_MODE", "glibc")
    candidate = os.environ.get("LD_PRELOAD")
    process = c.CDLL(None, use_errno=True)
    symbols = {}
    for name, result_type in signatures():
        try:
            function = getattr(process, name)
            digest = provider(function, candidate)
            if name == "posix_fadvise":
                cases = advice(function)
            elif name.startswith("strfrom"):
                cases = formatting(function, result_type)
            else:
                context = numeric_locale(process, candidate, digest) if name.endswith("_l") else nullcontext()
                with context as handle:
                    cases = conversions(function, result_type, handle)
            for case in cases:
                case.update(symbol=name, mode=mode)
            symbols[name] = dict(provider_sha256=digest, cases=cases)
        except (AttributeError, OSError, ValueError) as exc:
            symbols[name] = dict(error=str(exc))
    print(json.dumps(dict(mode=mode, pid=os.getpid(), symbols=symbols)))


if __name__ == "__main__":
    main()
