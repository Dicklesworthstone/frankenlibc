"""One process per arm of the LP64 integer conversion and return-code probe."""

import ctypes as c
import hashlib
import json
import os
from pathlib import Path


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


def conversions(function, result_type):
    function.argtypes = (c.c_char_p, c.POINTER(c.c_void_p), c.c_int)
    function.restype = result_type
    cases = []
    for data in (b" -42!", b"18446744073709551616!"):
        for seed in (0, 7777):
            source = c.create_string_buffer(data)
            end = c.c_void_p()
            c.set_errno(seed)
            value = function(source, c.byref(end), 10)
            saved = c.get_errno()
            offset = None if end.value is None else end.value - c.addressof(source)
            cases.append(dict(input=data.decode("ascii"), base=10, seed=seed, result=value,
                              end=offset, errno=saved))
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


def main():
    mode = os.environ.get("FRANKENLIBC_MODE", "glibc")
    candidate = os.environ.get("LD_PRELOAD")
    process = c.CDLL(None, use_errno=True)
    symbols = {}
    for name, result_type in (("strtol", c.c_long), ("strtoul", c.c_ulong),
                              ("strtoll", c.c_longlong), ("strtoull", c.c_ulonglong),
                              ("posix_fadvise", None)):
        try:
            function = getattr(process, name)
            digest = provider(function, candidate)
            cases = advice(function) if result_type is None else conversions(function, result_type)
            for case in cases:
                case.update(symbol=name, mode=mode)
            symbols[name] = dict(provider_sha256=digest, cases=cases)
        except (AttributeError, OSError, ValueError) as exc:
            symbols[name] = dict(error=str(exc))
    print(json.dumps(dict(mode=mode, pid=os.getpid(), symbols=symbols)))


if __name__ == "__main__":
    main()
