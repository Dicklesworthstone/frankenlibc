"""One process per provider and mode for Linux LP64 conversion and error-channel checks."""

from contextlib import contextmanager, nullcontext
import ctypes as c
import errno
import hashlib
import json
import locale
import mmap
import os
from pathlib import Path
import struct


# Each child lives for one probe. Check every function address against
# /proc/self/maps but hash each unchanged, open provider file only once.
_digests = {}


def provider(function, candidate, *, host_soname="libc.so.6"):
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
            if path.name != host_soname:
                break
        elif not path.samefile(candidate):
            break
        with path.open("rb") as stream:
            stat = os.fstat(stream.fileno())
            major, minor = (int(value, 16) for value in device.split(":"))
            if stat.st_ino != int(inode) or stat.st_dev != os.makedev(major, minor):
                break
            key = (stat.st_dev, stat.st_ino, stat.st_size, stat.st_mtime_ns, stat.st_ctime_ns)
            if key not in _digests:
                _digests[key] = hashlib.file_digest(stream, "sha256").hexdigest()
            return _digests[key]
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
    wide = function.__name__.removeprefix("__isoc23_").startswith("wcs")
    floating = result_type in (c.c_float, c.c_double)
    arguments = [c.c_wchar_p if wide else c.c_char_p, c.POINTER(c.c_void_p)]
    if floating:
        inputs = [(data, None) for data in (" -0!", "0x1.000001p0!", "-1e999!", "1e-999!")]
    else:
        arguments.append(c.c_int)
        # Exercise the same spellings through the legacy and C23 symbols.
        # Include a binary overflow and a base where b is itself a digit.
        inputs = [
            (" -42!", 10), ("18446744073709551616!", 10),
            ("0b10101!", 0), (" -0B1012", 2), ("0b1" + "0" * 64 + "!", 0),
            ("0b2!", 0), ("0b11!", 16), ("017!", 0),
            ("18446744073709551615!", 10), (" -9223372036854775808!", 10),
            ("-9223372036854775809!", 10),
        ]
    if handle is not None:
        arguments.append(c.c_void_p)
    function.argtypes = arguments
    function.restype = result_type
    cases = []
    for data, base in inputs:
        extra = [] if floating else [base]
        if handle is not None:
            extra.append(handle)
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
                case.update(base=base, result=value)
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


FILE_OPERATIONS = ("posix_fadvise", "posix_fadvise64", "posix_fallocate", "posix_fallocate64")


@contextmanager
def file_operand(kind):
    """Use a fresh anonymous file or pipe for each call, including each errno seed."""
    if kind == -1:
        yield -1
    elif kind == "pipe":
        reader, writer = os.pipe()
        try:
            yield writer
        finally:
            os.close(writer)
            os.close(reader)
    else:
        fd = os.memfd_create("file-errno")
        try:
            # Prepare and observe the bytes through mappings, independently
            # of the read/write calls under test.
            os.ftruncate(fd, 4)
            with mmap.mmap(fd, 4) as content:
                content[:] = b"A\0\xc5Z"
            if os.lseek(fd, 2, os.SEEK_SET) != 2:
                raise ValueError("could not prepare file operand")
            yield fd
        finally:
            os.close(fd)


def file_state(fd):
    # Observe the kernel cursor without asking lseek to verify itself.
    info = Path(f"/proc/self/fdinfo/{fd}").read_text().splitlines()
    position = next((int(line[4:]) for line in info if line.startswith("pos:")), None)
    size = os.fstat(fd).st_size
    if position is None or not 0 < size <= 8:
        raise ValueError("unexpected file state")
    with mmap.mmap(fd, size, access=mmap.ACCESS_READ) as content:
        return dict(position=position, size=size, buffer=content[:].hex())


def file_operations(function):
    allocate = function.__name__.startswith("posix_fallocate")
    args = (c.c_int, c.c_int64, c.c_int64)
    function.argtypes = args if allocate else (*args, c.c_int)
    function.restype = c.c_int
    # Negative offset with low 32 bits equal to 1 exposes a truncated off_t.
    # Use a nonzero file position so unintended seeks are visible.
    inputs = [(-1, 0, 0, 0), ("memfd", 1, 7, 0), ("pipe", 0, 4, 0)]
    if allocate:
        inputs.extend([("memfd", 1 - (1 << 32), 7, 0), ("memfd", 0, 0, 0), (-1, -1, -1, 0)])
    else:
        inputs.extend([("memfd", 0, 0, -1), ("memfd", 0, 0, os.POSIX_FADV_DONTNEED)])
    for kind, offset, length, advice in inputs:
        for seed in (0, 7777):
            with file_operand(kind) as fd:
                operands = (fd, offset, length) if allocate else (fd, offset, length, advice)
                c.set_errno(seed)
                result = function(*operands)
                saved = c.get_errno()
                row = dict(fd=kind, offset=offset, length=length, seed=seed, result=result, errno=saved)
                if not allocate:
                    row["advice"] = advice
                if kind == "memfd":
                    row.update(file_state(fd))
            yield row


class Iovec(c.Structure):
    _fields_ = [("base", c.c_void_p), ("length", c.c_size_t)]


TRANSFERS = ("read", "write", "readv", "writev", "pread", "pwrite", "pread64", "pwrite64",
             "preadv", "pwritev", "preadv64", "pwritev64", "preadv2", "pwritev2",
             "preadv64v2", "pwritev64v2")


def transfers(function):
    name = function.__name__
    vector, positioned, extended = "v" in name, name.startswith("p"), name.endswith("v2")
    writing = "write" in name
    args = [c.c_int, c.c_void_p, c.c_int if vector else c.c_size_t]
    if positioned:
        args.append(c.c_int64)
    if extended:
        args.append(c.c_int)
    function.argtypes, function.restype = args, c.c_ssize_t
    count = 2 if vector else 4
    offset = 1 if positioned else None
    inputs = [("memfd", count, offset, 0), ("memfd", 0, offset, 0),
              (-1, count, offset, 0), (-1, 0, offset, 0)]
    if positioned:
        inputs.append(("memfd", count, 1 - (1 << 32), 0))
    if extended:
        inputs.append(("memfd", count, -1, 0))  # use and advance the shared cursor
        if writing:
            inputs.append(("memfd", count, 1, os.RWF_APPEND))
    for kind, requested, at, flags in inputs:
        for seed in (0, 7777):
            with file_operand(kind) as fd:
                # Split after one byte. A short read crosses the guard into
                # the second segment and must leave its unused tail intact.
                data = b"u\0v\xfe" if writing else b"\xa5" * 4
                if vector:
                    data = data[:1] + b"\xa5" + data[1:]
                block = c.create_string_buffer(b"\xa5" + data + b"\xa5", len(data) + 2)
                base = c.addressof(block)
                target = (Iovec * 2)((base + 1, 1), (base + 3, 3)) if vector else base + 1
                operands = [fd, target, requested]
                if positioned:
                    operands.append(at)
                if extended:
                    operands.append(flags)
                c.set_errno(seed)
                result = function(*operands)
                saved = c.get_errno()
                row = dict(fd=kind, count=requested, offset=at, seed=seed, result=result,
                           errno=saved, data=bytes(block).hex())
                if vector:
                    row.update(first_length=target[0].length, second_length=target[1].length)
                if extended:
                    row["flags"] = flags
                if kind == "memfd":
                    row.update(file_state(fd))
            yield row


def seeks(function):
    function.argtypes = (c.c_int, c.c_int64, c.c_int)
    function.restype = c.c_int64
    for kind, offset, whence in (("memfd", (1 << 32) + 1, os.SEEK_SET),
                                 ("memfd", -1, os.SEEK_CUR), ("memfd", -1, os.SEEK_END),
                                 ("memfd", -1, os.SEEK_SET), ("memfd", 1, -1),
                                 (-1, 1, -1), ("pipe", 0, os.SEEK_CUR)):
        for seed in (0, 7777):
            with file_operand(kind) as fd:
                c.set_errno(seed)
                result = function(fd, offset, whence)
                saved = c.get_errno()
                row = dict(fd=kind, offset=offset, whence=whence, seed=seed, result=result, errno=saved)
                if kind == "memfd":
                    row.update(file_state(fd))
            yield row


def memory_advice(function):
    function.argtypes = (c.c_void_p, c.c_size_t, c.c_int)
    function.restype = c.c_int
    # Linux LP64. POSIX_MADV_DONTNEED (4) must preserve private bytes,
    # including when the start is not aligned. NORMAL rejects that address.
    for offset, advice in ((0, 0), (0, 4), (1, 0), (1, 4), (0, 0x7fff)):
        for seed in (0, 7777):
            with mmap.mmap(-1, 4096, flags=mmap.MAP_PRIVATE | mmap.MAP_ANONYMOUS) as region:
                region[:] = b"\xa5" * len(region)
                address = c.addressof(c.c_char.from_buffer(region)) + offset
                length = len(region) - offset
                c.set_errno(seed)
                result = function(address, length, advice)
                saved = c.get_errno()
                checksum = hashlib.sha256(region).hexdigest()
            yield dict(offset=offset, length=length, advice=advice, seed=seed, result=result,
                       errno=saved, buffer_sha256=checksum)


# GNU mbstate_t is eight bytes with int alignment on both supported targets.
# Only mbsinit and the following conversion observe its opaque contents.
MbState = c.c_uint32 * 2
ILLEGAL = c.c_size_t(-1).value
ENCODERS = {"wcrtomb": c.c_int, "c32rtomb": c.c_uint32, "c16rtomb": c.c_uint16, "c8rtomb": c.c_uint8}
DECODERS = ("mbrtowc", "mbrtoc32", "mbrtoc16", "mbrtoc8", "mbrlen")
STRINGS = ("mbsrtowcs", "mbsnrtowcs", "wcsrtombs", "wcsnrtombs")
MULTIBYTE = (*DECODERS, *ENCODERS, *STRINGS, "mbsinit")


def destination():
    # Four guard bytes on both sides of 16 bytes aligned for wchar_t.
    return (c.c_uint32 * 6)(*([0xa5a5a5a5] * 6))


def conversion_step(function, arguments, state, initial, dest, seed):
    c.set_errno(seed)
    result = function(*arguments)
    error = c.get_errno()
    output = bytes(dest).hex() if dest is not None else None
    # The conversion state is unspecified after EILSEQ. Never inspect it
    # or use it for the next sequence.
    ready = None if result == ILLEGAL else initial(state)
    return dict(seed=seed, result=result, errno=error, buffer=output, initial=ready)


def single_character(function, initial):
    name = function.__name__
    function.restype = c.c_size_t
    if name in ENCODERS:
        function.argtypes = (c.c_void_p, ENCODERS[name], c.c_void_p)
        # Encode U+1F30D, NUL and a malformed sequence in the source encoding.
        units = {"c16rtomb": (0xd83c, 0xdf0d, 0, 0xdf0d),
                 "c8rtomb": (0xf0, 0x9f, 0x8c, 0x8d, 0, 0xff)}.get(name, (0x1f30d, 0, 0xd800))
        for seed in (0, 7777):
            state = MbState()
            for unit in units:
                dest = destination()
                args = (c.byref(dest, 4), unit, state)
                row = conversion_step(function, args, state, initial, dest, seed)
                yield dict(unit=unit, **row)
                if row["result"] == ILLEGAL:
                    break
        return

    length_only = name == "mbrlen"
    args = (c.c_char_p, c.c_size_t, c.c_void_p)
    function.argtypes = args if length_only else (c.c_void_p, *args)
    # Split the four-byte character. Pending UTF-8/16 output must be
    # returned without consuming the next input byte.
    pending = {"mbrtoc8": 3, "mbrtoc16": 1}.get(name, 0)
    chunks = [b"", b"\xf0\x9f", b"\x8c\x8d"] + [b"x"] * pending + [b"\0", b"\xff"]
    for seed in (0, 7777):
        state = MbState()
        for chunk in chunks:
            dest = None if length_only else destination()
            args = (chunk, len(chunk), state)
            if not length_only:
                args = (c.byref(dest, 4), *args)
            row = conversion_step(function, args, state, initial, dest, seed)
            yield dict(input=chunk.hex(), **row)
            if row["result"] == ILLEGAL:
                break


def string_conversions(function, initial):
    decode = function.__name__.startswith("mbs")
    bounded = function.__name__ in ("mbsnrtowcs", "wcsnrtombs")
    bounds = [c.c_size_t, c.c_size_t] if bounded else [c.c_size_t]
    function.argtypes = [c.c_void_p, c.POINTER(c.c_void_p), *bounds, c.c_void_p]
    function.restype = c.c_size_t
    # A, euro sign, Z. The invalid case has one valid character before
    # the error. A two-byte output must never get a partial euro sign.
    if decode:
        valid = c.create_string_buffer(b"A\xe2\x82\xacZ")
        invalid = c.create_string_buffer(b"A\xff")
    else:
        valid = (c.c_uint32 * 4)(65, 0x20ac, 90, 0)
        invalid = (c.c_uint32 * 3)(65, 0xd800, 0)
    full = 4 if decode else 16
    inputs = [(valid, capacity, len(valid)) for capacity in (None, 0, 2, full)]
    inputs.append((invalid, full, len(invalid)))
    if bounded:
        inputs.append((valid, full, 2))
    for seed in (0, 7777):
        for source, capacity, limit in inputs:
            state = MbState()
            start = c.addressof(source)
            cursor = c.c_void_p(start)
            dest = destination() if capacity is not None else None
            args = [c.byref(dest, 4) if dest is not None else None, c.byref(cursor)]
            if bounded:
                args.append(limit)
            args.extend((capacity or 0, state))
            row = conversion_step(function, args, state, initial, dest, seed)
            offset = None if cursor.value is None else cursor.value - start
            yield dict(input=bytes(source).hex(), capacity=capacity, limit=limit if bounded else None,
                       end=offset, **row)


def multibyte(process, candidate, digest, function):
    select, initial = process.setlocale, process.mbsinit
    if any(provider(fn, candidate) != digest for fn in (select, initial)):
        raise ValueError("unexpected multibyte state provider")
    select.argtypes, select.restype = (c.c_int, c.c_char_p), c.c_char_p
    initial.argtypes, initial.restype = (c.c_void_p,), c.c_int
    if select(locale.LC_CTYPE, b"C.UTF-8") != b"C.UTF-8":
        raise ValueError("C.UTF-8 unavailable")
    if function.__name__ == "mbsinit":
        read = process.mbrtowc
        if provider(read, candidate) != digest:
            raise ValueError("unexpected state producer")
        read.argtypes, read.restype = (c.c_void_p, c.c_char_p, c.c_size_t, c.c_void_p), c.c_size_t
        for seed in (0, 7777):
            pending = MbState()
            if read(None, b"\xe2", 1, pending) != c.c_size_t(-2).value:
                raise ValueError("could not prepare incomplete input")
            for label, state in (("null", None), ("zero", MbState()), ("e2", pending)):
                c.set_errno(seed)
                result = function(state)
                error = c.get_errno()
                yield dict(input=label, seed=seed, result=result, errno=error)
    elif function.__name__ in STRINGS:
        yield from string_conversions(function, initial)
    else:
        yield from single_character(function, initial)


class InAddr(c.Structure):
    _fields_ = [("s_addr", c.c_uint32)]


# The first type is the C return type. Use the real by-value struct ABI
# and keep pointer returns unconverted until errno has been captured.
ADDRESS_SIGNATURES = {
    "htons": (c.c_uint16, c.c_uint16), "ntohs": (c.c_uint16, c.c_uint16),
    "htonl": (c.c_uint32, c.c_uint32), "ntohl": (c.c_uint32, c.c_uint32),
    "inet_addr": (c.c_uint32, c.c_char_p), "inet_network": (c.c_uint32, c.c_char_p),
    "inet_aton": (c.c_int, c.c_char_p, c.c_void_p),
    "inet_pton": (c.c_int, c.c_int, c.c_char_p, c.c_void_p),
    "inet_ntop": (c.c_void_p, c.c_int, c.c_void_p, c.c_void_p, c.c_uint32),
    "inet_ntoa": (c.c_void_p, InAddr),
    "inet_lnaof": (c.c_uint32, InAddr), "inet_netof": (c.c_uint32, InAddr),
    "inet_makeaddr": (InAddr, c.c_uint32, c.c_uint32),
    "inet_nsap_addr": (c.c_uint, c.c_char_p, c.c_void_p, c.c_int),
    "inet_nsap_ntoa": (c.c_void_p, c.c_int, c.c_void_p, c.c_void_p),
}


def address_cases(function):
    name = function.__name__
    signature = ADDRESS_SIGNATURES[name]
    function.restype, function.argtypes = signature[0], signature[1:]
    dest = (c.c_uint32 * 18)()  # 64 writable bytes plus aligned guards
    pointer = c.byref(dest, 4)

    def observe(*args, **fields):
        for seed in (0, 7777):
            c.memset(dest, 0xa5, c.sizeof(dest))
            c.set_errno(seed)
            result = function(*args)
            saved = c.get_errno()
            if name in ("inet_ntop", "inet_nsap_ntoa"):
                result = None if result is None else result - (c.addressof(dest) + 4)
            elif name == "inet_ntoa":
                # This pointer refers to storage reused by the next call.
                result = c.string_at(result).decode("ascii") if result else None
            elif name == "inet_makeaddr":
                result = bytes(result).hex()
            elif name == "inet_addr":
                result = bytes(c.c_uint32(result)).hex()
            row = dict(**fields, seed=seed, result=result, errno=saved)
            if name in ("inet_pton", "inet_aton", "inet_ntop", "inet_nsap_addr", "inet_nsap_ntoa"):
                row["buffer"] = bytes(dest).hex()
            yield row

    if name in ("htons", "ntohs", "htonl", "ntohl"):
        for value in (0, 0x80f1, 0xffff) if name.endswith("s") else (0, 0x80f10203, 0xffffffff):
            yield from observe(value, input=value)
    elif name in ("inet_addr", "inet_aton", "inet_network"):
        for text in ("192.0.2.1", "127.1", "0x7f.01", "010.0.0.1", "1.2.65535",
                     "255.255.255.255", "256.0.0.1", ""):
            args = (text.encode(), pointer) if name == "inet_aton" else (text.encode(),)
            yield from observe(*args, input=text)
    elif name == "inet_pton":
        for family, text in ((2, "192.0.2.1"), (2, "127.1"), (2, "010.0.0.1"), (2, "256.0.0.1"),
                             (10, "2001:DB8::1"), (10, "::ffff:192.0.2.1"), (10, "1::2::3"), (0, "::")):
            yield from observe(family, text.encode(), pointer, family=family, input=text)
    elif name == "inet_ntop":
        for family, packed, sizes in (
            (2, "c0000201", (0, 9, 10, 16)), (2, "ffffffff", (16,)),
            (10, "20010db8000000000000000000000001", (11, 12, 46)),
            (10, "20010000000000010000000000020003", (46,)),
            (10, "00000000000000000000ffffc0000201", (16, 17, 46)),
            (10, "00" * 16, (46,)), (0, "00" * 16, (46,)),
        ):
            for size in sizes:
                yield from observe(family, bytes.fromhex(packed), pointer, size,
                                   family=family, input=packed, capacity=size)
    elif name in ("inet_ntoa", "inet_lnaof", "inet_netof"):
        for packed in ("7f010203", "80010203", "bf010203", "c0010203", "ffffffff"):
            yield from observe(InAddr.from_buffer_copy(bytes.fromhex(packed)), input=packed)
    elif name == "inet_makeaddr":
        for net in (127, 128, 65535, 65536, 0xffffff, 0xc0000200):
            yield from observe(net, 0xab123405, network=net, host=0xab123405)
    elif name == "inet_nsap_addr":
        for text, size in (("47.0005+80/00ab", 20), ("47.0005", 2), ("47.0", 20), ("zz", 20), ("", 20)):
            yield from observe(text.encode(), pointer, size, input=text, capacity=size)
    elif name == "inet_nsap_ntoa":
        for packed in ("4700058000ab", "ff", "00" * 20):
            data = bytes.fromhex(packed)
            yield from observe(len(data), data, pointer, input=packed)


SIGNAL_SETS = ("sigemptyset", "sigfillset", "sigaddset", "sigdelset", "sigismember",
               "sigandset", "sigorset", "sigisemptyset")
SIGNAL_MASKS = ("sigprocmask", "pthread_sigmask")


class SignalSet(c.Structure):
    # Linux LP64 sigset_t reserves 128 bytes. Only the first word is
    # meaningful, including when a kernel query left the rest untouched.
    _fields_ = [("before", c.c_ulong), ("word", c.c_ulong), ("tail", c.c_ubyte * 120),
                ("after", c.c_ulong)]

    def __init__(self, word, fill=0xa5):
        super().__init__()
        c.memset(c.byref(self), fill, c.sizeof(self))
        self.word = word

    def pointer(self):
        return c.byref(self, SignalSet.word.offset)

    def output(self):
        return dict(output=self.word, tail=bytes(self.tail).hex(),
                    guard=(bytes(self)[:8] + bytes(self)[-8:]).hex())


def signal_set_cases(fn):
    name = fn.__name__
    fn.restype = c.c_int

    def call(word, *args, **inputs):
        sources = [arg for arg in args if isinstance(arg, SignalSet)]
        snapshots = [bytes(arg) for arg in sources]
        for seed in (0, 7777):
            dst = SignalSet(word)
            params = [arg.pointer() if isinstance(arg, SignalSet) else arg for arg in args]
            c.set_errno(seed)
            result = fn(dst.pointer(), *params)
            saved = c.get_errno()
            yield dict(seed=seed, input=word, **inputs, result=result, errno=saved,
                       inputs_intact=int(snapshots == [bytes(arg) for arg in sources]), **dst.output())

    if name in ("sigandset", "sigorset"):
        fn.argtypes = (c.c_void_p,) * 3
        for left, right in ((1, 2), (1 << 63 | 4, 1 << 63 | 8)):
            yield from call(0x55, SignalSet(left, 0x33), SignalSet(right, 0xcc), left=left, right=right)
    elif name in ("sigaddset", "sigdelset", "sigismember"):
        fn.argtypes = (c.c_void_p, c.c_int)
        # Keep unrelated bits live and query both sides of the reserved pair.
        word = {"sigaddset": 1 << 9, "sigdelset": (1 << 64) - 1 - (1 << 9),
                "sigismember": 0x8000000180000001}[name]
        for signum in (-1, 0, 1, 31, 32, 33, 34, 64, 65):
            yield from call(word, signum, signum=signum)
        if name == "sigismember":
            yield from call(0, 64, signum=64)
    else:
        fn.argtypes = (c.c_void_p,)
        yield from call(0 if name == "sigfillset" else 1 << 63)
        if name == "sigisemptyset":
            yield from call(0)


def signal_mask_cases(fn):
    # Read the kernel's view independently of either libc's query result.
    def blocked():
        for line in Path("/proc/thread-self/status").read_text().splitlines():
            if line.startswith("SigBlk:"):
                return int(line.split()[1], 16)
        raise ValueError("missing thread signal mask")

    fn.argtypes, fn.restype = (c.c_int, c.c_void_p, c.c_void_p), c.c_int
    original = blocked()
    request = sum(1 << (n - 1) for n in (9, 10, 19, 32, 33, 64))
    try:
        for seed in (0, 7777):
            if fn(2, SignalSet(0).pointer(), None) or blocked():
                raise ValueError("cannot establish empty signal mask")
            # BLOCK, query (how ignored), UNBLOCK, invalid how, SETMASK.
            for how, word in ((0, request), (-1, None), (1, 1 << 9), (-1, 1), (2, 0)):
                source = None if word is None else SignalSet(word, 0x33)
                previous = SignalSet(0x55)
                src = None if source is None else source.pointer()
                # Do not score unspecified output storage on failure.
                dest = None if how == -1 and src is not None else previous.pointer()
                before = blocked()
                c.set_errno(seed)
                result = fn(how, src, dest)
                saved = c.get_errno()
                intact = source is None or bytes(source) == bytes(SignalSet(word, 0x33))
                yield dict(seed=seed, how=how, input=word, before=before, blocked=blocked(),
                           result=result, errno=saved, inputs_intact=int(intact),
                           **(previous.output() if dest is not None else {}))
    finally:
        if fn(2, SignalSet(original).pointer(), None) or blocked() != original:
            raise ValueError("cannot restore signal mask")


# GNU x86-64 <fenv.h>. Pointer arguments refer to guarded fexcept_t,
# femode_t or fenv_t objects. All entrypoints return int.
FENV_SIGNATURES = {
    **dict.fromkeys(("fegetround", "fegetexcept"), ()),
    **dict.fromkeys(("fesetround", "feclearexcept", "feraiseexcept", "fetestexcept",
                     "fesetexcept", "feenableexcept", "fedisableexcept"), (c.c_int,)),
    **dict.fromkeys(("fegetexceptflag", "fesetexceptflag", "fetestexceptflag"), (c.c_void_p, c.c_int)),
    **dict.fromkeys(("fegetenv", "fesetenv", "feholdexcept", "feupdateenv",
                     "fegetmode", "fesetmode"), (c.c_void_p,)),
}


def fenv_state(data, prefix):
    """Decode defined fields only. Never load a candidate-written environment into the FPU."""
    if len(data) == 2:
        return {prefix + "flags": int.from_bytes(data, "little")}
    cw, = struct.unpack_from("<H", data)
    mxcsr, = struct.unpack_from("<I", data, len(data) - 4)
    fields = {"round": cw & 0xc00, "traps": ~cw & 0x3d,
              "sse_round": (mxcsr >> 3) & 0xc00, "sse_traps": ~(mxcsr >> 7) & 0x3d}
    if len(data) == 32:
        sw, = struct.unpack_from("<H", data, 4)
        fields["flags"] = (sw | mxcsr) & 0x3d
    return {prefix + key: value for key, value in fields.items()}


def fenv_inputs(name):
    # Integer argument, starting direction, sticky flags, enabled traps.
    # Only enable divide-by-zero when that flag is clear.
    down, up, invalid, div, overflow = 0x400, 0x800, 1, 4, 8
    if name == "fesetround":
        for arg in (0, down, up, down | up, 1, -1, down | 1, 0x1000):
            yield arg, up if arg == down else down, invalid, 0
    elif name == "fegetround":
        for rounding in (0, down, up, down | up):
            yield None, rounding, invalid, 0
    elif name in ("feenableexcept", "fedisableexcept", "fegetexcept"):
        yield None if name == "fegetexcept" else div, down, 0, 0 if name == "feenableexcept" else div
    elif name in ("fegetenv", "feholdexcept", "fegetmode"):
        yield None, down, invalid, div
    elif name in ("fesetenv", "feupdateenv", "fesetmode"):
        yield None, down, div, 0
    elif name in ("feraiseexcept", "fesetexcept"):
        for flag in (invalid, div, overflow, 16, 32):
            yield flag, down, invalid if flag != invalid else div, 0
    elif name in ("fesetexceptflag", "fetestexceptflag"):
        yield invalid | overflow, down, invalid | div, 0
    else:
        # Clear, test, or save a subset that includes a currently unset bit.
        yield div | overflow, down, invalid | div, 0


def fenv_cases(fn, ref, mode):
    name = fn.__name__
    snapshot = (c.c_uint32 * 8)()

    def checked(function, *args):
        if function(*args) != 0:
            raise ValueError(f"libm {function.__name__} setup failed")

    def prepare(rounding, flags, traps):
        checked(ref.fesetenv, c.c_void_p(-1))  # FE_DFL_ENV
        checked(ref.fesetround, rounding)
        checked(ref.feraiseexcept, flags)
        if traps:
            checked(ref.feenableexcept, traps)

    for seed in (0, 7777):
        for arg, rounding, flags, traps in fenv_inputs(name):
            # Use word-aligned storage with guards directly adjacent to
            # both ends, including the two-byte fexcept_t.
            args = () if arg is None else (arg,)
            width = 0
            if c.c_void_p in fn.argtypes:
                width = 2 if name.endswith("flag") else 8 if name.endswith("mode") else 32
                buf = (c.c_uint64 * 6)()
                c.memset(buf, 0xa5, c.sizeof(buf))
                ptr = c.byref(buf, 8)
                args = (ptr, *args)
                is_input = name.startswith(("feset", "fetest", "feupdate"))
                if is_input:
                    prepare(0x800, 8, 0)
                    if width == 2:
                        checked(ref.fegetexceptflag, ptr, 0x3d)
                    else:
                        checked(ref.fegetmode if width == 8 else ref.fegetenv, ptr)
                    original = bytes(buf)
            prepare(rounding, flags, traps)
            checked(ref.fegetenv, snapshot)
            before = bytes(snapshot)
            c.set_errno(seed)
            result = fn(*args)
            error = c.get_errno()
            checked(ref.fegetenv, snapshot)
            checked(ref.fesetenv, c.c_void_p(-1))
            row = dict(symbol=name, mode=mode, seed=seed, arg=arg, result=result, errno=error,
                       **fenv_state(before, "before_"), **fenv_state(bytes(snapshot), "after_"))
            if width:
                data = bytes(buf)
                row.update(width=width, guards=(data[:8] + data[8 + width:]).hex())
                if is_input:
                    row.update(unchanged=int(data == original), **fenv_state(original[8:8 + width], "input_"))
                else:
                    row.update(fenv_state(data[8:8 + width], "output_"))
            yield row


def fenv_observations(process, candidate, mode):
    if os.uname().machine != "x86_64":
        raise ValueError("unreviewed floating-point environment layout")
    # Resolve setup and state reads on the explicit libm handle even in
    # interposed arms. A broken candidate getter must not verify its setter.
    ref = c.CDLL("libm.so.6")
    anchor = provider(ref.cos, None, host_soname="libm.so.6")
    for name in ("fegetenv", "fesetenv", "fesetround", "feraiseexcept", "feenableexcept",
                 "fegetmode", "fegetexceptflag"):
        fn = getattr(ref, name)
        if provider(fn, None, host_soname="libm.so.6") != anchor:
            raise ValueError("mixed setup providers")
        fn.argtypes = FENV_SIGNATURES[name]
    saved = (c.c_uint32 * 8)()
    if ref.fegetenv(saved):
        raise ValueError("could not save floating-point environment")
    rows = {}
    try:
        for name, signature in FENV_SIGNATURES.items():
            try:
                fn = getattr(process, name)
                digest = provider(fn, candidate, host_soname="libm.so.6")
                fn.argtypes = signature
                rows[name] = dict(provider_sha256=digest, cases=list(fenv_cases(fn, ref, mode)))
            except (AttributeError, OSError, ValueError) as exc:
                rows[name] = dict(error=str(exc))
    finally:
        if ref.fesetenv(saved):
            raise ValueError("could not restore floating-point environment")
    return anchor, rows


def signatures():
    for stem in ("strto", "wcsto"):
        for prefix in ("", "__isoc23_"):
            for suffix, result in (("l", c.c_long), ("ul", c.c_ulong), ("ll", c.c_longlong),
                                   ("ull", c.c_ulonglong), ("imax", c.c_int64), ("umax", c.c_uint64)):
                yield prefix + stem + suffix, result
                if suffix not in ("imax", "umax"):
                    yield prefix + stem + suffix + "_l", result
        for suffix, result in (("f", c.c_float), ("d", c.c_double)):
            yield stem + suffix, result
            yield stem + suffix + "_l", result
        yield stem + "q", c.c_longlong
        yield stem + "uq", c.c_ulonglong
    yield "strfromf", c.c_float
    yield "strfromd", c.c_double
    for name in (*FILE_OPERATIONS, "posix_madvise", *TRANSFERS, "lseek", "lseek64", *MULTIBYTE,
                 *ADDRESS_SIGNATURES, *STRING_OPERATIONS, *SIGNAL_SETS, *SIGNAL_MASKS):
        yield name, None


def main():
    mode = os.environ.get("FRANKENLIBC_MODE", "glibc")
    candidate = os.environ.get("LD_PRELOAD")
    process = c.CDLL(None, use_errno=True)
    symbols = {}
    for name, result_type in signatures():
        try:
            function = getattr(process, name)
            digest = provider(function, candidate)
            if name in SIGNAL_SETS:
                cases = list(signal_set_cases(function))
            elif name in SIGNAL_MASKS:
                cases = list(signal_mask_cases(function))
            elif name in STRING_OPERATIONS:
                cases = list(string_cases(function))
            elif name in MULTIBYTE:
                cases = [dict(locale="C.UTF-8", **row) for row in multibyte(process, candidate, digest, function)]
            elif name in ADDRESS_SIGNATURES:
                cases = list(address_cases(function))
            elif name in FILE_OPERATIONS:
                cases = list(file_operations(function))
            elif name == "posix_madvise":
                cases = list(memory_advice(function))
            elif name in TRANSFERS:
                cases = list(transfers(function))
            elif name in ("lseek", "lseek64"):
                cases = list(seeks(function))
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
    # Never pass an opaque descriptor to a different provider. Resolve the
    # three entry points together before opening even the first descriptor.
    try:
        symbols.update(iconv_observations(process, candidate, mode))
    except (AttributeError, OSError, ValueError) as exc:
        for name in ("iconv_open", "iconv", "iconv_close"):
            symbols[name] = dict(error=str(exc))
    for family, fields in PTHREAD_ATTRIBUTES.items():
        names = ["init", "destroy", *(op + field for field in fields for op in ("get", "set"))]
        prefix = f"pthread_{family}_"
        try:
            symbols.update(pthread_attributes(process, candidate, mode, prefix, names, fields))
        except (AttributeError, OSError, ValueError) as exc:
            for name in names:
                symbols[prefix + name] = dict(error=str(exc))
    try:
        symbols.update(signal_attributes(process, candidate, mode))
    except (AttributeError, OSError, ValueError) as exc:
        for name in ("pthread_attr_setsigmask_np", "pthread_attr_getsigmask_np"):
            symbols[name] = dict(error=str(exc))
    symbols.update(pthread_sync_observations(process, candidate, mode))
    try:
        symbols.update(stdio_observations(process, candidate, mode))
    except (AttributeError, OSError, ValueError) as exc:
        for name in stdio_signatures():
            symbols[name] = dict(error=str(exc))
    try:
        libm_digest, observations = fenv_observations(process, candidate, mode)
        symbols.update(observations)
    except (AttributeError, OSError, ValueError) as exc:
        libm_digest = None
        for name in FENV_SIGNATURES:
            symbols[name] = dict(error=str(exc))
    # Last in this disposable process because these calls change TZ.
    symbols.update(calendar_observations(process, candidate, mode))
    arm = dict(mode=mode, pid=os.getpid(), symbols=symbols, libm_provider_sha256=libm_digest)
    if mode == "glibc":
        # Identify both mappings independently of the functions under test.
        arm["errno_provider_sha256"] = provider(process.__errno_location, None)
    print(json.dumps(arm))


def stdio_signatures():
    ptr, integer, size, offset = c.c_void_p, c.c_int, c.c_size_t, c.c_long
    signatures = {
        "fdopen": (ptr, integer, c.c_char_p), "fclose": (integer, ptr),
        "rewind": (None, ptr), "ungetc": (integer, integer, ptr),
    }
    for suffix in ("", "o", "o64"):
        signatures["fseek" + suffix] = (integer, ptr, offset, integer)
        signatures["ftell" + suffix] = (offset, ptr)
    for suffix in ("", "_unlocked"):
        for name in ("fileno", "fgetc", "getc", "fflush", "feof", "ferror"):
            signatures[name + suffix] = (integer, ptr)
        for name in ("fputc", "putc"):
            signatures[name + suffix] = (integer, integer, ptr)
        for name in ("fread", "fwrite"):
            signatures[name + suffix] = (size, ptr, size, size, ptr)
        signatures["clearerr" + suffix] = (None, ptr)
    return signatures


class StreamProbe:
    """Keep FILE pointers private to one provider. Save errno before any state queries."""

    def __init__(self, process, candidate, mode):
        self.mode = mode
        self.functions, self.rows = {}, {}
        for name, (result, *args) in stdio_signatures().items():
            fn = getattr(process, name)
            digest = provider(fn, candidate)
            fn.argtypes, fn.restype = args, result
            self.functions[name] = fn
            self.rows[name] = dict(provider_sha256=digest, cases=[])
        if len({row["provider_sha256"] for row in self.rows.values()}) != 1:
            raise ValueError("mixed stream providers")

    def call(self, name, *args, **inputs):
        if self.unlocked and name + "_unlocked" in self.functions:
            name += "_unlocked"
        function = self.functions[name]
        c.set_errno(self.seed)
        result = function(*args)
        saved = c.get_errno()
        if name == "fdopen":
            self.fp = result
            result = int(result is not None)
        elif name in ("fileno", "fileno_unlocked"):
            result = int(result == self.fd)
        row = dict(symbol=name, mode=self.mode, seed=self.seed, stream=self.stream,
                   unlocked=self.unlocked, result=result, errno=saved, **inputs)
        self.rows[name]["cases"].append(row)
        return row

    @contextmanager
    def opened(self, owner, stream, access):
        self.stream = stream
        self.fd = os.dup(owner)
        self.fp = None
        try:
            self.call("fdopen", self.fd, access, access=access.decode("ascii"))
            if not self.fp:
                raise ValueError(f"fdopen failed for {stream}")
            yield self.fp
        finally:
            if self.fp:
                row = self.call("fclose", self.fp)
                try:
                    os.fstat(self.fd)
                except OSError as exc:
                    row["closed"] = int(exc.errno == errno.EBADF)
                else:
                    row["closed"] = 0
                    os.close(self.fd)
                if stream == "memfd":
                    row.update(file_state(owner))
            else:
                os.close(self.fd)

    def regular(self, owner, fp):
        self.call("fileno", fp)
        self.call("ftell", fp, step="opened")
        self.call("fgetc", fp, step="high_byte")
        self.call("getc", fp, step="last_byte")
        self.call("fgetc", fp, step="eof")
        self.call("feof", fp, step="eof")
        self.call("ferror", fp, step="eof")
        pushed = self.call("ungetc", 255, fp, byte=255)
        self.call("feof", fp, step="pushback")
        pushed["readback"] = self.call("getc", fp, step="pushback")["result"]

        seek = self.call("fseek", fp, 0, os.SEEK_SET, offset=0, whence=os.SEEK_SET)
        seek["position"] = self.call("ftell", fp, step="seek")["result"]
        for count in (0, 3):
            dest = c.create_string_buffer(b"\xa5" * 8, 8)
            row = self.call("fread", c.byref(dest, 1), 2, count, fp, size=2, count=count)
            row["buffer"] = bytes(dest).hex()
        self.call("feof", fp, step="short")
        cleared = self.call("clearerr", fp)
        cleared["eof"] = self.call("feof", fp, step="cleared")["result"]
        for suffix, offset, whence in (("o", -2, os.SEEK_END), ("o64", (1 << 32) + 3, os.SEEK_SET)):
            seek = self.call("fseek" + suffix, fp, offset, whence, offset=offset, whence=whence)
            seek["position"] = self.call("ftell" + suffix, fp)["result"]
        rewind = self.call("rewind", fp)
        rewind["position"] = self.call("ftell", fp, step="rewind")["result"]
        if rewind["position"] != 0:
            raise ValueError("stream did not rewind before write")

        # Inspect the retained descriptor after synchronization. No assumptions
        # about buffer capacity or how soon a provider performs the write.
        def verify_write(row):
            flush = self.call("fflush", fp, after=row["symbol"], count=row.get("count", 1))
            flush.update(file_state(owner))
            row["flushed"] = flush["buffer"]

        source = c.create_string_buffer(b"\xa5\0\xffQ\n\xa5", 6)
        for count in (0, 2):
            write = self.call("fwrite", c.byref(source, 1), 2, count, fp, size=2, count=count)
            write["source"] = bytes(source).hex()
            write["position"] = self.call("ftell", fp, step="write", count=count)["result"]
            verify_write(write)
        verify_write(self.call("fputc", 197, fp, byte=197))
        verify_write(self.call("putc", 346, fp, byte=346))
        self.call("putc", 33, fp, byte=33)  # fclose must publish this byte.

    def pipe(self, fp, writer):
        self.call("fseek", fp, 0, os.SEEK_SET, offset=0, whence=os.SEEK_SET)
        self.call("ftell", fp, step="pipe")
        self.call("fgetc", fp, step="empty")
        self.call("feof", fp, step="empty")
        self.call("ferror", fp, step="empty")
        cleared = self.call("clearerr", fp)
        cleared["error"] = self.call("ferror", fp, step="cleared")["result"]
        os.write(writer, b"X")
        self.call("getc", fp, step="retry")

    def full_pipe(self, writer):
        import fcntl

        # With the reader still open and no free space the pending byte
        # must fail with EAGAIN instead of SIGPIPE. Use separate streams
        # for errors first observed at fflush and first observed at fclose.
        capacity = fcntl.fcntl(writer, fcntl.F_GETPIPE_SZ)
        if os.write(writer, b"x" * capacity) != capacity:
            raise ValueError("could not fill nonblocking pipe")
        for action in ("flush", "close"):
            with self.opened(writer, "full_" + action, b"w") as fp:
                write = self.call("fputc", 88, fp, byte=88)
                if action == "flush":
                    row = self.call("fflush", fp, after=write["symbol"], count=1)
                    row["error"] = self.call("ferror", fp, step="failed_flush")["result"]


def stdio_observations(process, candidate, mode):
    probe = StreamProbe(process, candidate, mode)
    for seed in (0, 7777):
        probe.seed = seed
        for unlocked in (0, 1):
            probe.unlocked = unlocked
            probe.stream = "invalid"
            probe.call("fdopen", -1, b"r", access="r")
            with file_operand("memfd") as owner, probe.opened(owner, "memfd", b"r+") as fp:
                probe.regular(owner, fp)
            reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
            try:
                with probe.opened(reader, "pipe", b"r") as fp:
                    probe.pipe(fp, writer)
                probe.full_pipe(writer)
            finally:
                os.close(reader)
                os.close(writer)
    return probe.rows


def iconv_steps(convert, descriptor, data, steps, seed):
    # Eight guard bytes on each side of an aligned eight-byte window.
    if len(data) > 8 or any(not 0 <= size <= 8 for _, size in steps):
        raise ValueError("iconv operand exceeds guarded window")
    src = (c.c_uint64 * 3)()
    start = c.addressof(src) + 8
    c.memset(src, 0xa5, c.sizeof(src))
    c.memmove(start, data, len(data))
    ip, left = c.c_void_p(start), c.c_size_t(len(data))
    for step, size in steps:
        if step == "restart":
            ip.value, left.value = start, len(data)
        flush = step == "flush"
        # A corrupt returned cursor must never become the next call's input.
        if not flush and (not ip.value or not start <= ip.value <= start + len(data)
                          or ip.value + left.value != start + len(data)):
            raise ValueError("invalid iconv input progress")
        dest = (c.c_uint64 * 3)()
        output = c.addressof(dest) + 8
        c.memset(dest, 0xa5, c.sizeof(dest))
        op, room = c.c_void_p(output), c.c_size_t(size)
        inbuf = (None, None) if flush else (c.byref(ip), c.byref(left))
        c.set_errno(seed)
        result = convert(descriptor, *inbuf, c.byref(op), c.byref(room))
        saved = c.get_errno()
        yield dict(step=step, capacity=size, result=result, errno=saved,
                   in_cursor=None if flush or ip.value is None else ip.value - start,
                   in_left=None if flush else left.value, source=bytes(src).hex(),
                   out_cursor=None if op.value is None else op.value - output,
                   out_left=room.value, buffer=bytes(dest).hex())


def iconv_observations(process, candidate, mode):
    create, convert, close = process.iconv_open, process.iconv, process.iconv_close
    digest = provider(create, candidate)
    if any(provider(fn, candidate) != digest for fn in (convert, close)):
        raise ValueError("mixed iconv providers")
    cursor, count = c.POINTER(c.c_void_p), c.POINTER(c.c_size_t)
    create.argtypes, create.restype = (c.c_char_p, c.c_char_p), c.c_void_p
    convert.argtypes, convert.restype = (c.c_void_p, cursor, count, cursor, count), c.c_size_t
    close.argtypes, close.restype = (c.c_void_p,), c.c_int
    rows = {name: [] for name in ("iconv_open", "iconv", "iconv_close")}
    # The same sequence runs against all three providers. Only a failed
    # open skips conversion and close. A reset is a real NULL-input call.
    once = (("convert", 8),)
    shifted = (*once, ("flush", 8))
    for source, target, data, steps in (
        ("UTF-8", "UTF-16LE", b"AB", once),
        ("ISO-8859-1", "UTF-8", b"H\xe9", (("convert", 4),)),
        ("UTF-16LE", "UTF-8", b"\xac\x20", (("convert", 4),)),
        ("UTF-8", "UTF-16LE", b"AB", (("convert", 3), ("retry", 8))),
        ("UTF-8", "UTF-16LE", b"A\xf0\x9f\x8c\x8d", (("convert", 5), ("retry", 4))),
        ("UTF-8", "UTF-16LE", b"A\xc3(", once),
        ("UTF-8", "UTF-16LE", b"A\xe2\x82", once),
        ("UTF-8", "UTF-32", b"A", (("convert", 4), ("retry", 4), ("flush", 8), ("restart", 8))),
        ("CP932", "UTF-8", b"\xb1", once),
        ("EUC-JP", "UTF-8", b"\x8e\xb1", once),
        ("BIG5", "UTF-8", b"HK", (("convert", 4),)),
        ("KOI8-R", "UTF-8", b"\xc1", (("convert", 4),)),
        ("NONEXISTENT-ENCODING", "UTF-8", b"", ()),
        ("ISO-2022-JP", "UTF-8", b"\x1b$B$\x22", once),
        ("UTF-8", "ISO-2022-JP", b"\xe3\x81\x82", shifted),
        ("UTF-7", "UTF-8", b"+AKM-", once),
        ("UTF-8", "UTF-7", b"\xc2\xa3", shifted),
        ("UTF-8", "UTF-7-IMAP", b"\xc2\xa3", (*once, ("flush", 1), ("flush", 2))),
    ):
        policy = source in ("ISO-2022-JP", "UTF-7") or target in ("ISO-2022-JP", "UTF-7")
        for seed in (0, 7777):
            context = dict(mode=mode, seed=seed, fromcode=source, tocode=target, input=data.hex(),
                           basis="policy" if policy and mode == "hardened" else "host")
            c.set_errno(seed)
            descriptor = create(target.encode("ascii"), source.encode("ascii"))
            saved = c.get_errno()
            if descriptor is None:
                raise ValueError("null iconv descriptor")
            failed = descriptor == c.c_void_p(-1).value
            rows["iconv_open"].append(dict(context, result="error" if failed else "descriptor", errno=saved))
            if failed:
                continue
            try:
                for step in iconv_steps(convert, descriptor, data, steps, seed):
                    rows["iconv"].append(dict(context, **step))
            finally:
                c.set_errno(seed)
                result = close(descriptor)
                saved = c.get_errno()
                rows["iconv_close"].append(dict(context, result=result, errno=saved))
    for name, cases in rows.items():
        for row in cases:
            row["symbol"] = name
    return {name: dict(provider_sha256=digest, cases=cases) for name, cases in rows.items()}


# Group only operations with the same argument order and observable effects.
# The verifier owns a separate symbol list and its own expected byte images.
STRING_OPERATIONS = {
    name: stem for stem in ("memcpy", "mempcpy", "memmove", "memset", "memchr", "memcmp")
    for name in (stem, "w" + stem)
}
STRING_OPERATIONS.update({
    prefix + suffix: "str" + suffix
    for prefix in ("str", "wcs")
    for suffix in ("len", "nlen", "cpy", "ncpy", "lcpy", "cat", "ncat", "lcat", "cmp", "ncmp",
                   "chr", "rchr", "chrnul", "str", "pbrk", "spn", "cspn")
})
STRING_OPERATIONS.update({name: name for name in (
    "bcmp", "bzero", "explicit_bzero", "bcopy", "memrchr", "memccpy", "memmem", "stpcpy", "stpncpy",
)})
STRING_OPERATIONS.update(wcpcpy="stpcpy", wcpncpy="stpncpy")


def string_cases(function):
    """Keep pointers raw through errno capture. Never dereference a returned address."""
    name = function.__name__
    op = STRING_OPERATIONS[name]
    wide = name.startswith("w")
    unit = c.c_int32 if wide else c.c_ubyte
    width = c.sizeof(unit)
    ptr, integer, size = c.c_void_p, c.c_int, c.c_size_t
    high = 0x1f642 if wide else 0xe9
    text = (65, high, 65, 0, 66, 0)
    prefix = (88, 89, 0)
    boundary = 32 // width
    pattern = (*range(boundary), high, 0)

    def observe(returns, left, *arguments, right=()):
        # A pointer is an element index, a scalar is a (C type, value) pair.
        # Put both operands in one guarded allocation for overlapping moves.
        function.restype = returns
        function.argtypes = tuple(ptr if isinstance(arg, int) else arg[0] for arg in arguments)
        for seed in (0, 7777):
            stride = 48 if max(len(left), len(right)) > 16 else 16
            block = (unit * (2 * stride))()
            c.memset(block, 0xa5, c.sizeof(block))
            block[1:1 + len(left)] = left
            block[stride + 1:stride + 1 + len(right)] = right
            base = c.addressof(block) + width
            actual = [base + arg * width if isinstance(arg, int) else arg[1] for arg in arguments]
            fields = {f"arg{i}": value - base if kind is ptr else value
                      for i, (kind, value) in enumerate(zip(function.argtypes, actual))}
            before = bytes(block).hex()
            c.set_errno(seed)
            result = function(*actual)
            saved = c.get_errno()
            after = bytes(block).hex()
            if returns is ptr and result is not None:
                result -= base
            elif returns is integer:
                # Only the sign is specified for comparisons, and bcmp
                # specifies only equality versus inequality.
                result = int(result != 0) if op == "bcmp" else (result > 0) - (result < 0)
            yield dict(width=width, seed=seed, input=before, buffer=after, result=result, errno=saved, **fields)

    if op in ("memcpy", "mempcpy"):
        for n in (0, 5):
            yield from observe(ptr, (), 0, 16, (size, n), right=text)
        stride = 48 if len(pattern) > 16 else 16
        for n in (boundary - 1, boundary, boundary + 1):
            yield from observe(ptr, (), 0, stride, (size, n), right=pattern)
    elif op in ("memmove", "bcopy"):
        for dst, src, n in ((1, 0, 5), (0, 1, 5), (0, 0, 6), (0, 1, 0),
                            (1, 0, boundary + 1), (0, 1, boundary + 1)):
            data = pattern if n > 6 else text
            if op == "bcopy":
                yield from observe(None, data, src, dst, (size, n))
            else:
                yield from observe(ptr, data, dst, src, (size, n))
    elif op in ("memset", "explicit_bzero", "bzero"):
        for n in (0, 4):
            if op == "memset":
                yield from observe(ptr, text, 1, (integer, 0x1e9), (size, n))
            else:
                yield from observe(None, text, 1, (size, n))
    elif op in ("memchr", "memrchr"):
        for value, n in ((65, 0), (65, 5), (high, 2), (66, 4), (66, 5)):
            yield from observe(ptr, text, 0, (integer, value), (size, n))
        for n in (boundary, boundary + 1):
            yield from observe(ptr, pattern, 0, (integer, high), (size, n))
    elif op == "memccpy":
        for value, n in ((65, 0), (0, 5), (88, 5)):
            yield from observe(ptr, (), 0, 16, (integer, value), (size, n), right=text)
    elif op == "memmem":
        for n, length in ((5, 0), (5, 3), (4, 3)):
            yield from observe(ptr, text, 0, (size, n), 16, (size, length), right=(65, 0, 66))
    elif op in ("memcmp", "bcmp", "strncmp", "strcmp"):
        for n in ((None,) if op == "strcmp" else (0, 1, 2, 5)):
            count = () if n is None else ((size, n),)
            for other in (text, (65, 66, 65, 0, 66), (65, high, 65, 0, 90), (66, high, 65, 0, 66)):
                yield from observe(integer, text, 0, 16, *count, right=other)
    elif op == "strlen":
        for start in (0, 3):
            yield from observe(size, text, start)
    elif op == "strnlen":
        for n in (0, 2, 5):
            yield from observe(size, text, 0, (size, n))
    elif op in ("strcpy", "stpcpy", "strcat"):
        for source in (text, (0,)):
            yield from observe(ptr, prefix, 0, 16, right=source)
    elif op in ("strncpy", "stpncpy", "strncat", "strlcpy", "strlcat"):
        for n in (0, 2, 4, 8):
            yield from observe(size if op.startswith("strl") else ptr, prefix, 0, 16, (size, n), right=text)
    elif op in ("strchr", "strrchr", "strchrnul"):
        for value in (65, high, 0, 66):
            yield from observe(ptr, text, 0, (integer, value))
    elif op in ("strstr", "strpbrk", "strspn", "strcspn"):
        for key in ((0,), (high, 65, 0), (66, 0), (high, 0)):
            yield from observe(size if op in ("strspn", "strcspn") else ptr, text, 0, 16, right=key)
    else:
        raise ValueError(f"unhandled string operation {name}")


PTHREAD_ATTRIBUTES = {
    "attr": ("detachstate", "inheritsched", "schedpolicy", "scope"),
    "mutexattr": ("type", "protocol", "prioceiling", "pshared", "robust"),
    "rwlockattr": ("kind_np", "pshared"),
    "condattr": ("clock", "pshared"),
    "barrierattr": ("pshared",),
}


class PthreadProbe:
    """Bind all users of an opaque object to one DSO before initializing it."""

    def __init__(self, process, candidate, mode, prefix, width, signatures, *, peer=None):
        if os.uname().machine not in ("x86_64", "aarch64"):
            raise ValueError(f"unreviewed pthread layout: {os.uname().machine}")
        self.process, self.candidate = process, candidate
        self.peer = peer
        self.mode, self.width = mode, width
        self.functions, self.rows = {}, {}
        for op, args in signatures.items():
            name = prefix + op
            fn = getattr(process, name)
            digest = provider(fn, candidate)
            fn.argtypes, fn.restype = (c.c_void_p, *args), c.c_int
            self.functions[op] = fn
            self.rows[name] = dict(provider_sha256=digest, cases=[])
        digests = {row["provider_sha256"] for row in self.rows.values()}
        if len(digests) != 1:
            raise ValueError(f"{prefix} mixed pthread providers")
        self.digest = digests.pop()

    def companion(self, prefix, width, signatures):
        helper = PthreadProbe(self.process, self.candidate, self.mode, prefix, width, signatures)
        if helper.digest != self.digest:
            raise ValueError(f"{prefix} mixed pthread providers")
        return helper

    def reset(self, seed):
        self.seed = seed
        self.storage = (c.c_uint64 * (2 + (self.width + 7) // 8))()
        c.memset(self.storage, 0xa5, c.sizeof(self.storage))
        self.ptr = c.byref(self.storage, 8)

    def call(self, op, *args, **inputs):
        fn = self.functions[op]
        c.set_errno(self.seed)
        result = fn(self.ptr, *args)
        saved = c.get_errno()
        data = bytes(self.storage)
        guard = data[:8] + data[8 + self.width:16 + self.width]
        row = dict(symbol=fn.__name__, mode=self.mode, seed=self.seed, result=result, errno=saved,
                   guard=guard.hex(), **inputs)
        self.rows[fn.__name__]["cases"].append(row)
        return row

    def try_from_peer(self, op, **inputs):
        """The owner keeps its lock until the nonblocking attempt finishes."""
        from threading import get_native_id

        owner = get_native_id()

        def attempt():
            return self.call(op, peer=int(get_native_id() != owner), **inputs)

        return self.peer.submit(attempt).result()


def pthread_sync_observations(process, candidate, mode):
    from concurrent.futures import ThreadPoolExecutor

    symbols = {}
    with ThreadPoolExecutor(max_workers=1) as peer:
        for family, (width, operations, exercise) in PTHREAD_SYNC.items():
            prefix = f"pthread_{family}_"
            try:
                probe = PthreadProbe(process, candidate, mode, prefix, width, operations, peer=peer)
                for seed in (0, 7777):
                    exercise(probe, seed)
                symbols.update(probe.rows)
            except (AttributeError, OSError, RuntimeError, ValueError) as exc:
                for op in operations:
                    symbols[prefix + op] = dict(error=str(exc))
    return symbols


def pthread_barriers(probe, seed):
    for count in (0, 1, 2, 0x7fff_fffe, 0x7fff_ffff, 0x8000_0000, 0xffff_ffff):
        probe.reset(seed)
        before = bytes(probe.storage)
        row = probe.call("init", None, count, count=count)
        row["changed"] = int(bytes(probe.storage) != before)
        if row["result"] != 0:
            continue
        if count == 1:
            for cycle in (1, 2):
                probe.call("wait", count=count, cycle=cycle)
        if count in (1, 2, 0x7fff_fffe):
            probe.call("destroy", count=count)
        else:
            # Clean up an unexpected success without attributing the
            # initializer's extra cases to a correct destroy operation.
            probe.functions["destroy"](probe.ptr)


def deadline_call(probe, op, *args, clock=None, nanos=0, **inputs):
    # An absolute zero deadline is already in the past on both clocks.
    # Bracket the LP64 timespec and check it remains a read-only operand.
    times = (c.c_long * 4)(12345, 0, nanos, 67890)
    before = bytes(times)
    if clock is not None:
        args = (*args, clock)
    row = probe.call(op, *args, c.byref(times, 8), clock=clock, sec=0, nsec=nanos, **inputs)
    row["deadline_changed"] = int(bytes(times) != before)
    return row


def init_mutex(mutex, seed, kind):
    # Explicit NORMAL, RECURSIVE or ERRORCHECK attributes avoid relying on
    # the implementation's default recursive-lock and ownership behavior.
    width = 8 if os.uname().machine == "aarch64" else 4
    attrs = mutex.companion("pthread_mutexattr_", width, {
        "init": (), "settype": (c.c_int,), "destroy": (),
    })
    attrs.reset(seed)
    mutex.reset(seed)
    if attrs.call("init")["result"]:
        raise ValueError("mutex attribute initialization failed")
    try:
        if attrs.call("settype", kind)["result"]:
            raise ValueError("mutex type selection failed")
        return mutex.call("init", attrs.ptr, kind=kind)["result"]
    finally:
        attrs.call("destroy")


def pthread_mutexes(probe, seed):
    def attempts(kind, held):
        requests = [("trylock", None), ("timedlock", None), ("clocklock", 1)]
        if not held:
            requests.append(("clocklock", 2))  # Unsupported CPU clock.
        for op, clock in requests:
            if op == "trylock":
                row = probe.call(op, kind=kind, held=held)
            else:
                row = deadline_call(probe, op, clock=clock, kind=kind, held=held)
            if row["result"] == 0 and probe.call("unlock", kind=kind, after=op)["result"]:
                return False
        return True

    for kind in (0, 1, 2):
        if init_mutex(probe, seed, kind):
            continue
        if probe.call("lock", kind=kind)["result"]:
            continue
        if not attempts(kind, 1):
            return
        if probe.try_from_peer("trylock", kind=kind, held=1)["result"] == 0:
            return
        if probe.call("unlock", kind=kind, after="lock")["result"]:
            return
        if kind == 2:
            probe.call("unlock", kind=kind, after="released")
        if kind == 0 and not attempts(kind, 0):
            return
        probe.call("destroy", kind=kind)


def pthread_rwlocks(probe, seed):
    probe.reset(seed)
    if probe.call("init", None)["result"]:
        return
    # Two read acquisitions require two releases. A writer must stay
    # excluded through the first release and succeed after the second.
    for op, state in (("rdlock", "free"), ("tryrdlock", "one_reader"),
                      ("trywrlock", "two_readers"), ("unlock", "two_readers"),
                      ("trywrlock", "one_reader"), ("unlock", "one_reader"),
                      ("trywrlock", "free"), ("tryrdlock", "writer"),
                      ("unlock", "trywrlock"), ("wrlock", "free"), ("unlock", "wrlock")):
        blocked = (op == "trywrlock" and state != "free") or state == "writer"
        invoke = probe.try_from_peer if blocked else probe.call
        row = invoke(op, state=state)
        if (row["result"] != 0) != blocked:
            return  # Do not continue with an unknown lock state.
    for side in ("rd", "wr"):
        for prefix, clock, nanos in (("timed", None, 0), ("timed", None, 10**9),
                                     ("clock", 1, 0), ("clock", 2, 0)):
            op = prefix + side + "lock"
            row = deadline_call(probe, op, clock=clock, nanos=nanos)
            if row["result"] == 0 and probe.call("unlock", state=op)["result"]:
                return
    probe.call("destroy")


def pthread_spins(probe, seed):
    probe.reset(seed)
    if probe.call("init", 0, pshared=0)["result"]:
        return
    # Never attempt a second spin acquisition from its owner.
    for op in ("trylock", "lock"):
        if probe.call(op)["result"]:
            return
        if probe.try_from_peer("trylock", after=op)["result"] == 0:
            return
        if probe.call("unlock", after=op)["result"]:
            return
    probe.call("destroy")


def pthread_conditions(probe, seed):
    mutex = probe.companion("pthread_mutex_", MUTEX_BYTES, {
        "init": (c.c_void_p,), "lock": (), "unlock": (), "destroy": (),
    })
    if init_mutex(mutex, seed, 2):
        raise ValueError("condition mutex initialization failed")
    probe.reset(seed)
    if probe.call("init", None)["result"]:
        mutex.call("destroy")
        return
    probe.call("signal")
    probe.call("broadcast")
    for op, clock, nanos in (("timedwait", None, 0), ("timedwait", None, 10**9),
                             ("clockwait", 1, 0), ("clockwait", 2, 0), ("clockwait", 0, 10**9)):
        if mutex.call("lock")["result"]:
            raise ValueError("condition mutex lock failed")
        row = deadline_call(probe, op, mutex.ptr, clock=clock, nanos=nanos, kind=2)
        # ERRORCHECK makes the required reacquisition externally observable.
        released = mutex.call("unlock")
        row.update(post_unlock=released["result"], mutex_guard=released["guard"])
        if released["result"]:
            return
    probe.call("destroy")
    mutex.call("destroy")


# GNU LP64 pthreadtypes-arch.h. Signatures omit the first (object) pointer.
MUTEX_BYTES = 48 if os.uname().machine == "aarch64" else 40
PTHREAD_SYNC = {
    "barrier": (32, {"init": (c.c_void_p, c.c_uint), "wait": (), "destroy": ()}, pthread_barriers),
    "mutex": (MUTEX_BYTES, {
        "init": (c.c_void_p,), "lock": (), "trylock": (), "timedlock": (c.c_void_p,),
        "clocklock": (c.c_int, c.c_void_p), "unlock": (), "destroy": (),
    }, pthread_mutexes),
    "rwlock": (56, {
        "init": (c.c_void_p,), "rdlock": (), "wrlock": (), "tryrdlock": (), "trywrlock": (),
        "timedrdlock": (c.c_void_p,), "timedwrlock": (c.c_void_p,),
        "clockrdlock": (c.c_int, c.c_void_p), "clockwrlock": (c.c_int, c.c_void_p),
        "unlock": (), "destroy": (),
    }, pthread_rwlocks),
    "spin": (4, {"init": (c.c_int,), "trylock": (), "lock": (), "unlock": (), "destroy": ()}, pthread_spins),
    "cond": (48, {
        "init": (c.c_void_p,), "signal": (), "broadcast": (), "timedwait": (c.c_void_p, c.c_void_p),
        "clockwait": (c.c_void_p, c.c_int, c.c_void_p), "destroy": (),
    }, pthread_conditions),
}


def signal_attributes(process, candidate, mode):
    """Distinguish an explicitly empty mask from no configured mask."""
    width = 56 if os.uname().machine == "x86_64" else 64
    prefix = "pthread_attr_"
    probe = PthreadProbe(process, candidate, mode, prefix, width, {
        "init": (), "destroy": (), "getsigmask_np": (c.c_void_p,), "setsigmask_np": (c.c_void_p,),
    })
    for seed in (0, 7777):
        probe.reset(seed)
        if probe.call("init")["result"]:
            raise ValueError("cannot initialize signal mask attributes")
        try:
            for step, word in (("default", None), ("set", 0x8000000180000200), ("empty", 0), ("clear", None)):
                write = None
                if step != "default":
                    src = SignalSet(word, 0x33) if word is not None else None
                    write = probe.call("setsigmask_np", src.pointer() if src else None, step=step, input=word)
                    if src is not None:
                        write["input_intact"] = int(bytes(src) == bytes(SignalSet(word, 0x33)))
                        # A setter has to retain its own copy.
                        c.memset(c.byref(src), 0x77, c.sizeof(src))
                dst = SignalSet(0x55)
                read = probe.call("getsigmask_np", dst.pointer(), step=step, input=word)
                read.update({"mask_" + key: value for key, value in dst.output().items()})
                if write is not None:
                    write["readback_result"] = read["result"]
                    if read["result"] == 0:
                        write["readback"] = dst.word
                        write["readback_tail"] = bytes(dst.tail).hex()
        finally:
            if probe.call("destroy")["result"]:
                raise ValueError("cannot destroy signal mask attributes")
    # The main pthread suite already records the two lifecycle operations.
    return {prefix + op: probe.rows[prefix + op] for op in ("getsigmask_np", "setsigmask_np")}


def pthread_attributes(process, candidate, mode, prefix, names, fields):
    signatures = {op: () for op in names}
    for field in fields:
        signatures["set" + field] = (c.c_int,)
        signatures["get" + field] = (c.POINTER(c.c_int),)

    # GNU LP64 pthreadtypes-arch.h. Guard the public extent, never compare
    # private flags or padding between implementations.
    arch = os.uname().machine
    if prefix == "pthread_attr_":
        width = 56 if arch == "x86_64" else 64
    else:
        width = 8 if arch == "aarch64" or prefix == "pthread_rwlockattr_" else 4

    probe = PthreadProbe(process, candidate, mode, prefix, width, signatures)
    call = probe.call

    def read(field, step, operand=None):
        output = (c.c_int * 3)()
        c.memset(output, 0xa5, c.sizeof(output))
        slot = c.cast(c.byref(output, c.sizeof(c.c_int)), c.POINTER(c.c_int))
        row = call("get" + field, slot, step=step, input=operand)
        row.update(value=output[1], output_guard=(bytes(output)[:4] + bytes(output)[8:]).hex())
        return output[1]

    def write(field, operand):
        row = call("set" + field, operand, input=operand)
        row["readback"] = read(field, "after", operand)

    for seed in (0, 7777):
        probe.reset(seed)
        if call("init")["result"] != 0:
            continue
        try:
            for field in fields:
                read(field, "default")
            for field in fields:
                for operand in (1, 2, 3, 99, 32767):
                    write(field, operand)
            # A setter that loses a different field can pass its own readback.
            for field in fields:
                read(field, "combined")
            for field in fields:
                write(field, 0)
        finally:
            call("destroy")
    return probe.rows


class Tm(c.Structure):
    _fields_ = [(name, c.c_int) for name in (
        "sec", "min", "hour", "mday", "mon", "year", "wday", "yday", "isdst"
    )] + [("gmtoff", c.c_long), ("zone", c.c_char_p)]

    def fields(self):
        # Ignore ABI padding and compare the abbreviation, never its address.
        values = {key: getattr(self, key) for key, _ in self._fields_}
        if values["zone"] is not None:
            values["zone"] = values["zone"].decode("ascii")
        return values


def calendar_inputs(name, eastern):
    if name.startswith("asctime"):
        if not eastern:
            for year in (70, 8100, 2147481747, 2147481748):
                yield Tm(0, 0, 0, 1, 0, year, 4)
    elif name in ("timegm", "mktime", "timelocal"):
        if eastern:
            # Both occurrences of 01:30 on the day the clocks go back.
            for dst in (1, 0):
                yield Tm(0, 30, 1, 3, 10, 124, -1, -1, dst)
        else:
            yield Tm(59, 59, 23, 31, 11, 69, -1, -1, -1)
            yield Tm(0, 0, 0, 30, 1, 100, -1, -1, -1)
    elif eastern:
        yield from (1710053999, 1710054000)
    else:
        yield from (0, -1, 951782400, 2**63 - 1, -(2**63))
        if name.startswith("ctime"):
            yield from (253402300800, 67767976233532800)


def calendar_cases(fn, tzset):
    name = fn.__name__
    if name == "difftime":
        fn.restype, fn.argtypes = c.c_double, (c.c_long, c.c_long)
        for end, start in ((0, 0), (2**53 + 1, 2**53), (-2**53 - 1, -2**53),
                           (2**63 - 1, -(2**63)), (-(2**63), 2**63 - 1)):
            for seed in (0, 7777):
                c.set_errno(seed)
                result = fn(end, start)
                saved = c.get_errno()
                bits = int.from_bytes(struct.pack(">d", result), "big")
                yield dict(seed=seed, end=end, start=start, result=bits, errno=saved)
        return

    normalizes = name in ("timegm", "mktime", "timelocal")
    text = name.startswith(("asctime", "ctime"))
    reentrant = name.endswith("_r")
    fn.restype = c.c_long if normalizes else c.c_void_p
    fn.argtypes = (c.c_void_p,) * (2 if reentrant else 1)
    width = 26 if text else c.sizeof(Tm)
    for tz in ("UTC0", "EST5EDT,M3.2.0/2,M11.1.0/2"):
        os.environ["TZ"] = tz
        tzset()
        for value in calendar_inputs(name, tz != "UTC0"):
            for seed in (0, 7777):
                row = dict(seed=seed, tz=tz)
                # The writable area starts at an aligned offset. Keep the
                # trailing sentinel immediately after the 26 or 56 bytes.
                storage = (c.c_uint64 * (2 + (width + 7) // 8))()
                c.memset(storage, 0xa5, c.sizeof(storage))
                dst = c.addressof(storage) + 8
                if isinstance(value, Tm):
                    if normalizes:
                        c.memmove(dst, c.byref(value), width)
                        arg = Tm.from_buffer(storage, 8)
                    else:
                        arg = Tm.from_buffer_copy(value)
                    row.update({"in_" + k: v for k, v in arg.fields().items()})
                else:
                    arg = c.c_long(value)
                    row["epoch"] = value
                    if reentrant and not text:
                        # Leave an unwritten zone pointer safely readable.
                        Tm.from_buffer(storage, 8).zone = None
                args = (c.byref(arg), dst) if reentrant else (c.byref(arg),)
                c.set_errno(seed)
                result = fn(*args)
                row["errno"] = c.get_errno()
                if reentrant or normalizes:
                    data = bytes(storage)
                    row["guard"] = (data[:8] + data[8 + width:16 + width]).hex()
                if normalizes:
                    row["result"] = result
                    # -1 is a valid epoch for the pre-1970 case.
                    row.update(arg.fields())
                elif result is None:
                    # Contents inside a failed output buffer are unspecified.
                    row["result"] = 0
                elif reentrant and result != dst:
                    row["result"] = -1
                elif text:
                    if reentrant:
                        # A missing NUL must be observable without walking past dst.
                        body, nul, _ = data[8:8 + width].partition(b"\0")
                        output = body + nul
                    else:
                        output = c.string_at(result) + b"\0"
                    row.update(result=1, text=output.hex())
                else:
                    row.update(result=1, **Tm.from_address(result).fields())
                yield row


def calendar_observations(process, candidate, mode):
    rows = {}
    for name in ("gmtime", "gmtime_r", "__gmtime_r", "localtime", "localtime_r",
                 "mktime", "timelocal", "timegm", "difftime", "asctime", "asctime_r", "ctime", "ctime_r"):
        try:
            fn = getattr(process, name)
            digest = provider(fn, candidate)
            tzset = None
            if name != "difftime":
                tzset = process.tzset
                if provider(tzset, candidate) != digest:
                    raise ValueError("mixed calendar providers")
                tzset.argtypes, tzset.restype = (), None
            cases = [dict(symbol=name, mode=mode, **row) for row in calendar_cases(fn, tzset)]
            rows[name] = dict(provider_sha256=digest, cases=cases)
        except (AttributeError, OSError, ValueError) as exc:
            rows[name] = dict(error=str(exc))
    return rows


if __name__ == "__main__":
    main()
