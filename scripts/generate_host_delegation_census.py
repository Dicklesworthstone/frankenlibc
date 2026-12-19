#!/usr/bin/env python3
"""Generate the bd-smp21.1 host-delegation census artifact.

The census is source-derived and deterministic: it scans ABI Rust sources for
host resolver/delegate primitives, then propagates those through local helper
calls to exported ABI entrypoints.
"""

from __future__ import annotations

import argparse
from collections import deque
from functools import lru_cache
import hashlib
import importlib.util
import json
import os
import re
import textwrap
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "host_delegation_census.v1"
BEAD_ID = "bd-smp21.1"
DETECTOR_VERSION = 28

PROFILE_INTERPOSE = "interpose-release-linux-x86_64"
PROFILE_STANDALONE = "standalone-release-linux-x86_64"
PROFILE_STANDALONE_REPLACE = "standalone-replace-release-linux-x86_64"
PROFILE_STANDALONE_REPLACE_AARCH64 = "standalone-replace-release-linux-aarch64"

REQUIRED_ANCHORS = [
    "__libc_start_main",
    "dladdr",
    "dlclose",
    "dl_iterate_phdr",
    "dlopen",
    "dlsym",
    "pthread_create",
    "pthread_detach",
    "pthread_join",
]

THREAD_RAW_SYMBOLS = {
    "cancel": "pthread_cancel",
    "clockjoin_np": "pthread_clockjoin_np",
    "create": "pthread_create",
    "detach": "pthread_detach",
    "exit": "pthread_exit",
    "join": "pthread_join",
    "register_cancel": "__pthread_register_cancel",
    "register_cancel_defer": "__pthread_register_cancel_defer",
    "self": "pthread_self",
    "setcancelstate": "pthread_setcancelstate",
    "setcanceltype": "pthread_setcanceltype",
    "testcancel": "pthread_testcancel",
    "timedjoin_np": "pthread_timedjoin_np",
    "tryjoin_np": "pthread_tryjoin_np",
    "unregister_cancel": "__pthread_unregister_cancel",
    "unregister_cancel_restore": "__pthread_unregister_cancel_restore",
    "unwind_next": "__pthread_unwind_next",
}

FUNCTION_RE = re.compile(r"\bfn\s+([A-Za-z_][A-Za-z0-9_]*)\b")
CALL_PATH_RE = re.compile(
    r"(?<![\w.])((?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Za-z_][A-Za-z0-9_]*)\s*\("
)
TURBOFISH_START_RE = re.compile(
    r"(?P<dot>\.\s*)?(?<![\w])(?P<path>(?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Za-z_][A-Za-z0-9_]*)\s*::\s*<"
)
ASM_SYM_OPERAND_RE = re.compile(
    r"(?<![\w.])sym\s+((?:[A-Za-z_][A-Za-z0-9_]*::)*[A-Za-z_][A-Za-z0-9_]*)"
)
RUST_NON_CALL_KEYWORDS = frozenset(
    {
        "as",
        "async",
        "await",
        "break",
        "const",
        "continue",
        "dyn",
        "else",
        "enum",
        "extern",
        "false",
        "fn",
        "for",
        "if",
        "impl",
        "in",
        "let",
        "loop",
        "match",
        "mod",
        "move",
        "mut",
        "pub",
        "ref",
        "return",
        "static",
        "struct",
        "trait",
        "true",
        "type",
        "unsafe",
        "use",
        "where",
        "while",
        "yield",
    }
)
MACRO_INVOCATION_RE = re.compile(
    r"(?<![A-Za-z0-9_])([A-Za-z_][A-Za-z0-9_]*"
    r"(?:\s*::\s*[A-Za-z_][A-Za-z0-9_]*)*)\s*!\s*([({\[])"
)
AVX2_DISPATCH_DECL_RE = re.compile(
    r"\bunsafe\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\b"
    r".*?=>\s*([A-Za-z_][A-Za-z0-9_]*)\s*;",
    re.DOTALL,
)
RAW_CALL_RE = re.compile(r"\bresolve_host_symbol_raw\s*\(")
CACHED_CALL_RE = re.compile(r"\bresolve_host_symbol_cached\s*\(")
USE_STMT_PREFIX_RE = re.compile(r"^(?:pub(?:\s*\([^)]*\))?\s+)?use\b")
EXTERN_BLOCK_RE = re.compile(r'\b(?:unsafe\s+)?extern(?:\s+"[^"]+")?\s*\{')
LINK_NAME_ATTR_RE = re.compile(
    r'^\s*#\[\s*link_name\s*=\s*(?:"((?:[^"\\]|\\.)*)"|r(#*)"(.*?)"\2)\s*\]\s*$',
    re.DOTALL,
)
GLOBAL_ASM_START_RE = re.compile(r"\b(?:(?:core|std)\s*::\s*arch\s*::\s*)?global_asm\s*!\s*([(\[{])")
ASM_DEFINED_LABEL_RE = re.compile(r"^\s*([A-Za-z_.$][A-Za-z0-9_.$]*)\s*:")
ASM_DEFINED_SET_RE = re.compile(r"^\s*\.(?:set|equ|equiv)\s+([A-Za-z_.$][A-Za-z0-9_.$]*)\s*,")
ASM_VIS_DECL_RE = re.compile(r"^\s*\.(?:globl|global|weak|hidden|protected|internal)\s+(.+)$")
INCLUDE_STR_RE = re.compile(r'include_str!\s*\(\s*"([^"]+)"\s*\)')
QUALIFIED_VALUE_REF_RE = re.compile(
    r"(?<![\w.])((?:[A-Za-z_][A-Za-z0-9_]*\s*::\s*)+[A-Za-z_][A-Za-z0-9_]*)\b(?!\s*\()"
)
LIBC_NON_FN_VALUE_NAMES = frozenset(
    {
        "c_char", "c_double", "c_float", "c_int", "c_long", "c_longlong", "c_schar",
        "c_short", "c_uchar", "c_uint", "c_ulong", "c_ulonglong", "c_ushort", "c_void",
        "size_t", "ssize_t", "ptrdiff_t", "intptr_t", "uintptr_t", "intmax_t", "uintmax_t",
        "off_t", "off64_t", "pid_t", "uid_t", "gid_t", "mode_t", "dev_t", "ino_t",
        "nlink_t", "blksize_t", "blkcnt_t", "time_t", "suseconds_t", "clock_t", "clockid_t",
        "timer_t", "socklen_t", "sa_family_t", "in_addr_t", "in_port_t", "nfds_t",
        "rlim_t", "rlim64_t", "id_t", "idtype_t", "key_t", "mqd_t", "locale_t", "wint_t",
        "wchar_t", "wctype_t", "wctrans_t", "sigset_t", "siginfo_t", "stack_t", "ucontext_t",
        "mcontext_t", "gregset_t", "fpregset_t", "sig_atomic_t", "cpu_set_t", "pthread_t",
        "pthread_attr_t", "pthread_mutex_t", "pthread_mutexattr_t", "pthread_cond_t",
        "pthread_condattr_t", "pthread_rwlock_t", "pthread_rwlockattr_t", "pthread_once_t",
        "pthread_key_t", "pthread_barrier_t", "pthread_barrierattr_t", "pthread_spinlock_t",
        "sem_t", "iconv_t", "glob_t", "wordexp_t", "regex_t", "regmatch_t", "regmatch_t",
        "div_t", "ldiv_t", "lldiv_t", "fenv_t", "fexcept_t", "jmp_buf", "sigjmp_buf",
        "timespec", "timeval", "timezone", "itimerspec", "itimerval", "tm", "tms",
        "stat", "stat64", "statfs", "statfs64", "statvfs", "statvfs64", "statx",
        "sigaction", "sigevent", "sigval", "iovec", "msghdr", "mmsghdr", "cmsghdr",
        "sockaddr", "sockaddr_in", "sockaddr_in6", "sockaddr_un", "sockaddr_storage",
        "sockaddr_nl", "sockaddr_ll", "in_addr", "in6_addr", "ip_mreq", "ip_mreqn",
        "ipv6_mreq", "linger", "ucred", "addrinfo", "hostent", "servent", "protoent",
        "netent", "ifaddrs", "if_nameindex", "ifreq", "rlimit", "rlimit64", "rusage",
        "flock", "flock64", "termios", "winsize", "utsname", "dirent", "dirent64",
        "passwd", "group", "spwd", "epoll_event", "pollfd", "signalfd_siginfo",
        "inotify_event", "sched_param", "sched_attr", "sysinfo", "shmid_ds", "msqid_ds",
        "semid_ds", "sembuf", "mq_attr", "aiocb", "lconv", "option", "dl_phdr_info",
        "Dl_info", "Elf64_Phdr", "Elf64_Ehdr", "Elf64_Shdr", "Elf64_Sym", "Elf64_Dyn",
        "Elf64_Rela", "Elf64_Rel", "Elf64_Auxv", "Elf32_Phdr", "Elf32_Ehdr",
        "FILE", "DIR", "syscall", "_libc_fpstate",
    }
)
RESOLVED_THREAD_RE = re.compile(r"\bresolved_thread_([A-Za-z0-9_]+)_raw\s*\(")
RESOLVER_VALUE_REF_RES = (
    ("resolve_host_symbol_raw", re.compile(r"(?<![\w.])resolve_host_symbol_raw\b(?!\s*\()")),
    ("resolve_host_symbol_cached", re.compile(r"(?<![\w.])resolve_host_symbol_cached\b(?!\s*\()")),
)
STATIC_HOST_NEEDLE_RES = tuple(
    (needle, host_symbol, kind, re.compile(rf"(?<![\w.]){needle}\b"))
    for needle, host_symbol, kind in (
        ("delegate_to_host_libc_start_main", "__libc_start_main", "startup_host_delegate"),
        ("host_dlsym", "dlsym", "host_dlsym_helper"),
        ("host_dlvsym", "dlvsym", "host_dlvsym_helper"),
        ("dlvsym_next", "dlvsym", "rtld_next_host_dlvsym"),
        ("host_dl_iterate_phdr_cached", "dl_iterate_phdr", "cached_host_loader_symbol"),
        ("host_dladdr_cached", "dladdr", "cached_host_loader_symbol"),
        ("host_dladdr1_cached", "dladdr1", "cached_host_loader_symbol"),
        ("host_malloc_raw", "malloc", "cached_host_allocator_symbol"),
        ("host_calloc_raw", "calloc", "cached_host_allocator_symbol"),
        ("host_realloc_raw", "realloc", "cached_host_allocator_symbol"),
        ("host_free_raw", "free", "cached_host_allocator_symbol"),
        ("host_errno_location_raw", "__errno_location", "cached_host_errno_symbol"),
    )
)
SCOPE_PUNCT_RE = re.compile(r"[{};()\[\]]")
PARAM_BINDING_RE = re.compile(
    r"(?:^|[,(])\s*(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:"
)
LOCAL_BINDING_RE = re.compile(
    r"\blet\s+(?:mut\s+)?(?:(?:Some|Ok|Err)\s*\(\s*)?"
    r"([A-Za-z_][A-Za-z0-9_]*)(?!\s*(?:\{|::|\())"
)
LOCAL_TUPLE_BINDING_RE = re.compile(
    r"\blet\s+(?:(?:Some|Ok|Err)\s*\(\s*)?\(\s*([^()\n]+?)\s*\)"
)
HEADER_KEYWORD_RE = re.compile(r"(?<![A-Za-z0-9_])(?<!r#)\b(if|while|match|for)\b")
FAT_ARROW_RE = re.compile(r"=>")
EXPR_BLOCK_PRECEDING_KEYWORDS = frozenset(
    {
        "async",
        "break",
        "const",
        "else",
        "for",
        "gen",
        "if",
        "in",
        "loop",
        "match",
        "move",
        "mut",
        "ref",
        "return",
        "try",
        "unsafe",
        "while",
        "yield",
    }
)
EXPORT_NAME_RE = re.compile(r'export_name\s*=\s*"([^"]+)"')
BROADER_REFERENCE_RE = re.compile(
    r"resolve_host_symbol_|delegate_to_host_|resolved_thread_|host_pthread_|"
    r"host_dlsym|host_dlvsym|dlvsym_next|host_dl_iterate_phdr_cached|"
    r"host_dladdr_cached|host_dladdr1_cached|FallbackHost|HostDelegateUnavailable"
)
LIBC_CALL_RE = re.compile(r"\blibc::([a-z_][A-Za-z0-9_]*)\s*\(")
ATTRIBUTE_START_RE = re.compile(r"(?m)^[ \t]*#\s*\[")
MODULE_DECL_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:pub(?:\([^)]*\))?|unsafe)\s+)*mod\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\s*;"
)
USE_ITEM_RE = re.compile(r"(?m)^[ \t]*(?:(?:pub(?:\([^)]*\))?)\s+)?use\s+([^;]+);")
PATH_ATTRIBUTE_RE = re.compile(r'path\s*=\s*"([^"]+)"')
RAW_STRING_START_RE = re.compile(r'(?:br|cr|r)(?P<hashes>#{0,255})"')
CHAR_LITERAL_RE = re.compile(
    r"b?'(?:\\(?:x[0-9a-fA-F]{2}|u\{[0-9a-fA-F_]{1,6}\}|.)|[^'\\\n])'"
)
MASK_TRIGGER_RE = re.compile(r'//|/\*|(?:br|cr|r)#{0,255}"|(?:b|c)?"|b?\'')
BLOCK_COMMENT_STEP_RE = re.compile(r"/\*|\*/")


@dataclass(frozen=True)
class CfgExpr:
    kind: str
    name: str
    value: str | None = None
    children: tuple["CfgExpr", ...] = ()

    def render(self) -> str:
        if self.kind == "value":
            return f'{self.name} = "{self.value}"'
        if self.kind == "flag":
            return self.name
        return f"{self.name}({', '.join(child.render() for child in self.children)})"


@dataclass(frozen=True)
class CfgProfile:
    name: str
    features: frozenset[str]
    flags: frozenset[str]
    values: tuple[tuple[str, str], ...]
    target_features: frozenset[str]
    target_atomics: frozenset[str]

    @property
    def value_map(self) -> dict[str, str]:
        return dict(self.values)

    def to_json(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "features": sorted(self.features),
            "flags": sorted(self.flags),
            "target_features": sorted(self.target_features),
            "target_atomics": sorted(self.target_atomics),
            "values": dict(self.values),
        }


@dataclass(frozen=True)
class CfgDiagnostic:
    path: str
    line: int
    predicate: str
    reason: str

    def to_json(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "line": self.line,
            "predicate": self.predicate,
            "reason": self.reason,
        }


CFG_PROFILES = (
    CfgProfile(
        name=PROFILE_INTERPOSE,
        features=frozenset(),
        flags=frozenset({"unix"}),
        target_features=frozenset({"fxsr", "sse", "sse2", "x87"}),
        # rustc nightly-2026-08-31 --print cfg --target x86_64-unknown-linux-gnu.
        # This predicate is multi-valued, like target_feature, not a scalar.
        target_atomics=frozenset({"8", "16", "32", "64", "ptr"}),
        values=(
            ("target_arch", "x86_64"),
            ("target_endian", "little"),
            ("target_env", "gnu"),
            ("target_family", "unix"),
            ("target_os", "linux"),
            ("target_pointer_width", "64"),
            ("target_vendor", "unknown"),
        ),
    ),
    CfgProfile(
        name=PROFILE_STANDALONE,
        features=frozenset({"standalone"}),
        flags=frozenset({"unix"}),
        target_features=frozenset({"fxsr", "sse", "sse2", "x87"}),
        target_atomics=frozenset({"8", "16", "32", "64", "ptr"}),
        values=(
            ("target_arch", "x86_64"),
            ("target_endian", "little"),
            ("target_env", "gnu"),
            ("target_family", "unix"),
            ("target_os", "linux"),
            ("target_pointer_width", "64"),
            ("target_vendor", "unknown"),
        ),
    ),
    CfgProfile(
        name=PROFILE_STANDALONE_REPLACE,
        features=frozenset({"owned-tls-cache", "owned-unwind-stub", "standalone"}),
        flags=frozenset({"unix"}),
        target_features=frozenset({"fxsr", "sse", "sse2", "x87"}),
        target_atomics=frozenset({"8", "16", "32", "64", "ptr"}),
        values=(
            ("target_arch", "x86_64"),
            ("target_endian", "little"),
            ("target_env", "gnu"),
            ("target_family", "unix"),
            ("target_os", "linux"),
            ("target_pointer_width", "64"),
            ("target_vendor", "unknown"),
        ),
    ),
    CfgProfile(
        name=PROFILE_STANDALONE_REPLACE_AARCH64,
        features=frozenset({"owned-tls-cache", "owned-unwind-stub", "standalone"}),
        flags=frozenset({"unix"}),
        target_features=frozenset({"neon", "outline-atomics"}),
        target_atomics=frozenset({"8", "16", "32", "64", "128", "ptr"}),
        values=(
            ("target_arch", "aarch64"),
            ("target_endian", "little"),
            ("target_env", "gnu"),
            ("target_family", "unix"),
            ("target_os", "linux"),
            ("target_pointer_width", "64"),
            ("target_vendor", "unknown"),
        ),
    ),
)


class CfgParseError(ValueError):
    pass


class CfgParser:
    """Small parser for Rust's cfg predicate grammar.

    This intentionally accepts only predicates whose truth can be established
    from an explicit build profile. Unsupported syntax is retained
    conservatively and emitted as a blocking diagnostic.
    """

    def __init__(self, text: str):
        self.text = text
        self.pos = 0

    def skip_ws(self) -> None:
        while self.pos < len(self.text) and self.text[self.pos].isspace():
            self.pos += 1

    def parse_ident(self) -> str:
        self.skip_ws()
        match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", self.text[self.pos :])
        if match is None:
            raise CfgParseError(f"expected identifier at column {self.pos + 1}")
        self.pos += len(match.group(0))
        return match.group(0)

    def parse_string(self) -> str:
        self.skip_ws()
        if self.pos >= len(self.text) or self.text[self.pos] != '"':
            raise CfgParseError(f"expected string at column {self.pos + 1}")
        self.pos += 1
        chars: list[str] = []
        while self.pos < len(self.text):
            char = self.text[self.pos]
            self.pos += 1
            if char == '"':
                return "".join(chars)
            if char == "\\":
                if self.pos >= len(self.text):
                    raise CfgParseError("unterminated string escape")
                escaped = self.text[self.pos]
                self.pos += 1
                chars.append(escaped)
            else:
                chars.append(char)
        raise CfgParseError("unterminated string")

    def parse_expr(self) -> CfgExpr:
        name = self.parse_ident()
        self.skip_ws()
        if self.pos < len(self.text) and self.text[self.pos] == "=":
            self.pos += 1
            return CfgExpr(kind="value", name=name, value=self.parse_string())
        if self.pos >= len(self.text) or self.text[self.pos] != "(":
            return CfgExpr(kind="flag", name=name)
        self.pos += 1
        children: list[CfgExpr] = []
        while True:
            self.skip_ws()
            if self.pos < len(self.text) and self.text[self.pos] == ")":
                self.pos += 1
                break
            children.append(self.parse_expr())
            self.skip_ws()
            if self.pos < len(self.text) and self.text[self.pos] == ",":
                self.pos += 1
                continue
            if self.pos < len(self.text) and self.text[self.pos] == ")":
                self.pos += 1
                break
            raise CfgParseError(f"expected ',' or ')' at column {self.pos + 1}")
        return CfgExpr(kind="call", name=name, children=tuple(children))

    def parse_complete(self) -> CfgExpr:
        expr = self.parse_expr()
        self.skip_ws()
        if self.pos != len(self.text):
            raise CfgParseError(f"unexpected trailing input at column {self.pos + 1}")
        return expr


def evaluate_cfg(expr: CfgExpr, profile: CfgProfile) -> bool | None:
    if expr.kind == "value":
        if expr.name == "feature":
            return expr.value in profile.features
        value_map = profile.value_map
        if expr.name in value_map:
            return value_map[expr.name] == expr.value
        if expr.name == "target_feature":
            return expr.value in profile.target_features
        if expr.name == "target_has_atomic":
            return expr.value in profile.target_atomics
        # All other unmodelled key/value predicates are unknown and must
        # survive the source filter with a blocking diagnostic.
        return None
    if expr.kind == "flag":
        if expr.name in profile.flags:
            return True
        if expr.name in {"windows", "debug_assertions", "test"}:
            return False
        return None
    values = [evaluate_cfg(child, profile) for child in expr.children]
    if expr.name == "all":
        if any(value is False for value in values):
            return False
        return None if any(value is None for value in values) else True
    if expr.name == "any":
        if any(value is True for value in values):
            return True
        return None if any(value is None for value in values) else False
    if expr.name == "not" and len(values) == 1:
        return None if values[0] is None else not values[0]
    return None


def blank_preserving_newlines(text: str) -> str:
    if "\n" not in text:
        return " " * len(text)
    return "\n".join(" " * len(part) for part in text.split("\n"))


def replace_preserving_newlines(original: str, replacement: str) -> str:
    slots = sum(char != "\n" for char in original)
    if len(replacement) > slots:
        raise CfgParseError("cfg_attr expansion does not fit its source attribute")
    if "\n" in original:
        orig_lines = original.split("\n")
        rep_lines = replacement.split("\n")
        if len(rep_lines) <= len(orig_lines):
            placed: list[str] = []
            rep_idx = 0
            for line in orig_lines:
                if rep_idx < len(rep_lines) and len(rep_lines[rep_idx]) <= len(line):
                    item = rep_lines[rep_idx]
                    placed.append(item + " " * (len(line) - len(item)))
                    rep_idx += 1
                else:
                    placed.append(" " * len(line))
            if rep_idx == len(rep_lines):
                return "\n".join(placed)
        # Tokenize outside string literals on whitespace or safe Rust attribute
        # punctuation boundaries (`(`, `,`, `=`) so tokens/string literals are
        # never split mid-token across a newline.
        chunks: list[tuple[str, bool]] = []
        idx = 0
        rep_len = len(replacement)
        while idx < rep_len:
            while idx < rep_len and replacement[idx].isspace():
                idx += 1
            if idx >= rep_len:
                break
            need_space = bool(chunks) and idx > 0 and replacement[idx - 1].isspace()
            start = idx
            # Raw string literal: r"...", r#"..."#, br#"..."#, cr#"..."#
            raw_end = None
            if replacement[idx] in ("r", "b", "c"):
                j = idx
                if replacement[idx] in ("b", "c") and j + 1 < rep_len and replacement[j + 1] == "r":
                    j += 1
                if replacement[j] == "r":
                    k = j + 1
                    while k < rep_len and replacement[k] == "#":
                        k += 1
                    if k < rep_len and replacement[k] == '"':
                        closing = '"' + ("#" * (k - (j + 1)))
                        found = replacement.find(closing, k + 1)
                        raw_end = rep_len if found < 0 else found + len(closing)
            if raw_end is not None:
                idx = raw_end
            elif replacement[idx] == '"' or (
                replacement[idx] in ("b", "c")
                and idx + 1 < rep_len
                and replacement[idx + 1] == '"'
            ):
                idx += 1 if replacement[idx] == '"' else 2
                while idx < rep_len:
                    if replacement[idx] == "\\" and idx + 1 < rep_len:
                        idx += 2
                        continue
                    if replacement[idx] == '"':
                        idx += 1
                        break
                    idx += 1
            else:
                while idx < rep_len and not replacement[idx].isspace() and replacement[idx] != '"':
                    ch = replacement[idx]
                    if ch in ("b", "c") and idx + 1 < rep_len and replacement[idx + 1] == '"':
                        break
                    if ch in ("r", "b", "c"):
                        j = idx + (1 if ch in ("b", "c") and idx + 1 < rep_len and replacement[idx + 1] == "r" else 0)
                        if j < rep_len and replacement[j] == "r":
                            k = j + 1
                            while k < rep_len and replacement[k] == "#":
                                k += 1
                            if k < rep_len and replacement[k] == '"':
                                break
                    idx += 1
                    if ch in (",", "(", "="):
                        break
            chunks.append((replacement[start:idx], need_space))
        placed = []
        tok_idx = 0
        for line in orig_lines:
            width = len(line)
            buf = ""
            while tok_idx < len(chunks):
                tok, need_space = chunks[tok_idx]
                sep = " " if (buf and need_space) else ""
                candidate = f"{buf}{sep}{tok}"
                if len(candidate) <= width:
                    buf = candidate
                    tok_idx += 1
                else:
                    break
            placed.append(buf + " " * (width - len(buf)))
        if tok_idx == len(chunks):
            return "\n".join(placed)
        raise CfgParseError("cfg_attr expansion cannot fit across source lines without splitting tokens")
    return replacement + " " * (len(original) - len(replacement))


@lru_cache(maxsize=8192)
def _rust_lexical_mask(text: str, mask_literals: bool) -> str:
    """Blank comments (and optionally literals) while preserving offsets and newlines."""

    first = MASK_TRIGGER_RE.search(text)
    if first is None:
        return text

    chunks: list[str] = []
    last_unmasked = 0
    idx = first.start()
    block_depth = 0
    n = len(text)
    while idx < n:
        if block_depth:
            bc = BLOCK_COMMENT_STEP_RE.search(text, idx)
            if bc is None:
                chunks.append(blank_preserving_newlines(text[idx:]))
                last_unmasked = n
                break
            if bc.start() > idx:
                chunks.append(blank_preserving_newlines(text[idx : bc.start()]))
            chunks.append("  ")
            if bc.group(0) == "/*":
                block_depth += 1
            else:
                block_depth -= 1
            idx = bc.end()
            last_unmasked = idx
            continue

        matched = (
            first
            if (idx == first.start() and last_unmasked == 0 and not chunks)
            else MASK_TRIGGER_RE.search(text, idx)
        )
        if matched is None:
            break
        idx = matched.start()

        if text.startswith("//", idx):
            if idx > last_unmasked:
                chunks.append(text[last_unmasked:idx])
            end = text.find("\n", idx)
            end = n if end < 0 else end
            chunks.append(" " * (end - idx))
            idx = end
            last_unmasked = idx
            continue
        if text.startswith("/*", idx):
            if idx > last_unmasked:
                chunks.append(text[last_unmasked:idx])
            chunks.append("  ")
            block_depth = 1
            idx += 2
            last_unmasked = idx
            continue

        raw_match = RAW_STRING_START_RE.match(text, idx)
        if raw_match is not None:
            opening_len = len(raw_match.group(0))
            closing = '"' + raw_match.group("hashes")
            end = text.find(closing, idx + opening_len)
            end = n if end < 0 else end + len(closing)
            if mask_literals:
                if idx > last_unmasked:
                    chunks.append(text[last_unmasked:idx])
                chunks.append(blank_preserving_newlines(text[idx:end]))
                last_unmasked = end
            idx = end
            continue

        quote_idx = idx + 1 if text.startswith(('b"', 'c"'), idx) else idx
        if quote_idx < n and text[quote_idx] == '"':
            end = quote_idx + 1
            escaped = False
            while end < n:
                char = text[end]
                end += 1
                if char == '"' and not escaped:
                    break
                if char == "\\" and not escaped:
                    escaped = True
                else:
                    escaped = False
            if mask_literals:
                if idx > last_unmasked:
                    chunks.append(text[last_unmasked:idx])
                chunks.append(blank_preserving_newlines(text[idx:end]))
                last_unmasked = end
            idx = end
            continue

        char_match = CHAR_LITERAL_RE.match(text, idx)
        if char_match is not None:
            char_end = char_match.end()
            if mask_literals:
                if idx > last_unmasked:
                    chunks.append(text[last_unmasked:idx])
                chunks.append(" " * (char_end - idx))
                last_unmasked = char_end
            idx = char_end
            continue
        idx += 1

    if last_unmasked < n:
        chunks.append(text[last_unmasked:])
    return "".join(chunks)


def rust_code_mask(text: str) -> str:
    """Blank comments and literals while preserving offsets and newlines."""
    return _rust_lexical_mask(text, True)


def rust_strip_comments_only(text: str) -> str:
    """Blank only comments while preserving literals, offsets, and newlines."""
    return _rust_lexical_mask(text, False)


def matching_delimiter(mask: str, opening: int, left: str, right: str) -> int | None:
    depth = 0
    for idx in range(opening, len(mask)):
        char = mask[idx]
        if char == left:
            depth += 1
        elif char == right:
            depth -= 1
            if depth == 0:
                return idx + 1
    return None


def matching_turbofish_end(
    mask: str, opening: int
) -> tuple[int, bool, str, int] | None:
    """Return ``(angle_end, is_call_tail, trailing_path, span_end)`` of `<...>` turbofish args."""
    angle_depth = 0
    paren_depth = 0
    bracket_depth = 0
    brace_depth = 0
    idx = opening
    length = len(mask)
    while idx < length:
        if mask.startswith("->", idx) or mask.startswith("=>", idx):
            idx += 2
            continue
        char = mask[idx]
        if char == "(":
            paren_depth += 1
        elif char == ")":
            if paren_depth == 0:
                return None
            paren_depth -= 1
        elif char == "[":
            bracket_depth += 1
        elif char == "]":
            if bracket_depth == 0:
                return None
            bracket_depth -= 1
        elif char == "{":
            brace_depth += 1
        elif char == "}":
            if brace_depth == 0:
                return None
            brace_depth -= 1
        elif paren_depth == 0 and bracket_depth == 0 and brace_depth == 0:
            if char == "<":
                angle_depth += 1
            elif char == ">":
                angle_depth -= 1
                if angle_depth == 0:
                    angle_end = idx + 1
                    tail_pos = angle_end
                    while tail_pos < length and mask[tail_pos].isspace():
                        tail_pos += 1
                    if tail_pos < length and mask[tail_pos] == "(":
                        return angle_end, True, "", angle_end
                    # Qualified associated-item calls such as `HostType::<i32>::call_host(...)`.
                    trailing_segments: list[str] = []
                    scan_pos = tail_pos
                    while mask.startswith("::", scan_pos):
                        scan_pos += 2
                        while scan_pos < length and mask[scan_pos].isspace():
                            scan_pos += 1
                        seg_match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", mask[scan_pos:])
                        if seg_match is None:
                            break
                        trailing_segments.append(seg_match.group(0))
                        scan_pos += len(seg_match.group(0))
                        after_seg = scan_pos
                        while after_seg < length and mask[after_seg].isspace():
                            after_seg += 1
                        if mask.startswith("::", after_seg):
                            after_colons = after_seg + 2
                            while after_colons < length and mask[after_colons].isspace():
                                after_colons += 1
                            if after_colons < length and mask[after_colons] == "<":
                                nested = matching_turbofish_end(mask, after_colons)
                                if nested is not None:
                                    _, nested_call, nested_trail, nested_span_end = nested
                                    if nested_trail:
                                        trailing_segments.extend(
                                            nested_trail.lstrip(":").split("::")
                                        )
                                    return (
                                        angle_end,
                                        nested_call,
                                        "::" + "::".join(trailing_segments),
                                        nested_span_end,
                                    )
                        scan_pos = after_seg
                    if trailing_segments and scan_pos < length and mask[scan_pos] == "(":
                        return (
                            angle_end,
                            True,
                            "::" + "::".join(trailing_segments),
                            scan_pos,
                        )
                    return angle_end, False, "", angle_end
            elif char == ";":
                return None
        idx += 1
    return None


def split_top_level_with_offsets(
    text: str, delimiter: str = ","
) -> list[tuple[int, str]]:
    if len(delimiter) != 1:
        raise ValueError("top-level delimiter must be one character")
    mask = rust_code_mask(text)
    pieces: list[tuple[int, str]] = []
    start = 0
    depths = {"(": 0, "[": 0, "{": 0}
    closing = {")": "(", "]": "[", "}": "{"}
    for idx, char in enumerate(mask):
        if char in depths:
            depths[char] += 1
        elif char in closing:
            depths[closing[char]] -= 1
        elif char == delimiter and not any(depths.values()):
            leading = len(text[start:idx]) - len(text[start:idx].lstrip())
            pieces.append((start + leading, text[start:idx].strip()))
            start = idx + 1
    leading = len(text[start:]) - len(text[start:].lstrip())
    pieces.append((start + leading, text[start:].strip()))
    return pieces


def split_top_level(text: str) -> list[str]:
    return [piece for _, piece in split_top_level_with_offsets(text)]


def attribute_spans(text: str, mask: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    for match in ATTRIBUTE_START_RE.finditer(mask):
        opening = mask.find("[", match.start(), match.end())
        end = matching_delimiter(mask, opening, "[", "]")
        if end is not None:
            spans.append((match.start(), end))
    return spans


def only_trivia(mask: str, start: int, end: int) -> bool:
    return not mask[start:end].strip()


def skip_trivia(mask: str, start: int) -> int:
    idx = start
    while idx < len(mask) and mask[idx].isspace():
        idx += 1
    return idx


def extend_if_chain(mask: str, end: int) -> int:
    """Include `else` / `else if` tails belonging to one cfg-gated if."""

    cursor = skip_trivia(mask, end)
    while mask.startswith("else", cursor) and (
        cursor + 4 == len(mask) or not (mask[cursor + 4].isalnum() or mask[cursor + 4] == "_")
    ):
        cursor = skip_trivia(mask, cursor + 4)
        if mask.startswith("if", cursor) and (
            cursor + 2 == len(mask)
            or not (mask[cursor + 2].isalnum() or mask[cursor + 2] == "_")
        ):
            cursor += 2
        brace = mask.find("{", cursor)
        if brace < 0:
            return end
        close = matching_delimiter(mask, brace, "{", "}")
        if close is None:
            return end
        end = close
        cursor = skip_trivia(mask, end)
    return end


def _is_generic_angle_open(mask: str, idx: int, start: int, angle: int, seen_colon: bool) -> bool:
    """Distinguish generic `<A, B>` brackets from binary comparison `a < b`."""
    if angle > 0:
        return True
    before = mask[start:idx]
    if before.rstrip().endswith("::"):
        return True
    if idx > start and (mask[idx - 1].isalnum() or mask[idx - 1] == "_"):
        tok_start = idx - 1
        while tok_start > start and (mask[tok_start - 1].isalnum() or mask[tok_start - 1] == "_"):
            tok_start -= 1
        token = mask[tok_start:idx]
        if seen_colon or (token and token[0].isupper()):
            return True
    return False


def cfg_target_end(mask: str, start: int) -> int | None:
    """Find the end of the Rust node governed by an outer cfg attribute."""

    start = skip_trivia(mask, start)
    if start >= len(mask):
        return None
    if mask[start] == "{":
        return matching_delimiter(mask, start, "{", "}")

    target = mask[start:]
    target = re.sub(r"^(?:pub(?:\([^)]*\))?\s+)", "", target, count=1)
    first_match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", target)
    first_word = first_match.group(1) if first_match else ""
    if re.match(
        r"(?:default\s+)?(?:const\s+)?(?:async\s+)?(?:unsafe\s+)?(?:extern\s+)?fn\b",
        target,
    ):
        first_word = "fn"
    semicolon_driven = first_word in {"const", "static", "type", "use", "let"}
    block_driven = first_word in {
        "fn", "struct", "enum", "union", "impl", "trait", "mod", "if", "match",
        "while", "for", "loop", "unsafe", "extern",
    }
    paren = bracket = brace = angle = 0
    seen_top_colon = False
    idx = start
    first_top_brace: int | None = None
    while idx < len(mask):
        if mask.startswith(("->", "=>", "<=", ">=", "<<"), idx):
            idx += 2
            continue
        if mask.startswith("::", idx):
            idx += 2
            continue
        char = mask[idx]
        if char == "(":
            paren += 1
        elif char == ")":
            if paren == 0:
                return idx
            paren -= 1
        elif char == "[":
            bracket += 1
        elif char == "]":
            if bracket == 0:
                return idx
            bracket -= 1
        elif char == ":" and paren == bracket == brace == 0:
            seen_top_colon = True
        elif char == "<" and paren == bracket == brace == 0:
            if _is_generic_angle_open(mask, idx, start, angle, seen_top_colon):
                angle += 1
        elif char == ">" and angle > 0 and paren == bracket == brace == 0:
            angle -= 1
        elif char == "{":
            if paren == 0 and bracket == 0 and brace == 0:
                first_top_brace = idx
                close = matching_delimiter(mask, idx, "{", "}")
                if close is None:
                    return None
                if block_driven or not semicolon_driven:
                    return extend_if_chain(mask, close) if first_word == "if" else close
                idx = close
                continue
            brace += 1
        elif char == "}":
            if brace == 0:
                return idx
            brace -= 1
        elif char == ";" and paren == bracket == brace == 0:
            return idx + 1
        elif (
            char == ","
            and paren == bracket == brace == angle == 0
            and not block_driven
            and not semicolon_driven
            and first_top_brace is None
        ):
            return idx + 1
        idx += 1
    return None


def cfg_attribute_parts(attribute: str) -> tuple[str, str] | None:
    inner = attribute[attribute.find("[") + 1 : attribute.rfind("]")].strip()
    match = re.match(r"(cfg|cfg_attr)\s*\((.*)\)\s*$", inner, re.DOTALL)
    if match is None:
        return None
    return match.group(1), match.group(2)


def apply_cfg_profile(
    text: str,
    path: Path,
    root: Path,
    profile: CfgProfile,
) -> tuple[str, list[CfgDiagnostic]]:
    """Apply outer cfg/cfg_attr attributes without moving source lines."""

    mask = rust_code_mask(text)
    spans = attribute_spans(text, mask)
    diagnostics: list[CfgDiagnostic] = []
    replacements: list[tuple[int, int, str]] = []
    consumed: set[int] = set()

    for span_index, (attr_start, attr_end) in enumerate(spans):
        if span_index in consumed:
            continue
        parts = cfg_attribute_parts(text[attr_start:attr_end])
        if parts is None:
            continue

        group_start_index = span_index
        while group_start_index > 0:
            previous = spans[group_start_index - 1]
            if not only_trivia(mask, previous[1], spans[group_start_index][0]):
                break
            group_start_index -= 1
        group_end_index = span_index
        while group_end_index + 1 < len(spans):
            following = spans[group_end_index + 1]
            if not only_trivia(mask, spans[group_end_index][1], following[0]):
                break
            group_end_index += 1

        group_cfg_indices = [
            idx
            for idx in range(group_start_index, group_end_index + 1)
            if cfg_attribute_parts(text[spans[idx][0] : spans[idx][1]]) is not None
        ]
        if any(idx in consumed for idx in group_cfg_indices):
            continue
        consumed.update(group_cfg_indices)

        inactive = False
        group_replacements: list[tuple[int, int, str]] = []
        for cfg_index in group_cfg_indices:
            start, end = spans[cfg_index]
            kind, body = cfg_attribute_parts(text[start:end]) or ("", "")
            predicate_text = body
            expansion = ""
            if kind == "cfg_attr":
                cfg_attr_parts = split_top_level(body)
                if len(cfg_attr_parts) < 2:
                    diagnostics.append(
                        CfgDiagnostic(
                            path=rel(root, path),
                            line=text.count("\n", 0, start) + 1,
                            predicate=body.strip(),
                            reason="cfg_attr_missing_expansion",
                        )
                    )
                    continue
                predicate_text = cfg_attr_parts[0]
                expansion = "\n".join(f"#[{item}]" for item in cfg_attr_parts[1:])
            try:
                predicate = CfgParser(predicate_text).parse_complete()
            except CfgParseError as error:
                diagnostics.append(
                    CfgDiagnostic(
                        path=rel(root, path),
                        line=text.count("\n", 0, start) + 1,
                        predicate=predicate_text.strip(),
                        reason=f"cfg_parse_error: {error}",
                    )
                )
                continue
            value = evaluate_cfg(predicate, profile)
            if value is None:
                diagnostics.append(
                    CfgDiagnostic(
                        path=rel(root, path),
                        line=text.count("\n", 0, start) + 1,
                        predicate=predicate.render(),
                        reason="unsupported_cfg_predicate",
                    )
                )
                continue
            if kind == "cfg" and not value:
                inactive = True
            elif kind == "cfg":
                group_replacements.append((start, end, blank_preserving_newlines(text[start:end])))
            elif value:
                try:
                    replacement = replace_preserving_newlines(text[start:end], expansion)
                except CfgParseError as error:
                    diagnostics.append(
                        CfgDiagnostic(
                            path=rel(root, path),
                            line=text.count("\n", 0, start) + 1,
                            predicate=predicate.render(),
                            reason=f"cfg_attr_expansion_error: {error}",
                        )
                    )
                else:
                    group_replacements.append((start, end, replacement))
            else:
                group_replacements.append((start, end, blank_preserving_newlines(text[start:end])))

        if inactive:
            target_start = spans[group_end_index][1]
            target_end = cfg_target_end(mask, target_start)
            if target_end is None:
                diagnostics.append(
                    CfgDiagnostic(
                        path=rel(root, path),
                        line=text.count("\n", 0, spans[group_start_index][0]) + 1,
                        predicate=" && ".join(
                            (cfg_attribute_parts(text[spans[idx][0] : spans[idx][1]]) or ("", ""))[1].strip()
                            for idx in group_cfg_indices
                        ),
                        reason="cfg_target_extent_unknown",
                    )
                )
                continue
            start = spans[group_start_index][0]
            replacements.append((start, target_end, blank_preserving_newlines(text[start:target_end])))
        else:
            replacements.extend(group_replacements)

    # Each replacement preserves offsets. Emit the file once instead of
    # copying it for every attribute. An outer inactive item takes priority
    # over any cfg_attr expansions inside it.
    chunks: list[str] = []
    cursor = 0
    for start, end, replacement in sorted(replacements):
        if end <= cursor:
            continue
        if start > cursor:
            chunks.append(text[cursor:start])
        chunks.append(replacement[max(0, cursor - start):])
        cursor = end
    chunks.append(text[cursor:])
    return "".join(chunks), diagnostics


@dataclass(frozen=True)
class HostCall:
    path: str
    line: int
    function: str
    function_id: str
    delegation_kind: str
    host_symbol: str
    expression: str
    evidence: str


@dataclass(frozen=True)
class FunctionCall:
    caller_id: str
    target_id: str
    path: str
    line: int
    target_expression: str
    expression: str
    evidence: str


@dataclass(frozen=True)
class UnknownCall:
    caller_id: str
    path: str
    line: int
    target_expression: str
    reason: str
    candidate_function_ids: tuple[str, ...]
    expression: str
    evidence: str


@dataclass
class FunctionInfo:
    name: str
    path: Path
    start_line: int
    body_start_line: int
    signature: str
    attr_text: str
    lines: list[tuple[int, str]] = field(default_factory=list)
    impl_type: str | None = None
    body_start_offset: int | None = None
    _body_lines_cache: list[tuple[int, str, str]] | None = field(
        default=None, init=False, repr=False, compare=False
    )
    _scoped_call_paths_cache: dict[int, list[tuple[str, bool]]] | None = field(
        default=None, init=False, repr=False, compare=False
    )

    @property
    def module(self) -> str:
        return self.path.stem

    @property
    def identity(self) -> str:
        return f"{self.module}::{self.name}@{self.start_line}"

    @property
    def is_call_graph_item(self) -> bool:
        first_line = self.signature.splitlines()[0]
        return first_line == first_line.lstrip()

    @property
    def is_exported_abi(self) -> bool:
        signature = self.signature
        attrs = self.attr_text
        return (
            ('extern "C"' in signature or 'extern "C-unwind"' in signature)
            and ("no_mangle" in attrs or "export_name" in attrs)
        )

    @property
    def exported_symbol(self) -> str:
        match = EXPORT_NAME_RE.search(self.attr_text)
        return match.group(1) if match else self.name


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


@lru_cache(maxsize=1024)
def rel(root: Path, path: Path) -> str:
    return path.relative_to(root).as_posix()


def file_sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def source_tree_sha256(files: list[Path], root: Path) -> str:
    digest = hashlib.sha256()
    for path in sorted(files):
        digest.update(rel(root, path).encode())
        digest.update(b"\0")
        digest.update(path.read_bytes())
        digest.update(b"\0")
    return digest.hexdigest()


def _append_glob_import(out: dict[str, str], prefix: str) -> None:
    if not prefix:
        return
    existing = out.get("*")
    if not existing:
        out["*"] = prefix
        return
    parts = existing.split(";")
    if prefix not in parts:
        parts.append(prefix)
        out["*"] = ";".join(parts)


def _expand_use_items(
    prefix: str,
    expr: str,
    out: dict[str, str],
    *,
    is_indented: bool = False,
    allow_overwrite: bool = True,
) -> None:
    expr = expr.strip()
    if not expr:
        return
    if expr == "*":
        _append_glob_import(out, prefix)
        return
    if expr.startswith("{") and expr.endswith("}"):
        for child in split_top_level(expr[1:-1]):
            _expand_use_items(
                prefix,
                child,
                out,
                is_indented=is_indented,
                allow_overwrite=allow_overwrite,
            )
        return
    brace_pos = expr.find("::{")
    if brace_pos >= 0 and expr.endswith("}"):
        close = matching_delimiter(expr, brace_pos + 2, "{", "}")
        if close == len(expr):
            sub_base = re.sub(r"\s+", "", expr[:brace_pos])
            combined = f"{prefix}::{sub_base}" if prefix else sub_base
            for child in split_top_level(expr[brace_pos + 3 : -1]):
                _expand_use_items(
                    combined,
                    child,
                    out,
                    is_indented=is_indented,
                    allow_overwrite=allow_overwrite,
                )
            return
    alias_parts = re.split(r"\s+as\s+", expr, maxsplit=1)
    original = re.sub(r"\s+", "", alias_parts[0])
    if not original or "{" in original or "}":
        if "{" in original or "}" in original or not original:
            return
    if original.endswith("::*"):
        glob_base = original[:-3]
        combined = f"{prefix}::{glob_base}" if prefix else glob_base
        _append_glob_import(out, combined)
        return
    if original == "self":
        if not prefix:
            return
        local_name = (
            alias_parts[1].strip()
            if len(alias_parts) == 2
            else prefix.rsplit("::", 1)[-1]
        )
        target = prefix
    else:
        target = f"{prefix}::{original}" if prefix else original
        local_name = (
            alias_parts[1].strip()
            if len(alias_parts) == 2
            else target.rsplit("::", 1)[-1]
        )
    if is_indented and target.startswith("super::"):
        stripped_super = target[len("super::") :]
        if not stripped_super or stripped_super == local_name or local_name in out:
            return
        target = stripped_super
    if (
        local_name != "_"
        and local_name != target
        and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", local_name)
    ):
        if allow_overwrite:
            out[local_name] = target
        else:
            out.setdefault(local_name, target)


TYPE_ALIAS_RE = re.compile(
    r"(?m)^[ \t]*(?:(?:pub(?:\([^)]*\))?)\s+)?type\s+"
    r"([A-Za-z_][A-Za-z0-9_]*)\b(?:\s*<[^>]*>)?\s*=\s*([^;]+);"
)


def parse_module_imports(text: str) -> dict[str, str]:
    """Return module- and block-scope `use` and `type` aliases as local -> target path.

    Top-level module `use` items are expanded first so block-local (indented)
    `use` statements inside one function body can never clobber a module-level
    import for sibling functions in the same file.
    """

    imports: dict[str, str] = {}
    masked = rust_code_mask(text)
    indented_uses: list[str] = []
    for match in USE_ITEM_RE.finditer(masked):
        line_start = masked.rfind("\n", 0, match.start()) + 1
        prefix_ws = match.group(0)[: len(match.group(0)) - len(match.group(0).lstrip(" \t"))]
        is_indented = bool(prefix_ws) or match.start() > line_start
        expression = " ".join(match.group(1).split())
        normalized = re.sub(r"\s*::\s*", "::", expression)
        normalized = re.sub(r"\{\s*", "{", normalized)
        normalized = re.sub(r"\s*\}", "}", normalized)
        cleaned = normalized.lstrip(":")
        if is_indented:
            indented_uses.append(cleaned)
        else:
            _expand_use_items("", cleaned, imports, is_indented=False, allow_overwrite=True)
    for cleaned in indented_uses:
        _expand_use_items("", cleaned, imports, is_indented=True, allow_overwrite=False)
    for alias_match in TYPE_ALIAS_RE.finditer(masked):
        alias_name = alias_match.group(1)
        rhs = _strip_angle_groups(alias_match.group(2)).strip().lstrip(":")
        rhs = re.sub(r"\s*::\s*", "::", rhs)
        if (
            re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*(?:::[A-Za-z_][A-Za-z0-9_]*)*", rhs)
            and alias_name != rhs
        ):
            imports.setdefault(alias_name, rhs)
    return imports


def parse_module_glob_imports(text: str) -> list[str]:
    """Return target module paths from `use <path>::*;` glob imports."""
    globs: list[str] = []
    masked = rust_code_mask(text)
    for match in USE_ITEM_RE.finditer(masked):
        expression = " ".join(match.group(1).split())
        normalized = re.sub(r"\s*::\s*", "::", expression)
        normalized = re.sub(r"\{\s*", "{", normalized)
        normalized = re.sub(r"\s*\}", "}", normalized)
        cleaned = normalized.lstrip(":")
        if "::*" in cleaned:
            # Expand nested brace trees containing `*`.
            stack = [("", cleaned)]
            while stack:
                prefix, item = stack.pop()
                item = item.strip()
                if not item:
                    continue
                if item == "*":
                    if prefix:
                        globs.append(prefix)
                    continue
                if item.endswith("::*") and "{" not in item:
                    base = item[:-3].strip(":")
                    full = f"{prefix}::{base}" if prefix and base else (base or prefix)
                    if full:
                        globs.append(full)
                    continue
                if "{" in item and item.endswith("}"):
                    brace = item.find("{")
                    head = item[:brace].rstrip(":")
                    inner = item[brace + 1 : -1]
                    next_prefix = f"{prefix}::{head}" if prefix and head else (head or prefix)
                    depth = 0
                    part_start = 0
                    for i, ch in enumerate(inner):
                        if ch == "{":
                            depth += 1
                        elif ch == "}":
                            depth -= 1
                        elif ch == "," and depth == 0:
                            stack.append((next_prefix, inner[part_start:i]))
                            part_start = i + 1
                    stack.append((next_prefix, inner[part_start:]))
    return globs


def resolve_import_target(imports: dict[str, str], expression: str) -> str | None:
    """Expand module-local import aliases in one callable path."""

    parts = expression.lstrip(":").split("::")
    visited: set[str] = set()
    while parts and parts[0] in imports:
        head = parts[0]
        if head in visited:
            return None
        visited.add(head)
        replacement = imports[head].lstrip(":").split("::")
        parts = [*replacement, *parts[1:]]
    return "::".join(parts)


def parse_declared_types(text: str) -> set[str]:
    """Return nominal types declared directly in one source module."""

    mask = rust_code_mask(text)
    return set(
        re.findall(
            r"\b(?:struct|enum|union|trait)\s+([A-Za-z_][A-Za-z0-9_]*)\b",
            mask,
        )
    )


def parse_generated_associated_leaves(text: str) -> set[tuple[str, str]]:
    """Return compiler-generated associated functions known to be host-free."""

    mask = rust_code_mask(text)
    spans = attribute_spans(text, mask)
    generated: set[tuple[str, str]] = set()
    declaration_re = re.compile(
        r"(?m)^[ \t]*(?:(?:pub(?:\([^)]*\))?)\s+)?"
        r"(?:struct|enum|union)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
    )
    for declaration in declaration_re.finditer(mask):
        cursor = declaration.start()
        attributes: list[str] = []
        for start, end in reversed(spans):
            if end > cursor:
                continue
            if not only_trivia(mask, end, cursor):
                break
            attributes.append(text[start:end])
            cursor = start
        attribute_text = "\n".join(reversed(attributes))
        for derive in re.findall(r"derive\s*\(([^)]*)\)", attribute_text, re.DOTALL):
            if "Default" in {item.strip().rsplit("::", 1)[-1] for item in derive.split(",")}:
                generated.add((declaration.group(1), "default"))
    return generated


def parse_enum_constructors(text: str) -> set[tuple[str, str]]:
    """Return ``(enum, variant)`` constructors declared in one module."""

    mask = rust_code_mask(text)
    constructors: set[tuple[str, str]] = set()
    for enum_match in re.finditer(r"\benum\s+([A-Za-z_][A-Za-z0-9_]*)\b", mask):
        brace = mask.find("{", enum_match.end())
        semicolon = mask.find(";", enum_match.end())
        if brace < 0 or (semicolon >= 0 and semicolon < brace):
            continue
        close = matching_delimiter(mask, brace, "{", "}")
        if close is None:
            continue
        body = text[brace + 1 : close - 1]
        for variant in split_top_level(body):
            variant_mask = rust_code_mask(variant)
            cursor = 0
            while cursor < len(variant_mask):
                whitespace = re.match(r"\s*", variant_mask[cursor:])
                cursor += len(whitespace.group(0)) if whitespace is not None else 0
                if not variant_mask.startswith("#[", cursor):
                    break
                opening = variant_mask.find("[", cursor)
                end = matching_delimiter(variant_mask, opening, "[", "]")
                if end is None:
                    cursor = len(variant_mask)
                    break
                cursor = end
            name_match = re.match(
                r"([A-Za-z_][A-Za-z0-9_]*)\b", variant_mask[cursor:]
            )
            if name_match is not None:
                constructors.add((enum_match.group(1), name_match.group(1)))
    return constructors


def parse_generated_macro_functions(path: Path, text: str) -> list[FunctionInfo]:
    """Model functions emitted by reviewed declaration macros.

    Unknown macro token trees never create lexical bindings. Reviewed declaration
    macros are represented by synthetic functions with the same exported names
    and call edges as their expansions. This keeps coverage and host-dependency
    propagation source-derived without needing rustc expansion output.
    """

    mask = rust_code_mask(text)
    closing_delimiters = {"(": ")", "[": "]", "{": "}"}
    functions: list[FunctionInfo] = []

    definition_spans: list[tuple[int, int]] = []
    definition_bodies: dict[str, str] = {}
    definition_re = re.compile(
        r"\bmacro_rules\s*!\s*([A-Za-z_][A-Za-z0-9_]*)\s*([({\[])"
    )
    for definition in definition_re.finditer(mask):
        def_name = definition.group(1)
        opening = definition.start(2)
        delimiter = definition.group(2)
        end = matching_delimiter(
            mask, opening, delimiter, closing_delimiters[delimiter]
        )
        if end is not None:
            definition_spans.append((definition.start(), end))
            definition_bodies[def_name] = text[opening:end]

    def inside_definition(position: int) -> bool:
        return any(start <= position < end for start, end in definition_spans)

    def add_function(
        name: str,
        line_no: int,
        body: str,
        *,
        exported: bool,
        attr_text: str | None = None,
    ) -> None:
        signature = (
            f'pub unsafe extern "C" fn {name}() {{ {body} }}'
            if exported
            else f"fn {name}() {{ {body} }}"
        )
        sig_lines = [
            (line_no + offset, sig_line)
            for offset, sig_line in enumerate(signature.split("\n"))
        ]
        resolved_attr = (
            attr_text
            if attr_text is not None
            else ("#[unsafe(no_mangle)]" if exported else "")
        )
        functions.append(
            FunctionInfo(
                name=name,
                path=path,
                start_line=line_no,
                body_start_line=line_no,
                signature=signature,
                attr_text=resolved_attr,
                lines=sig_lines,
            )
        )

    def require_match(
        pattern: str, statement: str, macro_name: str, line_no: int
    ) -> re.Match[str]:
        matched = re.fullmatch(pattern, statement, re.DOTALL)
        if matched is None:
            compact = " ".join(statement.split())
            raise ValueError(
                f"unrecognized {macro_name}! declaration at {path}:{line_no}: {compact}"
            )
        return matched

    math_bulk_macros = {
        "unary": r"([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*=\s*\|[^|]*\|\s*(.+)",
        "unary_one": r"([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*=\s*\|[^|]*\|\s*(.+)",
        "binary": r"([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*=\s*\|[^|]*\|\s*(.+)",
        "ternary": r"([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*=\s*\|[^|]*\|\s*(.+)",
        "with_reg": r"([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*\([^)]*\)\s*=\s*\|[^|]*\|\s*(.+)",
        "to_int": r"([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*->\s*.+?=\s*\|[^|]*\|\s*(.+)",
        "two_to": r"([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*->\s*.+?=\s*\|[^|]*\|\s*(.+)",
        "three_to": r"([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*->\s*.+?=\s*\|[^|]*\|\s*(.+)",
        "fromfp": r"([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*->\s*.+?=\s*([A-Za-z_:][A-Za-z0-9_:]*)",
        "complex_unary": r"([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s+([A-Za-z_]\w*)\s*=\s*([A-Za-z_:][A-Za-z0-9_:]*)",
    }
    math_helper_macros = {"ptr_in", "ptr_and_ld", "real_shim", "f128_to_x87"}
    math_target_macros = {"ptr_pair"}
    finite_macros = {
        "finite_unary_f64",
        "finite_unary_f32",
        "finite_unary_f128",
        "finite_unary_ld_fallback",
        "finite_binary_f64",
        "finite_binary_f32",
        "finite_binary_f128",
        "finite_binary_ld_fallback",
    }
    rpc_macros = {"rpc_stub", "xdr_i32_prim", "xdr_narrow_prim", "xdr_i64_prim"}
    rpc_svc_macros = {"failure_export"}
    unistd_leaf_macros = {
        "xdr_stub",
        "nss_files_end_stub",
        "nss_files_set_void_stub",
        "nss_files_set_stayopen_stub",
        "nss_files_parse_stub",
    }
    unistd_errno_macros = {
        "nss_files_get_ent_stub",
        "nss_files_get_by_str_stub",
        "nss_files_get_by_int_stub",
    }
    unistd_typed_macros = {
        "nis_codec": "nis_xdr::run();",
        "nss_files_parse_netdb": "nss_parse_netdb_line();",
        "nss_files_parse_account": "nss_parse_account_line();",
    }

    for invocation in MACRO_INVOCATION_RE.finditer(mask):
        if inside_definition(invocation.start()):
            continue
        macro_name = re.split(r"\s*::\s*", invocation.group(1))[-1]
        opening = invocation.start(2)
        delimiter = invocation.group(2)
        end = matching_delimiter(
            mask,
            opening,
            delimiter,
            closing_delimiters[delimiter],
        )
        nss_declarations = (path.name, macro_name) in {
            ("unistd_abi.rs", "nss_compat_forward"), ("nss_compat.rs", "callbacks"),
        }
        if end is None:
            if nss_declarations or macro_name in {
                "avx2_dispatch",
                *math_bulk_macros,
                *math_helper_macros,
                *math_target_macros,
                "canonicalize",
                *finite_macros,
                *rpc_macros,
                *rpc_svc_macros,
                *unistd_leaf_macros,
                *unistd_errno_macros,
                *unistd_typed_macros,
            }:
                line_no = text.count("\n", 0, invocation.start()) + 1
                raise ValueError(
                    f"unterminated reviewed macro invocation at {path}:{line_no}"
                )
            continue

        body_start = opening + 1
        body = text[body_start : end - 1]
        body_mask = mask[body_start : end - 1]

        if nss_declarations:
            # Expand the actual definitions: the public veneer and the private
            # provider bodies must both contribute their normal Rust call edges.
            line_no = text.count("\n", 0, body_start) + 1
            parts = split_top_level(body)
            definition = definition_bodies.get(macro_name, "")
            arm = re.fullmatch(r"\{.*?=>\s*\{(.*)\}\s*;?\s*\}", definition, re.DOTALL)
            if not arm:
                raise ValueError(f"unsupported {macro_name}! definition at {path}:{line_no}")
            expansion = arm.group(1)
            if macro_name == "callbacks":
                keys = ["set", "end", "next", "name", "database", "layout"]
            else:
                keys = ["name", "operation", "args", "errnop", "valid"]
            if len(parts) != len(keys):
                raise ValueError(f"unrecognized {macro_name}! declaration at {path}:{line_no}")
            values = dict(zip(keys, parts))
            if "args" in values:
                args = require_match(r"\((.*)\)", values.pop("args"), macro_name, line_no).group(1)
                parameters = [
                    require_match(r"([A-Za-z_]\w*)\s*:\s*(.+)", param, macro_name, line_no)
                    for param in split_top_level(args) if param
                ]
                values["valid"] = f"({values['valid']})"
                values["errnop"] = f"({values['errnop']})"
                expansion = expansion.replace("$($arg: $ty),*", args).replace(
                    "$($arg),*", ", ".join(param.group(1) for param in parameters)
                )
            for key, value in values.items():
                expansion = re.sub(rf"\${key}\b", lambda _: value, expansion)
            if "$" in expansion:
                raise ValueError(f"unexpanded parameter in {macro_name}! at {path}:{line_no}")
            for function in parse_functions(path, textwrap.dedent(expansion)):
                shift = line_no - function.start_line
                function.start_line = line_no
                function.body_start_line += shift
                function.lines = [(n + shift, line) for n, line in function.lines]
                functions.append(function)
            continue

        if macro_name == "avx2_dispatch":
            declaration = AVX2_DISPATCH_DECL_RE.search(body_mask)
            if declaration is None:
                line_no = text.count("\n", 0, invocation.start()) + 1
                raise ValueError(
                    f"unrecognized avx2_dispatch! declaration at {path}:{line_no}"
                )
            name, target = declaration.groups()
            line_no = text.count("\n", 0, body_start + declaration.start()) + 1
            add_function(name, line_no, f"{target}();", exported=False)
            continue

        if path.name == "math_abi.rs" and macro_name in math_bulk_macros:
            # Keep source offsets and literals. A comment before an export
            # must neither become part of its name nor hide the declaration.
            declarations = rust_strip_comments_only(body)
            for offset, statement in split_top_level_with_offsets(declarations, ";"):
                if not statement:
                    continue
                line_no = text.count("\n", 0, body_start + offset) + 1
                matched = require_match(
                    math_bulk_macros[macro_name], statement, macro_name, line_no
                )
                groups = matched.groups()
                if macro_name in {"unary", "complex_unary"}:
                    first, second, helper, target = groups
                    exported_names = (first, second)
                else:
                    first, helper, target = groups
                    exported_names = (first,)
                add_function(helper, line_no, f"{target};", exported=False)
                for exported_name in exported_names:
                    add_function(
                        exported_name, line_no, f"{helper}();", exported=True
                    )
            continue

        if path.name == "math_abi.rs" and macro_name in math_helper_macros:
            for offset, statement in split_top_level_with_offsets(body, ";"):
                if not statement:
                    continue
                line_no = text.count("\n", 0, body_start + offset) + 1
                matched = require_match(
                    r"([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)",
                    statement,
                    macro_name,
                    line_no,
                )
                name, helper = matched.groups()
                add_function(name, line_no, f"{helper}();", exported=True)
            continue

        if path.name == "math_abi.rs" and macro_name in math_target_macros:
            for offset, statement in split_top_level_with_offsets(body, ";"):
                if not statement:
                    continue
                line_no = text.count("\n", 0, body_start + offset) + 1
                matched = require_match(
                    r"([A-Za-z_]\w*)\s*=\s*([A-Za-z_:][A-Za-z0-9_:]*)",
                    statement,
                    macro_name,
                    line_no,
                )
                name, target = matched.groups()
                add_function(name, line_no, f"{target}();", exported=True)
            continue

        if path.name == "math_abi.rs" and macro_name == "canonicalize":
            for offset, statement in split_top_level_with_offsets(body, ";"):
                if not statement:
                    continue
                line_no = text.count("\n", 0, body_start + offset) + 1
                matched = require_match(
                    r"([A-Za-z_]\w*)", statement, macro_name, line_no
                )
                add_function(
                    matched.group(1),
                    line_no,
                    "super::canonicalizef128();",
                    exported=True,
                )
            continue

        if path.name == "math_abi.rs" and macro_name in finite_macros:
            line_no = text.count("\n", 0, body_start) + 1
            parts = split_top_level(body)
            if len(parts) != 2:
                raise ValueError(
                    f"unrecognized {macro_name}! declaration at {path}:{line_no}"
                )
            name_match = require_match(
                r"([A-Za-z_]\w*)", parts[0], macro_name, line_no
            )
            target_match = require_match(
                r"([A-Za-z_:][A-Za-z0-9_:]*)", parts[1], macro_name, line_no
            )
            is_exported = (
                "no_mangle" in definition_bodies.get(macro_name, "")
                if macro_name in {"finite_unary_ld_fallback", "finite_binary_ld_fallback"}
                else True
            )
            add_function(
                name_match.group(1),
                line_no,
                f"{target_match.group(1)}();",
                exported=is_exported,
            )
            continue

        if path.name == "rpc_abi.rs" and macro_name in rpc_macros:
            line_no = text.count("\n", 0, body_start) + 1
            if macro_name == "rpc_stub":
                # RPC stubs use a function-style signature. Check the whole
                # invocation so malformed reviewed declarations fail closed.
                declaration = require_match(
                    r"\s*([A-Za-z_]\w*)\s*\(.*\)\s*->\s*"
                    r"(?:c_int|c_ulong|u16|\(\)|\*\s*mut\s+c_void|"
                    r"\*\s*mut\s+c_char)(?:\s*=\s*.+)?\s*",
                    body, macro_name, line_no,
                )
                calls = ""
            else:
                # XDR primitive macros take (symbol, Rust type), NOT an
                # RPC-style function signature. Both arguments must be
                # present, and no trailing tokens may be silently ignored.
                declaration = require_match(
                    r"\s*([A-Za-z_]\w*)\s*,\s*"
                    r"([A-Za-z_][A-Za-z0-9_:]*)\s*,?\s*",
                    body, macro_name, line_no,
                )
                calls = "xp32(); xg32();"
            add_function(declaration.group(1), line_no, calls, exported=True)
            continue

        if path.name == "rpc_svc.rs" and macro_name in rpc_svc_macros:
            line_no = text.count("\n", 0, body_start) + 1
            parts = split_top_level(body)
            if len(parts) != 2:
                raise ValueError(
                    f"unrecognized {macro_name}! declaration at {path}:{line_no}"
                )
            name_match = require_match(
                r"([A-Za-z_]\w*)", parts[0], macro_name, line_no
            )
            add_function(
                name_match.group(1), line_no, f"send({parts[1]});", exported=True
            )
            continue

        if path.name == "unistd_abi.rs" and macro_name in unistd_typed_macros:
            line_no = text.count("\n", 0, body_start) + 1
            parts = split_top_level(body)
            if len(parts) != 2:
                raise ValueError(
                    f"unrecognized {macro_name}! declaration at {path}:{line_no}"
                )
            name_match = require_match(
                r"([A-Za-z_]\w*)", parts[0], macro_name, line_no
            )
            require_match(r"([A-Za-z_]\w*)", parts[1], macro_name, line_no)
            add_function(
                name_match.group(1),
                line_no,
                unistd_typed_macros[macro_name],
                exported=True,
            )
            continue

        if path.name == "unistd_abi.rs" and macro_name in {
            *unistd_leaf_macros,
            *unistd_errno_macros,
        }:
            line_no = text.count("\n", 0, body_start) + 1
            name_match = re.match(r"\s*([A-Za-z_]\w*)\b", body)
            if name_match is None:
                raise ValueError(
                    f"unrecognized {macro_name}! declaration at {path}:{line_no}"
                )
            calls = (
                "nss_set_errnop_enoent();"
                if macro_name in unistd_errno_macros
                else ""
            )
            add_function(name_match.group(1), line_no, calls, exported=True)
    return functions


def _strip_angle_groups(text: str) -> str:
    out: list[str] = []
    depth = 0
    nested = 0
    for idx, ch in enumerate(text):
        if depth > 0:
            if ch in "{([":
                nested += 1
                continue
            if ch in "})]":
                if nested > 0:
                    nested -= 1
                continue
            if nested > 0:
                continue
        if ch == "<":
            depth += 1
        elif ch == ">" and depth > 0 and (idx == 0 or text[idx - 1] != "-"):
            depth -= 1
        elif depth == 0:
            out.append(ch)
    return "".join(out)


def parse_impl_spans(mask: str) -> list[tuple[int, int, str]]:
    """Return `(start_line, end_line, type_name)` for top-level/nested `impl` blocks."""

    spans: list[tuple[int, int, str]] = []
    for impl_match in re.finditer(r"(?m)^[ \t]*(?:unsafe[ \t]+)?impl\b", mask):
        pos = impl_match.end()
        angle = 0
        bracket = 0
        paren = 0
        inner_brace = 0
        brace = -1
        while pos < len(mask):
            ch = mask[pos]
            in_nested = angle > 0 or bracket > 0 or paren > 0 or inner_brace > 0
            if in_nested:
                if ch == "{":
                    inner_brace += 1
                    pos += 1
                    continue
                if ch == "}":
                    if inner_brace > 0:
                        inner_brace -= 1
                    pos += 1
                    continue
                if ch == "[":
                    bracket += 1
                    pos += 1
                    continue
                if ch == "]":
                    if bracket > 0:
                        bracket -= 1
                    pos += 1
                    continue
                if ch == "(":
                    paren += 1
                    pos += 1
                    continue
                if ch == ")":
                    if paren > 0:
                        paren -= 1
                    pos += 1
                    continue
                if inner_brace > 0 or bracket > 0 or paren > 0:
                    pos += 1
                    continue
            if ch == "<":
                angle += 1
            elif ch == ">" and angle > 0 and (pos == 0 or mask[pos - 1] != "-"):
                angle -= 1
            elif ch == "[":
                bracket += 1
            elif ch == "(":
                paren += 1
            elif ch == ";":
                break
            elif ch == "{":
                brace = pos
                break
            pos += 1
        if brace < 0:
            continue
        close = matching_delimiter(mask, brace, "{", "}")
        if close is None:
            continue
        header = mask[impl_match.end() : brace]
        cleaned = _strip_angle_groups(header)
        cleaned = re.split(r"\bwhere\b", cleaned, maxsplit=1)[0].strip()
        if re.search(r"\bfor\b", cleaned):
            target = re.split(r"\bfor\b", cleaned)[-1].strip()
        else:
            target = cleaned
        target_leaf = target.split("::")[-1].strip()
        ident_match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", target_leaf)
        if ident_match is None:
            continue
        start_line = mask.count("\n", 0, brace) + 1
        end_line = mask.count("\n", 0, close) + 1
        spans.append((start_line, end_line, ident_match.group(1)))
    return spans


def parse_functions(path: Path, text: str | None = None) -> list[FunctionInfo]:
    if text is None:
        text = path.read_text(encoding="utf-8")
    rows = text.splitlines()
    masked_full = rust_code_mask(text)
    mask_rows = masked_full.splitlines()
    if len(mask_rows) != len(rows):
        raise ValueError(f"Rust lexical mask changed line count for {path}")
    impl_spans = parse_impl_spans(masked_full)

    def enclosing_impl(line_1based: int) -> str | None:
        best: tuple[int, str] | None = None
        for s_line, e_line, ty_name in impl_spans:
            if s_line <= line_1based <= e_line:
                span_len = e_line - s_line
                if best is None or span_len <= best[0]:
                    best = (span_len, ty_name)
        return best[1] if best is not None else None

    functions: list[FunctionInfo] = []
    idx = 0
    while idx < len(rows):
        match = FUNCTION_RE.search(mask_rows[idx])
        if not match:
            idx += 1
            continue

        attr_start = idx
        while attr_start > 0:
            prev = rows[attr_start - 1].strip()
            if prev.startswith("#[") or prev.startswith("///") or prev == "":
                attr_start -= 1
                continue
            prev_mask = mask_rows[attr_start - 1].strip()
            if prev_mask.endswith("]"):
                scan = attr_start - 1
                depth = 0
                found_attr = False
                while scan >= 0:
                    m_line = mask_rows[scan]
                    depth += m_line.count("]") - m_line.count("[")
                    if depth <= 0:
                        if rows[scan].lstrip().startswith("#["):
                            found_attr = True
                        break
                    scan -= 1
                if found_attr:
                    attr_start = scan
                    continue
            break
        attrs = "\n".join(rows[attr_start:idx])
        signature_lines: list[str] = []
        brace_balance = 0
        end_idx = idx
        seen_open = False
        declaration_only = False
        parameter_depth = 0
        bracket_depth = 0
        angle_depth = 0
        inner_brace_depth = 0
        saw_parameter_list = False
        parameters_closed = False
        body_start_line = idx + 1
        body_start_offset: int | None = None
        while end_idx < len(rows):
            current = rows[end_idx]
            masked_current = mask_rows[end_idx]
            signature_lines.append(current)
            if end_idx == idx:
                # Ignore enclosing syntax before the matched `fn` token. In
                # particular, an inline `extern "C" { fn declaration(); }`
                # must not mistake the extern block's brace for a body.
                masked_current = masked_current[match.start() :]
            body_offset: int | None = None
            offset = 0
            while offset < len(masked_current):
                if masked_current.startswith(("->", "=>"), offset):
                    offset += 2
                    continue
                char = masked_current[offset]
                if char == "(":
                    parameter_depth += 1
                    if angle_depth == 0 and bracket_depth == 0 and inner_brace_depth == 0:
                        saw_parameter_list = True
                    offset += 1
                    continue
                if char == ")" and parameter_depth > 0:
                    parameter_depth -= 1
                    if (
                        saw_parameter_list
                        and parameter_depth == 0
                        and angle_depth == 0
                        and bracket_depth == 0
                        and inner_brace_depth == 0
                    ):
                        parameters_closed = True
                    offset += 1
                    continue
                if char == "[":
                    bracket_depth += 1
                    offset += 1
                    continue
                if char == "]" and bracket_depth > 0:
                    bracket_depth -= 1
                    offset += 1
                    continue
                if inner_brace_depth > 0:
                    if char == "{":
                        inner_brace_depth += 1
                    elif char == "}":
                        inner_brace_depth -= 1
                    offset += 1
                    continue
                if char == "<" and parameter_depth == 0 and bracket_depth == 0:
                    angle_depth += 1
                    offset += 1
                    continue
                if char == ">" and angle_depth > 0 and parameter_depth == 0 and bracket_depth == 0:
                    angle_depth -= 1
                    offset += 1
                    continue
                if char == "{" and (angle_depth > 0 or parameter_depth > 0 or bracket_depth > 0):
                    inner_brace_depth += 1
                    offset += 1
                    continue
                if (
                    not parameters_closed
                    or parameter_depth != 0
                    or bracket_depth != 0
                    or angle_depth != 0
                    or inner_brace_depth != 0
                ):
                    offset += 1
                    continue
                if char == ";":
                    declaration_only = True
                    break
                if char == "{":
                    seen_open = True
                    body_start_line = end_idx + 1
                    body_offset = offset
                    body_start_offset = (
                        match.start() + offset if end_idx == idx else offset
                    )
                    break
                offset += 1
            if declaration_only:
                break
            if seen_open and body_offset is not None:
                body_fragment = masked_current[body_offset:]
                brace_balance += body_fragment.count("{") - body_fragment.count("}")
            if seen_open:
                break
            end_idx += 1

        if declaration_only:
            idx = max(end_idx + 1, idx + 1)
            continue

        function = FunctionInfo(
            name=match.group(1),
            path=path,
            start_line=idx + 1,
            body_start_line=body_start_line,
            signature="\n".join(signature_lines),
            attr_text=attrs,
            impl_type=enclosing_impl(idx + 1),
            body_start_offset=body_start_offset,
        )
        while end_idx < len(rows):
            current = rows[end_idx]
            masked_current = mask_rows[end_idx]
            if end_idx != body_start_line - 1:
                brace_balance += masked_current.count("{") - masked_current.count("}")
            function.lines.append((end_idx + 1, current))
            if seen_open and brace_balance <= 0:
                break
            end_idx += 1

        functions.append(function)
        idx = max(end_idx + 1, idx + 1)
    functions.extend(parse_generated_macro_functions(path, text))
    return functions


def function_body_lines(function: FunctionInfo) -> list[tuple[int, str, str]]:
    """Return raw evidence plus a comment/literal-free executable view."""

    if function._body_lines_cache is not None:
        return function._body_lines_cache

    raw_text = "\n".join(raw_line for _, raw_line in function.lines)
    comment_free_lines = rust_strip_comments_only(raw_text).split("\n")
    masked_lines = rust_code_mask(raw_text).split("\n")
    if len(masked_lines) != len(function.lines) or len(comment_free_lines) != len(function.lines):
        raise ValueError(f"Rust lexical mask changed line count for {function.identity}")
    result: list[tuple[int, str, str]] = []
    for (line_no, _), comment_free_line, masked_line in zip(
        function.lines, comment_free_lines, masked_lines
    ):
        if line_no < function.body_start_line:
            result.append((line_no, "", ""))
            continue
        if line_no == function.body_start_line:
            opening_brace = (
                function.body_start_offset
                if function.body_start_offset is not None
                else masked_line.find("{")
            )
            if opening_brace < 0 or opening_brace >= len(masked_line):
                result.append((line_no, "", ""))
            else:
                result.append(
                    (
                        line_no,
                        comment_free_line[opening_brace + 1 :],
                        masked_line[opening_brace + 1 :],
                    )
                )
            continue
        result.append((line_no, comment_free_line, masked_line))
    function._body_lines_cache = result
    return result


def scoped_call_paths(function: FunctionInfo) -> dict[int, list[tuple[str, bool]]]:
    """Return call paths and whether a live lexical binding shadows each one.

    Simple ``let`` bindings become visible only after their statement's
    semicolon and disappear at the end of their brace scope.  Constructs this
    lexical scanner cannot prove shadowing for remain conservative: the call is
    not suppressed from host/call-graph analysis.
    """

    if function._scoped_call_paths_cache is not None:
        return function._scoped_call_paths_cache

    masked_lines = tuple((n, line) for n, _, line in function_body_lines(function))
    function._scoped_call_paths_cache = _scan_call_paths(function.signature, masked_lines)
    return function._scoped_call_paths_cache


@lru_cache(maxsize=16384)
def _scan_call_paths(
    signature: str, masked_lines: tuple[tuple[int, str], ...]
) -> dict[int, list[tuple[str, bool]]]:
    # Share only lexical work between profiles. A signature can shadow a
    # call and cfg can change its line or body. Resolve imports, literals
    # and targets afresh in each profile, treating these results as read-only.
    body_text = "\n".join(line for _, line in masked_lines)
    macro_token_spans: list[tuple[int, int, str]] = []
    closing_delimiters = {"(": ")", "[": "]", "{": "}"}
    for invocation in MACRO_INVOCATION_RE.finditer(body_text):
        macro_name = re.split(r"\s*::\s*", invocation.group(1))[-1]
        opening = invocation.start(2)
        delimiter = invocation.group(2)
        end = matching_delimiter(
            body_text,
            opening,
            delimiter,
            closing_delimiters[delimiter],
        )
        if end is not None:
            macro_token_spans.append((opening, end, macro_name))

    def is_macro_token(position: int) -> bool:
        if not macro_token_spans:
            return False
        return any(start <= position < end for start, end, _ in macro_token_spans)

    line_offsets: list[int] = []
    running_offset = 0
    for _, line in masked_lines:
        line_offsets.append(running_offset)
        running_offset += len(line) + 1

    turbofish_arg_spans: list[tuple[int, int]] = []
    turbofish_events_by_idx: dict[int, list[tuple[int, str]]] = {}
    line_cursor = 0
    for tf_match in TURBOFISH_START_RE.finditer(body_text):
        path_start = tf_match.start("path")
        if path_start > 0 and tf_match.group("dot") is None and body_text[path_start - 1] == ".":
            is_method = True
        else:
            is_method = tf_match.group("dot") is not None
        angle_open = tf_match.end() - 1
        tf_res = matching_turbofish_end(body_text, angle_open)
        if tf_res is None:
            continue
        tf_end, is_call_tail, trailing_path, span_end = tf_res
        turbofish_arg_spans.append((angle_open, span_end if is_call_tail else tf_end))
        tf_path = tf_match.group("path") + trailing_path
        if is_method or not is_call_tail or tf_path in RUST_NON_CALL_KEYWORDS:
            continue
        while (
            line_cursor + 1 < len(line_offsets)
            and line_offsets[line_cursor + 1] <= path_start
        ):
            line_cursor += 1
        col = path_start - line_offsets[line_cursor]
        turbofish_events_by_idx.setdefault(line_cursor, []).append((col, tf_path))

    asm_sym_events_by_idx: dict[int, list[tuple[int, str]]] = {}
    for span_start, span_end, macro_name in macro_token_spans:
        if macro_name not in {"asm", "naked_asm"}:
            continue
        for sym_match in ASM_SYM_OPERAND_RE.finditer(body_text, span_start, span_end):
            sym_path = sym_match.group(1)
            sym_leaf = sym_path.rsplit("::", 1)[-1]
            if sym_leaf in RUST_NON_CALL_KEYWORDS or sym_leaf.isupper():
                continue
            sym_pos = sym_match.start(1)
            line_idx_sym = 0
            while (
                line_idx_sym + 1 < len(line_offsets)
                and line_offsets[line_idx_sym + 1] <= sym_pos
            ):
                line_idx_sym += 1
            col = sym_pos - line_offsets[line_idx_sym]
            asm_sym_events_by_idx.setdefault(line_idx_sym, []).append((col, sym_path))

    def is_turbofish_type_arg(position: int) -> bool:
        if not turbofish_arg_spans:
            return False
        return any(start <= position < end for start, end in turbofish_arg_spans)

    def is_closing_generic_angle(gt_pos: int) -> bool:
        """Return True if `>` at `gt_pos` closes a `<...>` generic/turbofish argument list."""
        angle = 1
        paren = 0
        bracket = 0
        brace = 0
        pos = gt_pos - 1
        while pos >= 0:
            ch = body_text[pos]
            if pos >= 1 and body_text[pos - 1 : pos + 1] in {"->", "=>"}:
                pos -= 2
                continue
            if ch == ")":
                paren += 1
            elif ch == "(":
                if paren == 0:
                    return False
                paren -= 1
            elif ch == "]":
                bracket += 1
            elif ch == "[":
                if bracket == 0:
                    return False
                bracket -= 1
            elif ch == "}":
                brace += 1
            elif ch == "{":
                if brace == 0:
                    return False
                brace -= 1
            elif paren == 0 and bracket == 0 and brace == 0:
                if ch == ">":
                    angle += 1
                elif ch == "<":
                    angle -= 1
                    if angle == 0:
                        prev = pos - 1
                        while prev >= 0 and body_text[prev].isspace():
                            prev -= 1
                        if prev >= 1 and body_text[prev - 1 : prev + 1] == "::":
                            return True
                        if prev >= 0 and (body_text[prev].isalnum() or body_text[prev] == "_"):
                            wstart = prev
                            while wstart > 0 and (
                                body_text[wstart - 1].isalnum()
                                or body_text[wstart - 1] == "_"
                            ):
                                wstart -= 1
                            word = body_text[wstart : prev + 1]
                            if word in RUST_NON_CALL_KEYWORDS and word != "for":
                                return False
                            return True
                        return False
                elif ch == ";":
                    return False
                elif ch == "=" and (pos == 0 or body_text[pos - 1] not in "=!<>"):
                    return False
                elif pos >= 1 and body_text[pos - 1 : pos + 1] in {"&&", "||", "==", "!="}:
                    return False
            pos -= 1
        return False

    def brace_is_expr_block(abs_pos: int) -> bool:
        cursor = abs_pos - 1
        while cursor >= 0 and body_text[cursor].isspace():
            cursor -= 1
        if cursor < 0:
            return False
        ch = body_text[cursor]
        if ch in "=+-*/%&|^<!,:;([~@":
            return True
        if ch == ">":
            if cursor >= 1 and body_text[cursor - 1] == "=":
                return True
            return not is_closing_generic_angle(cursor)
        if ch == "." and cursor >= 1 and body_text[cursor - 1] == ".":
            close = matching_delimiter(body_text, abs_pos, "{", "}")
            if close is not None:
                after = close
                while after < len(body_text) and body_text[after].isspace():
                    after += 1
                if after < len(body_text):
                    tail = body_text[after:]
                    if tail.startswith(
                        ("&&", "||", "==", "!=", "<=", ">=", ".", "?", "+", "-", "*", "/", "%", "&", "|", "^", "<", ">")
                    ) or re.match(r"as\b", tail):
                        return True
            return False
        if ch.isalnum() or ch == "_":
            start = cursor
            while start > 0 and (body_text[start - 1].isalnum() or body_text[start - 1] == "_"):
                start -= 1
            if start >= 2 and body_text[start - 2 : start] == "r#":
                return False
            prev = start - 1
            while prev >= 0 and body_text[prev].isspace():
                prev -= 1
            if prev >= 0 and body_text[prev] == ".":
                return False
            if prev >= 1 and body_text[prev - 1 : prev + 1] == "::":
                return False
            return body_text[start : cursor + 1] in EXPR_BLOCK_PRECEDING_KEYWORDS
        return False

    def split_closure_params(params_text: str) -> list[str]:
        parts: list[str] = []
        start = 0
        angle = 0
        paren = 0
        bracket = 0
        brace = 0
        idx = 0
        while idx < len(params_text):
            if params_text.startswith(("->", "=>"), idx):
                idx += 2
                continue
            ch = params_text[idx]
            if ch == "<":
                angle += 1
            elif ch == ">" and angle > 0:
                angle -= 1
            elif ch == "(":
                paren += 1
            elif ch == ")" and paren > 0:
                paren -= 1
            elif ch == "[":
                bracket += 1
            elif ch == "]" and bracket > 0:
                bracket -= 1
            elif ch == "{":
                brace += 1
            elif ch == "}" and brace > 0:
                brace -= 1
            elif ch == "," and angle == 0 and paren == 0 and bracket == 0 and brace == 0:
                parts.append(params_text[start:idx])
                start = idx + 1
            idx += 1
        parts.append(params_text[start:])
        return parts

    closure_pre_keywords = frozenset(
        {"move", "async", "static", "return", "yield", "in", "match", "if", "while", "else"}
    )
    closure_body_braces: set[int] = set()
    closure_brace_bindings: dict[int, set[str]] = {}
    body_len = len(body_text)
    scan_i = 0
    while scan_i < body_len:
        c_start = body_text.find("|", scan_i)
        if c_start < 0:
            break
        scan_i = c_start
        if is_macro_token(c_start) or is_turbofish_type_arg(c_start):
            scan_i += 1
            continue
        # Reject trailing pipe of `||`.
        if c_start > 0 and body_text[c_start - 1] == "|":
            scan_i += 1
            continue
        prev = c_start - 1
        while prev >= 0 and body_text[prev].isspace():
            prev -= 1
        valid_prefix = True
        if prev >= 0:
            pch = body_text[prev]
            if pch in ")]}?":
                valid_prefix = False
            elif pch.isalnum() or pch == "_":
                wstart = prev
                while wstart > 0 and (
                    body_text[wstart - 1].isalnum() or body_text[wstart - 1] == "_"
                ):
                    wstart -= 1
                if wstart >= 2 and body_text[wstart - 2 : wstart] == "r#":
                    valid_prefix = False
                else:
                    wprev = wstart - 1
                    while wprev >= 0 and body_text[wprev].isspace():
                        wprev -= 1
                    if wprev >= 0 and body_text[wprev] == ".":
                        valid_prefix = False
                    elif wprev >= 1 and body_text[wprev - 1 : wprev + 1] == "::":
                        valid_prefix = False
                    elif body_text[wstart : prev + 1] not in closure_pre_keywords:
                        valid_prefix = False
        if not valid_prefix:
            scan_i += 1
            continue
        if c_start + 1 < body_len and body_text[c_start + 1] == "|":
            c_end = c_start + 2
            params_raw = ""
        else:
            p_pos = c_start + 1
            p_angle = 0
            p_paren = 0
            p_bracket = 0
            p_brace = 0
            close_pipe = -1
            while p_pos < body_len:
                if body_text.startswith(("->", "=>"), p_pos):
                    p_pos += 2
                    continue
                pch = body_text[p_pos]
                if pch == "<":
                    p_angle += 1
                elif pch == ">" and p_angle > 0:
                    p_angle -= 1
                elif pch == "(":
                    p_paren += 1
                elif pch == ")":
                    if p_paren == 0:
                        break
                    p_paren -= 1
                elif pch == "[":
                    p_bracket += 1
                elif pch == "]":
                    if p_bracket == 0:
                        break
                    p_bracket -= 1
                elif pch == "{":
                    p_brace += 1
                elif pch == "}":
                    if p_brace == 0:
                        break
                    p_brace -= 1
                elif p_angle == 0 and p_paren == 0 and p_bracket == 0 and p_brace == 0:
                    if pch == ";":
                        break
                    if pch == "|":
                        if p_pos + 1 < body_len and body_text[p_pos + 1] == "|":
                            break
                        close_pipe = p_pos
                        break
                p_pos += 1
            if close_pipe < 0:
                scan_i += 1
                continue
            c_end = close_pipe + 1
            params_raw = body_text[c_start + 1 : close_pipe].strip()
        tail = c_end
        while tail < body_len and body_text[tail].isspace():
            tail += 1
        if body_text[tail : tail + 2] == "->":
            tail += 2
            ret_angle = 0
            ret_paren = 0
            ret_bracket = 0
            ret_brace = 0
            while tail < body_len:
                if body_text.startswith(("->", "=>"), tail):
                    tail += 2
                    continue
                tch = body_text[tail]
                if tch == "<":
                    ret_angle += 1
                elif tch == ">" and ret_angle > 0:
                    ret_angle -= 1
                elif tch == "(":
                    ret_paren += 1
                elif tch == ")":
                    if ret_paren == 0:
                        break
                    ret_paren -= 1
                elif tch == "[":
                    ret_bracket += 1
                elif tch == "]":
                    if ret_bracket == 0:
                        break
                    ret_bracket -= 1
                elif tch == "{" and (ret_angle > 0 or ret_paren > 0 or ret_bracket > 0 or ret_brace > 0):
                    ret_brace += 1
                elif tch == "}" and ret_brace > 0:
                    ret_brace -= 1
                elif ret_angle == 0 and ret_paren == 0 and ret_bracket == 0 and ret_brace == 0:
                    if tch in "{;=,)":
                        break
                tail += 1
        if tail < body_len and body_text[tail] == "{":
            closure_body_braces.add(tail)
            if params_raw:
                parsed_params: list[str] = []
                valid_params = True
                for raw_param in split_closure_params(params_raw):
                    raw_param = raw_param.strip()
                    if not raw_param:
                        continue
                    param_match = re.match(
                        r"^(?:(?:mut|ref)\s+)*([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*[^=|]+)?$",
                        raw_param,
                        re.DOTALL,
                    )
                    if param_match is None:
                        valid_params = False
                        break
                    if param_match.group(1) != "_":
                        parsed_params.append(param_match.group(1))
                if valid_params and parsed_params:
                    closure_brace_bindings.setdefault(tail, set()).update(parsed_params)
            scan_i = c_end
            continue
        scan_i += 1

    def extract_fn_param_bindings(signature: str) -> set[str]:
        sig_mask = rust_code_mask(signature)
        fn_match = FUNCTION_RE.search(sig_mask)
        if fn_match is None:
            return set()
        pos = fn_match.end()
        angle = 0
        bracket = 0
        brace = 0
        open_paren = -1
        while pos < len(sig_mask):
            if sig_mask.startswith(("->", "=>"), pos):
                pos += 2
                continue
            ch = sig_mask[pos]
            if ch == "<" and bracket == 0 and brace == 0:
                angle += 1
            elif ch == ">" and angle > 0 and bracket == 0 and brace == 0:
                angle -= 1
            elif ch == "[":
                bracket += 1
            elif ch == "]" and bracket > 0:
                bracket -= 1
            elif ch == "{":
                if angle == 0 and bracket == 0:
                    break
                brace += 1
            elif ch == "}" and brace > 0:
                brace -= 1
            elif ch == "(" and angle == 0 and bracket == 0 and brace == 0:
                open_paren = pos
                break
            pos += 1
        if open_paren < 0:
            return set()
        close_paren = matching_delimiter(sig_mask, open_paren, "(", ")")
        if close_paren is None:
            return set()
        inner = sig_mask[open_paren + 1 : close_paren - 1]
        params: list[str] = []
        chunk_start = 0
        p_depth = b_depth = c_depth = a_depth = 0
        i = 0
        while i < len(inner):
            if inner.startswith(("->", "=>"), i):
                i += 2
                continue
            ch = inner[i]
            if ch == "(":
                p_depth += 1
            elif ch == ")" and p_depth > 0:
                p_depth -= 1
            elif ch == "[":
                b_depth += 1
            elif ch == "]" and b_depth > 0:
                b_depth -= 1
            elif ch == "{":
                c_depth += 1
            elif ch == "}" and c_depth > 0:
                c_depth -= 1
            elif ch == "<" and p_depth == 0 and b_depth == 0 and c_depth == 0:
                a_depth += 1
            elif ch == ">" and a_depth > 0 and p_depth == 0 and b_depth == 0 and c_depth == 0:
                a_depth -= 1
            elif ch == "," and p_depth == b_depth == c_depth == a_depth == 0:
                params.append(inner[chunk_start:i])
                chunk_start = i + 1
            i += 1
        params.append(inner[chunk_start:])
        bindings: set[str] = set()
        for param in params:
            matched = re.match(r"\s*(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*:", param)
            if matched is not None and matched.group(1) != "_":
                bindings.add(matched.group(1))
        return bindings

    active_scopes = [extract_fn_param_bindings(signature)]
    scope_is_macro = [False]
    scope_base_depths: list[tuple[int, int]] = [(0, 0)]
    pending_bindings = [set()]
    header_stack: list[list[Any]] = []
    paren_depth = 0
    bracket_depth = 0
    calls_by_line: dict[int, list[tuple[str, bool]]] = {}
    line_offset = 0
    for line_idx, (line_no, line) in enumerate(masked_lines):
        events: list[tuple[int, int, str, Any]] = []
        for header_kw in HEADER_KEYWORD_RE.finditer(line):
            abs_pos = line_offset + header_kw.start()
            if is_macro_token(abs_pos) or is_turbofish_type_arg(abs_pos):
                continue
            prev = abs_pos - 1
            while prev >= 0 and body_text[prev].isspace():
                prev -= 1
            if prev >= 0 and body_text[prev] == ".":
                continue
            if prev >= 1 and body_text[prev - 1 : prev + 1] == "::":
                continue
            kw = header_kw.group(1)
            if kw == "for":
                after_kw = line_offset + header_kw.end()
                while after_kw < body_len and body_text[after_kw].isspace():
                    after_kw += 1
                if after_kw < body_len and body_text[after_kw] == "<":
                    continue
            events.append((header_kw.start(), 0, "header_kw", "cond" if kw in {"if", "while"} else kw))
        for arrow in FAT_ARROW_RE.finditer(line):
            abs_pos = line_offset + arrow.start()
            if is_macro_token(abs_pos) or is_turbofish_type_arg(abs_pos):
                continue
            events.append((arrow.start(), 0, "fat_arrow", None))
        for binding in LOCAL_BINDING_RE.finditer(line):
            if is_macro_token(line_offset + binding.start()) or is_turbofish_type_arg(
                line_offset + binding.start()
            ):
                continue
            events.append((binding.start(), 1, "let_binding", binding.group(1)))
        for tuple_binding in LOCAL_TUPLE_BINDING_RE.finditer(line):
            if is_macro_token(
                line_offset + tuple_binding.start()
            ) or is_turbofish_type_arg(line_offset + tuple_binding.start()):
                continue
            for item in tuple_binding.group(1).split(","):
                ident = re.match(
                    r"\s*(?:(?:mut|ref)\s+)*([A-Za-z_][A-Za-z0-9_]*)\s*$",
                    item,
                )
                if ident is not None and ident.group(1) != "_":
                    events.append(
                        (tuple_binding.start(), 1, "let_binding", ident.group(1))
                    )
        for local_function in FUNCTION_RE.finditer(line):
            if is_macro_token(line_offset + local_function.start()) or is_turbofish_type_arg(
                line_offset + local_function.start()
            ):
                continue
            events.append((local_function.start(), 1, "local_function", local_function.group(1)))
        for call in CALL_PATH_RE.finditer(line):
            if (
                is_turbofish_type_arg(line_offset + call.start())
                or call.group(1) in RUST_NON_CALL_KEYWORDS
            ):
                continue
            events.append((call.start(), 2, "call", call.group(1)))
        for col, tf_path in turbofish_events_by_idx.get(line_idx, ()):
            events.append((col, 2, "call", tf_path))
        for col, sym_path in asm_sym_events_by_idx.get(line_idx, ()):
            events.append((col, 2, "call", sym_path))
        for punct in SCOPE_PUNCT_RE.finditer(line):
            position = punct.start()
            abs_pos = line_offset + position
            if is_macro_token(abs_pos) or is_turbofish_type_arg(abs_pos):
                continue
            char = punct.group(0)
            if char == "{":
                events.append((position, 0, "open", abs_pos))
            elif char == "}":
                events.append((position, 0, "close", None))
            elif char == ";":
                events.append((position, 0, "semicolon", None))
            elif char == "(":
                events.append((position, 0, "paren_open", None))
            elif char == ")":
                events.append((position, 0, "paren_close", None))
            elif char == "[":
                events.append((position, 0, "bracket_open", None))
            elif char == "]":
                events.append((position, 0, "bracket_close", None))

        for _, _, kind, value in sorted(events, key=lambda item: (item[0], item[1])):
            scope_depth = len(active_scopes) - 1
            if kind == "header_kw":
                header_stack.append([value, scope_depth, paren_depth, bracket_depth, set()])
            elif kind == "paren_open":
                paren_depth += 1
            elif kind == "paren_close":
                paren_depth = max(0, paren_depth - 1)
            elif kind == "bracket_open":
                bracket_depth += 1
            elif kind == "bracket_close":
                bracket_depth = max(0, bracket_depth - 1)
            elif kind == "fat_arrow":
                while (
                    header_stack
                    and header_stack[-1][0] == "cond"
                    and header_stack[-1][1:4] == [scope_depth, paren_depth, bracket_depth]
                ):
                    header_stack.pop()
            elif kind == "open":
                new_scope: set[str] = set()
                if value in closure_body_braces:
                    new_scope.update(closure_brace_bindings.get(value, ()))
                elif (
                    header_stack
                    and header_stack[-1][1:4]
                    == [scope_depth, paren_depth, bracket_depth]
                    and not brace_is_expr_block(value)
                ):
                    hdr = header_stack.pop()
                    if hdr[0] == "cond":
                        new_scope.update(hdr[4])
                active_scopes.append(new_scope)
                scope_is_macro.append(False)
                scope_base_depths.append((paren_depth, bracket_depth))
                pending_bindings.append(set())
            elif kind == "close":
                if len(active_scopes) > 1:
                    closing_depth = len(active_scopes) - 1
                    while header_stack and header_stack[-1][1] >= closing_depth:
                        header_stack.pop()
                    active_scopes.pop()
                    scope_is_macro.pop()
                    scope_base_depths.pop()
                    pending_bindings.pop()
            elif kind == "semicolon":
                if (paren_depth, bracket_depth) == scope_base_depths[-1]:
                    active_scopes[-1].update(pending_bindings[-1])
                    pending_bindings[-1].clear()
                    while (
                        header_stack
                        and header_stack[-1][1:4] == [scope_depth, paren_depth, bracket_depth]
                    ):
                        header_stack.pop()
            elif kind == "let_binding":
                if (
                    header_stack
                    and header_stack[-1][0] == "cond"
                    and header_stack[-1][1:4] == [scope_depth, paren_depth, bracket_depth]
                ):
                    header_stack[-1][4].add(value or "")
                else:
                    pending_bindings[-1].add(value or "")
            elif kind == "local_function":
                target_scope = len(active_scopes) - 1
                while target_scope > 0 and scope_is_macro[target_scope]:
                    target_scope -= 1
                active_scopes[target_scope].add(value or "")
            else:
                target_expression = value or ""
                target_name = target_expression.rsplit("::", 1)[-1]
                shadowed = "::" not in target_expression and any(
                    target_name in scope for scope in active_scopes
                )
                calls_by_line.setdefault(line_no, []).append(
                    (target_expression, shadowed)
                )
        line_offset += len(line) + 1
    return calls_by_line


def _is_use_statement_prefix(line: str, pos: int) -> bool:
    stmt = line[:pos].rsplit(";", 1)[-1].lstrip()
    return USE_STMT_PREFIX_RE.match(stmt) is not None


def _macro_rules_spans(mask: str) -> list[tuple[int, int]]:
    spans: list[tuple[int, int]] = []
    closing = {"(": ")", "[": "]", "{": "}"}
    for m in re.finditer(r"\bmacro_rules\s*!\s*[A-Za-z_][A-Za-z0-9_]*\s*([({\[])", mask):
        open_pos = m.start(1)
        delim = m.group(1)
        end_pos = matching_delimiter(mask, open_pos, delim, closing[delim])
        if end_pos is not None:
            spans.append((m.start(), end_pos))
    return spans


def _skip_rust_char_literal(src: str, idx: int) -> int:
    """If `src[idx:]` begins a Rust char/byte-char literal, return its end index; else -1."""
    if idx >= len(src) or src[idx] != "'":
        return -1
    if idx + 2 < len(src) and src[idx + 1] != "\\" and src[idx + 1] != "'" and src[idx + 2] == "'":
        return idx + 3
    if idx + 1 < len(src) and src[idx + 1] == "\\":
        end = idx + 2
        if end < len(src):
            if src[end] == "x" and end + 3 < len(src) and src[end + 3] == "'":
                return end + 4
            if src[end] == "u" and end + 1 < len(src) and src[end + 1] == "{":
                close = src.find("}", end + 2)
                if close > 0 and close + 1 < len(src) and src[close + 1] == "'":
                    return close + 2
            if end + 1 < len(src) and src[end + 1] == "'":
                return end + 2
    return -1


def _decode_rust_string_literal_at(src: str, idx: int) -> tuple[str, int] | None:
    """Parse one raw or regular Rust string literal starting at `idx`."""
    n = len(src)
    if idx >= n:
        return None
    raw_match = RAW_STRING_START_RE.match(src, idx)
    if raw_match is not None:
        closing = '"' + raw_match.group("hashes")
        body_start = raw_match.end()
        close_pos = src.find(closing, body_start)
        if close_pos < 0:
            return None
        return src[body_start:close_pos], close_pos + len(closing)
    if src[idx] != '"':
        return None
    end = idx + 1
    escaped = False
    chars: list[str] = []
    while end < n:
        ch = src[end]
        end += 1
        if escaped:
            if ch in ("\n", "\r"):
                if ch == "\r" and end < n and src[end] == "\n":
                    end += 1
                while end < n and src[end] in (" ", "\t", "\n", "\r"):
                    end += 1
            elif ch == "n":
                chars.append("\n")
            elif ch == "t":
                chars.append("\t")
            elif ch == "r":
                chars.append("\r")
            else:
                chars.append(ch)
            escaped = False
        elif ch == "\\":
            escaped = True
        elif ch == '"':
            return "".join(chars), end
        else:
            chars.append(ch)
    return None


def _extract_rust_string_literals(src: str) -> list[str]:
    """Extract raw and regular Rust string literal contents without splitting raw quotes or char literals."""
    out: list[str] = []
    idx = 0
    n = len(src)
    while idx < n:
        if src[idx] == "'":
            char_end = _skip_rust_char_literal(src, idx)
            if char_end > idx:
                idx = char_end
                continue
        lit = _decode_rust_string_literal_at(src, idx)
        if lit is not None:
            body, next_idx = lit
            out.append(body)
            idx = next_idx
            continue
        idx += 1
    return out


def _extract_resolver_call_literal(raw_text: str, call_start: int, arg_index: int) -> str | None:
    """Extract an exact string-literal argument from a resolver call with balanced delimiters."""
    open_paren = raw_text.find("(", call_start)
    if open_paren < 0:
        return None
    args: list[str] = []
    depth = 0
    cur_start = open_paren + 1
    idx = open_paren + 1
    n = len(raw_text)
    close_paren = -1
    while idx < n:
        if raw_text[idx] == "'":
            char_end = _skip_rust_char_literal(raw_text, idx)
            if char_end > idx:
                idx = char_end
                continue
        lit = _decode_rust_string_literal_at(raw_text, idx)
        if lit is not None:
            idx = lit[1]
            continue
        ch = raw_text[idx]
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                if ch == ")":
                    args.append(raw_text[cur_start:idx])
                    close_paren = idx
                break
            depth -= 1
        elif ch == "," and depth == 0:
            args.append(raw_text[cur_start:idx])
            cur_start = idx + 1
        idx += 1
    if close_paren < 0:
        return None
    cleaned_args = [a.strip() for a in args]
    if cleaned_args and cleaned_args[-1] == "":
        cleaned_args.pop()
    expected_arity = arg_index + 1
    if len(cleaned_args) != expected_arity:
        return None
    target_arg = cleaned_args[arg_index]
    parsed = _decode_rust_string_literal_at(target_arg, 0)
    if parsed is None:
        return None
    value, end_pos = parsed
    if target_arg[end_pos:].strip():
        return None
    return value if value else None


def parse_extern_fn_decls(text: str) -> dict[str, set[str]]:
    """Return {rust_fn_name: {link_symbol, ...}} for extern fn declarations."""
    comment_free = rust_strip_comments_only(text)
    mask = rust_code_mask(text)
    macro_spans = _macro_rules_spans(mask)
    result: dict[str, set[str]] = {}
    for block_match in EXTERN_BLOCK_RE.finditer(comment_free):
        start = block_match.start()
        if any(ms <= start < me for ms, me in macro_spans):
            continue
        brace_pos = block_match.end() - 1
        if brace_pos >= len(mask) or mask[brace_pos] != "{":
            continue
        block_end = matching_delimiter(mask, brace_pos, "{", "}")
        if block_end is None:
            continue
        body_raw = comment_free[brace_pos + 1 : block_end - 1]
        body_mask = mask[brace_pos + 1 : block_end - 1]
        block_attrs = attribute_spans(body_raw, body_mask)
        for fn_match in FUNCTION_RE.finditer(body_mask):
            fn_name = fn_match.group(1)
            fn_start = fn_match.start()
            # Walk backward past visibility/safe/unsafe qualifiers (including multi-line).
            qual_match = re.search(
                r"(?:(?:\bpub(?:\s*\([^)]*\))?|\bsafe\b|\bunsafe\b)\s+)*$",
                body_mask[:fn_start],
            )
            cursor = qual_match.start() if qual_match is not None else fn_start
            preceding: list[str] = []
            for a_start, a_end in reversed(block_attrs):
                if a_end > cursor:
                    continue
                if not only_trivia(body_mask, a_end, cursor):
                    break
                preceding.insert(0, body_raw[a_start:a_end])
                cursor = a_start
            link_symbol = fn_name
            for attr in preceding:
                link_match = LINK_NAME_ATTR_RE.match(attr)
                if link_match is not None:
                    link_symbol = (
                        link_match.group(1)
                        if link_match.group(1) is not None
                        else link_match.group(3)
                    )
            result.setdefault(fn_name, set()).add(link_symbol)
    return result


def _strip_asm_comments(asm_text: str) -> str:
    """Strip C-style /*...*/, //..., and #... assembly comments while preserving newlines."""
    no_block = re.sub(
        r"/\*.*?\*/",
        lambda m: "\n" * m.group(0).count("\n"),
        asm_text,
        flags=re.DOTALL,
    )
    no_slash = re.sub(r"//[^\n]*", "", no_block)
    return re.sub(r"(?<!\$)#[^\n]*", "", no_slash)


def _extract_asm_defined_symbols_from_text(asm_text: str) -> set[str]:
    """Return non-local symbols defined and declared visible (or `.symver`-aliased) in asm."""
    cleaned = _strip_asm_comments(asm_text)
    defined_names: set[str] = set()
    declared_vis: set[str] = set()
    # Only record `.symver orig, alias@@VER` (default defined symbol version) or
    # `.symver orig, alias@VER` / `@@@VER` where `orig` is locally defined;
    # undefined `@VER` or `@@@VER` directives create external versioned
    # references and must NOT suppress host-delegation detection for `alias`.
    symver_pairs: list[tuple[str, str, str, str | None]] = []
    symver_re = re.compile(
        r"^\.symver\s+([A-Za-z_.$][A-Za-z0-9_.$]*)\s*,\s*([A-Za-z_.$][A-Za-z0-9_.$]*)(@{1,3})[A-Za-z0-9_.]+(?:\s*,\s*(remove|local|visibility)\b)?\s*$"
    )
    for line in cleaned.splitlines():
        for stmt in line.split(";"):
            s = stmt.strip()
            if not s:
                continue
            symver_match = symver_re.match(s)
            if symver_match is not None:
                orig, alias, ats, vis_kw = (
                    symver_match.group(1),
                    symver_match.group(2),
                    symver_match.group(3),
                    symver_match.group(4),
                )
                if alias and not alias.startswith(".L"):
                    symver_pairs.append((orig, alias, ats, vis_kw))
                continue
            vis_match = ASM_VIS_DECL_RE.match(s)
            if vis_match is not None:
                for raw_sym in vis_match.group(1).split(","):
                    sym = raw_sym.strip()
                    if sym and not sym.startswith(".L"):
                        declared_vis.add(sym)
                continue
            set_match = ASM_DEFINED_SET_RE.match(s)
            if set_match is not None:
                sym = set_match.group(1)
                if not sym.startswith(".L") and not sym.isdigit():
                    defined_names.add(sym)
                continue
            # A statement may carry multiple labels before an instruction: `a: b: ret`
            rem = s
            while True:
                lbl_match = ASM_DEFINED_LABEL_RE.match(rem)
                if lbl_match is None:
                    break
                sym = lbl_match.group(1)
                if not sym.startswith(".L") and not sym.isdigit():
                    defined_names.add(sym)
                rem = rem[lbl_match.end() :].lstrip()
    symver_aliases = {
        alias
        for orig, alias, ats, _vis_kw in symver_pairs
        if len(ats) == 2 or orig in defined_names
    }
    hidden_origs = {
        orig
        for orig, alias, _ats, vis_kw in symver_pairs
        if vis_kw in {"remove", "local"} and orig != alias
    }
    return ((defined_names & declared_vis) - hidden_origs) | symver_aliases


def parse_global_asm_defined_symbols(path: Path, text: str) -> set[str]:
    """Return symbol names actually defined and declared visible in active global_asm!."""
    comment_free = rust_strip_comments_only(text)
    mask = rust_code_mask(text)
    macro_spans = _macro_rules_spans(mask)
    closing = {"(": ")", "[": "]", "{": "}"}
    defined: set[str] = set()
    for match in GLOBAL_ASM_START_RE.finditer(mask):
        if any(ms <= match.start() < me for ms, me in macro_spans):
            continue
        open_pos = match.start(1)
        delim = match.group(1)
        close_pos = matching_delimiter(mask, open_pos, delim, closing[delim])
        if close_pos is None:
            continue
        asm_src = comment_free[open_pos:close_pos]
        parts: list[str] = _extract_rust_string_literals(asm_src)
        for inc in INCLUDE_STR_RE.finditer(asm_src):
            inc_path = path.parent / inc.group(1)
            if inc_path.is_file():
                parts.append(inc_path.read_text(encoding="utf-8"))
        if parts:
            defined.update(_extract_asm_defined_symbols_from_text("\n".join(parts)))
    return defined


def _is_libc_type_or_const_context(line: str, match_start: int, match_end: int, symbol: str) -> bool:
    """Return True if a `libc::<symbol>` non-call reference is a type or constant, not a fn ptr."""
    if symbol in LIBC_NON_FN_VALUE_NAMES:
        return True
    if (
        symbol.isupper()
        or symbol.endswith("_t")
        or symbol.startswith(("c_", "Elf", "SYS_", "__NR_"))
    ):
        return True
    after = line[match_end:].lstrip()
    if after.startswith(("{", "::")):
        return True
    before = line[:match_start].rstrip()
    # Type annotations (`: libc::stat`, `-> libc::stat`, `as *const libc::stat`, generics `<libc::stat>`, `offset_of!(libc::T, ...)`)
    if before.endswith(("->", "<")):
        return True
    if before.endswith(":") and not before.endswith("::"):
        return True
    if re.search(r"(?:\bas|\*const|\*mut|&mut|&|offset_of\s*!\s*\()\s*$", before):
        return True
    return False


def parse_module_host_statics(
    text: str,
    module_name: str,
    *,
    module_imports: dict[str, str],
    all_module_imports: dict[str, dict[str, str]],
    known_modules: set[str],
    module_aliases: dict[str, str | None] | None,
    module_extern_fns: dict[str, set[str]],
    all_extern_fns: dict[str, dict[str, set[str]]],
    crate_defined_symbols: set[str],
) -> dict[str, list[tuple[str, str]]]:
    """Map module-level static/const names initialized with host/extern fn refs to [(kind, sym)]."""
    mask = rust_code_mask(text)
    raw_no_comments = rust_strip_comments_only(text)
    result: dict[str, list[tuple[str, str]]] = {}
    item_re = re.compile(
        r"(?m)^(?:\s*pub(?:\s*\([^)]*\))?\s+)?(?:static(?:\s+mut)?|const)\s+([A-Za-z_][A-Za-z0-9_]*)\s*:"
    )
    for m in item_re.finditer(mask):
        name = m.group(1)
        # Skip function-local items (deeply indented inside fn bodies).
        line_start = mask.rfind("\n", 0, m.start()) + 1
        if m.start() - line_start > 0:
            continue
        eq_pos = mask.find("=", m.end())
        semi_pos = mask.find(";", m.end())
        if eq_pos < 0 or semi_pos < 0 or eq_pos > semi_pos:
            continue
        # Only inspect top-level semicolon (skip braces/parens).
        idx = eq_pos + 1
        depth = 0
        while idx < len(mask):
            ch = mask[idx]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth = max(0, depth - 1)
            elif ch == ";" and depth == 0:
                semi_pos = idx
                break
            idx += 1
        rhs_mask = mask[eq_pos + 1 : semi_pos]
        rhs_raw = raw_no_comments[eq_pos + 1 : semi_pos]
        hits: list[tuple[str, str]] = []
        for resolver_name, _ in RESOLVER_VALUE_REF_RES:
            if re.search(rf"(?<![\w.]){resolver_name}\b", rhs_mask):
                hits.append(("static_host_fn_ref", "<dynamic>"))
        for needle, host_symbol, kind, needle_re in STATIC_HOST_NEEDLE_RES:
            if needle in rhs_mask and needle_re.search(rhs_mask):
                hits.append((kind, host_symbol))
        for ext_name, ext_links in module_extern_fns.items():
            unbacked = sorted(sym for sym in ext_links if sym not in crate_defined_symbols)
            if unbacked and re.search(rf"(?<![\w.]){re.escape(ext_name)}\b", rhs_mask):
                for sym in unbacked:
                    hits.append(("static_extern_c_fn_ref", sym))
        for qhit in QUALIFIED_VALUE_REF_RE.finditer(rhs_mask):
            qnorm = re.sub(r"\s*::\s*", "::", qhit.group(1))
            parts = qnorm.lstrip(":").split("::")
            if len(parts) >= 2 and parts[0] == "libc":
                sym = parts[-1]
                if not _is_libc_type_or_const_context(rhs_mask, qhit.start(), qhit.end(), sym):
                    hits.append(("static_libc_extern_ref", sym))
                continue
            eff_mod, expanded_parts = expand_qualified_imports(
                module_name,
                parts,
                known_modules,
                module_aliases,
                all_module_imports,
            )
            if len(expanded_parts) >= 2 and expanded_parts[0] == "libc":
                sym = expanded_parts[-1]
                if not _is_libc_type_or_const_context(rhs_mask, qhit.start(), qhit.end(), sym):
                    hits.append(("static_libc_extern_ref", sym))
            elif len(expanded_parts) >= 2:
                ext_mod, ext_local = qualified_target_module(
                    eff_mod, expanded_parts, known_modules, module_aliases
                )
                if ext_local and ext_mod is not None:
                    for sym in sorted(all_extern_fns.get(ext_mod, {}).get(expanded_parts[-1], set())):
                        if sym not in crate_defined_symbols:
                            hits.append(("static_extern_c_fn_ref", sym))
        if hits:
            result[name] = sorted(set(hits))
    return result


@dataclass(frozen=True)
class ModuleHostBindings:
    externs: dict[str, set[str]]
    extern_patterns: list[tuple[str, list[str], re.Pattern[str]]]
    static_patterns: list[tuple[str, list[tuple[str, str]], re.Pattern[str]]]


def module_host_bindings(
    module: str,
    *,
    module_imports: dict[str, str] | None = None,
    all_module_imports: dict[str, dict[str, str]] | None = None,
    module_glob_imports: list[str] | None = None,
    known_modules: set[str] | None = None,
    module_aliases: dict[str, str | None] | None = None,
    module_extern_fns: dict[str, set[str]] | None = None,
    all_extern_fns: dict[str, dict[str, set[str]]] | None = None,
    crate_defined_symbols: set[str] | None = None,
    module_host_statics: dict[str, list[tuple[str, str]]] | None = None,
) -> ModuleHostBindings:
    defined_syms = crate_defined_symbols or set()
    # Combine locally declared extern fns, explicitly imported extern fns, and
    # glob-imported extern fns into one exact lookup map {local_name: {link_syms}}.
    effective_local_externs: dict[str, set[str]] = {}
    for ext_name, ext_links in (module_extern_fns or {}).items():
        unbacked = {s for s in ext_links if s not in defined_syms}
        if unbacked:
            effective_local_externs.setdefault(ext_name, set()).update(unbacked)
    if all_extern_fns and known_modules is not None:
        for local_alias, import_target in (module_imports or {}).items():
            eff_mod, expanded_parts = expand_qualified_imports(
                module,
                import_target.lstrip(":").split("::"),
                known_modules,
                module_aliases,
                all_module_imports,
            )
            if len(expanded_parts) >= 2:
                ext_mod, ext_local = qualified_target_module(
                    eff_mod, expanded_parts, known_modules, module_aliases
                )
                if ext_local and ext_mod is not None:
                    ext_links = all_extern_fns.get(ext_mod, {}).get(expanded_parts[-1], set())
                    unbacked = {s for s in ext_links if s not in defined_syms}
                    if unbacked:
                        effective_local_externs.setdefault(local_alias, set()).update(unbacked)
        for glob_path in module_glob_imports or []:
            eff_mod, expanded_parts = expand_qualified_imports(
                module,
                glob_path.lstrip(":").split("::") + ["_"],
                known_modules,
                module_aliases,
                all_module_imports,
            )
            ext_mod, ext_local = qualified_target_module(
                eff_mod, expanded_parts, known_modules, module_aliases
            )
            if ext_local and ext_mod is not None:
                for ext_name, ext_links in all_extern_fns.get(ext_mod, {}).items():
                    unbacked = {s for s in ext_links if s not in defined_syms}
                    if unbacked:
                        effective_local_externs.setdefault(ext_name, set()).update(unbacked)
    unbacked_local_externs = [
        (ext_name, sorted(ext_links), re.compile(rf"(?<![\w.]){re.escape(ext_name)}\b(?!\s*\()"))
        for ext_name, ext_links in sorted(effective_local_externs.items())
    ]
    host_static_patterns = [
        (static_name, hits, re.compile(rf"(?<![\w.]){re.escape(static_name)}\b"))
        for static_name, hits in sorted((module_host_statics or {}).items())
    ]
    return ModuleHostBindings(effective_local_externs, unbacked_local_externs, host_static_patterns)


def detect_host_calls(
    function: FunctionInfo,
    root: Path,
    bindings: ModuleHostBindings,
    *,
    include_libc_calls: bool,
    module_imports: dict[str, str] | None,
    all_module_imports: dict[str, dict[str, str]] | None,
    known_modules: set[str],
    module_aliases: dict[str, str | None] | None,
    all_extern_fns: dict[str, dict[str, set[str]]] | None,
    defined_syms: set[str],
) -> list[HostCall]:
    calls: list[HostCall] = []
    path = rel(root, function.path)
    call_paths = scoped_call_paths(function)
    body_lines = function_body_lines(function)
    in_use_stmt = False
    for line_idx, (line_no, raw_line, line) in enumerate(body_lines):
        if not line.strip():
            continue
        stripped_line = line.lstrip()
        if in_use_stmt:
            semi = line.find(";")
            if semi < 0:
                continue
            in_use_stmt = False
            line = (" " * (semi + 1)) + line[semi + 1 :]
            if not line.strip():
                continue
        elif USE_STMT_PREFIX_RE.match(stripped_line) and ";" not in line:
            in_use_stmt = True
            continue
        expression = raw_line.strip()
        lookahead_raw: str | None = None

        def raw_window() -> str:
            nonlocal lookahead_raw
            if lookahead_raw is None:
                lookahead_raw = "\n".join(
                    row_raw for _, row_raw, _ in body_lines[line_idx : line_idx + 8]
                )
            return lookahead_raw

        for resolver in RAW_CALL_RE.finditer(line):
            literal_sym = _extract_resolver_call_literal(raw_line, resolver.start(), 0)
            if literal_sym is None:
                literal_sym = _extract_resolver_call_literal(raw_window(), resolver.start(), 0)
            if literal_sym is not None:
                calls.append(
                    HostCall(
                        path=path,
                        line=line_no,
                        function=function.name,
                        function_id=function.identity,
                        delegation_kind="resolve_host_symbol_raw_literal",
                        host_symbol=literal_sym,
                        expression=expression,
                        evidence=f"{path}:{line_no}",
                    )
                )
            else:
                calls.append(
                    HostCall(
                        path=path,
                        line=line_no,
                        function=function.name,
                        function_id=function.identity,
                        delegation_kind="resolve_host_symbol_raw_dynamic",
                        host_symbol="<dynamic>",
                        expression=expression,
                        evidence=f"{path}:{line_no}",
                    )
                )
        for resolver in CACHED_CALL_RE.finditer(line):
            literal_sym = _extract_resolver_call_literal(raw_line, resolver.start(), 1)
            if literal_sym is None:
                literal_sym = _extract_resolver_call_literal(raw_window(), resolver.start(), 1)
            if literal_sym is not None:
                calls.append(
                    HostCall(
                        path=path,
                        line=line_no,
                        function=function.name,
                        function_id=function.identity,
                        delegation_kind="resolve_host_symbol_cached_literal",
                        host_symbol=literal_sym,
                        expression=expression,
                        evidence=f"{path}:{line_no}",
                    )
                )
            else:
                calls.append(
                    HostCall(
                        path=path,
                        line=line_no,
                        function=function.name,
                        function_id=function.identity,
                        delegation_kind="resolve_host_symbol_cached_dynamic",
                        host_symbol="<dynamic>",
                        expression=expression,
                        evidence=f"{path}:{line_no}",
                    )
                )
        for thread_key in RESOLVED_THREAD_RE.findall(line):
            calls.append(
                HostCall(
                    path=path,
                    line=line_no,
                    function=function.name,
                    function_id=function.identity,
                    delegation_kind="resolved_thread_raw_accessor",
                    host_symbol=THREAD_RAW_SYMBOLS.get(thread_key, f"pthread_{thread_key}"),
                    expression=expression,
                    evidence=f"{path}:{line_no}",
                )
            )
        if include_libc_calls:
            for symbol in LIBC_CALL_RE.findall(line):
                if symbol == "syscall":
                    continue
                calls.append(
                    HostCall(
                        path=path,
                        line=line_no,
                        function=function.name,
                        function_id=function.identity,
                        delegation_kind="libc_crate_extern_call",
                        host_symbol=symbol,
                        expression=expression,
                        evidence=f"{path}:{line_no}",
                    )
                )
            for target_expression, shadowed in call_paths.get(line_no, []):
                if shadowed or target_expression.lstrip(":").startswith("libc::"):
                    continue
                if "::" not in target_expression and target_expression in bindings.externs:
                    for ext_link in sorted(bindings.externs[target_expression]):
                        calls.append(
                            HostCall(
                                path=path,
                                line=line_no,
                                function=function.name,
                                function_id=function.identity,
                                delegation_kind="extern_c_fn_call",
                                host_symbol=ext_link,
                                expression=expression,
                                evidence=f"{path}:{line_no}",
                            )
                        )
                    continue
                imported_expression = resolve_import_target(
                    module_imports or {}, target_expression
                )
                if (
                    (imported_expression is None or not imported_expression.startswith("libc::"))
                    and all_module_imports is not None
                ):
                    eff_mod, expanded_parts = expand_qualified_imports(
                        function.module,
                        target_expression.lstrip(":").split("::"),
                        known_modules,
                        module_aliases,
                        all_module_imports,
                    )
                    if len(expanded_parts) >= 2 and expanded_parts[0] == "libc":
                        imported_expression = "::".join(expanded_parts)
                    elif all_extern_fns and len(expanded_parts) >= 2:
                        ext_mod, ext_local = qualified_target_module(
                            eff_mod,
                            expanded_parts,
                            known_modules,
                            module_aliases,
                        )
                        if ext_local and ext_mod is not None:
                            ext_links = sorted(
                                sym
                                for sym in all_extern_fns.get(ext_mod, {}).get(expanded_parts[-1], set())
                                if sym not in defined_syms
                            )
                            if ext_links:
                                for ext_link in ext_links:
                                    calls.append(
                                        HostCall(
                                            path=path,
                                            line=line_no,
                                            function=function.name,
                                            function_id=function.identity,
                                            delegation_kind="extern_c_fn_call",
                                            host_symbol=ext_link,
                                            expression=expression,
                                            evidence=f"{path}:{line_no}",
                                        )
                                    )
                                continue
                if (
                    imported_expression is None
                    or not imported_expression.startswith("libc::")
                ):
                    continue
                symbol = imported_expression.rsplit("::", 1)[-1]
                if symbol == "syscall":
                    continue
                calls.append(
                    HostCall(
                        path=path,
                        line=line_no,
                        function=function.name,
                        function_id=function.identity,
                        delegation_kind="libc_crate_imported_extern_call",
                        host_symbol=symbol,
                        expression=expression,
                        evidence=f"{path}:{line_no}",
                    )
                )
            for ext_name, ext_links, ext_val_re in bindings.extern_patterns:
                if ext_name not in line:
                    continue
                for hit in ext_val_re.finditer(line):
                    if _is_use_statement_prefix(line, hit.start()):
                        continue
                    before = line[: hit.start()].rstrip()
                    if before.endswith(("::", "fn", "let", "mut")):
                        continue
                    after = line[hit.end() :].lstrip()
                    if after.startswith(":") and not after.startswith("::"):
                        continue
                    for ext_link in ext_links:
                        calls.append(
                            HostCall(
                                path=path,
                                line=line_no,
                                function=function.name,
                                function_id=function.identity,
                                delegation_kind="extern_c_fn_value_ref",
                                host_symbol=ext_link,
                                expression=expression,
                                evidence=f"{path}:{line_no}",
                            )
                        )
                    break
            if "::" in line:
                for qhit in QUALIFIED_VALUE_REF_RE.finditer(line):
                    if _is_use_statement_prefix(line, qhit.start()):
                        continue
                    qnorm = re.sub(r"\s*::\s*", "::", qhit.group(1))
                    parts = qnorm.lstrip(":").split("::")
                    if len(parts) >= 2 and parts[0] == "libc":
                        sym = parts[-1]
                        if not _is_libc_type_or_const_context(line, qhit.start(), qhit.end(), sym):
                            calls.append(
                                HostCall(
                                    path=path,
                                    line=line_no,
                                    function=function.name,
                                    function_id=function.identity,
                                    delegation_kind="libc_crate_extern_value_ref",
                                    host_symbol=sym,
                                    expression=expression,
                                    evidence=f"{path}:{line_no}",
                                )
                            )
                        continue
                    eff_mod, expanded_parts = expand_qualified_imports(
                        function.module,
                        parts,
                        known_modules,
                        module_aliases,
                        all_module_imports,
                    )
                    if len(expanded_parts) >= 2 and expanded_parts[0] == "libc":
                        sym = expanded_parts[-1]
                        if not _is_libc_type_or_const_context(line, qhit.start(), qhit.end(), sym):
                            calls.append(
                                HostCall(
                                    path=path,
                                    line=line_no,
                                    function=function.name,
                                    function_id=function.identity,
                                    delegation_kind="libc_crate_extern_value_ref",
                                    host_symbol=sym,
                                    expression=expression,
                                    evidence=f"{path}:{line_no}",
                                )
                            )
                    elif all_extern_fns and len(expanded_parts) >= 2:
                        ext_mod, ext_local = qualified_target_module(
                            eff_mod,
                            expanded_parts,
                            known_modules,
                            module_aliases,
                        )
                        if ext_local and ext_mod is not None:
                            for ext_link in sorted(
                                sym
                                for sym in all_extern_fns.get(ext_mod, {}).get(expanded_parts[-1], set())
                                if sym not in defined_syms
                            ):
                                calls.append(
                                    HostCall(
                                        path=path,
                                        line=line_no,
                                        function=function.name,
                                        function_id=function.identity,
                                        delegation_kind="extern_c_fn_value_ref",
                                        host_symbol=ext_link,
                                        expression=expression,
                                        evidence=f"{path}:{line_no}",
                                    )
                                )
            for static_name, static_hits, static_re in bindings.static_patterns:
                if static_name not in line:
                    continue
                if static_re.search(line):
                    for skind, ssym in static_hits:
                        calls.append(
                            HostCall(
                                path=path,
                                line=line_no,
                                function=function.name,
                                function_id=function.identity,
                                delegation_kind=skind,
                                host_symbol=ssym,
                                expression=expression,
                                evidence=f"{path}:{line_no}",
                            )
                        )
        for resolver_name, val_ref_re in RESOLVER_VALUE_REF_RES:
            if function.name == resolver_name or resolver_name not in line:
                continue
            for val_ref in val_ref_re.finditer(line):
                # Ignore `use ...::resolve_host_symbol_*` imports; flag actual value bindings/refs.
                if _is_use_statement_prefix(line, val_ref.start()):
                    continue
                calls.append(
                    HostCall(
                        path=path,
                        line=line_no,
                        function=function.name,
                        function_id=function.identity,
                        delegation_kind="resolve_host_symbol_value_ref",
                        host_symbol="<dynamic>",
                        expression=expression,
                        evidence=f"{path}:{line_no}",
                    )
                )
        for needle, host_symbol, kind, needle_re in STATIC_HOST_NEEDLE_RES:
            if function.name == needle or needle not in line:
                continue
            for hit in needle_re.finditer(line):
                if _is_use_statement_prefix(line, hit.start()):
                    continue
                calls.append(
                    HostCall(
                        path=path,
                        line=line_no,
                        function=function.name,
                        function_id=function.identity,
                        delegation_kind=kind,
                        host_symbol=host_symbol,
                        expression=expression,
                        evidence=f"{path}:{line_no}",
                    )
                )
                break
    return calls


def function_indices(
    functions: list[FunctionInfo],
) -> tuple[
    dict[str, FunctionInfo],
    dict[tuple[str, str], list[str]],
    dict[str, list[str]],
    dict[tuple[str, str], list[str]],
    dict[tuple[str, str, str], list[str]],
]:
    function_by_id = {function.identity: function for function in functions}
    functions_by_module_and_name: dict[tuple[str, str], list[str]] = {}
    functions_by_name: dict[str, list[str]] = {}
    call_items_by_module_and_name: dict[tuple[str, str], list[str]] = {}
    call_items_by_module_type_and_name: dict[tuple[str, str, str], list[str]] = {}
    for function in functions:
        call_items_by_module_and_name.setdefault(
            (function.module, function.name), []
        ).append(function.identity)
        if function.impl_type is not None:
            call_items_by_module_type_and_name.setdefault(
                (function.module, function.impl_type, function.name), []
            ).append(function.identity)
        # Rustfmt keeps module-level functions flush-left. Indented `fn` items
        # are methods, nested functions, or macro bodies; treating those as
        # module namespace entries is what made calls such as `drop(...)`
        # collide with unrelated `Drop::drop` methods.
        if not function.is_call_graph_item:
            continue
        functions_by_module_and_name.setdefault(
            (function.module, function.name), []
        ).append(function.identity)
        functions_by_name.setdefault(function.name, []).append(function.identity)
    for identities in functions_by_module_and_name.values():
        identities.sort()
    for identities in functions_by_name.values():
        identities.sort()
    for identities in call_items_by_module_and_name.values():
        identities.sort()
    for identities in call_items_by_module_type_and_name.values():
        identities.sort()
    return (
        function_by_id,
        functions_by_module_and_name,
        functions_by_name,
        call_items_by_module_and_name,
        call_items_by_module_type_and_name,
    )


def qualified_target_module(
    caller_module: str,
    parts: list[str],
    known_modules: set[str],
    module_aliases: dict[str, str | None] | None = None,
) -> tuple[str | None, bool]:
    """Return the exact file module for a source-local qualified call.

    The second result says whether the expression claims to be source-local. A
    local-looking path which cannot be represented by this flat-file scanner is
    evidence of an unknown edge, not permission to fall back to a bare-name
    match.
    """

    if len(parts) < 2:
        return None, False
    prefix = parts[:-1]
    if prefix == ["self"]:
        return caller_module, True
    if prefix[0] == "super":
        cur_mod = caller_module
        idx = 0
        while idx < len(prefix) and prefix[idx] == "super":
            if module_aliases is not None and f"{cur_mod}::super" in module_aliases:
                parent = module_aliases[f"{cur_mod}::super"]
                if parent is None:
                    return None, True
                cur_mod = parent
            else:
                cur_mod = "lib"
            idx += 1
        rest = prefix[idx:]
        if not rest:
            return cur_mod, True
        if cur_mod == "lib":
            if len(rest) == 1 and module_aliases is not None and rest[0] in module_aliases:
                return module_aliases[rest[0]], True
            if len(rest) == 1 and rest[0] in known_modules:
                return rest[0], True
            nested = "::".join(rest)
            if module_aliases is not None and nested in module_aliases:
                return module_aliases[nested], True
            return None, True
        nested = f"{cur_mod}::{'::'.join(rest)}"
        if module_aliases is not None and nested in module_aliases:
            return module_aliases[nested], True
        return None, True
    if prefix == ["crate"]:
        return "lib", True
    if len(prefix) == 1:
        if module_aliases is not None:
            child_key = f"{caller_module}::{prefix[0]}"
            if child_key in module_aliases:
                return module_aliases[child_key], True
            if prefix[0] in module_aliases:
                return module_aliases[prefix[0]], True
        if prefix[0] in known_modules:
            return prefix[0], True
    if len(prefix) == 2 and prefix[0] == "crate":
        if module_aliases is not None and prefix[1] in module_aliases:
            return module_aliases[prefix[1]], True
        if prefix[1] in known_modules:
            return prefix[1], True
        return None, True
    if len(prefix) >= 2 and prefix[0] == "self":
        nested = f"{caller_module}::{'::'.join(prefix[1:])}"
        if module_aliases is not None and nested in module_aliases:
            return module_aliases[nested], True
        return None, True
    if len(prefix) >= 3 and prefix[0] == "crate":
        # Do not silently drop a nested component and attribute a global
        # wrapper to the similarly named reentrant function in its parent.
        nested = "::".join(prefix[1:])
        if module_aliases is not None and nested in module_aliases:
            return module_aliases[nested], True
        return None, True
    if prefix[0] in {"crate", "self", "super"}:
        return None, True
    return None, False


def expand_qualified_imports(
    caller_module: str,
    parts: list[str],
    known_modules: set[str],
    module_aliases: dict[str, str | None] | None,
    module_imports: dict[str, dict[str, str]] | None,
) -> tuple[str, list[str]]:
    """Expand module-scoped and re-exported `use` prefixes across local modules."""

    if not module_imports:
        return caller_module, parts
    cur_module = caller_module
    cur_parts = list(parts)
    visited: set[tuple[str, tuple[str, ...]]] = set()
    while cur_parts:
        state = (cur_module, tuple(cur_parts))
        if state in visited:
            break
        visited.add(state)
        imports = module_imports.get(cur_module, {})
        if cur_parts[0] in imports:
            replacement = imports[cur_parts[0]].lstrip(":").split("::")
            cur_parts = [*replacement, *cur_parts[1:]]
            continue
        advanced = False
        for split_idx in range(1, len(cur_parts)):
            mod_target, claims_local = qualified_target_module(
                cur_module,
                [*cur_parts[:split_idx], "_probe"],
                known_modules,
                module_aliases,
            )
            if (
                claims_local
                and mod_target is not None
                and cur_parts[split_idx] in module_imports.get(mod_target, {})
            ):
                cur_module = mod_target
                cur_parts = cur_parts[split_idx:]
                advanced = True
                break
        if not advanced:
            break
    return cur_module, cur_parts


def resolve_function_calls(
    function: FunctionInfo,
    functions_by_module_and_name: dict[tuple[str, str], list[str]],
    functions_by_name: dict[str, list[str]],
    call_items_by_module_and_name: dict[tuple[str, str], list[str]],
    known_modules: set[str],
    root: Path,
    *,
    call_items_by_module_type_and_name: dict[tuple[str, str, str], list[str]] | None = None,
    module_aliases: dict[str, str | None] | None = None,
    module_imports: dict[str, dict[str, str]] | None = None,
    declared_types_by_module: dict[str, set[str]] | None = None,
    enum_constructors: set[tuple[str, str, str]] | None = None,
    generated_associated_leaves: set[tuple[str, str, str]] | None = None,
    conservative_nonlocal_unknown: bool = False,
    extern_fns_by_module: dict[str, dict[str, str]] | None = None,
) -> tuple[list[FunctionCall], list[UnknownCall]]:
    resolved: list[FunctionCall] = []
    unknown: list[UnknownCall] = []
    path = rel(root, function.path)
    seen_resolved: set[tuple[int, str, str]] = set()
    seen_unknown: set[tuple[int, str, str, tuple[str, ...]]] = set()
    call_paths = scoped_call_paths(function)

    def module_item_candidates(
        module: str,
        name: str,
        visited: set[tuple[str, str]] | None = None,
    ) -> list[str]:
        """Resolve one module item, following explicit ``use`` re-exports."""

        key = (module, name)
        visited = set() if visited is None else visited
        if key in visited:
            return []
        visited.add(key)
        candidates = functions_by_module_and_name.get(key, [])
        if candidates:
            return candidates
        imported_expression = (module_imports or {}).get(module, {}).get(name)
        if imported_expression is not None:
            eff_mod, imported_parts = expand_qualified_imports(
                module,
                imported_expression.split("::"),
                known_modules,
                module_aliases,
                module_imports,
            )
            imported_module, claims_local = qualified_target_module(
                eff_mod,
                imported_parts,
                known_modules,
                module_aliases,
            )
            if claims_local and imported_module is not None:
                return module_item_candidates(
                    imported_module,
                    imported_parts[-1],
                    visited,
                )
        glob_entry = (module_imports or {}).get(module, {}).get("*")
        if glob_entry is not None:
            glob_hits: list[str] = []
            for glob_target in glob_entry.split(";"):
                if not glob_target:
                    continue
                eff_mod, glob_parts = expand_qualified_imports(
                    module,
                    [*glob_target.split("::"), name],
                    known_modules,
                    module_aliases,
                    module_imports,
                )
                glob_module, glob_claims_local = qualified_target_module(
                    eff_mod,
                    glob_parts,
                    known_modules,
                    module_aliases,
                )
                if glob_claims_local and glob_module is not None:
                    for cid in module_item_candidates(glob_module, glob_parts[-1], visited):
                        if cid not in glob_hits:
                            glob_hits.append(cid)
            if glob_hits:
                return sorted(glob_hits)
        return []

    for line_no, raw_line, line in function_body_lines(function):
        if not line:
            continue
        expression = raw_line.strip()
        for target_expression, shadowed in call_paths.get(line_no, []):
            parts = target_expression.split("::")
            target_name = parts[-1]
            # The opening signature is part of `function.lines`; preserve the
            # previous detector's recursion exclusion and do not treat the
            # declaration itself as a call edge.
            if len(parts) == 1 and target_name == function.name:
                continue
            # A local value or parameter shadows an item with the same name.
            # Function-pointer calls such as `let host_dlopen = ...; host_dlopen()`
            # must not become edges to an unrelated module-level function.
            if shadowed:
                continue
            candidates: list[str]
            reason: str | None = None

            if len(parts) == 1:
                imported_expression = (module_imports or {}).get(
                    function.module, {}
                ).get(target_name)
                if imported_expression is not None:
                    imported_parts = imported_expression.split("::")
                    imported_name = imported_parts[-1]
                    imported_module, claims_local = qualified_target_module(
                        function.module,
                        imported_parts,
                        known_modules,
                        module_aliases,
                    )
                    candidates = (
                        module_item_candidates(imported_module, imported_name)
                        if imported_module is not None
                        else []
                    )
                    if claims_local and not candidates:
                        if imported_module is not None and imported_name in (
                            extern_fns_by_module or {}
                        ).get(imported_module, {}):
                            continue
                        reason = "unresolved_imported_target"
                else:
                    candidates = functions_by_module_and_name.get(
                        (function.module, target_name), []
                    )
                if not candidates:
                    # Bare names do not resolve into sibling modules without an
                    # import. This lexical scanner intentionally refuses to
                    # guess at `use` resolution from unrelated same-named items.
                    if reason == "unresolved_imported_target":
                        pass
                    elif not conservative_nonlocal_unknown:
                        continue
                    else:
                        candidates = functions_by_name.get(target_name, [])
                        if not candidates:
                            continue
                        reason = "unresolved_unqualified_nonlocal_target"
                elif len(candidates) > 1:
                    reason = "ambiguous_unqualified_local_target"
            else:
                initial_parts = list(parts)
                if initial_parts[0] == "Self" and function.impl_type is not None:
                    initial_parts[0] = function.impl_type
                _, raw_claims_local = qualified_target_module(
                    function.module,
                    initial_parts,
                    known_modules,
                    module_aliases,
                )
                effective_caller, effective_parts = expand_qualified_imports(
                    function.module,
                    initial_parts,
                    known_modules,
                    module_aliases,
                    module_imports,
                )
                target_name = effective_parts[-1]
                if len(effective_parts) < 2:
                    continue
                if effective_parts[0] == "libc":
                    # Handled directly by detect_host_calls (`libc_crate_imported_extern_call`).
                    continue
                local_type = effective_parts[-2]
                local_types = (declared_types_by_module or {}).get(
                    effective_caller, set()
                )
                is_type_assoc = False
                if len(effective_parts) == 2 and (
                    local_type in local_types or local_type == "Self"
                ):
                    target_module, claims_local = effective_caller, True
                    is_type_assoc = True
                else:
                    target_module, claims_local = qualified_target_module(
                        effective_caller,
                        effective_parts,
                        known_modules,
                        module_aliases,
                    )
                    if (
                        target_module is None
                        and len(effective_parts) >= 3
                    ):
                        type_module, type_claims_local = qualified_target_module(
                            effective_caller,
                            effective_parts[:-1],
                            known_modules,
                            module_aliases,
                        )
                        if (
                            type_claims_local
                            and type_module is not None
                            and local_type
                            in (declared_types_by_module or {}).get(
                                type_module, set()
                            )
                        ):
                            target_module = type_module
                            claims_local = True
                            is_type_assoc = True
                if not claims_local:
                    if (
                        raw_claims_local
                        and conservative_nonlocal_unknown
                        and effective_parts[0]
                        not in {"std", "core", "alloc", "frankenlibc_core", "frankenlibc_membrane"}
                    ):
                        candidates = functions_by_name.get(target_name, [])
                        reason = "imported_nonlocal_qualified_target"
                    else:
                        continue
                else:
                    target_types = (declared_types_by_module or {}).get(
                        target_module or "", set()
                    )
                    if (
                        is_type_assoc
                        and target_module is not None
                        and (local_type in target_types or local_type == "Self")
                    ):
                        if local_type != "Self" and (
                            target_module,
                            local_type,
                            target_name,
                        ) in (enum_constructors or set()):
                            continue
                        if local_type != "Self" and (
                            target_module,
                            local_type,
                            target_name,
                        ) in (generated_associated_leaves or set()):
                            continue
                        typed_candidates = (
                            call_items_by_module_type_and_name or {}
                        ).get((target_module, local_type, target_name), [])
                        candidates = (
                            typed_candidates
                            if typed_candidates
                            else call_items_by_module_and_name.get(
                                (target_module, target_name), []
                            )
                        )
                    else:
                        candidates = (
                            module_item_candidates(target_module, target_name)
                            if target_module is not None
                            else []
                        )
                        if (
                            not candidates
                            and target_module is not None
                            and (local_type in target_types or local_type == "Self")
                        ):
                            if local_type != "Self" and (
                                target_module,
                                local_type,
                                target_name,
                            ) in (enum_constructors or set()):
                                continue
                            if local_type != "Self" and (
                                target_module,
                                local_type,
                                target_name,
                            ) in (generated_associated_leaves or set()):
                                continue
                            typed_candidates = (
                                call_items_by_module_type_and_name or {}
                            ).get((target_module, local_type, target_name), [])
                            candidates = (
                                typed_candidates
                                if typed_candidates
                                else call_items_by_module_and_name.get(
                                    (target_module, target_name), []
                                )
                            )
                    if not candidates:
                        if (
                            not is_type_assoc
                            and target_module is not None
                            and target_name
                            in (extern_fns_by_module or {}).get(target_module, {})
                        ):
                            continue
                        nonlocal_candidates = functions_by_name.get(target_name, [])
                        if conservative_nonlocal_unknown:
                            candidates = nonlocal_candidates
                            reason = "unresolved_qualified_target"
                        elif target_module is not None or len(nonlocal_candidates) <= 1:
                            continue
                        else:
                            candidates = nonlocal_candidates
                            reason = "unresolved_qualified_target"
                    elif len(candidates) > 1:
                        reason = "ambiguous_qualified_target"

            if reason is None and len(candidates) == 1:
                target_id = candidates[0]
                if target_id == function.identity:
                    continue
                key = (line_no, target_expression, target_id)
                if key in seen_resolved:
                    continue
                seen_resolved.add(key)
                resolved.append(
                    FunctionCall(
                        caller_id=function.identity,
                        target_id=target_id,
                        path=path,
                        line=line_no,
                        target_expression=target_expression,
                        expression=expression,
                        evidence=f"{path}:{line_no}",
                    )
                )
                continue

            candidate_ids = tuple(sorted(candidates))
            key = (line_no, target_expression, reason or "ambiguous_target", candidate_ids)
            if key in seen_unknown:
                continue
            seen_unknown.add(key)
            unknown.append(
                UnknownCall(
                    caller_id=function.identity,
                    path=path,
                    line=line_no,
                    target_expression=target_expression,
                    reason=reason or "ambiguous_target",
                    candidate_function_ids=candidate_ids,
                    expression=expression,
                    evidence=f"{path}:{line_no}",
                )
            )
    return resolved, unknown


def shortest_reachability_paths(
    start: str,
    call_graph: dict[str, set[str]],
) -> dict[str, tuple[str, ...]]:
    """Return shortest paths in (length, path) order.

    The FIFO visits each depth in parent order. Sorting siblings therefore
    visits paths at that depth lexicographically, and first discovery keeps
    the smallest witness even when helpers are shared or recursive.
    """

    paths = {start: (start,)}
    pending = deque([start])
    while pending:
        caller = pending.popleft()
        for target in sorted(call_graph.get(caller, ())):
            if target in paths:
                continue
            paths[target] = (*paths[caller], target)
            pending.append(target)
    return paths


def reaches_host_symbol(
    start: str,
    host_symbol: str,
    call_graph: dict[str, set[str]],
    direct_host_calls: dict[str, list[HostCall]],
) -> bool:
    """Return whether `start` can reach a terminal resolver for `host_symbol`."""

    pending = [start]
    visited: set[str] = set()
    while pending:
        function_id = pending.pop()
        if function_id in visited:
            continue
        visited.add(function_id)
        if any(
            call.host_symbol == host_symbol
            for call in direct_host_calls.get(function_id, [])
        ):
            return True
        pending.extend(call_graph.get(function_id, set()) - visited)
    return False


def reaches_any_host_call(
    start: str,
    call_graph: dict[str, set[str]],
    direct_host_calls: dict[str, list[HostCall]],
) -> bool:
    pending = [start]
    visited: set[str] = set()
    while pending:
        function_id = pending.pop()
        if function_id in visited:
            continue
        visited.add(function_id)
        if direct_host_calls.get(function_id):
            return True
        pending.extend(call_graph.get(function_id, set()) - visited)
    return False


def analyze_host_dependencies(
    functions: list[FunctionInfo],
    root: Path,
    *,
    same_symbol_only: bool,
    include_libc_calls: bool,
    callsite_namespace: str = "",
    module_aliases: dict[str, str | None] | None = None,
    module_imports: dict[str, dict[str, str]] | None = None,
    module_glob_imports: dict[str, list[str]] | None = None,
    declared_types_by_module: dict[str, set[str]] | None = None,
    enum_constructors: set[tuple[str, str, str]] | None = None,
    generated_associated_leaves: set[tuple[str, str, str]] | None = None,
    conservative_nonlocal_unknown: bool = False,
    extern_fns_by_module: dict[str, dict[str, set[str]]] | None = None,
    crate_defined_symbols: set[str] | None = None,
    host_statics_by_module: dict[str, dict[str, list[tuple[str, str]]]] | None = None,
) -> dict[str, Any]:
    """Build either the legacy downgrade view or a full dependency view."""

    (
        function_by_id,
        functions_by_module_and_name,
        functions_by_name,
        call_items_by_module_and_name,
        call_items_by_module_type_and_name,
    ) = function_indices(functions)
    known_modules = {function.module for function in functions}
    if module_imports:
        known_modules.update(module_imports.keys())
    exported_symbol_set = {
        function.exported_symbol for function in functions if function.is_exported_abi
    }
    effective_defined_symbols = exported_symbol_set | (crate_defined_symbols or set())
    bindings = {
        module: module_host_bindings(
            module,
            module_imports=(module_imports or {}).get(module),
            all_module_imports=module_imports,
            module_glob_imports=(module_glob_imports or {}).get(module),
            known_modules=known_modules,
            module_aliases=module_aliases,
            module_extern_fns=(extern_fns_by_module or {}).get(module),
            all_extern_fns=extern_fns_by_module,
            crate_defined_symbols=effective_defined_symbols,
            module_host_statics=(host_statics_by_module or {}).get(module),
        )
        for module in known_modules
    }
    direct_host_calls: dict[str, list[HostCall]] = {}
    direct_unknown_calls: dict[str, list[UnknownCall]] = {}
    call_graph: dict[str, set[str]] = {}
    edge_counts: dict[str, int] = {}
    # Both scans use the same masked lines and lexical bindings. Finish a
    # function before moving on so those buffers never span the entire crate.
    for function in functions:
        identity = function.identity
        direct_host_calls[identity] = detect_host_calls(
            function,
            root,
            bindings[function.module],
            include_libc_calls=include_libc_calls,
            module_imports=(module_imports or {}).get(function.module),
            all_module_imports=module_imports,
            known_modules=known_modules,
            module_aliases=module_aliases,
            all_extern_fns=extern_fns_by_module,
            defined_syms=effective_defined_symbols,
        )
        resolved, unknown = resolve_function_calls(
            function,
            functions_by_module_and_name,
            functions_by_name,
            call_items_by_module_and_name,
            known_modules,
            root,
            call_items_by_module_type_and_name=call_items_by_module_type_and_name,
            module_aliases=module_aliases,
            module_imports=module_imports,
            declared_types_by_module=declared_types_by_module,
            enum_constructors=enum_constructors,
            generated_associated_leaves=generated_associated_leaves,
            conservative_nonlocal_unknown=conservative_nonlocal_unknown,
            extern_fns_by_module=extern_fns_by_module,
        )
        # Count call sites separately from distinct targets, preserving the
        # last definition for duplicate identities in the unfiltered view.
        edge_counts[identity] = len(resolved)
        call_graph[identity] = {edge.target_id for edge in resolved}
        direct_unknown_calls[identity] = unknown
        function._body_lines_cache = None
        function._scoped_call_paths_cache = None

    exported_functions = [function for function in functions if function.is_exported_abi]
    # Keep one export's traversal live at a time. Only host calls need paths
    # in the report. Unknown calls need the inverse mapping to export names.
    exports_by_unknown_caller: dict[str, set[str]] = {}
    expanded_calls: dict[str, list[tuple[HostCall, tuple[str, ...]]]] = {}
    for function in exported_functions:
        calls: list[tuple[HostCall, tuple[str, ...]]] = []
        symbol = function.exported_symbol
        paths = shortest_reachability_paths(function.identity, call_graph)
        for target, witness_path in paths.items():
            if direct_unknown_calls[target]:
                exports_by_unknown_caller.setdefault(target, set()).add(symbol)
            for call in direct_host_calls[target]:
                if same_symbol_only and call.host_symbol != symbol:
                    continue
                calls.append((call, witness_path))
        if calls:
            expanded_calls[function.identity] = calls

    symbol_rows: list[dict[str, Any]] = []
    all_calls: list[dict[str, Any]] = []
    for function in sorted(
        exported_functions,
        key=lambda item: (rel(root, item.path), item.start_line),
    ):
        calls = expanded_calls.get(function.identity, [])
        if not calls:
            continue
        exported_symbol = function.exported_symbol
        host_symbols = sorted({call.host_symbol for call, _ in calls})
        kinds = sorted({call.delegation_kind for call, _ in calls})
        callsite_ids = []
        for idx, (call, witness_path) in enumerate(calls, 1):
            callsite_id = (
                f"{callsite_namespace}{function.module}:{exported_symbol}:"
                f"{function.start_line}:{idx:03d}"
            )
            callsite_ids.append(callsite_id)
            all_calls.append(
                {
                    "id": callsite_id,
                    "exported_symbol": exported_symbol,
                    "exported_function_id": function.identity,
                    "module": function.module,
                    "path": call.path,
                    "line": call.line,
                    "helper_function": call.function,
                    "helper_function_id": call.function_id,
                    "delegation_kind": call.delegation_kind,
                    "host_symbol": call.host_symbol,
                    "reachability_path": list(witness_path),
                    "reachability_hops": len(witness_path) - 1,
                    "expression": call.expression,
                    "evidence": call.evidence,
                }
            )
        symbol_rows.append(
            {
                "symbol": exported_symbol,
                "function_id": function.identity,
                "module": function.module,
                "source": f"{rel(root, function.path)}:{function.start_line}",
                "host_symbols": host_symbols,
                "delegation_kinds": kinds,
                "callsite_count": len(calls),
                "callsite_ids": callsite_ids,
            }
        )

    any_host_cache: dict[str, bool] = {}

    def candidate_reaches_host(candidate: str, symbol: str) -> bool:
        if same_symbol_only:
            return reaches_host_symbol(candidate, symbol, call_graph, direct_host_calls)
        if candidate not in any_host_cache:
            any_host_cache[candidate] = reaches_any_host_call(
                candidate, call_graph, direct_host_calls
            )
        return any_host_cache[candidate]

    unknown_call_rows: list[dict[str, Any]] = []
    exported_with_unknown_edges: set[str] = set()
    for caller_id, unknown_calls in direct_unknown_calls.items():
        caller = function_by_id[caller_id]
        for idx, call in enumerate(unknown_calls, 1):
            reachable_exports = []
            for symbol in exports_by_unknown_caller.get(caller_id, ()):
                candidate_can_delegate = any(
                    candidate_reaches_host(candidate, symbol)
                    for candidate in call.candidate_function_ids
                )
                unresolved_looks_delegating = (
                    not call.candidate_function_ids
                    and (
                        (
                            not same_symbol_only
                            and call.reason
                            in {
                                "unresolved_qualified_target",
                                "imported_nonlocal_qualified_target",
                            }
                        )
                        or
                        (same_symbol_only and symbol in call.target_expression)
                        or any(
                            marker in call.target_expression
                            for marker in ("host", "resolve", "delegate", "resolved")
                        )
                    )
                )
                if candidate_can_delegate or unresolved_looks_delegating:
                    reachable_exports.append(symbol)
            reachable_exports.sort()
            if not reachable_exports:
                continue
            exported_with_unknown_edges.update(reachable_exports)
            unknown_call_rows.append(
                {
                    "id": (
                        f"{callsite_namespace}{caller.module}:{caller.name}:"
                        f"{caller.start_line}:unknown:{idx:03d}"
                    ),
                    "caller_function": caller.name,
                    "caller_function_id": caller_id,
                    "module": caller.module,
                    "path": call.path,
                    "line": call.line,
                    "target_expression": call.target_expression,
                    "reason": call.reason,
                    "candidate_function_ids": list(call.candidate_function_ids),
                    "caller_is_exported_abi": caller.is_exported_abi,
                    "caller_exported_symbol": (
                        caller.exported_symbol if caller.is_exported_abi else None
                    ),
                    "reachable_from_exported_symbols": reachable_exports,
                    "expression": call.expression,
                    "evidence": call.evidence,
                }
            )

    symbol_rows.sort(key=lambda row: (row["module"], row["symbol"]))
    all_calls.sort(key=lambda row: (row["module"], row["exported_symbol"], row["id"]))
    unknown_call_rows.sort(
        key=lambda row: (row["module"], row["caller_function"], row["line"], row["id"])
    )
    module_counts: dict[str, int] = {}
    for row in symbol_rows:
        module_counts[row["module"]] = module_counts.get(row["module"], 0) + 1
    return {
        "exported_functions": exported_functions,
        "symbol_rows": symbol_rows,
        "calls": all_calls,
        "unknown_calls": unknown_call_rows,
        "exported_with_unknown_edges": exported_with_unknown_edges,
        "module_counts": module_counts,
        "function_count": len(functions),
        "resolved_call_edge_count": sum(edge_counts.values()),
    }


def broader_references(source_files: list[Path], root: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for path in source_files:
        for line_no, raw_line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            text = raw_line.strip()
            if not text or not BROADER_REFERENCE_RE.search(text):
                continue
            rows.append(
                {
                    "path": rel(root, path),
                    "line": line_no,
                    "module": path.stem,
                    "evidence": f"{rel(root, path)}:{line_no}",
                    "text": text,
                }
            )
    return rows


def module_declarations(
    path: Path,
    text: str,
    abi_source_dir: Path,
) -> list[tuple[str, Path]]:
    mask = rust_code_mask(text)
    attrs = attribute_spans(text, mask)
    declarations: list[tuple[str, Path]] = []
    for match in MODULE_DECL_RE.finditer(mask):
        module_name = match.group(1)
        explicit_path = None
        preceding = [span for span in attrs if span[1] <= match.start()]
        cursor = match.start()
        for attr_start, attr_end in reversed(preceding):
            if not only_trivia(mask, attr_end, cursor):
                break
            path_match = PATH_ATTRIBUTE_RE.search(text[attr_start:attr_end])
            if path_match is not None:
                explicit_path = path_match.group(1)
                break
            cursor = attr_start
        if explicit_path is not None:
            source_path = path.parent / explicit_path
        else:
            # Rust's outlined children live beneath the containing module:
            # lib.rs -> foo.rs, foo.rs -> foo/bar.rs, foo/mod.rs -> foo/bar.rs.
            directory = path.parent
            if path.name not in {"lib.rs", "main.rs", "mod.rs"}:
                directory = directory / path.stem
            source_path = directory / f"{module_name}.rs"
            alternative = directory / module_name / "mod.rs"
            if not source_path.is_file() and alternative.is_file():
                source_path = alternative
        declarations.append((module_name, source_path))
    return declarations


def profile_source_view(
    root: Path,
    abi_source_dir: Path,
    source_files: list[Path],
    profile: CfgProfile,
) -> tuple[dict[Path, str], dict[str, str | None], list[CfgDiagnostic]]:
    filtered: dict[Path, str] = {}
    diagnostics_by_path: dict[Path, list[CfgDiagnostic]] = {}
    for path in source_files:
        profile_text, path_diagnostics = apply_cfg_profile(
            path.read_text(encoding="utf-8"), path, root, profile
        )
        filtered[path] = profile_text
        diagnostics_by_path[path] = path_diagnostics

    lib_path = abi_source_dir / "lib.rs"
    active_paths: set[Path]
    module_alias_candidates: dict[str, set[str]] = {}
    module_diagnostics: list[CfgDiagnostic] = []
    if lib_path not in filtered:
        active_paths = set(source_files)
    else:
        active_paths = {lib_path}
        pending = deque([(lib_path, "")])
        while pending:
            parent, parent_module = pending.popleft()
            for module_name, source_path in module_declarations(
                parent, filtered[parent], abi_source_dir
            ):
                if source_path not in filtered:
                    module_diagnostics.append(
                        CfgDiagnostic(
                            path=rel(root, parent),
                            line=1,
                            predicate=module_name,
                            reason=f"active_module_source_missing: {source_path}",
                        )
                    )
                    continue
                full_module = "::".join(part for part in (parent_module, module_name) if part)
                module_alias_candidates.setdefault(full_module, set()).add(source_path.stem)
                if parent_module and parent.stem not in {parent_module, "mod"}:
                    stem_module = "::".join(
                        part for part in (parent.stem, module_name) if part
                    )
                    module_alias_candidates.setdefault(stem_module, set()).add(
                        source_path.stem
                    )
                module_alias_candidates.setdefault(f"{source_path.stem}::super", set()).add(
                    parent.stem
                )
                if source_path not in active_paths:
                    active_paths.add(source_path)
                    pending.append((source_path, full_module))

    module_aliases = {
        alias: next(iter(targets)) if len(targets) == 1 else None
        for alias, targets in module_alias_candidates.items()
    }
    diagnostics = [
        diagnostic
        for path in active_paths
        for diagnostic in diagnostics_by_path.get(path, [])
    ]
    diagnostics.extend(module_diagnostics)
    return (
        {path: filtered[path] for path in sorted(active_paths)},
        module_aliases,
        sorted(diagnostics, key=lambda item: (item.path, item.line, item.reason)),
    )


def support_matrix_row_active_for_profile(
    row: dict[str, Any],
    profile: CfgProfile | None,
) -> bool:
    """Return True when a support_matrix row applies to the given cfg profile."""
    if profile is None:
        return True
    req_features = row.get("requires_features")
    if req_features is not None:
        if not isinstance(req_features, list) or not all(
            isinstance(item, str) and item for item in req_features
        ):
            return False
        if not set(req_features).issubset(profile.features):
            return False
    req_arch = row.get("requires_target_arch")
    if req_arch is not None:
        if not isinstance(req_arch, str) or not req_arch:
            return False
        if profile.value_map.get("target_arch") != req_arch:
            return False
    return True


def support_matrix_coverage(
    root: Path,
    exported_functions: list[FunctionInfo],
    exported_data_symbols: list[str] | tuple[str, ...] = (),
    profile: CfgProfile | None = None,
) -> dict[str, Any]:
    matrix_path = root / "support_matrix.json"
    matrix_symbols: list[str] = []
    expected_matrix_symbols: list[str] = []
    if matrix_path.is_file():
        matrix = json.loads(matrix_path.read_text(encoding="utf-8"))
        rows = matrix.get("symbols", []) if isinstance(matrix, dict) else []
        for row in rows:
            if isinstance(row, dict) and isinstance(row.get("symbol"), str):
                matrix_symbols.append(row["symbol"])
                if support_matrix_row_active_for_profile(row, profile):
                    expected_matrix_symbols.append(row["symbol"])
    source_symbols = [function.exported_symbol for function in exported_functions] + list(
        exported_data_symbols
    )
    source_set = set(source_symbols)
    matrix_set = set(matrix_symbols)
    expected_matrix_set = set(expected_matrix_symbols)
    duplicate_source_symbols = sorted(
        symbol for symbol in source_set if source_symbols.count(symbol) > 1
    )
    duplicate_matrix_symbols = sorted(
        symbol for symbol in matrix_set if matrix_symbols.count(symbol) > 1
    )
    missing_from_source = sorted(expected_matrix_set - source_set)
    missing_from_matrix = sorted(source_set - expected_matrix_set)
    complete = bool(matrix_symbols) and not (
        duplicate_source_symbols
        or duplicate_matrix_symbols
        or missing_from_source
        or missing_from_matrix
    )
    return {
        "support_matrix_path": "support_matrix.json",
        "support_matrix_sha256": (
            file_sha256(matrix_path) if matrix_path.is_file() else None
        ),
        "support_matrix_row_count": len(matrix_symbols),
        "support_matrix_unique_symbol_count": len(matrix_set),
        "support_matrix_profile_symbol_count": len(expected_matrix_set),
        "source_export_function_count": len(exported_functions),
        "source_export_data_count": len(exported_data_symbols),
        "source_unique_export_symbol_count": len(source_set),
        "duplicate_source_symbols": duplicate_source_symbols,
        "duplicate_support_matrix_symbols": duplicate_matrix_symbols,
        "missing_from_source_count": len(missing_from_source),
        "missing_from_source": missing_from_source,
        "missing_from_support_matrix_count": len(missing_from_matrix),
        "missing_from_support_matrix": missing_from_matrix,
        "complete": complete,
    }


def build_profile_census(
    root: Path,
    abi_source_dir: Path,
    source_files: list[Path],
    profile: CfgProfile,
) -> dict[str, Any]:
    filtered, module_aliases, cfg_diagnostics = profile_source_view(
        root, abi_source_dir, source_files, profile
    )
    functions: list[FunctionInfo] = []
    for path, text in filtered.items():
        functions.extend(parse_functions(path, text))
    module_imports = {
        path.stem: parse_module_imports(text) for path, text in filtered.items()
    }
    module_glob_imports = {
        path.stem: parse_module_glob_imports(text) for path, text in filtered.items()
    }
    declared_types_by_module = {
        path.stem: parse_declared_types(text) for path, text in filtered.items()
    }
    enum_constructors = {
        (path.stem, enum_name, variant_name)
        for path, text in filtered.items()
        for enum_name, variant_name in parse_enum_constructors(text)
    }
    generated_associated_leaves = {
        (path.stem, type_name, function_name)
        for path, text in filtered.items()
        for type_name, function_name in parse_generated_associated_leaves(text)
    }
    extern_fns_by_module = {
        path.stem: parse_extern_fn_decls(text) for path, text in filtered.items()
    }
    crate_defined_symbols = {
        symbol
        for path, text in filtered.items()
        for symbol in parse_global_asm_defined_symbols(path, text)
    }
    exported_symbol_set = {
        fn.exported_symbol for fn in functions if fn.is_exported_abi
    }
    known_profile_modules = {fn.module for fn in functions} | set(module_imports.keys())
    host_statics_by_module = {
        path.stem: parse_module_host_statics(
            text,
            path.stem,
            module_imports=module_imports.get(path.stem, {}),
            all_module_imports=module_imports,
            known_modules=known_profile_modules,
            module_aliases=module_aliases,
            module_extern_fns=extern_fns_by_module.get(path.stem, {}),
            all_extern_fns=extern_fns_by_module,
            crate_defined_symbols=exported_symbol_set | crate_defined_symbols,
        )
        for path, text in filtered.items()
    }
    exported_data_symbols = [
        symbol
        for path, text in filtered.items()
        for symbol, _ in parse_data_exports(path, text)
    ]
    analysis = analyze_host_dependencies(
        functions,
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        callsite_namespace=f"{profile.name}:",
        module_aliases=module_aliases,
        module_imports=module_imports,
        module_glob_imports=module_glob_imports,
        declared_types_by_module=declared_types_by_module,
        enum_constructors=enum_constructors,
        generated_associated_leaves=generated_associated_leaves,
        conservative_nonlocal_unknown=True,
        extern_fns_by_module=extern_fns_by_module,
        crate_defined_symbols=crate_defined_symbols,
        host_statics_by_module=host_statics_by_module,
    )
    coverage = support_matrix_coverage(
        root, analysis["exported_functions"], exported_data_symbols, profile=profile
    )
    host_dependencies_by_symbol = {
        row["symbol"]: row["host_symbols"] for row in analysis["symbol_rows"]
    }
    reachable_terminal_counts_by_symbol = {
        row["symbol"]: row["callsite_count"] for row in analysis["symbol_rows"]
    }
    unique_terminal_calls: dict[tuple[Any, ...], dict[str, Any]] = {}
    for call in analysis["calls"]:
        key = (
            call["path"],
            call["line"],
            call["helper_function_id"],
            call["host_symbol"],
            call["delegation_kind"],
        )
        unique_terminal_calls.setdefault(
            key,
            {
                "path": call["path"],
                "line": call["line"],
                "function_id": call["helper_function_id"],
                "host_symbol": call["host_symbol"],
                "delegation_kind": call["delegation_kind"],
                "expression": call["expression"],
                "evidence": call["evidence"],
            },
        )
    unknown_counts_by_reason: dict[str, int] = {}
    for row in analysis["unknown_calls"]:
        reason = row["reason"]
        unknown_counts_by_reason[reason] = unknown_counts_by_reason.get(reason, 0) + 1
    compact_unknown_calls = []
    for row in analysis["unknown_calls"][:100]:
        reachable = row["reachable_from_exported_symbols"]
        compact_unknown_calls.append(
            {
                "id": row["id"],
                "caller_function_id": row["caller_function_id"],
                "evidence": row["evidence"],
                "target_expression": row["target_expression"],
                "reason": row["reason"],
                "candidate_function_ids": row["candidate_function_ids"],
                "reachable_export_count": len(reachable),
                "reachable_export_sample": reachable[:20],
            }
        )
    blockers = []
    if cfg_diagnostics:
        blockers.append(
            {
                "code": "cfg_analysis_incomplete",
                "count": len(cfg_diagnostics),
            }
        )
    if analysis["symbol_rows"]:
        blockers.append(
            {
                "code": "reachable_host_dependencies",
                "count": len(analysis["symbol_rows"]),
            }
        )
    if analysis["unknown_calls"]:
        blockers.append(
            {
                "code": "unknown_reachable_call_edges",
                "count": len(analysis["unknown_calls"]),
            }
        )
    if not coverage["complete"]:
        blockers.append(
            {
                "code": "support_matrix_coverage_incomplete",
                "count": coverage["missing_from_source_count"]
                + coverage["missing_from_support_matrix_count"]
                + len(coverage["duplicate_source_symbols"])
                + len(coverage["duplicate_support_matrix_symbols"]),
            }
        )
    return {
        "profile": profile.to_json(),
        "active_source_file_count": len(filtered),
        "active_source_files": [rel(root, path) for path in filtered],
        "function_count": analysis["function_count"],
        "resolved_call_edge_count": analysis["resolved_call_edge_count"],
        "cfg_diagnostic_count": len(cfg_diagnostics),
        "cfg_diagnostics": [diagnostic.to_json() for diagnostic in cfg_diagnostics],
        "coverage": coverage,
        "summary": {
            "exported_function_count": len(analysis["exported_functions"]),
            "exported_symbol_with_host_dependency_count": len(analysis["symbol_rows"]),
            "host_dependency_callsite_count": len(analysis["calls"]),
            "unique_terminal_host_callsite_count": len(unique_terminal_calls),
            "unknown_reachable_call_edge_count": len(analysis["unknown_calls"]),
            "exported_symbol_with_unknown_call_edge_count": len(
                analysis["exported_with_unknown_edges"]
            ),
            "standalone_admission_ready": not blockers,
        },
        "admission_blockers": blockers,
        "host_dependencies_by_symbol": host_dependencies_by_symbol,
        "reachable_terminal_counts_by_symbol": reachable_terminal_counts_by_symbol,
        "terminal_host_callsites": [
            unique_terminal_calls[key] for key in sorted(unique_terminal_calls)
        ],
        "exported_symbols_with_unknown_call_edges": sorted(
            analysis["exported_with_unknown_edges"]
        ),
        "unknown_reachable_call_edge_counts_by_reason": unknown_counts_by_reason,
        "unknown_reachable_call_edge_samples": compact_unknown_calls,
    }


def parse_version_script(text: str) -> dict[str, list[str]]:
    """Read explicit global names; never silently discard a global wildcard."""
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.DOTALL)
    nodes: dict[str, list[str]] = {}
    current_node = None
    in_global = False
    for raw_line in text.splitlines():
        line = raw_line.strip()
        node = re.match(r"^([A-Za-z_][A-Za-z0-9_.]*)\s*\{", line)
        if node:
            current_node = node.group(1)
            in_global = False
        elif current_node and line.startswith("global:"):
            in_global = True
        elif line.startswith(("local:", "}")):
            in_global = False
        elif current_node and in_global and line:
            symbol = re.fullmatch(r"([A-Za-z_][A-Za-z0-9_]*)\s*;", line)
            if symbol is None:
                raise ValueError(f"unresolved global version-script declaration: {line}")
            nodes.setdefault(symbol.group(1), []).append(current_node)
    return {symbol: sorted(set(versions)) for symbol, versions in sorted(nodes.items())}


def parse_data_exports(path: Path, text: str) -> list[tuple[str, str]]:
    """Find defined data declarations using the same lexical/attribute spans."""
    mask = rust_code_mask(text)
    attributes = attribute_spans(text, mask)
    result = []
    for declaration in re.finditer(
        r"(?m)^[ \t]*(?:pub(?:\([^)]*\))?\s+)?static\s+(?:mut\s+)?([A-Za-z_]\w*)\s*:",
        mask,
    ):
        cursor = declaration.start()
        preceding = []
        for start, end in reversed(attributes):
            if end > cursor:
                continue
            if not only_trivia(mask, end, cursor):
                break
            preceding.insert(0, text[start:end])
            cursor = start
        attrs = "\n".join(preceding)
        if "no_mangle" in attrs or "export_name" in attrs:
            alias = EXPORT_NAME_RE.search(attrs)
            result.append((alias.group(1) if alias else declaration.group(1), path.stem))
    # Account for `.symver <orig>, <alias>@@<ver>` aliases targeting an exported
    # static in the same file (e.g. `environ`/`_environ` aliasing `__environ`).
    exported_statics = {sym for sym, _ in result}
    if exported_statics:
        comment_free = rust_strip_comments_only(text)
        macro_spans = _macro_rules_spans(mask)
        closing = {"(": ")", "[": "]", "{": "}"}
        symver_re = re.compile(
            r"^\.symver\s+([A-Za-z_.$][A-Za-z0-9_.$]*)\s*,\s*([A-Za-z_.$][A-Za-z0-9_.$]*)@{1,3}[A-Za-z0-9_.]+(?:\s*,\s*(remove))?"
        )
        for match in GLOBAL_ASM_START_RE.finditer(mask):
            if any(ms <= match.start() < me for ms, me in macro_spans):
                continue
            open_pos = match.start(1)
            delim = match.group(1)
            close_pos = matching_delimiter(mask, open_pos, delim, closing[delim])
            if close_pos is None:
                continue
            asm_src = comment_free[open_pos:close_pos]
            parts = _extract_rust_string_literals(asm_src)
            for inc in re.finditer(r'include_str!\s*\(\s*"([^"]+)"\s*\)', asm_src):
                inc_path = (path.parent / inc.group(1)).resolve()
                if inc_path.is_file():
                    parts.append(inc_path.read_text(encoding="utf-8"))
            removed_origs: set[str] = set()
            for line in _strip_asm_comments("\n".join(parts)).splitlines():
                for stmt in line.split(";"):
                    m = symver_re.match(stmt.strip())
                    if m is not None and m.group(1) in exported_statics:
                        orig_sym, alias_sym, remove_kw = m.group(1), m.group(2), m.group(3)
                        if alias_sym not in exported_statics:
                            exported_statics.add(alias_sym)
                            result.append((alias_sym, path.stem))
                        if remove_kw == "remove" and orig_sym != alias_sym:
                            removed_origs.add(orig_sym)
            if removed_origs:
                exported_statics -= removed_origs
                result = [(s, mod) for s, mod in result if s not in removed_origs]
    return result


def verified_promotions(root: Path, path: Path) -> dict[str, dict[str, Any]]:
    # The shell gates load this module by path, without scripts/ on sys.path.
    spec = importlib.util.spec_from_file_location(
        "check_provenance_dag", Path(__file__).with_name("check_provenance_dag.py")
    )
    if spec is None or spec.loader is None:
        raise ValueError("missing promotion provenance verifier")
    verifier = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(verifier)
    return verifier.read_receipts(root, path)


@dataclass
class ExportDeclarations:
    files: list[Path]
    modules: dict[str, set[str]]
    kinds: dict[str, set[str]]
    profiles: dict[str, set[str]]
    function_profiles: dict[str, set[str]]
    counts: dict[str, int]
    function_counts: dict[str, int]


def scan_export_declarations(root: Path, abi_source_dir: Path) -> ExportDeclarations:
    """Freeze the per-profile denominator before reading any promotion reports."""
    source_files = sorted(abi_source_dir.rglob("*.rs"))
    if not source_files or not (abi_source_dir / "lib.rs").is_file():
        raise ValueError("semantic export inventory requires the live ABI module root")
    raw_modules: dict[str, set[str]] = {}
    declaration_kinds: dict[str, set[str]] = {}
    memberships: dict[str, set[str]] = {}
    function_memberships: dict[str, set[str]] = {}
    # Both profiles share most source text. Cache only exact text/path matches
    # within this invocation, retaining every duplicate declaration for checks.
    export_cache: dict[tuple[Path, str], list[tuple[str, str, str]]] = {}

    def exports(path: Path, text: str) -> list[tuple[str, str, str]]:
        key = (path, hashlib.sha256(text.encode()).hexdigest())
        if key not in export_cache:
            export_cache[key] = [
                (function.exported_symbol, function.module, "function")
                for function in parse_functions(path, text)
                if function.is_exported_abi
            ]
            export_cache[key].extend(
                (symbol, module, "data") for symbol, module in parse_data_exports(path, text)
            )
        return export_cache[key]

    for path in source_files:
        for symbol, module, kind in exports(path, path.read_text(encoding="utf-8")):
            raw_modules.setdefault(symbol, set()).add(module)
            declaration_kinds.setdefault(symbol, set()).add(kind)
    profile_counts = {}
    profile_function_counts = {}
    for profile in CFG_PROFILES:
        filtered, _, diagnostics = profile_source_view(
            root, abi_source_dir, source_files, profile
        )
        if diagnostics:
            raise ValueError(f"unresolved semantic export cfg: {[d.to_json() for d in diagnostics]}")
        symbols = set()
        function_symbols = set()
        for path, text in filtered.items():
            for symbol, module, kind in exports(path, text):
                if symbol in symbols:
                    raise ValueError(f"duplicate semantic export in {profile.name}: {symbol}")
                symbols.add(symbol)
                memberships.setdefault(symbol, set()).add(profile.name)
                raw_modules.setdefault(symbol, set()).add(module)
                declaration_kinds.setdefault(symbol, set()).add(kind)
                if kind == "function":
                    function_symbols.add(symbol)
                    function_memberships.setdefault(symbol, set()).add(profile.name)
        profile_counts[profile.name] = len(symbols)
        profile_function_counts[profile.name] = len(function_symbols)
    return ExportDeclarations(source_files, raw_modules, declaration_kinds, memberships,
                              function_memberships, profile_counts, profile_function_counts)


def build_semantic_export_surface(
    root: Path,
    abi_source_dir: Path,
    version_script: Path,
    support: dict[str, Any],
    inventory: dict[str, Any],
) -> dict[str, Any]:
    """Account for declarations, without inferring semantics from their presence.

    Grouping saves repeated unknown/next-action text. Exact symbol membership,
    profile membership, versions and source modules are recomputed from inputs;
    a group cannot hide an omitted name or upgrade unknown behavior to parity.
    Raw declarations outside the production profiles remain visible as
    configuration-unqualified candidates, not as observed dynamic exports.
    """
    scan = scan_export_declarations(root, abi_source_dir)
    source_files, raw_modules, declaration_kinds = scan.files, scan.modules, scan.kinds
    memberships, function_memberships = scan.profiles, scan.function_profiles
    profile_counts, profile_function_counts = scan.counts, scan.function_counts
    versions = parse_version_script(version_script.read_text(encoding="utf-8"))
    support_rows = support.get("symbols", [])
    if not versions or not support_rows:
        raise ValueError("semantic export inventory requires version and support declarations")
    support_by_symbol = {row["symbol"]: row for row in support_rows}
    if len(support_by_symbol) != len(support_rows):
        raise ValueError("duplicate support symbols in semantic export inputs")
    declared = sorted(set(raw_modules) | set(versions) | set(support_by_symbol))
    contracts = inventory.get("entries", [])

    # Optional executed strict+hardened differential promotion receipts.
    # Presence of declarations alone NEVER promotes a symbol; only an explicit,
    # validated strict+hardened receipt with 0 failures, 0 active blockers,
    # non-host-delegated status, non-hard-parts-WrapsHostLibc status, active
    # function profile, and Implemented/RawSyscall classification can establish
    # full_semantics.
    receipts_override = os.environ.get("FLC_SEMANTIC_PROMOTION_RECEIPTS", "").strip()
    if receipts_override:
        p_ov = Path(receipts_override)
        receipts_path = p_ov if p_ov.is_absolute() else (root / p_ov)
        if not receipts_path.is_file():
            raise ValueError(
                f"FLC_SEMANTIC_PROMOTION_RECEIPTS points to missing file: {receipts_path}"
            )
    else:
        receipts_path = root / "tests" / "conformance" / "semantic_promotion_receipts.v1.json"

    verified_receipts: dict[str, dict[str, Any]] = {}
    receipts_sha256: str | None = None
    direct_host_census: set[str] = set()
    hard_parts_wraps: set[str] = set()
    if receipts_path.is_file():
        verified_receipts = verified_promotions(root, receipts_path)
        receipts_sha256 = file_sha256(receipts_path)
        census_path = root / "tests" / "conformance" / "host_delegation_census.v1.json"
        if not census_path.is_file():
            raise ValueError(f"host_delegation_census.v1.json required when receipts are present: {census_path}")
        census_doc = json.loads(census_path.read_text(encoding="utf-8"))
        if not isinstance(census_doc, dict) or not isinstance(census_doc.get("symbol_census"), list):
            raise ValueError("malformed host_delegation_census.v1.json: missing symbol_census list")
        direct_host_census = {
            row["symbol"]
            for row in census_doc["symbol_census"]
            if isinstance(row, dict) and isinstance(row.get("symbol"), str)
        }
        hp_path = root / "tests" / "conformance" / "hard_parts_truth_table.v1.json"
        if not hp_path.is_file():
            raise ValueError(f"hard_parts_truth_table.v1.json required when receipts are present: {hp_path}")
        hp_doc = json.loads(hp_path.read_text(encoding="utf-8"))
        hard_parts_wraps = {
            req["symbol"]
            for sub in hp_doc.get("subsystems", [])
            for req in sub.get("support_expectations", {}).get("required_symbols", [])
            if req.get("status") == "WrapsHostLibc" and isinstance(req.get("symbol"), str)
        }

    grouped: dict[str, dict[str, Any]] = {}
    full_semantics_count = 0
    for symbol in declared:
        matching_contracts = sorted(
            row["id"]
            for row in contracts
            if any(
                re.fullmatch(re.escape(pattern).replace(r"\*", ".*"), symbol)
                for pattern in row.get("symbols", [])
            )
        )
        modules = sorted(raw_modules.get(symbol, set()))
        profiles = sorted(memberships.get(symbol, set()))
        fn_profiles = sorted(function_memberships.get(symbol, set()))
        support_status = support_by_symbol.get(symbol, {}).get("status", "not_listed")
        is_full_semantics = (
            symbol in verified_receipts
            and not matching_contracts
            and bool(fn_profiles)
            and support_status in ("Implemented", "RawSyscall")
            and symbol not in direct_host_census
            and symbol not in hard_parts_wraps
        )
        if is_full_semantics:
            full_semantics_count += 1
        context = {
            "profiles": profiles,
            "function_profiles": fn_profiles,
            "declaration_kinds": sorted(declaration_kinds.get(symbol, set())),
            "source_modules": modules,
            "version_nodes": versions.get(symbol, []),
            "support_status": support_status,
            "contract_ids": matching_contracts,
            "semantic_status": "full_semantics" if is_full_semantics else "unknown",
            "backend_review": (
                "differential_verified_strict_hardened" if is_full_semantics else "unreviewed"
            ),
        }
        key = json.dumps(context, sort_keys=True)
        if key not in grouped:
            if is_full_semantics:
                action = (
                    "Retain strict+hardened differential receipt coverage in "
                    "tests/conformance/semantic_promotion_receipts.v1.json and re-verify on ABI source changes."
                )
                id_prefix = "full-"
            else:
                action = (
                    "Review each named symbol against its ISO C/POSIX/GNU contract and existing "
                    "family differential cases in both modes; record measured behavior gaps in "
                    "bd-reality-202609-lx578q.7."
                )
                if not profiles:
                    action = (
                        "Resolve the data/assembly/inactive-module or target/feature declaration "
                        "before claiming a provider; then review behavior under "
                        "bd-reality-202609-lx578q.7."
                    )
                if context["support_status"] == "Stub":
                    action = (
                        "Confirm the current fallback against source and a real provider; link "
                        "printf registration to bd-rc0923-epic-eeuy4f.33 or RPC to .35, and "
                        "other measured runtime defects to bd-reality-202609-lx578q.7."
                    )
                id_prefix = "unknown-"
            grouped[key] = {
                "id": id_prefix + hashlib.sha256(key.encode()).hexdigest()[:16],
                **context,
                "symbols": [],
                "next_action": action,
            }
        grouped[key]["symbols"].append(symbol)
    groups = sorted(grouped.values(), key=lambda row: row["id"])
    if len({row["id"] for row in groups}) != len(groups):
        raise ValueError("semantic export group identity collision")
    result = {
        "scope": "Declared function/data candidates, version-script globals and support rows. Unresolved assembly or uncovered configurations stay unqualified; full_semantics requires an executed strict+hardened differential receipt with zero failures and zero active blockers.",
        "inventory_complete": True,
        "semantic_review_complete": False,
        "profiles": {profile.name: profile.to_json() for profile in CFG_PROFILES},
        "source_tree_sha256": source_tree_sha256(source_files, root),
        "version_script_sha256": file_sha256(version_script),
        "support_rows_sha256": hashlib.sha256(
            json.dumps(support_rows, sort_keys=True).encode()
        ).hexdigest(),
        "contract_rows_sha256": hashlib.sha256(
            json.dumps(contracts, sort_keys=True).encode()
        ).hexdigest(),
        "summary": {
            "declared_symbol_count": len(declared),
            "raw_source_symbol_count": len(raw_modules),
            "profile_source_symbol_counts": profile_counts,
            "profile_function_symbol_counts": profile_function_counts,
            "version_script_symbol_count": len(versions),
            "support_symbol_count": len(support_by_symbol),
            "group_count": len(groups),
            "unknown_semantics_count": len(declared) - full_semantics_count,
            "full_semantics_count": full_semantics_count,
            "unqualified_configuration_count": sum(not memberships.get(s) for s in declared),
        },
        "groups": groups,
    }
    if receipts_sha256 is not None:
        result["promotion_receipts_sha256"] = receipts_sha256
    return result


def legacy_census(
    root: Path, abi_source_dir: Path, source_files: list[Path]
) -> dict[str, Any]:
    """Release unfiltered source and function bodies before scanning profiles."""
    functions: list[FunctionInfo] = []
    source_texts: dict[Path, str] = {}
    for path in source_files:
        text = path.read_text(encoding="utf-8")
        source_texts[path] = text
        functions.extend(parse_functions(path, text))

    legacy_module_imports = {
        path.stem: parse_module_imports(text) for path, text in source_texts.items()
    }
    legacy_declared_types = {
        path.stem: parse_declared_types(text) for path, text in source_texts.items()
    }
    legacy_enum_constructors = {
        (path.stem, enum_name, variant_name)
        for path, text in source_texts.items()
        for enum_name, variant_name in parse_enum_constructors(text)
    }
    legacy_generated_leaves = {
        (path.stem, type_name, function_name)
        for path, text in source_texts.items()
        for type_name, function_name in parse_generated_associated_leaves(text)
    }
    _, legacy_module_aliases, _ = profile_source_view(
        root, abi_source_dir, source_files, CFG_PROFILES[0]
    )

    legacy = analyze_host_dependencies(
        functions,
        root,
        same_symbol_only=True,
        include_libc_calls=False,
        module_aliases=legacy_module_aliases,
        module_imports=legacy_module_imports,
        declared_types_by_module=legacy_declared_types,
        enum_constructors=legacy_enum_constructors,
        generated_associated_leaves=legacy_generated_leaves,
    )
    legacy["exported_symbol_count"] = len(legacy.pop("exported_functions"))
    return legacy


def build_payload(root: Path, abi_source_dir: Path) -> dict[str, Any]:
    source_files = sorted(abi_source_dir.rglob("*.rs"))
    legacy = legacy_census(root, abi_source_dir, source_files)
    symbol_rows = legacy["symbol_rows"]
    all_calls = legacy["calls"]
    unknown_call_rows = legacy["unknown_calls"]
    exported_with_unknown_edges = legacy["exported_with_unknown_edges"]
    module_counts = legacy["module_counts"]
    required_anchor_rows = [
        {
            "symbol": symbol,
            "present": any(row["symbol"] == symbol for row in symbol_rows),
        }
        for symbol in REQUIRED_ANCHORS
    ]
    source_refs = broader_references(source_files, root)
    profile_census = {
        profile.name: build_profile_census(
            root, abi_source_dir, source_files, profile
        )
        for profile in CFG_PROFILES
    }

    return {
        "schema_version": SCHEMA_VERSION,
        "bead": BEAD_ID,
        "description": "Source-derived census of exported ABI symbols with a call-graph witness to a resolver/delegate primitive for the same host symbol.",
        "detector": {
            "version": DETECTOR_VERSION,
            "abi_source_dir": rel(root, abi_source_dir),
            "source_file_count": len(source_files),
            "source_tree_sha256": source_tree_sha256(source_files, root),
            "function_identity": "<module>::<function>@<one-based-start-line>",
        },
        "policy": {
            "required_anchor_symbols": REQUIRED_ANCHORS,
            "host_delegation_needles": [
                "resolve_host_symbol_raw",
                "resolve_host_symbol_cached",
                "resolved_thread_*_raw",
                "delegate_to_host_libc_start_main",
                "host_dlsym",
                "host_dlvsym",
                "host_dl_iterate_phdr_cached",
                "host_dladdr_cached",
                "host_dladdr1_cached",
            ],
            "call_resolution": {
                "unqualified": "Resolve only to one function with the same name in the caller's module.",
                "qualified": "Resolve crate/self/super or scanned-module paths only to one exact module-qualified function.",
                "local_bindings": "Function parameters and let-bound values shadow module items and are never treated as call-graph edges.",
                "unknown": "Only ambiguous edges reachable from an exported ABI function and capable of hiding same-symbol host delegation are emitted; bare nonlocal names are never guessed.",
            },
            "status_derivation": "A row is emitted only when the exported symbol reaches terminal host evidence naming that same symbol; unrelated runtime dependencies cannot force WrapsHostLibc.",
            "profile_evidence": "Each release profile applies Rust cfg/cfg_attr predicates before finding every reachable terminal resolver or libc extern call. Admission fails closed on host dependencies, unknown call edges, cfg diagnostics, or incomplete support-matrix coverage.",
        },
        "summary": {
            "exported_symbol_count": legacy["exported_symbol_count"],
            "host_delegating_symbol_count": len(symbol_rows),
            "host_delegation_callsite_count": len(all_calls),
            "unknown_call_edge_count": len(unknown_call_rows),
            "exported_symbol_with_unknown_call_edge_count": len(exported_with_unknown_edges),
            "broader_source_reference_count": len(source_refs),
            "module_count": len(module_counts),
            "required_anchor_count": len(REQUIRED_ANCHORS),
            "required_anchor_present_count": sum(1 for row in required_anchor_rows if row["present"]),
        },
        "module_census": [
            {"module": module, "host_delegating_symbol_count": count}
            for module, count in sorted(module_counts.items())
        ],
        "required_anchor_symbols": required_anchor_rows,
        "symbol_census": symbol_rows,
        "callsite_census": all_calls,
        "unknown_call_edges": unknown_call_rows,
        "profile_census": profile_census,
        "broader_source_references": source_refs,
        "source_file_hashes": [
            {"path": rel(root, path), "sha256": file_sha256(path)} for path in source_files
        ],
    }


def canonical(data: Any) -> str:
    return json.dumps(data, sort_keys=True, separators=(",", ":"))


def run_cfg_self_test(root: Path) -> int:
    source = r'''
#[cfg(not(feature = "standalone"))]
fn selected_helper() -> i32 { resolve_host_symbol_raw("selected_helper"); 1 }
#[cfg(feature = "standalone")]
fn selected_helper() -> i32 { 2 }

#[cfg_attr(not(debug_assertions), unsafe(no_mangle))]
pub extern "C" fn exported() -> i32 {
    #[cfg(not(feature = "standalone"))]
    { resolve_host_symbol_raw("exported"); }
    3
}

#[cfg(all(target_os = "linux", target_arch = "x86_64", not(test)))]
fn linux_release_only() {}

#[cfg(target_feature = "sse2")]
fn baseline_target_feature_is_retained() {}

#[cfg(target_feature = "avx2")]
fn unavailable_target_feature_is_removed() {}
#[cfg(target_has_atomic = "64")]
fn atomic_u64_is_retained() {}
#[cfg(target_has_atomic = "ptr")]
fn atomic_pointer_is_retained() {}
#[cfg(target_has_atomic = "128")]
fn unavailable_atomic_u128_is_removed() {}
#[cfg(not(all(target_pointer_width = "64", target_endian = "little", target_has_atomic = "64")))]
fn unsupported_semaphore_layout_is_removed() {}

#[cfg(foo(bar))]
fn unknown_predicate_is_retained() {}

#[cfg(custom_host_path)]
fn unknown_flag_is_retained() {}

#[cfg(custom_host_mode = "enabled")]
fn unknown_value_is_retained() {}

#[cfg(not(feature = "standalone")]
fn malformed_predicate_is_retained() {}
'''
    fake_path = root / "scripts/__host_delegation_cfg_self_test.rs"
    profiles = {profile.name: profile for profile in CFG_PROFILES}
    interpose, interpose_diagnostics = apply_cfg_profile(
        source, fake_path, root, profiles[PROFILE_INTERPOSE]
    )
    standalone, standalone_diagnostics = apply_cfg_profile(
        source, fake_path, root, profiles[PROFILE_STANDALONE]
    )
    checks = 0

    def require(condition: bool, message: str) -> None:
        nonlocal checks
        checks += 1
        if not condition:
            raise AssertionError(message)

    abi_dir = root / "crates/frankenlibc-abi/src"
    require(
        module_declarations(abi_dir / "lib.rs", "mod resolv_state;", abi_dir)
        == [("resolv_state", abi_dir / "resolv_state.rs")],
        "crate-root module source was not resolved",
    )
    require(
        module_declarations(abi_dir / "resolv_state.rs", "pub mod global;", abi_dir)
        == [("global", abi_dir / "resolv_state/global.rs")],
        "nested non-mod.rs child escaped its containing module directory",
    )
    require(
        module_declarations(abi_dir / "resolv_state/mod.rs", "pub mod global;", abi_dir)
        == [("global", abi_dir / "resolv_state/global.rs")],
        "mod.rs child source was not resolved",
    )
    require(
        module_declarations(
            abi_dir / "resolv_state.rs", '#[path = "math_abi.rs"]\nmod renamed;', abi_dir
        )
        == [("renamed", abi_dir / "math_abi.rs")],
        "explicit path must remain relative to the source file directory",
    )
    nested_aliases = {
        "resolv_state::global": "global",
        "global::super": "resolv_state",
    }
    require(
        qualified_target_module(
            "unistd_abi", ["crate", "resolv_state", "global", "query"],
            {"resolv_state", "global"}, nested_aliases,
        ) == ("global", True),
        "nested wrapper call was incorrectly attributed to its parent query",
    )
    require(
        qualified_target_module(
            "global", ["super", "init_impl"], {"resolv_state", "global"}, nested_aliases
        ) == ("resolv_state", True),
        "nested super call did not resolve to its actual parent",
    )
    require(
        qualified_target_module(
            "unistd_abi", ["crate", "resolv_state", "missing", "query"],
            {"resolv_state", "global"}, nested_aliases,
        ) == (None, True),
        "missing nested source was silently resolved to a parent function",
    )

    require(len(interpose.splitlines()) == len(source.splitlines()), "interpose line count moved")
    require(len(standalone.splitlines()) == len(source.splitlines()), "standalone line count moved")
    nested = '''#[cfg(test)]
mod tests {
    #[cfg_attr(unix, unsafe(no_mangle))]
    pub extern "C" fn hidden() {}
}
#[cfg(unix)]
fn kept() {}
'''
    filtered, diagnostics = apply_cfg_profile(nested, fake_path, root, profiles[PROFILE_INTERPOSE])
    require(
        not diagnostics and filtered == blank_preserving_newlines(
            nested[:nested.index("fn kept")]
        ) + "fn kept() {}\n",
        "nested attributes restored an inactive export or displaced the following function",
    )
    # Identical masked bodies can bind to different externs, have parameters
    # shadowing the call, or contain different resolver string literals.
    for offset, param, external, literal in (
        (0, "", "getuid", "read"),
        (0, "", "getgid", "open"),
        (0, "target: fn()", "getgid", "open"),
        (3, "", "getgid", "open"),
    ):
        probe = "\n" * offset + f'''#[unsafe(no_mangle)]
pub extern "C" fn probe({param}) {{
    target();
    resolve_host_symbol_raw("{literal}");
}}
'''
        analysis = analyze_host_dependencies(
            parse_functions(fake_path, probe), root,
            same_symbol_only=False, include_libc_calls=True,
            extern_fns_by_module={fake_path.stem: {"target": {external}}},
        )
        expected = [(literal, offset + 4)]
        if not param:
            expected.append((external, offset + 3))
        require(
            sorted((call["host_symbol"], call["line"]) for call in analysis["calls"])
            == sorted(expected),
            f"lexical reuse changed host binding or evidence line: {analysis['calls']}",
        )
    require(
        'resolve_host_symbol_raw("selected_helper")' in interpose,
        "interpose profile removed its selected helper",
    )
    require(
        'resolve_host_symbol_raw("selected_helper")' not in standalone,
        "standalone profile retained an inactive host helper",
    )
    require(
        'resolve_host_symbol_raw("exported")' in interpose,
        "interpose profile removed its cfg-gated block",
    )
    require(
        'resolve_host_symbol_raw("exported")' not in standalone,
        "standalone profile retained an inactive cfg-gated block",
    )
    require(
        interpose.count("fn selected_helper") == 1
        and standalone.count("fn selected_helper") == 1,
        "mutually exclusive definitions did not collapse to one function per profile",
    )
    standalone_functions = parse_functions(fake_path, standalone)
    require(
        any(
            function.name == "exported" and function.is_exported_abi
            for function in standalone_functions
        ),
        "true cfg_attr did not materialize no_mangle export evidence",
    )
    require("fn linux_release_only" in standalone, "known release cfg evaluated false")
    require(
        "fn baseline_target_feature_is_retained" in standalone,
        "baseline target feature evaluated false",
    )
    require(
        "fn unavailable_target_feature_is_removed" not in standalone,
        "unavailable target feature evaluated true",
    )
    require(
        "fn atomic_u64_is_retained" in standalone,
        "baseline u64 atomic support evaluated false",
    )
    require(
        "fn atomic_pointer_is_retained" in standalone,
        "baseline pointer atomic support evaluated false",
    )
    require(
        "fn unavailable_atomic_u128_is_removed" not in standalone,
        "unavailable u128 atomic support was retained",
    )
    require(
        "fn unsupported_semaphore_layout_is_removed" not in standalone,
        "known supported semaphore layout was left cfg-ambiguous",
    )
    require(
        "fn unknown_predicate_is_retained" in standalone
        and any(
            diagnostic.reason == "unsupported_cfg_predicate"
            for diagnostic in standalone_diagnostics
        ),
        "unknown cfg predicate did not fail closed",
    )
    require(
        "fn unknown_flag_is_retained" in standalone
        and any(
            diagnostic.predicate == "custom_host_path"
            and diagnostic.reason == "unsupported_cfg_predicate"
            for diagnostic in standalone_diagnostics
        ),
        "unknown cfg flag did not fail closed",
    )
    require(
        "fn unknown_value_is_retained" in standalone
        and any(
            diagnostic.predicate == 'custom_host_mode = "enabled"'
            and diagnostic.reason == "unsupported_cfg_predicate"
            for diagnostic in standalone_diagnostics
        ),
        "unknown cfg value did not fail closed",
    )
    require(
        "fn malformed_predicate_is_retained" in standalone
        and any(
            diagnostic.reason.startswith("cfg_parse_error:")
            for diagnostic in standalone_diagnostics
        ),
        "malformed cfg predicate did not fail closed",
    )
    require(
        len(interpose_diagnostics) == len(standalone_diagnostics) == 4,
        "cfg diagnostics changed unexpectedly across profiles",
    )
    private_pthread_source = r'''
#[unsafe(no_mangle)]
pub extern "C" fn __pthread_register_cancel() {
    resolved_thread_register_cancel_raw();
}
#[unsafe(no_mangle)]
pub extern "C" fn __pthread_register_cancel_defer() {
    resolved_thread_register_cancel_defer_raw();
}
#[unsafe(no_mangle)]
pub extern "C" fn __pthread_unregister_cancel() {
    resolved_thread_unregister_cancel_raw();
}
#[unsafe(no_mangle)]
pub extern "C" fn __pthread_unregister_cancel_restore() {
    resolved_thread_unregister_cancel_restore_raw();
}
#[unsafe(no_mangle)]
pub extern "C" fn __pthread_unwind_next() {
    resolved_thread_unwind_next_raw();
}
#[unsafe(no_mangle)]
pub extern "C" fn unrelated_private_pthread_caller() {
    resolved_thread_register_cancel_raw();
}
#[unsafe(no_mangle)]
pub extern "C" fn private_pthread_lexical_noise() {
    // resolved_thread_unregister_cancel_raw();
    let _text = "resolved_thread_register_cancel_raw()";
}
'''
    private_pthread_graph = analyze_host_dependencies(
        parse_functions(fake_path, private_pthread_source),
        root,
        same_symbol_only=True,
        include_libc_calls=False,
    )
    private_pthread_rows = {
        row["symbol"]: row for row in private_pthread_graph["symbol_rows"]
    }
    for symbol in (
        "__pthread_register_cancel",
        "__pthread_register_cancel_defer",
        "__pthread_unregister_cancel",
        "__pthread_unregister_cancel_restore",
        "__pthread_unwind_next",
    ):
        require(
            symbol in private_pthread_rows
            and private_pthread_rows[symbol]["host_symbols"] == [symbol],
            f"private pthread accessor lost its exact host symbol: {symbol}",
        )
    require(
        "unrelated_private_pthread_caller" not in private_pthread_rows,
        "an unrelated export was classified as same-symbol delegation",
    )
    require(
        "private_pthread_lexical_noise" not in private_pthread_rows,
        "comments or strings created private pthread host evidence",
    )
    graph_source = r'''
#[unsafe(no_mangle)]
pub extern "C" fn reaches_libc() -> i32 { helper() }
fn helper() -> i32 { unsafe { libc::getuid() as i32 } }
#[unsafe(no_mangle)]
pub extern "C" fn unresolved_local_path() { crate::missing::call(); }

use crate::imported_helper_module::imported_helper;
use libc::getgid as imported_getgid;
use ::libc::getppid as absolute_imported_getppid;
use libc as host_libc;
use host_libc::getuid as transitively_imported_getuid;
use libc::getpid as macro_let_pid;
use libc::getppid as macro_fn_pid;
macro_rules! discard { ($($tokens:tt)*) => {}; }
#[unsafe(no_mangle)]
pub extern "C" fn reaches_imported_libc() -> i32 { imported_helper() }
#[unsafe(no_mangle)]
pub extern "C" fn reaches_imported_external_libc() -> i32 {
    unsafe { imported_getgid() as i32 }
}
#[unsafe(no_mangle)]
pub extern "C" fn reaches_absolute_imported_external_libc() -> i32 {
    unsafe { absolute_imported_getppid() as i32 }
}
#[unsafe(no_mangle)]
pub extern "C" fn reaches_transitively_imported_external_libc() -> i32 {
    unsafe { transitively_imported_getuid() as i32 }
}
#[unsafe(no_mangle)]
pub extern "C" fn reaches_qualified_alias_external_libc() -> i32 {
    unsafe { host_libc::getpid() as i32 }
}
#[unsafe(no_mangle)]
pub extern "C" fn imported_libc_shadow_is_not_a_call() -> i32 {
    let imported_getgid = || 7;
    imported_getgid()
}
#[unsafe(no_mangle)]
pub extern "C" fn imported_libc_initializer_is_a_call() -> i32 {
    let imported_getgid = unsafe { imported_getgid() as i32 };
    imported_getgid
}
#[unsafe(no_mangle)]
pub extern "C" fn imported_libc_after_scope_is_a_call() -> i32 {
    { let imported_getgid = || 7; let _ = imported_getgid(); }
    unsafe { imported_getgid() as i32 }
}
#[unsafe(no_mangle)]
pub extern "C" fn conditional_import_shadow_is_not_a_call() -> i32 {
    if true
        && let Some(imported_getgid) = Some(|| 7)
    {
        return imported_getgid();
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn discarded_macro_let_does_not_shadow() -> i32 {
    discard ! (let macro_let_pid = || 7;);
    unsafe { macro_let_pid() as i32 }
}

#[unsafe(no_mangle)]
pub extern "C" fn discarded_macro_fn_does_not_shadow() -> i32 {
    discard! { fn macro_fn_pid() {} }
    unsafe { macro_fn_pid() as i32 }
}

#[unsafe(no_mangle)]
pub extern "C" fn known_dispatch_macro_emits_local_function() -> i32 {
    avx2_dispatch! { unsafe fn generated_local() -> i32 => helper; }
    generated_local()
}

#[unsafe(no_mangle)]
pub extern "C" fn lexical_noise_is_not_a_call() -> i32 {
    let _literal = "libc::getuid(";
    /* libc::getppid(); */
    9
}

struct LocalGuard;
impl LocalGuard {
    fn process_id() -> i32 { unsafe { libc::getppid() as i32 } }
}
#[unsafe(no_mangle)]
pub extern "C" fn reaches_associated_libc() -> i32 { LocalGuard::process_id() }

enum LocalValue { Wrapped(i32), Empty }
#[unsafe(no_mangle)]
pub extern "C" fn enum_constructor_is_not_a_call() -> i32 {
    let _value = LocalValue::Wrapped(7);
    7
}

#[derive(Default)]
struct DerivedLeaf;
#[unsafe(no_mangle)]
pub extern "C" fn derived_associated_leaf_is_not_a_call() -> i32 {
    let _value = DerivedLeaf::default();
    8
}

#[unsafe(no_mangle)]
pub extern "C" fn reaches_reexported_libc() -> i32 { native::forwarded_helper() }
'''
    graph_functions = parse_functions(fake_path, graph_source)
    imported_path = root / "scripts/imported_helper_module.rs"
    graph_functions.extend(
        parse_functions(
            imported_path,
            "fn imported_helper() -> i32 { unsafe { libc::getpid() as i32 } }\nfn generated_local() -> i32 { unsafe { libc::getuid() as i32 } }\n",
        )
    )
    native_path = root / "scripts/native_module.rs"
    native_source = "pub use crate::imported_helper_module::imported_helper as forwarded_helper;\n"
    graph = analyze_host_dependencies(
        graph_functions,
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        module_aliases={"native": native_path.stem},
        module_imports={
            fake_path.stem: parse_module_imports(graph_source),
            native_path.stem: parse_module_imports(native_source),
        },
        declared_types_by_module={
            fake_path.stem: parse_declared_types(graph_source),
            imported_path.stem: set(),
            native_path.stem: set(),
        },
        enum_constructors={
            (fake_path.stem, enum_name, variant_name)
            for enum_name, variant_name in parse_enum_constructors(graph_source)
        },
        generated_associated_leaves={
            (fake_path.stem, type_name, function_name)
            for type_name, function_name in parse_generated_associated_leaves(
                graph_source
            )
        },
        conservative_nonlocal_unknown=True,
    )
    require(
        any(
            row["symbol"] == "reaches_libc" and row["host_symbols"] == ["getuid"]
            for row in graph["symbol_rows"]
        ),
        "full dependency graph did not propagate a libc extern call",
    )
    require(
        any(
            row["symbol"] == "reaches_imported_libc"
            and row["host_symbols"] == ["getpid"]
            for row in graph["symbol_rows"]
        ),
        "full dependency graph did not resolve a module-scope function import",
    )
    require(
        any(
            row["symbol"] == "reaches_imported_external_libc"
            and row["host_symbols"] == ["getgid"]
            for row in graph["symbol_rows"]
        ),
        "full dependency graph did not detect an imported libc extern call",
    )
    require(
        any(
            row["symbol"] == "reaches_absolute_imported_external_libc"
            and row["host_symbols"] == ["getppid"]
            for row in graph["symbol_rows"]
        ),
        "full dependency graph did not normalize an absolute libc import",
    )
    require(
        any(
            row["symbol"] == "reaches_transitively_imported_external_libc"
            and row["host_symbols"] == ["getuid"]
            for row in graph["symbol_rows"]
        ),
        "full dependency graph did not resolve a transitive libc import alias",
    )
    require(
        any(
            row["symbol"] == "reaches_qualified_alias_external_libc"
            and row["host_symbols"] == ["getpid"]
            for row in graph["symbol_rows"]
        ),
        "full dependency graph did not resolve a qualified libc crate alias",
    )
    require(
        not any(
            row["symbol"] == "imported_libc_shadow_is_not_a_call"
            for row in graph["symbol_rows"]
        ),
        "host scanner ignored a local binding shadowing a libc import",
    )
    require(
        any(
            row["symbol"] == "imported_libc_initializer_is_a_call"
            and row["host_symbols"] == ["getgid"]
            for row in graph["symbol_rows"]
        ),
        "host scanner applied a let binding inside its own initializer",
    )
    require(
        any(
            row["symbol"] == "imported_libc_after_scope_is_a_call"
            and row["host_symbols"] == ["getgid"]
            for row in graph["symbol_rows"]
        ),
        "host scanner retained a local binding after its scope ended",
    )
    require(
        not any(
            row["symbol"] == "conditional_import_shadow_is_not_a_call"
            for row in graph["symbol_rows"]
        ),
        "host scanner ignored a conditional binding in its body scope",
    )
    require(
        any(
            row["symbol"] == "discarded_macro_let_does_not_shadow"
            and row["host_symbols"] == ["getpid"]
            for row in graph["symbol_rows"]
        ),
        "host scanner treated a discarded macro let-token as a live binding",
    )
    require(
        any(
            row["symbol"] == "discarded_macro_fn_does_not_shadow"
            and row["host_symbols"] == ["getppid"]
            for row in graph["symbol_rows"]
        ),
        "host scanner treated a discarded macro fn-token as a live binding",
    )
    require(
        any(
            row["symbol"] == "known_dispatch_macro_emits_local_function"
            and row["host_symbols"] == ["getuid"]
            for row in graph["symbol_rows"]
        ),
        "host scanner did not propagate a known macro-generated function body",
    )
    require(
        not any(
            row["symbol"] == "lexical_noise_is_not_a_call"
            for row in graph["symbol_rows"]
        ),
        "host scanner treated a string or block comment as executable code",
    )
    require(
        any(
            row["symbol"] == "reaches_associated_libc"
            and row["host_symbols"] == ["getppid"]
            for row in graph["symbol_rows"]
        ),
        "full dependency graph did not resolve a local associated function",
    )
    require(
        any(
            row["symbol"] == "reaches_reexported_libc"
            and row["host_symbols"] == ["getpid"]
            for row in graph["symbol_rows"]
        ),
        "full dependency graph did not follow an explicit module re-export",
    )
    require(
        not any(
            row["caller_exported_symbol"]
            in {
                "enum_constructor_is_not_a_call",
                "derived_associated_leaf_is_not_a_call",
            }
            for row in graph["unknown_calls"]
        ),
        "full dependency graph treated a parsed compiler-generated leaf as a call",
    )
    require(
        any(
            row["caller_exported_symbol"] == "unresolved_local_path"
            and row["reason"] == "unresolved_qualified_target"
            for row in graph["unknown_calls"]
        ),
        "full dependency graph did not fail closed on an unresolved local path",
    )
    # A cycle, two equal-length paths and a second export sharing the same
    # helper exercise both witness selection and attribution of unknown calls.
    shared = parse_functions(fake_path, r'''
#[unsafe(no_mangle)]
pub extern "C" fn entry() {
    right();
    left();
    right();
}
#[unsafe(export_name = "alias")]
pub extern "C" fn another() { right(); }
#[unsafe(no_mangle)]
pub extern "C" fn separate() {}
fn left() { leaf(); }
fn right() { leaf(); }
fn leaf() {
    right();
    resolve_host_symbol_raw("entry");
    crate::missing::delegate();
}
fn unreachable() { crate::missing::delegate(); }
''')
    shared_ids = {fn.name: fn.identity for fn in shared}
    for same_symbol in (True, False):
        result = analyze_host_dependencies(
            shared, root, same_symbol_only=same_symbol,
            include_libc_calls=not same_symbol, conservative_nonlocal_unknown=True,
        )
        require(
            result["resolved_call_edge_count"] == 7,
            "two calls from entry to right must count as separate sites",
        )
        expected_paths = {"entry": [shared_ids[n] for n in ("entry", "left", "leaf")]}
        if not same_symbol:
            expected_paths["alias"] = [shared_ids[n] for n in ("another", "right", "leaf")]
        require(
            [(row["exported_symbol"], row["reachability_path"]) for row in result["calls"]]
            == sorted(expected_paths.items()),
            f"shared helper lost the canonical shortest witness: {result['calls']}",
        )
        require(
            [(row["caller_function"], row["reachable_from_exported_symbols"])
             for row in result["unknown_calls"]] == [("leaf", ["alias", "entry"])],
            f"unknown edge attributed to the wrong exports: {result['unknown_calls']}",
        )
    # Follow an actual public NSS veneer through its private generated provider.
    # Changing either declaration must change the graph, including new host edges.
    abi_sources = root / "crates/frankenlibc-abi/src"
    veneers = {f.name: f for f in parse_generated_macro_functions(
        abi_sources / "unistd_abi.rs", (abi_sources / "unistd_abi.rs").read_text()
    ) if f.name.startswith("_nss_compat_")}
    private = {f.name: f for f in parse_generated_macro_functions(
        abi_sources / "nss_compat.rs", (abi_sources / "nss_compat.rs").read_text()
    )}
    def body_of(function: FunctionInfo) -> str:
        return "\n".join(line for _, _, line in function_body_lines(function))

    require(len(veneers) == 15 and all(f.is_exported_abi for f in veneers.values())
            and all(f"crate::nss_compat::{name.removeprefix('_nss_compat_')}("
                    in body_of(f) for name, f in veneers.items()),
            "NSS compat veneers did not retain their typed native targets")
    require(len(private) == 12 and "validated_call(" in body_of(private["getpwent_r"])
            and "get(Db::Passwd" in body_of(private["getpwent_r"]),
            "NSS callback declaration lost its underlying provider calls")

    math_path = root / "crates/frankenlibc-abi/src/math_abi.rs"
    commented = r'''unary_one! {
        first h_first = |x| pure(x);
        // fake h_fake = |x| ignored(x);
        /* braces } /* nested ; */ */ second h_second = |x| {
            host_call(x, "/* literal */")
        };
        // final comment
    }'''
    generated = {
        fn.name: fn for fn in parse_generated_macro_functions(math_path, commented)
    }
    require(
        set(generated) == {"first", "h_first", "second", "h_second"}
        and generated["second"].start_line == 4
        and generated["second"].is_exported_abi
        and "h_second();" in generated["second"].signature
        and 'host_call(x, "/* literal */")' in generated["h_second"].signature,
        "comments in unary_one lost an export, source location or dependency",
    )
    try:
        parse_generated_macro_functions(math_path, commented.replace("second h_second", "second"))
    except ValueError:
        pass
    else:
        require(False, "comment followed by malformed math declaration accepted")

    # Macro expansion models must match the actual rpc_abi.rs invocation
    # syntax. A prior census stopped at xdr_i32_prim!(xdr_int, c_int).
    rpc_macro_path = root / "crates/frankenlibc-abi/src/rpc_abi.rs"
    rpc_macro_source = r"""
rpc_stub!(clnt_call(x: *mut c_void) -> c_int = -1);
rpc_stub!(clnt_destroy(x: *mut c_void) -> ());
xdr_i32_prim!(xdr_int, c_int);
xdr_narrow_prim!(xdr_short, i16);
xdr_i64_prim!(xdr_hyper, i64);
"""
    generated_rpc = parse_generated_macro_functions(rpc_macro_path, rpc_macro_source)
    require(
        {function.name for function in generated_rpc}
        == {"clnt_call", "clnt_destroy", "xdr_int", "xdr_short", "xdr_hyper"}
        and all(function.is_exported_abi for function in generated_rpc),
        "RPC/XDR macro-generated exports were not modeled",
    )
    require(
        all(
            "xp32();" in function.signature and "xg32();" in function.signature
            for function in generated_rpc
            if function.name.startswith("xdr_")
        ),
        "XDR macro-generated dependency edges were dropped",
    )
    for malformed_macro in (
        "xdr_i32_prim!(xdr_int);",
        "xdr_i64_prim!(xdr_hyper, i64, unexpected);",
        "rpc_stub!(clnt_call);",
    ):
        try:
            parse_generated_macro_functions(rpc_macro_path, malformed_macro)
        except ValueError:
            pass
        else:
            require(False, f"malformed macro accepted: {malformed_macro}")
    require(True, "malformed reviewed RPC/XDR macros refuse to parse")
    structural_source = r'''
#[unsafe(no_mangle)]
pub extern "C" fn brace_noise() -> i32 {
    let _literal = "{";
    // A comment containing unmatched braces must not absorb later functions: }}}
    /* Nor may block-comment braces: { }} */
    1
}
#[unsafe(no_mangle)]
pub extern "C" fn after_brace_noise() -> i32 { 2 }

fn generic_helper<R>(value: R, _array: [u8; 2]) -> R { value }

unsafe extern "C" {
    fn bodyless_foreign_declaration() -> i32;
}

#[unsafe(no_mangle)]
pub extern "C" fn after_foreign_declaration() -> i32 { generic_helper(3, [0; 2]) }
'''
    structural_functions = parse_functions(fake_path, structural_source)
    require(
        [
            function.exported_symbol
            for function in structural_functions
            if function.is_exported_abi
        ]
        == ["brace_noise", "after_brace_noise", "after_foreign_declaration"],
        "function parser counted braces inside comments or literals",
    )
    require(
        any(function.name == "generic_helper" for function in structural_functions),
        "generic function declaration was not parsed",
    )
    require(
        not any(
            function.name == "bodyless_foreign_declaration"
            for function in structural_functions
        )
        and any(
            function.exported_symbol == "after_foreign_declaration"
            for function in structural_functions
        ),
        "bodyless foreign declaration absorbed a later function definition",
    )
    turbofish_source = r'''
fn host_dlsym_bridge<T, F>(symbol: &str, invoke: F) -> Option<T>
where
    F: FnOnce(*mut core::ffi::c_void) -> T,
{
    let ptr = crate::dlfcn_abi::dlsym(core::ptr::null_mut(), symbol.as_ptr().cast());
    Some(invoke(ptr))
}

#[unsafe(no_mangle)]
pub extern "C" fn exported_turbofish_caller(a: i32, b: i32) -> i32 {
    let cmp_noise = a < b && b > (0);
    if cmp_noise {
        let _ = host_dlsym_bridge::<
            i32,
            unsafe extern "C" fn(*mut core::ffi::c_void) -> i32,
        >("lookup", |_ptr| 7);
    }
    0
}

#[unsafe(no_mangle)]
pub extern "C" fn exported_comparison_only(a: i32, b: i32, c: i32) -> bool {
    a < b && c > (a + 1)
}
'''
    turbofish_functions = parse_functions(fake_path, turbofish_source)
    tf_caller = next(
        fn for fn in turbofish_functions if fn.exported_symbol == "exported_turbofish_caller"
    )
    tf_cmp_only = next(
        fn for fn in turbofish_functions if fn.exported_symbol == "exported_comparison_only"
    )
    tf_calls = [
        path
        for rows in scoped_call_paths(tf_caller).values()
        for path, shadowed in rows
        if not shadowed
    ]
    cmp_calls = [
        path
        for rows in scoped_call_paths(tf_cmp_only).values()
        for path, shadowed in rows
        if not shadowed
    ]
    require(
        "host_dlsym_bridge" in tf_calls and "fn" not in tf_calls,
        "multiline turbofish call with fn pointer type argument was not extracted cleanly",
    )
    require(
        cmp_calls == [],
        "comparison operators `<` and `>` were misclassified as turbofish calls",
    )

    # Regression checks for v20 soundness fixes: Self::method, {self, ...} identity,
    # nested brace / indented `use`, and cross-module `libc::` re-exports.
    nested_imports = parse_module_imports(
        "use libc::{self, c_int, dlopen as host_open};\n"
        "fn inner() {\n"
        "    use crate::{m1::{self as m1_mod, helper as m1_helper}};\n"
        "}\n"
    )
    require(
        "libc" not in nested_imports
        and nested_imports.get("host_open") == "libc::dlopen"
        and nested_imports.get("m1_mod") == "crate::m1"
        and nested_imports.get("m1_helper") == "crate::m1::helper",
        f"nested/indented/self brace imports parsed unexpectedly: {nested_imports}",
    )
    m1_path = root / "crates/frankenlibc-abi/src/m1.rs"
    m2_path = root / "crates/frankenlibc-abi/src/m2.rs"
    m1_src = (
        "pub(crate) use libc::dlopen as reexported_dlopen;\n"
        "pub struct Helper;\n"
        "impl Helper {\n"
        "    pub fn run() -> *mut core::ffi::c_void {\n"
        "        Self::leaf()\n"
        "    }\n"
        "    fn leaf() -> *mut core::ffi::c_void {\n"
        "        unsafe { libc::dlsym(core::ptr::null_mut(), core::ptr::null()) }\n"
        "    }\n"
        "}\n"
    )
    m2_src = (
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_self_and_reexport() -> *mut core::ffi::c_void {\n'
        "    let _ = unsafe { crate::m1::reexported_dlopen(core::ptr::null(), 0) };\n"
        "    crate::m1::Helper::run()\n"
        "}\n"
    )
    v20_fns = parse_functions(m1_path, m1_src) + parse_functions(m2_path, m2_src)
    v20_analysis = analyze_host_dependencies(
        v20_fns,
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        module_imports={
            "m1": parse_module_imports(m1_src),
            "m2": parse_module_imports(m2_src),
        },
        declared_types_by_module={
            "m1": parse_declared_types(m1_src),
            "m2": parse_declared_types(m2_src),
        },
        conservative_nonlocal_unknown=True,
    )
    v20_syms = {
        row["symbol"]: set(row["host_symbols"])
        for row in v20_analysis["symbol_rows"]
    }
    require(
        v20_syms.get("exported_self_and_reexport") == {"dlopen", "dlsym"},
        f"Self::method or cross-module libc:: re-export missed: {v20_syms}",
    )

    # Regression checks for v21 soundness fixes: fn-value resolver aliasing,
    # multi-glob `use ...::*;`, non-clobbering block-local `use`, and
    # multi-attribute `#[path = "..."]` + multi-hop `pub use`.
    multi_glob_imports = parse_module_imports(
        "use crate::g1::*;\n"
        "use crate::g2::*;\n"
        "use crate::real_mod::target_fn;\n"
        "fn local_shadow() {\n"
        "    use crate::decoy_mod::target_fn;\n"
        "    let _ = target_fn();\n"
        "}\n"
    )
    require(
        multi_glob_imports.get("*") == "crate::g1;crate::g2"
        and multi_glob_imports.get("target_fn") == "crate::real_mod::target_fn",
        f"multi-glob or non-clobbering block-local import regressed: {multi_glob_imports}",
    )
    fn_val_path = root / "crates/frankenlibc-abi/src/v21_val.rs"
    fn_val_src = (
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_fn_value_alias() -> usize {\n'
        "    let resolve = crate::host_resolve::resolve_host_symbol_raw;\n"
        "    resolve(\"dlopen\").unwrap_or(0)\n"
        "}\n"
    )
    fn_val_analysis = analyze_host_dependencies(
        parse_functions(fn_val_path, fn_val_src),
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
    )
    fn_val_syms = {
        row["symbol"]: set(row["host_symbols"])
        for row in fn_val_analysis["symbol_rows"]
    }
    require(
        "<dynamic>" in fn_val_syms.get("exported_fn_value_alias", set()),
        f"fn-value aliasing of resolve_host_symbol_raw missed: {fn_val_syms}",
    )
    multi_attr_src = (
        '#[path = "custom_target.rs"]\n'
        "#[allow(dead_code)]\n"
        "mod aliased_mod;\n"
    )
    multi_attr_decls = module_declarations(
        root / "crates/frankenlibc-abi/src/lib.rs",
        multi_attr_src,
        root / "crates/frankenlibc-abi/src",
    )
    require(
        multi_attr_decls == [("aliased_mod", root / "crates/frankenlibc-abi/src/custom_target.rs")],
        f"multi-attribute #[path] mod declaration missed: {multi_attr_decls}",
    )

    # Regression checks for v22 parser fixes: generic fn-bound `->` inside
    # `impl<...>`, tuple destructuring `let Some((a, b))`, and `failure_export!`
    # in `rpc_svc.rs`.
    impl_arrow_spans = parse_impl_spans(
        "impl<A: FnMut(usize) -> *mut c_void> IfaddrsBuilder<A> {\n"
        "    fn new(alloc: A) -> Self { Self(alloc) }\n"
        "}\n"
    )
    require(
        len(impl_arrow_spans) == 1 and impl_arrow_spans[0][2] == "IfaddrsBuilder",
        f"impl generic fn-bound arrow broke impl type extraction: {impl_arrow_spans}",
    )
    tuple_shadow_path = root / "crates/frankenlibc-abi/src/v22_tuple.rs"
    tuple_shadow_src = (
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_tuple_shadow() {\n'
        "    let Some((malloc, free)) = get_pair() else { return; };\n"
        "    let p = malloc(8);\n"
        "    free(p);\n"
        "}\n"
        "fn get_pair() -> Option<(fn(usize) -> usize, fn(usize))> { None }\n"
    )
    tuple_shadow_analysis = analyze_host_dependencies(
        parse_functions(tuple_shadow_path, tuple_shadow_src),
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
    )
    require(
        not tuple_shadow_analysis["unknown_calls"],
        f"tuple let-binding shadowing regressed: {tuple_shadow_analysis['unknown_calls']}",
    )
    rpc_svc_macro_fns = parse_functions(
        root / "crates/frankenlibc-abi/src/rpc_svc.rs",
        "fn send() {}\nfailure_export!(svcerr_decode, RemoteError::GarbageArguments);\n",
    )
    require(
        any(f.exported_symbol == "svcerr_decode" for f in rpc_svc_macro_fns),
        f"rpc_svc.rs failure_export! macro not recognized: {rpc_svc_macro_fns}",
    )

    # Regression checks for v23 soundness fixes:
    # (a) cross-line `if ... && \n let Some((h, _))` must not leak `h` to outer scope,
    # (b) scrutinee `{ h(); ... }` in `if let` must not shadow `h()`,
    # (c) `failure_export!` must preserve its second argument expression,
    # (d) nested `{}` / `match` / `>=` inside `impl<...> Foo<{ ... }>` must not break impl spans.
    v23_scope_path = root / "crates/frankenlibc-abi/src/v23_scope.rs"
    v23_scope_src = (
        "fn host_helper() -> i32 { unsafe { libc::getuid() as i32 } }\n"
        "fn get_pair() -> Option<(fn() -> i32, i32)> { None }\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_multiline_if_let_no_outer_leak() -> i32 {\n'
        "    if true &&\n"
        "        let Some((host_helper, _)) = get_pair()\n"
        "    {\n"
        "        return host_helper();\n"
        "    }\n"
        "    let _ = 1;\n"
        "    host_helper()\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_scrutinee_block_no_shadow() -> i32 {\n'
        "    if let Some((host_helper, _)) = {\n"
        "        let _ = host_helper();\n"
        "        get_pair()\n"
        "    } {\n"
        "        return host_helper();\n"
        "    }\n"
        "    0\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_braceless_closure_no_leak() -> i32 {\n'
        "    if Some(1).map(|host_helper| host_helper + 1).is_some() {\n"
        "        return host_helper();\n"
        "    }\n"
        "    0\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_array_init_semicolon_no_shadow() -> i32 {\n'
        "    let host_helper: [i32; 1] = [host_helper()];\n"
        "    host_helper[0]\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_braceless_closure_in_if_no_shadow() -> i32 {\n'
        "    if let _ = |host_helper: i32| host_helper + 1 {\n"
        "        return host_helper();\n"
        "    }\n"
        "    0\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_bitwise_or_no_closure_shadow(a: usize, b: usize) -> i32 {\n'
        "    if a | host_helper as usize | b != 0 {\n"
        "        return host_helper();\n"
        "    }\n"
        "    0\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_range_and_raw_ident_no_leak(x: i32, r#match: Option<i32>) -> i32 {\n'
        "    if let Some(host_helper) = r#match && let _ = x.. {\n"
        "        return 0;\n"
        "    }\n"
        "    { return host_helper(); }\n"
        "}\n"
    )
    v23_scope_analysis = analyze_host_dependencies(
        parse_functions(v23_scope_path, v23_scope_src),
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
    )
    v23_scope_syms = {
        row["symbol"]: set(row["host_symbols"])
        for row in v23_scope_analysis["symbol_rows"]
    }
    require(
        v23_scope_syms.get("exported_multiline_if_let_no_outer_leak") == {"getuid"}
        and v23_scope_syms.get("exported_scrutinee_block_no_shadow") == {"getuid"}
        and v23_scope_syms.get("exported_braceless_closure_no_leak") == {"getuid"}
        and v23_scope_syms.get("exported_array_init_semicolon_no_shadow") == {"getuid"}
        and v23_scope_syms.get("exported_braceless_closure_in_if_no_shadow") == {"getuid"}
        and v23_scope_syms.get("exported_bitwise_or_no_closure_shadow") == {"getuid"}
        and v23_scope_syms.get("exported_range_and_raw_ident_no_leak") == {"getuid"},
        f"v23 conditional/scrutinee/closure scope shadowing leaked: {v23_scope_syms}",
    )
    v23_rpc_fns = parse_functions(
        root / "crates/frankenlibc-abi/src/rpc_svc.rs",
        "fn send(_err: i32) {}\n"
        "fn secret_host() -> i32 { unsafe { libc::getuid() as i32 } }\n"
        "failure_export!(svcerr_evil, secret_host());\n",
    )
    v23_rpc_analysis = analyze_host_dependencies(
        v23_rpc_fns,
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
    )
    v23_rpc_syms = {
        row["symbol"]: set(row["host_symbols"])
        for row in v23_rpc_analysis["symbol_rows"]
    }
    require(
        v23_rpc_syms.get("svcerr_evil") == {"getuid"},
        f"v23 failure_export! dropped second argument expression: {v23_rpc_syms}",
    )
    v23_impl_spans = parse_impl_spans(
        "impl<const N: usize> Foo<{ if N >= 1 { 1 << N } else { 0 } }> {\n"
        "    fn a() {}\n"
        "}\n"
        "impl<const N: usize> Bar<{ match N { 0 => { 1 }, _ => 2 } }> {\n"
        "    fn b() {}\n"
        "}\n"
        "impl<const N: usize> Baz<N> where [u8; { N + 1 }]: {\n"
        "    fn c() {}\n"
        "}\n"
    )
    require(
        [(s[2]) for s in v23_impl_spans] == ["Foo", "Bar", "Baz"],
        f"v23 const-generic nested braces/comparisons/where-arrays broke impl spans: {v23_impl_spans}",
    )
    v23_nss_fns = parse_functions(
        root / "crates/frankenlibc-abi/src/unistd_abi.rs",
        "fn nss_parse_netdb_line() { unsafe { let _ = libc::getuid(); } }\n"
        "fn nss_parse_account_line() { unsafe { let _ = libc::getgid(); } }\n"
        "nss_files_parse_netdb!(_nss_files_parse_servent, Service);\n"
        "nss_files_parse_account!(_nss_files_parse_pwent, Passwd);\n",
    )
    v23_nss_analysis = analyze_host_dependencies(
        v23_nss_fns,
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
    )
    v23_nss_syms = {
        row["symbol"]: set(row["host_symbols"])
        for row in v23_nss_analysis["symbol_rows"]
    }
    require(
        v23_nss_syms.get("_nss_files_parse_servent") == {"getuid"}
        and v23_nss_syms.get("_nss_files_parse_pwent") == {"getgid"},
        f"v23 unistd_abi.rs nss_files_parse_* macros did not trace bodies: {v23_nss_syms}",
    )

    # Regression checks for v24 soundness fixes:
    # (a) closing generic `>` in `if let ... = None::<i32> { ... }` must close the `if` header,
    # (b) `|| -> T { ... }`, `|_| -> T { ... }`, and generic-comma closures must not pop `header_stack`,
    # (c) HRTB `for<'a>` must not push a bogus `for` header,
    # (d) `0..{ 1 } && let ...` must treat `{ 1 }` as expr block without breaking `x.. { ... }`,
    # (e) `impl other::Clean<{ fn f<T>() where T: Copy {} 0 }> for Host` must resolve `Host`,
    # (f) multiline `failure_export!`, `HostType::<i32>::call_host()`, struct-pattern `let h { x }`,
    #     `"http://..."` before `resolve_host_symbol_raw`, multiline const-generic fn signatures,
    #     and generic type-param bounds `fn f<A, host_helper: Copy>()` must all remain fail-closed,
    # (g) `module_aliases` must take precedence over `known_modules` (`math_abi` -> `math_exports`)
    #     and `self::child::helper()` must not silently drop `child`.
    v24_scope_path = root / "crates/frankenlibc-abi/src/v24_scope.rs"
    v24_scope_src = (
        "fn host_helper() -> i32 { unsafe { libc::getuid() as i32 } }\n"
        "struct HostType<T>(T);\n"
        "impl<T> HostType<T> {\n"
        "    fn call_host() -> i32 { unsafe { libc::getuid() as i32 } }\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_turbofish_if_let_no_leak() -> i32 {\n'
        "    if let Some(host_helper) = None::<i32> {\n"
        "        let _ = host_helper;\n"
        "    }\n"
        "    { host_helper() }\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_zero_arg_closure_scrutinee_no_shadow() -> i32 {\n'
        "    if let host_helper = || -> i32 { host_helper() } {\n"
        "        return host_helper();\n"
        "    }\n"
        "    0\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_hrtb_for_no_leak(f: Option<for<\'a> fn(&\'a i32)>) -> i32 {\n'
        "    if let Some(_g): Option<for<'a> fn(&'a i32)> = f && let Some(host_helper) = Some(1) {\n"
        "        let _ = host_helper;\n"
        "    }\n"
        "    host_helper()\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_range_expr_block_no_leak() -> i32 {\n'
        "    if let _ = 0..{ 1 } && let Some(host_helper) = Some(1) {\n"
        "        let _ = host_helper;\n"
        "    }\n"
        "    host_helper()\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_turbofish_assoc_call() -> i32 {\n'
        "    HostType::<i32>::call_host()\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_struct_pattern_no_shadow() -> i32 {\n'
        "    let host_helper { x } = make();\n"
        "    let _ = x;\n"
        "    host_helper()\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_url_literal_before_resolver() -> i32 {\n'
        '    let _ = "http://example.com"; let _ = resolve_host_symbol_raw("getuid");\n'
        "    0\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_generic_bound_no_shadow<A, host_helper: Copy>() -> i32 {\n'
        "    host_helper()\n"
        "}\n"
        "fn const_generic_ret_helper<const N: usize>()\n"
        "    -> Arr<{\n"
        "        N + 1\n"
        "    }>\n"
        "{\n"
        "    let _ = unsafe { libc::getuid() };\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_const_generic_ret_caller() -> i32 {\n'
        "    let _ = const_generic_ret_helper::<1>();\n"
        "    0\n"
        "}\n"
    )
    v24_scope_analysis = analyze_host_dependencies(
        parse_functions(v24_scope_path, v24_scope_src),
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
        declared_types_by_module={"v24_scope": {"HostType"}},
    )
    v24_scope_syms = {
        row["symbol"]: set(row["host_symbols"])
        for row in v24_scope_analysis["symbol_rows"]
    }
    require(
        v24_scope_syms.get("exported_turbofish_if_let_no_leak") == {"getuid"}
        and v24_scope_syms.get("exported_zero_arg_closure_scrutinee_no_shadow") == {"getuid"}
        and v24_scope_syms.get("exported_hrtb_for_no_leak") == {"getuid"}
        and v24_scope_syms.get("exported_range_expr_block_no_leak") == {"getuid"}
        and v24_scope_syms.get("exported_turbofish_assoc_call") == {"getuid"}
        and v24_scope_syms.get("exported_struct_pattern_no_shadow") == {"getuid"}
        and v24_scope_syms.get("exported_url_literal_before_resolver") == {"getuid"}
        and v24_scope_syms.get("exported_generic_bound_no_shadow") == {"getuid"}
        and v24_scope_syms.get("exported_const_generic_ret_caller") == {"getuid"},
        f"v24 fail-closed scanner regression failed: {v24_scope_syms}",
    )
    v24_impl_spans = parse_impl_spans(
        "impl other::Clean<{ fn f<T>() where T: Copy {} 0 }> for Host {\n"
        "    fn leaf() {}\n"
        "}\n"
    )
    require(
        [s[2] for s in v24_impl_spans] == ["Host"],
        f"v24 impl where-inside-const-generic misattributed type: {v24_impl_spans}",
    )
    v24_multiline_rpc = parse_functions(
        root / "crates/frankenlibc-abi/src/rpc_svc.rs",
        "fn secret_host() -> i32 { unsafe { libc::getuid() as i32 } }\n"
        "failure_export!(\n"
        "    svcerr_multiline,\n"
        "    secret_host()\n"
        ");\n",
    )
    v24_multiline_analysis = analyze_host_dependencies(
        v24_multiline_rpc,
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
    )
    v24_multiline_syms = {
        row["symbol"]: set(row["host_symbols"])
        for row in v24_multiline_analysis["symbol_rows"]
    }
    require(
        v24_multiline_syms.get("svcerr_multiline") == {"getuid"},
        f"v24 multiline failure_export! failed: {v24_multiline_syms}",
    )
    require(
        qualified_target_module(
            "caller",
            ["crate", "math_abi", "foo"],
            {"math_abi", "math_exports"},
            {"math_abi": "math_exports"},
        )
        == ("math_exports", True),
        "v24 module_aliases must take precedence over known_modules for #[path] remaps",
    )
    require(
        qualified_target_module(
            "parent",
            ["self", "child", "helper"],
            {"parent", "child"},
            {},
        )
        == (None, True),
        "v24 self::child::helper() must not silently drop child into parent",
    )

    # Regression checks for v25 soundness fixes:
    # (a) dynamic expression in resolve_host_symbol_raw(...) and dynamic resolve_host_symbol_cached(...),
    # (b) unbacked extern "C" { fn ...; } calls flagged as host calls while global_asm!-defined symbols stay clean,
    # (c) same-line `use foo::bar; let f = host_dlsym;` must not be masked by the leading `use`,
    # (d) single-line const-generic `{}` return type must slice from exact body brace,
    # (e) fn-pointer param name `cb: Option<fn(host_helper: i32)>` must not shadow `host_helper()`,
    # (f) `#[cfg(feature = "standalone")] impl<A, B>` must not truncate at the generic comma.
    v25_path = root / "crates/frankenlibc-abi/src/v25_soundness.rs"
    v25_src = (
        'std::arch::global_asm!(".globl own_asm_trampoline", "own_asm_trampoline:", "ret");\n'
        'unsafe extern "C" {\n'
        "    fn own_asm_trampoline();\n"
        "    fn foreign_unwind_register(p: *mut u8);\n"
        '    #[link_name = "__foreign_linked"]\n'
        "    fn aliased_foreign();\n"
        "}\n"
        "fn host_helper() -> i32 { unsafe { libc::getuid() as i32 } }\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_raw_expr_dynamic(flag: bool) -> usize {\n'
        '    resolve_host_symbol_raw(if flag { "a" } else { "b" }).unwrap_or(0)\n'
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_cached_dynamic(slot: &usize, sym: &str) -> usize {\n'
        "    resolve_host_symbol_cached(slot, sym).unwrap_or(0)\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_foreign_extern_fn() {\n'
        "    unsafe { foreign_unwind_register(core::ptr::null_mut()); }\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_aliased_foreign_extern_fn() {\n'
        "    unsafe { aliased_foreign(); }\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_own_asm_trampoline() {\n'
        "    unsafe { own_asm_trampoline(); }\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_same_line_use_then_host() -> usize {\n'
        "    use core::mem; let _ = mem::size_of::<u8>(); let _ = host_dlsym;\n"
        "    0\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_single_line_const_generic<const N: usize>() -> Arr<{ N + 1 }> { unsafe { libc::getuid(); } }\n'
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_fnptr_param_no_shadow(_cb: Option<fn(host_helper: i32)>) -> i32 {\n'
        "    host_helper()\n"
        "}\n"
    )
    v25_analysis = analyze_host_dependencies(
        parse_functions(v25_path, v25_src),
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
        extern_fns_by_module={"v25_soundness": parse_extern_fn_decls(v25_src)},
        crate_defined_symbols=parse_global_asm_defined_symbols(v25_path, v25_src),
    )
    v25_syms = {
        row["symbol"]: set(row["host_symbols"])
        for row in v25_analysis["symbol_rows"]
    }
    require(
        v25_syms.get("exported_raw_expr_dynamic") == {"<dynamic>"}
        and v25_syms.get("exported_cached_dynamic") == {"<dynamic>"}
        and v25_syms.get("exported_foreign_extern_fn") == {"foreign_unwind_register"}
        and v25_syms.get("exported_aliased_foreign_extern_fn") == {"__foreign_linked"}
        and "exported_own_asm_trampoline" not in v25_syms
        and v25_syms.get("exported_same_line_use_then_host") == {"dlsym"}
        and v25_syms.get("exported_single_line_const_generic") == {"getuid"}
        and v25_syms.get("exported_fnptr_param_no_shadow") == {"getuid"},
        f"v25 soundness regression failed: {v25_syms}",
    )
    v25_cfg_filtered, v25_cfg_diags = apply_cfg_profile(
        '#[cfg(not(feature = "standalone"))]\n'
        "impl<A, B> Pair<A, B> {\n"
        "    fn leak() { unsafe { libc::getuid(); } }\n"
        "}\n",
        v25_path,
        root,
        CFG_PROFILES[1],
    )
    require(
        not v25_cfg_diags and "getuid" not in v25_cfg_filtered,
        f"v25 cfg_target_end truncated impl<A, B> at generic comma: {v25_cfg_filtered!r}",
    )
    v25_sub_caller = root / "crates/frankenlibc-abi/src/v25_parent.rs"
    v25_sub_child = root / "crates/frankenlibc-abi/src/v25_child_impl.rs"
    v25_sub_caller_src = (
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_submod_assoc_call() {\n'
        "    child::Frames::register();\n"
        "}\n"
    )
    v25_sub_child_src = (
        'unsafe extern "C" { fn __register_frame(p: *mut u8); }\n'
        "pub struct Frames;\n"
        "impl Frames {\n"
        "    pub fn register() { unsafe { __register_frame(core::ptr::null_mut()); } }\n"
        "}\n"
    )
    v25_sub_analysis = analyze_host_dependencies(
        parse_functions(v25_sub_caller, v25_sub_caller_src)
        + parse_functions(v25_sub_child, v25_sub_child_src),
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
        module_aliases={"v25_parent::child": "v25_child_impl"},
        declared_types_by_module={"v25_child_impl": {"Frames"}},
        extern_fns_by_module={"v25_child_impl": parse_extern_fn_decls(v25_sub_child_src)},
    )
    v25_sub_syms = {
        row["symbol"]: set(row["host_symbols"])
        for row in v25_sub_analysis["symbol_rows"]
    }
    require(
        v25_sub_syms.get("exported_submod_assoc_call") == {"__register_frame"},
        f"v25 submodule::Type::assoc_fn failed to trace extern C call: {v25_sub_syms}",
    )
    # Pass-2 adversarial checks for v25:
    # (g) bare `.globl` without label/.set does NOT mark symbol crate-defined; macro_rules! does not poison;
    #     global_asm!{} raw strings work,
    # (h) `pub const unsafe fn` does not erase surviving functions after it; generic field `pair: Pair<A, B>,` does not truncate,
    # (i) free `fn register()` does not shadow `child::Frames::register()`,
    # (j) bare `extern {}`, Rust 2024 `pub safe fn` with `#[link_name]`, extern value refs, and multiline literal calls.
    v25_p2_path = root / "crates/frankenlibc-abi/src/v25_pass2.rs"
    v25_p2_src = (
        'macro_rules! fake_asm { () => { core::arch::global_asm!("forged_sym:\nret"); }; }\n'
        'core::arch::global_asm!(".globl ext_only_globl");\n'
        'core::arch::global_asm!{ r#".section ".text"\n.globl raw_defined\nraw_defined:\nret"# }\n'
        "unsafe extern {\n"
        "    fn ext_only_globl();\n"
        "    fn raw_defined();\n"
        '    #[link_name = "__real_safe_host"]\n'
        "    pub\n"
        "    safe fn exp_safe_host();\n"
        "    fn val_ref_host();\n"
        "}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_globl_only_not_defined() { unsafe { ext_only_globl(); } }\n'
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_raw_asm_defined() { unsafe { raw_defined(); } }\n'
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_safe_link_name() { exp_safe_host(); }\n'
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_extern_val_ref() -> usize { val_ref_host as *const () as usize }\n'
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn exported_multiline_literal() -> usize {\n'
        "    resolve_host_symbol_raw(\n"
        '        "dlopen",\n'
        "    ).unwrap_or(0)\n"
        "}\n"
    )
    v25_p2_defined = parse_global_asm_defined_symbols(v25_p2_path, v25_p2_src)
    require(
        "raw_defined" in v25_p2_defined
        and "ext_only_globl" not in v25_p2_defined
        and "forged_sym" not in v25_p2_defined,
        f"v25 pass-2 global_asm defined-symbol check failed: {v25_p2_defined}",
    )
    v25_p2_analysis = analyze_host_dependencies(
        parse_functions(v25_p2_path, v25_p2_src),
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
        extern_fns_by_module={"v25_pass2": parse_extern_fn_decls(v25_p2_src)},
        crate_defined_symbols=v25_p2_defined,
    )
    v25_p2_syms = {
        row["symbol"]: set(row["host_symbols"])
        for row in v25_p2_analysis["symbol_rows"]
    }
    require(
        v25_p2_syms.get("exported_globl_only_not_defined") == {"ext_only_globl"}
        and "exported_raw_asm_defined" not in v25_p2_syms
        and v25_p2_syms.get("exported_safe_link_name") == {"__real_safe_host"}
        and v25_p2_syms.get("exported_extern_val_ref") == {"val_ref_host"}
        and v25_p2_syms.get("exported_multiline_literal") == {"dlopen"},
        f"v25 pass-2 extern/multiline checks failed: {v25_p2_syms}",
    )
    v25_p2_cfg, v25_p2_cfg_diags = apply_cfg_profile(
        '#[cfg(not(feature = "standalone"))]\n'
        "pub const unsafe fn removed_const_unsafe() {}\n"
        "#[unsafe(no_mangle)]\n"
        'pub extern "C" fn surviving_after_const_unsafe() { unsafe { libc::getuid(); } }\n'
        "struct Holder {\n"
        '    #[cfg(not(feature = "standalone"))]\n'
        "    pair: Pair<u32, u64>,\n"
        "    kept: i32,\n"
        "}\n",
        v25_p2_path,
        root,
        CFG_PROFILES[1],
    )
    require(
        not v25_p2_cfg_diags
        and "surviving_after_const_unsafe" in v25_p2_cfg
        and "u64" not in v25_p2_cfg
        and "kept: i32" in v25_p2_cfg,
        f"v25 pass-2 const unsafe fn / generic field cfg check failed: {v25_p2_cfg!r}",
    )
    v25_shadow_child_src = (
        'unsafe extern "C" { fn __register_frame(p: *mut u8); }\n'
        "pub fn register() {}\n"
        "pub struct Frames;\n"
        "impl Frames {\n"
        "    pub fn register() { unsafe { __register_frame(core::ptr::null_mut()); } }\n"
        "}\n"
    )
    v25_shadow_analysis = analyze_host_dependencies(
        parse_functions(v25_sub_caller, v25_sub_caller_src)
        + parse_functions(v25_sub_child, v25_shadow_child_src),
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
        module_aliases={"v25_parent::child": "v25_child_impl"},
        declared_types_by_module={"v25_child_impl": {"Frames"}},
        extern_fns_by_module={"v25_child_impl": parse_extern_fn_decls(v25_shadow_child_src)},
    )
    v25_shadow_syms = {
        row["symbol"]: set(row["host_symbols"])
        for row in v25_shadow_analysis["symbol_rows"]
    }
    require(
        v25_shadow_syms.get("exported_submod_assoc_call") == {"__register_frame"},
        f"v25 pass-2 free fn shadowed Type::assoc_fn: {v25_shadow_syms}",
    )
    # v26 soundness self-tests:
    # 1. cfg_target_end must NOT treat `<` or `<<` in comma-separated args as generics
    #    and must stop cleanly on unmatched `)` / `]`.
    v26_cfg_src = (
        "#[unsafe(no_mangle)]\n"
        "pub unsafe extern \"C\" fn v26_cfg_cmp_survives(a: i32, b: i32) -> u32 {\n"
        "    let _ = helper(\n"
        "        #[cfg(feature = \"disabled_v26\")] a < b,\n"
        "        #[cfg(feature = \"disabled_v26\")] a << b,\n"
        "        1,\n"
        "    );\n"
        "    let _ = (\n"
        "        1,\n"
        "        #[cfg(feature = \"disabled_v26\")] a < b\n"
        "    );\n"
        "    unsafe { libc::getuid() }\n"
        "}\n"
    )
    v26_cfg_path = root / "crates/frankenlibc-abi/src/v26_cfg_cmp.rs"
    v26_cfg_out, v26_cfg_diags = apply_cfg_profile(v26_cfg_src, v26_cfg_path, root, CFG_PROFILES[1])
    require(
        not v26_cfg_diags and "libc::getuid()" in v26_cfg_out and "a < b" not in v26_cfg_out,
        f"v26 cfg_target_end comparison/<</unmatched-) regression: {v26_cfg_out!r}",
    )
    # 2. Balanced resolver literal extraction rejects comma-in-arg0 and trailing method calls.
    v26_res_path = root / "crates/frankenlibc-abi/src/v26_resolver.rs"
    v26_res_src = (
        "#[unsafe(no_mangle)]\n"
        "pub unsafe extern \"C\" fn v26_resolver_spoof(sym: &str) {\n"
        "    let _ = resolve_host_symbol_cached(slot_for(0, \"benign\"), sym);\n"
        "    let _ = resolve_host_symbol_raw(\"benign\".strip_prefix(\"b\").unwrap());\n"
        "}\n"
    )
    v26_res_analysis = analyze_host_dependencies(
        parse_functions(v26_res_path, v26_res_src),
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
    )
    v26_res_syms = {
        row["symbol"]: set(row["host_symbols"]) for row in v26_res_analysis["symbol_rows"]
    }
    require(
        v26_res_syms.get("v26_resolver_spoof") == {"<dynamic>"},
        f"v26 resolver spoof must classify as <dynamic>, got {v26_res_syms}",
    )
    # 3. global_asm! char literal `'"'` and asm comments cannot spoof defined symbols;
    #    duplicate extern fn decls & doc-attribute link_name spoofing are blocked.
    v26_asm_path = root / "crates/frankenlibc-abi/src/v26_asm.rs"
    v26_asm_src = (
        "core::arch::global_asm!(\n"
        "    \"# fake_comment_sym:\",\n"
        "    \"/* fake_block_sym: */\",\n"
        "    \"local_unexported:\",\n"
        "    \".globl real_exported_sym\",\n"
        "    \"real_exported_sym: ret\",\n"
        ");\n"
        "unsafe extern \"C\" {\n"
        "    #[doc = \"link_name = \\\"real_exported_sym\\\"\"]\n"
        "    fn doc_spoofed_host();\n"
        "}\n"
        "unsafe extern \"C\" {\n"
        "    #[link_name = \"first_host_sym\"]\n"
        "    fn dup_extern();\n"
        "}\n"
        "unsafe extern \"C\" {\n"
        "    #[link_name = \"real_exported_sym\"]\n"
        "    fn dup_extern();\n"
        "}\n"
    )
    v26_defined = parse_global_asm_defined_symbols(v26_asm_path, v26_asm_src)
    v26_externs = parse_extern_fn_decls(v26_asm_src)
    require(
        v26_defined == {"real_exported_sym"},
        f"v26 global_asm defined symbols mismatch: {v26_defined}",
    )
    require(
        v26_externs.get("doc_spoofed_host") == {"doc_spoofed_host"}
        and v26_externs.get("dup_extern") == {"first_host_sym", "real_exported_sym"},
        f"v26 parse_extern_fn_decls mismatch: {v26_externs}",
    )
    # 4. Imported extern value ref, glob-imported extern call, libc:: fn value ref,
    #    and module-level static host fn pointer are all caught.
    v26_imp_mod = root / "crates/frankenlibc-abi/src/v26_imp_mod.rs"
    v26_imp_mod_src = (
        "unsafe extern \"C\" { pub fn foreign_imp_fn(); pub fn foreign_glob_fn(); }\n"
    )
    v26_imp_caller = root / "crates/frankenlibc-abi/src/v26_imp_caller.rs"
    v26_imp_caller_src = (
        "use crate::v26_imp_mod::foreign_imp_fn;\n"
        "use crate::v26_imp_mod::*;\n"
        "static STATIC_HOST_PTR: unsafe extern \"C\" fn() -> u32 = libc::getuid;\n"
        "#[unsafe(no_mangle)]\n"
        "pub unsafe extern \"C\" fn v26_imp_val_ref() -> usize { foreign_imp_fn as usize }\n"
        "#[unsafe(no_mangle)]\n"
        "pub unsafe extern \"C\" fn v26_glob_call() { unsafe { foreign_glob_fn(); } }\n"
        "#[unsafe(no_mangle)]\n"
        "pub unsafe extern \"C\" fn v26_libc_val_ref() -> usize { libc::getgid as usize }\n"
        "#[unsafe(no_mangle)]\n"
        "pub unsafe extern \"C\" fn v26_static_ref() -> u32 { unsafe { STATIC_HOST_PTR() } }\n"
    )
    v26_imp_imports = {
        "v26_imp_mod": parse_module_imports(v26_imp_mod_src),
        "v26_imp_caller": parse_module_imports(v26_imp_caller_src),
    }
    v26_imp_globs = {
        "v26_imp_mod": parse_module_glob_imports(v26_imp_mod_src),
        "v26_imp_caller": parse_module_glob_imports(v26_imp_caller_src),
    }
    v26_imp_externs = {
        "v26_imp_mod": parse_extern_fn_decls(v26_imp_mod_src),
        "v26_imp_caller": parse_extern_fn_decls(v26_imp_caller_src),
    }
    v26_imp_statics = {
        "v26_imp_caller": parse_module_host_statics(
            v26_imp_caller_src,
            "v26_imp_caller",
            module_imports=v26_imp_imports["v26_imp_caller"],
            all_module_imports=v26_imp_imports,
            known_modules={"v26_imp_mod", "v26_imp_caller"},
            module_aliases=None,
            module_extern_fns=v26_imp_externs["v26_imp_caller"],
            all_extern_fns=v26_imp_externs,
            crate_defined_symbols=set(),
        )
    }
    v26_imp_analysis = analyze_host_dependencies(
        parse_functions(v26_imp_mod, v26_imp_mod_src)
        + parse_functions(v26_imp_caller, v26_imp_caller_src),
        root,
        same_symbol_only=False,
        include_libc_calls=True,
        conservative_nonlocal_unknown=True,
        module_imports=v26_imp_imports,
        module_glob_imports=v26_imp_globs,
        extern_fns_by_module=v26_imp_externs,
        host_statics_by_module=v26_imp_statics,
    )
    v26_imp_syms = {
        row["symbol"]: set(row["host_symbols"]) for row in v26_imp_analysis["symbol_rows"]
    }
    require(
        v26_imp_syms.get("v26_imp_val_ref") == {"foreign_imp_fn"}
        and v26_imp_syms.get("v26_glob_call") == {"foreign_glob_fn"}
        and v26_imp_syms.get("v26_libc_val_ref") == {"getgid"}
        and v26_imp_syms.get("v26_static_ref") == {"getuid"},
        f"v26 imported/glob/libc-val/static host detection failed: {v26_imp_syms}",
    )
    # 5. Profile-aware support_matrix_row_active_for_profile enforces exact feature/arch gates.
    require(
        support_matrix_row_active_for_profile({"symbol": "common"}, profiles[PROFILE_INTERPOSE])
        and not support_matrix_row_active_for_profile(
            {"symbol": "__tls_get_addr", "requires_features": ["standalone"]},
            profiles[PROFILE_INTERPOSE],
        )
        and support_matrix_row_active_for_profile(
            {"symbol": "__tls_get_addr", "requires_features": ["standalone"]},
            profiles[PROFILE_STANDALONE],
        )
        and not support_matrix_row_active_for_profile(
            {"symbol": "_Unwind_Resume", "requires_features": ["owned-unwind-stub"]},
            profiles[PROFILE_STANDALONE],
        )
        and support_matrix_row_active_for_profile(
            {"symbol": "_Unwind_Resume", "requires_features": ["owned-unwind-stub"]},
            profiles[PROFILE_STANDALONE_REPLACE],
        )
        and not support_matrix_row_active_for_profile(
            {"symbol": "__frankenlibc_pointer_guard", "requires_target_arch": "aarch64"},
            profiles[PROFILE_STANDALONE_REPLACE],
        )
        and support_matrix_row_active_for_profile(
            {"symbol": "__frankenlibc_pointer_guard", "requires_target_arch": "aarch64"},
            profiles[PROFILE_STANDALONE_REPLACE_AARCH64],
        ),
        "profile-aware support_matrix_row_active_for_profile failed",
    )
    print(f"PASS: cfg/profile scanner self-test ({checks} checks)")
    return 0


def main() -> int:
    root = repo_root()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--abi-source-dir",
        type=Path,
        default=root / "crates/frankenlibc-abi/src",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=root / "tests/conformance/host_delegation_census.v1.json",
    )
    parser.add_argument("--check", action="store_true")
    parser.add_argument("--self-test-cfg", action="store_true")
    args = parser.parse_args()

    if args.self_test_cfg:
        return run_cfg_self_test(root)

    abi_source_dir = args.abi_source_dir
    if not abi_source_dir.is_absolute():
        abi_source_dir = root / abi_source_dir
    output = args.output
    if not output.is_absolute():
        output = root / output

    try:
        display_output = str(output.relative_to(root))
    except ValueError:
        display_output = str(output)

    payload = build_payload(root, abi_source_dir)
    if args.check:
        if not output.exists():
            print(f"FAIL: missing artifact {output}")
            return 1
        existing = json.loads(output.read_text(encoding="utf-8"))
        if canonical(existing) != canonical(payload):
            print(f"FAIL: {output} is stale; regenerate with:")
            print(f"  scripts/generate_host_delegation_census.py --output {display_output}")
            return 1
        print(
            "PASS: host delegation census current "
            f"(symbols={payload['summary']['host_delegating_symbol_count']}, "
            f"callsites={payload['summary']['host_delegation_callsite_count']})"
        )
        return 0

    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"Wrote {display_output} "
        f"(symbols={payload['summary']['host_delegating_symbol_count']}, "
        f"callsites={payload['summary']['host_delegation_callsite_count']})"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
