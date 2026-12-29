# FrankenLibC

<div align="center">
  <img src="docs/assets/images/franken_libc_illustration.webp" alt="FrankenLibC illustration" width="720">
</div>

<div align="center">

![version](https://img.shields.io/badge/version-0.1.0-2f6feb)
![rust](https://img.shields.io/badge/rust-nightly-f74c00)
![platform](https://img.shields.io/badge/platform-linux-181717)
![arch](https://img.shields.io/badge/arch-x86__64%20%7C%20aarch64-005f87)
![coverage](https://img.shields.io/badge/native_coverage-94.5%25-2ea043)
![license](https://img.shields.io/badge/license-MIT%20with%20rider-8a2be2)

</div>

**A clean-room Rust reimplementation of glibc with an opt-in safety membrane.** FrankenLibC produces a glibc-shaped `libc.so` that real Linux binaries can load with `LD_PRELOAD` and classifies every exported symbol as native Rust, a direct Linux syscall, a host-backed wrapper, a call-through, or a stub. The **Transparent Safety Membrane** validates, repairs, denies, and audits calls on paths explicitly wired through it; it is not yet universal, and strict-mode hot paths intentionally bypass much of it for compatibility and latency (`crates/frankenlibc-abi/src/runtime_policy.rs`, `support_matrix.json`).

```bash
git clone https://github.com/Dicklesworthstone/frankenlibc.git
cd frankenlibc
cargo build -p frankenlibc-abi --release
LD_PRELOAD="$PWD/target/release/libfrankenlibc_abi.so" /bin/echo "hello from FrankenLibC"
```

Deployment details, runtime knobs, and Gentoo/Portage operations are collected in [`DEPLOYMENT.md`](DEPLOYMENT.md).

---

## TL;DR

### The Problem

glibc is enormous, security-critical, and written in a language that cannot enforce memory safety at the ABI boundary. Existing Linux software expects glibc-compatible symbols, calling conventions, version tags, `errno` discipline, and process-level semantics. Throwing those compatibility constraints away to "rewrite libc safely" is not a real option.

### The Solution

FrankenLibC puts a **Transparent Safety Membrane (TSM)** behind selected parts of a glibc-shaped ABI. A membrane-gated entrypoint can perform a runtime-policy decision, deny check, input validation, delegation to safe Rust kernels or raw Linux syscalls, and outcome recording. Coverage is path-specific: many strict-mode hot paths use compatibility-first fast paths, and support-taxonomy classification alone does not prove that a pointer, region, fd, or state transition was validated (`crates/frankenlibc-abi/src/runtime_policy.rs`, `tests/conformance/semantic_contract_symbol_join.v1.json`).

### Why FrankenLibC

| Why it matters | Current state |
|---|---|
| Large classified ABI surface | **4,744 exported symbols** all classified |
| Recorded native classifications | **4,073 `Implemented` + 409 `RawSyscall` = 4,482 / 4,744 (94.5% native coverage)** |
| Host-backed and unsupported subsets are explicit | **262 `WrapsHostLibc` (5.5%), 0 `GlibcCallThrough`, 0 `Stub` (0%)** |
| Interposition has a checked workload snapshot | The committed 2026-12-11 preload artifact reports **362 passes / 0 fails / 4 optional skips / 0 xfails** across strict + hardened modes (`tests/conformance/ld_preload_smoke_summary.v1.json`) |
| Two runtime safety modes | `FRANKENLIBC_MODE=strict` (compatibility-first) and `FRANKENLIBC_MODE=hardened` (deterministic repair) |
| Architecture scope | x86_64 is primary; aarch64 has bounded linked-release and provider-verified QEMU interposition coverage in strict and hardened modes |
| Verification is first-class | Harness CLI, **132 fixture JSONs covering 94 distinct `family` values**, **282 completion-contract artifacts**, **69 CLI-contract manifests**, **66 `cargo-fuzz` targets**, and 9 proof notes / obligation mappings (counts checked by `scripts/check_docs_semantic_claims.sh`) |
| Runtime math is live code | `crates/frankenlibc-membrane/src/runtime_math/` contains **~71 control-kernel modules** with live execution paths, not just design docs (which calls reach them depends on mode; see [Runtime Math Controllers](#runtime-math-controllers)) |
| Build-time proof-oriented infrastructure | Three supplied Gram matrices are checked for exact rational PSD ($Q = L D L^\top$, $D \ge 0$) and monomial-expansion polynomial equality (`B(z) == sigma(z) + z^T Q z`); a source scanner inventories selected atomic sites. These are algebraic consistency checks, not bindings from variables to live allocator fragmentation, thread safety, or size-class state (`crates/frankenlibc-membrane/build.rs`) |

### Claim-Field Contract

FrankenLibC distinguishes symbol-taxonomy ownership from full semantic parity. Any claim about support, parity, or replacement-readiness is traceable through:

| Field | Meaning | Source of truth |
|---|---|---|
| `symbol_status` | Support-taxonomy classification for a symbol; ownership only | `support_matrix.json` |
| `semantic_parity_status` | Full / blocked / limited semantic status for known no-op / fallback / bootstrap / unsupported contracts | `tests/conformance/semantic_contract_symbol_join.v1.json` |
| `oracle_kind` | Evidence precedence: host glibc parity vs POSIX/Linux behavior vs documented FrankenLibC contract vs allowed divergence | `tests/conformance/oracle_precedence_divergence.v1.json` |
| `replacement_level` | Claim scope: L0 interpose-only, L1 hardened interpose, L2 system-ready, L3 pure replacement | `tests/conformance/replacement_levels.json` |
| `evidence_artifact` | Concrete report, fixture, matrix, or generated artifact backing the claim | `tests/conformance/*.json`, `tests/conformance/*.jsonl`, `target/conformance/*` |
| `freshness_state` | `source_commit`, `generated_at_utc`, gate-specific freshness predicate | Generated reports and gate logs |
| `known_limitation` | Explicit blocker, deferred subsystem, unsupported contract | `tests/conformance/support_semantic_overlay.v1.json` |
| `user_recommendation` | Practical guidance: L0-only, blocked, unsupported, degraded, ready for narrow workload | Generated compatibility and claim-gate reports |

`tests/conformance/semantic_contract_inventory.v1.json` accounts for declared
source, version-script and support-matrix names in explicit groups. Each group
keeps unreviewed semantics and backend behavior unknown, records the release
profiles in which function declarations are active, and names the next review.
Data/assembly declarations and uncovered configurations remain unqualified.
Complete inventory coverage does not establish complete POSIX/GNU behavior.

---

## Quick Example

```bash
# 1. Build the interpose artifact
cargo build -p frankenlibc-abi --release
# -> target/release/libfrankenlibc_abi.so

# 2. Inspect the current symbol reality
cargo run -p frankenlibc-harness --bin harness -- reality-report \
  --support-matrix support_matrix.json \
  --output /tmp/frankenlibc-reality.json

# 3. Run a real program in strict (compatibility-first) mode
LD_PRELOAD="$PWD/target/release/libfrankenlibc_abi.so" /bin/ls -la /tmp

# 4. Run the same program in hardened (repair-capable) mode
FRANKENLIBC_MODE=hardened \
LD_PRELOAD="$PWD/target/release/libfrankenlibc_abi.so" /bin/ls -la /tmp

# Hardened echo smoke path tracked by the release README workload gate
# Hardened mode exists now and is exercised by the curated preload smoke battery
FRANKENLIBC_MODE=hardened \
LD_PRELOAD="$PWD/target/release/libfrankenlibc_abi.so" /bin/echo hardened

# 5. Verify hardened-mode repair behavior end-to-end
cc -O0 -fno-builtin -Wall -Wextra tests/integration/fixture_malloc.c -ldl -o target/healing_probe
cargo run -p frankenlibc-harness --bin harness -- verify-membrane \
  --library "$PWD/target/release/libfrankenlibc_abi.so" --probe "$PWD/target/healing_probe" \
  --mode both --fail-on-mismatch \
  --output target/healing_oracle.json --log target/healing_oracle.jsonl

# 6. Run the curated preload smoke battery (real binaries, both modes)
TIMEOUT_SECONDS=10 bash scripts/ld_preload_smoke.sh

# 7. Check support-matrix maintenance drift
bash scripts/check_support_matrix_maintenance.sh

# 8. Re-run the full default repo gate
bash scripts/ci.sh
```

---

## The Transparent Safety Membrane

The TSM is the architectural centerpiece. Instead of trusting raw C pointers because the caller crossed an ABI boundary, FrankenLibC provides explicit validation/repair paths where those entrypoints are wired to the membrane. Current coverage is incomplete and mode-dependent; it must be established per entrypoint rather than inferred from the architecture diagram.

### Pipeline

```
incoming pointer / region / fd / mode / context
    │
    ▼
 null check         ≈ 1 ns   (fast-exit)
    │
    ▼
 TLS validation cache ≈ 5 ns (1024-entry direct-mapped, per thread)
    │
    ▼
 bloom filter ownership precheck ≈ 10 ns (atomic u64 bit array)
    │
    ▼
 arena / metadata lookup ≈ 30 ns (16 shards, generational)
    │
    ▼
 fingerprint check ≈ 20 ns (SipHash-2-4 header)
    │
    ▼
 canary check ≈ 10 ns (8-byte trailing)
    │
    ▼
 bounds + state check ≈ 5 ns
    │
    ▼
   Allow │ Repair │ Deny
```

Fast exits short-circuit each stage. Performance budget: strict-mode overhead targets **< 20 ns/call**, hardened-mode overhead targets **< 200 ns/call** for membrane-gated hot paths.

### Modes

| Mode | Purpose | Behavior |
|---|---|---|
| `strict` (default) | Compatibility-first | Behaves like glibc and repairs nothing. Allocator misuse that fl detects on its own blocks (double free, `free`/`realloc` of a pointer that is not a live block start) aborts with glibc's `malloc_printerr` diagnostic, as glibc does. String and memory copies (`memcpy`, `strcpy`, `memset`, …) are raw copies with no bounds validation in this mode |
| `hardened` | Safety-first | Validates pointers and bounds on instrumented paths, can repair or deny unsafe patterns, counts healing attempts and supports bounded JSONL logging |

The mode is resolved exactly once per process from `FRANKENLIBC_MODE` via a compare-and-swap state machine (`UNRESOLVED` → `RESOLVING` → `STRICT`/`HARDENED`/`OFF`). After init, the mode is immutable. Reentrant calls during resolution return a passthrough decision so the process can finish bootstrapping.

### Healing Actions

In hardened mode the membrane can choose a deterministic repair instead of allowing corruption. Defined in `crates/frankenlibc-membrane/src/heal.rs`:

| Action | Example trigger | Repair |
|---|---|---|
| `ClampSize` | `memcpy(dst, src, size)` where `size` exceeds allocation bounds | Clamp `size` to known bound, emit evidence |
| `TruncateWithNull` | `strcpy` past allocation | Truncate write and write trailing NUL |
| `IgnoreDoubleFree` | `free(p)` after previous `free(p)` | No-op (allocator state preserved), emit evidence |
| `IgnoreForeignFree` | `free(p)` for a pointer not from our allocator | No-op, emit evidence |
| `ReallocAsMalloc` | `realloc(p, n)` where `p` is freed | Allocate fresh `n`-byte region |
| `ReturnSafeDefault` | Read from null/UAF/quarantined | Return zero/empty/EINVAL per family |
| `UpgradeToSafeVariant` | Policy demands the safer semantic | Switch to a stricter contract (e.g., bounded variant) |

The repair actions are deterministic for the validated input and state. Hardened paths that choose a repair increment the corresponding metrics and can emit a heal record through `FRANKENLIBC_LOG`; this is narrower than a universal record of every fast-path decision.

---

## Checked Taxonomy State

**Source of truth: `support_matrix.json`** for the checked taxonomy. Replacement levels are declared in `tests/conformance/replacement_levels.json`.
`tests/conformance/reality_report.v1.json` records the support matrix at `c3e854ad8` (generated `2026-12-23T00:12:47Z`).
The matrix includes conditional host-backed cancellation and identity helpers, plus installed NSS modules that use the host dynamic loader. All 4,744 classifications passed source and host-delegation checks (`status_invalid = 0`). Only 1,205 have a linked fixture. Semantic parity still requires separate testing. The semantic inventory also tracks six conditional GCC version declarations outside the matrix as unqualified.

The [host dependency census](tests/conformance/host_delegation_census.v1.json) also follows calls through helpers for each build profile. For example, interposed `__nss_lookup`, `__nss_next2`, and the four database-specific `__nss_*_lookup2` functions use glibc to traverse glibc-owned action lists. Standalone builds use the native traversal in [nss_host_compat.rs](crates/frankenlibc-abi/src/nss_host_compat.rs). Use the profile graph when assessing host independence.
Reality snapshot: total_exported=4744, implemented=4073, raw_syscall=409, wraps_host_libc=262, glibc_call_through=0, stub=0.

Declared replacement level: **L1 — Hardened Interpose**.
Declared replacement level claim: **L1 — Hardened Interpose**.
Total exports in the checked taxonomy snapshot: **4744**.

| Status | Count | % | Meaning |
|---|---:|---:|---|
| `Implemented` | 4073 | 85.9% | Native ABI-backed Rust-owned behavior |
| `RawSyscall` | 409 | 8.6% | ABI path delegates directly to Linux syscalls |
| `WrapsHostLibc` | 262 | 5.5% | Native wrapper that still calls host libc symbols internally |
| `GlibcCallThrough` | 0 | 0% | No opaque host-glibc symbol call-through rows remain |
| `Stub` | 0 | 0% | Zero explicit unsupported/failure stub rows remain in the checked snapshot |
| **Total classified** | 4744 | 100% | Native coverage = `Implemented + RawSyscall`; host-backed L1 interpose = `WrapsHostLibc + GlibcCallThrough` |

These counts span multiple targets and feature sets. To check a specific release library, run
`scripts/abi_audit.sh --library path/to/libfrankenlibc_abi.so`. Use `--profile standalone-replace`
for a replacement build. The audit checks dynamic definitions, TLS and data symbols, default
versions and compatibility aliases. Its `release_elf` section records the TLS segment and
descriptor relocations, RELRO, immediate binding, stack permissions and shared dependencies.
The `release_elf.dynamic_imports` field lists versioned and unversioned imports under
`required` and `weak`. Use `--compare-to previous.so` to see changes to either list.
Re-audit older builds before reusing a WS8 report that lacks this field.

The standalone replacement and interpreter must have no `DT_NEEDED` entries or required
dynamic imports. The checks also reject weak references to known host runtime symbols
such as `__tls_get_addr` and GLIBC-versioned functions. Optional compiler hooks such as
`__gmon_start__` are allowed. Use an unstripped library and GNU `objdump` for the target
architecture. The audit checks symbolized allocator and membrane
code for direct references to `__tls_get_addr`, including GOT operands. It does not follow
indirect calls through other functions. It writes a separate report under `target/` and exits
with status 3 on drift, including when `--json-only` prints just the report path.

The files-and-DNS profile has no YP or NIS+ provider. The ABI report lists 11 public `yp_*`
operations, `__yp_check`, two cold-start helpers and 68 other NIS+ stubs as unavailable under
`nis_compatibility`. It counts the 31 NIS XDR operations separately. The three `yp_diagnostics`
helpers are `local_only` and need no service. Check an executable and its DSOs without loading them
with `python3 scripts/audit_abi_exports.py --consumer ./app --consumer ./libapp.so`.
Exit 3 flags required unavailable or unverified NIS imports, unsupported audit or filter tags,
or unsupported startup relocations. The linker and workload checks enforce these rules too.
Weak imports appear separately. The audit cannot see later string-based `dlsym` requests.

For FrankenOS, add `--frankenos-runtime ./libfrankenlibc_replace.so`. The audit records
`runtime_needed` and `runtime_dynamic_imports` and accepts a reference libc for comparison.
Check the replacement with `--profile standalone-replace` before qualifying a release. Supply every
direct and transitive `DT_NEEDED` outside the runtime and interpreter aliases with `--consumer`,
including `libcrypt.so.1`, `libstdc++.so.6`, `libgcc_s.so.1` and constructor-only DSOs. The audit uses
SONAME or the basename for unversioned application DSOs without one. It checks named versions
and the first matching definition in each program's breadth-first lookup order.

Read `startup_scopes` for each program's `members`, `blockers` and `blocked` verdict. A shared DSO can need a callback only one program exports. The loader accepts 128 nonempty `PT_TLS` modules, counting aliases once.
Incomplete or foreign scopes report `static_tls_modules` as `null`. The `consumers` rows describe individual files. The top-level `blocked` covers all supplied files and the image configuration.

`unsupported_loader_requirements` lists relocation types from `DT_RELA` and `DT_JMPREL` that the
target loader cannot apply. The audit ignores link-time records outside these tables. For a COPY
relocation such as `stdout`, the first matching provider outside the executable must cover the destination.

Include `--consumer ./ld-frankenlibc.so` for strong imports from the interpreter, such as `__tls_get_addr@GLIBC_2.3`. Its symbols enter scope at its `DT_NEEDED` entry.
The audit checks interpreter version definitions when present. A named request can bind to a matching runtime version or a plain loader export. A default export at another version cannot satisfy it. See `companion_errors` for missing providers, version mismatches, incompatible symbols, AArch64 calling convention errors and required NSS modules.

Add `--image-root ./rootfs --locale en_US.UTF-8` for offline checks. See `image.nss_sources` for inherited policies and active `compat` backends. External NSS modules and NSS use of DNS without an explicit nameserver block the image. Direct lookups bypass the hosts policy. Even with `hosts: files`, a program that binds `res_query`, `__res_context_query`, `__res_context_search` or `__res_context_send` to the runtime needs a nameserver in the image’s `/etc/resolv.conf`. Creating a resolver context or building a query alone requires no nameserver. Conversely, `_nss_files_gethostbyname_r` needs `/etc/hosts` even with `hosts: dns`.

`image.nameservers` lists up to three server slots. An invalid IPv6 scope blocks qualification and leaves the address in its slot with scope zero. `image.nameserver_interfaces` lists interface names to check in the target network namespace. The offline audit cannot verify their presence. A missing interface resolves to scope zero at runtime.

For files lookups by name, `image.hosts_multi` reports whether a family-specific lookup returns all matching addresses. The last `multi on` or `multi off` in the image’s `/etc/host.conf` wins. The default is off. The audit hashes the optional file, accepts `reorder off` and flags malformed or unsupported directives. It ignores process overrides. Run `test_image_host_conf_multi` to compare IPv4 and IPv6 results in isolated images.

The audit reports missing resources per program in `startup_scopes`. Lookups for `services`, `protocols`, `networks`, `rpc`, `ethers`, `netgroup`, `passwd`, `group`, `shadow`, `gshadow` and `aliases` default to files under `/etc`. The audit checks that it can open the two shadow files without reading their contents. The `initgroups` policy selects sources for supplementary groups in `/etc/group`. Direct files calls bypass public policies. Direct `compat` calls need a `files` backend in `image.compat_sources`. DNS supports keyed network lookups. Enumeration needs `files`. Run `test_netdb_image_files` to compare real lookups in isolated images.

Required bindings to runtime Secure RPC lookups need `publickey: files` and a readable file of at most 16 MiB. The audit checks `/etc/netid` for `netname2host`, `netname2user` and `authdes_getucred`, and `/etc/publickey` for `getpublickey`, `getsecretkey` and `authdes_create`. It records the file digest without validating individual records.

Repeat `--locale` as needed (default `C.UTF-8`). The audit checks archive lookup and compiled `LC_CTYPE` codesets and widths against `setlocale` and the runtime's [`iconv` aliases](crates/frankenlibc-core/src/iconv/mod.rs). Named UTF-8 locales need `MB_CUR_MAX` of six.
For `C.UTF-8` and `C.utf8`, `image.builtin_utf8_ctype` reports the wide character tables on the default search path. The runtime checks the `C.utf8` archive record first (`archive`), then `C.utf8/LC_CTYPE` (`directory`), then its own tables (`internal`). Unsupported data blocks qualification.

Exit 3 flags ELF or image errors. See `image.errors`, `image.locales` and `image.files_sha256`. Run release ABI and live image tests separately.

The NIS codecs use [RFC 4506](https://www.rfc-editor.org/rfc/rfc4506.html) and GNU rpcsvc layouts
without a server. Integers occupy four big-endian bytes. Strings and binary data carry a byte
count and pad to a four-byte boundary. Responses put the value before the key. Bindings use four
address bytes and two port bytes in network order. The decode-only reader `xdr_ypall` stops at
the end marker or a nonzero callback result. Standalone images still need separate verification.

Decode into zeroed records. The decoder stages each record and frees partial allocations on failure.
Use `xdr_free` with the matching codec to release fields. The caller owns the outer record. Limits
are 1,024 bytes per YP name, 16 MiB per record and 4,096 map nodes or callback entries. GNU libnsl
accepts some larger fields. Set the release interposer path as described under **XDR tests** and run
`python3 -B -m pytest -q tests/integration/test_preload_release.py -k 'nis_xdr or nis_errors or no_nis'`.
The release suite compares all 31 codecs in isolated GNU, strict and hardened processes. It checks fields, stream positions, wire bytes, frees and callbacks. The JUnit report records SHA-256 digests for the candidate, GNU libc and GNU libnsl. The suite also checks `ypprot_err` on signed map statuses and compares the C-locale bytes and lifetime of strings returned by `yperr_string` and `ypbinderr_string`. All three helpers run locally and preserve `errno`.
The separate service test checks YP outputs, callbacks and cold-start failures. It uses `strace` to detect unexpected file access, domain discovery and network activity.

Zero explicit `Stub` rows remain in the checked taxonomy snapshot: 11 of the former 14 SunRPC stubs (`clnt_perror`, `clnt_sperror`, `clntraw_create`, `clntunix_create`, `registerrpc`, `svcfd_create`, `svcraw_create`, `svctcp_create`, `svcudp_enablecache`, `svcunix_create`, `svcunixfd_create`) and all 4 GNU printf-registration APIs (`register_printf_function`, `register_printf_modifier`, `register_printf_specifier`, `register_printf_type`) now carry `Implemented` classifications, while `_authenticate`, `callrpc`, and `clnt_create` carry `WrapsHostLibc` classifications due to interpose host-NSS `dlsym` reachability.

Native RPC code supplies bounded behavior for `_authenticate` (AUTH_NONE/AUTH_SYS), `callrpc`, `clnt_create`, `clnt_perror`, `clnt_sperror`, `clntraw_create`, `clntunix_create`, `registerrpc`, `svcudp_enablecache`, `svcfd_create`, `svcraw_create`, `svctcp_create`, `svcunix_create`, and `svcunixfd_create`. The stream service paths support IPv4 and Unix listeners, incremental record decoding, queued nonblocking replies, and callback unwinding. Unix services receive and send kernel credentials, retain the local verifier per transport, and reject received descriptors and credential changes within a record. Listener socket pathnames remain after destruction. Service records are limited to 16 MiB and 4096 fragments; service constructor buffer sizes are hints. `svcfd_create` currently requires a connected stream socket, and `svcunixfd_create` requires a connected Unix stream socket. Full Unix service caller-address compatibility remains unqualified.

The Unix client shares the native stream client's deadlines, framing, authentication callbacks, and ownership controls. It supports pathname connections and borrowed connected Unix sockets, sends effective process credentials, and returns the complete `sockaddr_un` through client address controls. Borrowed descriptors retain their file flags; Unix I/O enables `SO_PASSCRED`. Client call/reply buffers are currently hard bounds, with a 16 MiB maximum. The gate checks GNU Unix XID and thread-local creation-error behavior, authenticated client/server calls, partial-reply timeout recovery, and received-descriptor cleanup. The service gate in `scripts/check_rpc_svc.py` distinguishes host comparisons from native bounds/lifetime tests, including acceptance of empty nonfinal fragments that glibc rejects.

The raw constructors now connect caller-thread memory clients and services through native XDR, authentication and dispatch, without opening a socket or registering a poll descriptor. Register the service with `svc_register(..., 0)` before calling the raw client on that thread. Each request/reply buffer is limited to 8800 bytes, including its RPC envelope. Calls are synchronous and ignore the timeout argument; recursive calls on the same client fail rather than corrupting its buffers. Construction reuses the thread's client and resets AUTH_NONE. Client control returns false; client geterr and client/service destroy are GNU-style no-ops, and logical service descriptor zero never owns stdin. The live glibc 2.43 raw round-trip probe crashed; its constructor diagnostics are retained separately from native positive tests. Socket-syscall denial, authenticated exchanges, errors, string cleanup, thread isolation and callback unwinding execute in both modes and both TLS feature configurations; fourteen-contract qualification was completed under `bd-rc0923-epic-eeuy4f.35` (resolved).

The classified surface is not fully native at the support-taxonomy layer. The shipping artifact is the interpose-first preload library (`libfrankenlibc_abi.so`); it remains host-glibc-dependent for the explicit `WrapsHostLibc` subset and is not a full standalone libc replacement. The staged path to a fully standalone replacement artifact (`libfrankenlibc_replace.so`) is gated by eliminating host-backed rows, closing promotion-evidence gaps surfaced by the support-matrix maintenance gate, and by the L1 / L2 / L3 replacement-level promotion contracts.

Secure RPC identity lookup now reads authoritative `/etc/netid` and `/etc/publickey` records. `netname2user` returns the configured 32-bit UID, primary GID and supplementary groups instead of deriving credentials from the netname; `netname2host` returns the mapped host name, and `getpublickey` returns a validated 48-digit public key. The `publickey` NSS database honors source ordering and status actions, including public GNU `netname2user` and `getpublickey` module callbacks. Invalid records, module results and undersized tracked output buffers fail before publishing caller-visible data. `scripts/check_rpc_identity.py` compares isolated files lookups with libtirpc and module policies with GNU libc, then exercises the candidate in strict and hardened modes with C and C++ callers. Secret-key decryption remains unimplemented; this increment does not qualify the complete Secure RPC surface.

The GNU `printf_size` and `printf_size_info` callbacks now have native implementations and can be called directly through `<printf.h>`. They reuse the exact floating-point formatter for double, x87 long double and binary128, with narrow and wide FILE output, GNU size suffixes and error propagation. Standard `parse_printf_format` introspection now uses GNU type codes and positional argument slots, preserving untouched slots and respecting the supplied array capacity. The live differential fixture covers the C locale on x86-64, including special values, 25-digit precision and the 65,535/65,536-digit boundary. Ordinary double and extended decimal/hexadecimal output honor all four rounding directions. The gate exercises narrow buffers, allocated strings, streams and wide output, including their `v*` variants, positional width/precision, truncation counts, subnormals, carry boundaries and concurrent threads restoring their own environments. Binary64 hexadecimal subnormals retain GNU's leading-zero/exponent convention. Floating-point exception-flag parity, other locales and aarch64 remain unqualified by this gate. Run `FRANKENLIBC_TEST_LIBRARY=/absolute/path/to/libfrankenlibc_abi.so bash scripts/check_stdio_native.sh --gnu-printf` to qualify an existing artifact against the host GNU library in both modes. This command qualifies these callbacks, introspection and the original printf fixture; the full stdio gate remains separate and currently fails its legacy `_IO_2_1_*` alias check. The four `register_printf_*` APIs now register native handlers, argument readers and modifier bits, and dispatch through all twelve narrow and six wide printf entry points. Registered introspection supports positional and multiargument conversions; callbacks may recursively format or change registrations because each call releases the registry lock before invoking them. The same qualifier runs independent GNU registration fixtures, including truncation, `%n`, replacement, unregistration, fallback, wide output, 248-slot `ENOSPC` limits, multi-argument `arginfo` capacity checks, and contended-lock `errno` preservation (`bd-rc0923-epic-eeuy4f.33` and `.34`, resolved).

### Claim Field Contract

User-facing support and replacement claims must keep these fields separate:

| Field | Source of truth |
|---|---|
| `symbol_status` | `support_matrix.json` |
| `semantic_parity_status` | `tests/conformance/semantic_contract_symbol_join.v1.json` |
| `oracle_kind` | `tests/conformance/oracle_precedence_divergence.v1.json` |
| `replacement_level` | `tests/conformance/replacement_levels.json` |
| `evidence_artifact` | Generated reports, fixtures, matrices, or gate logs |
| `freshness_state` | `source_commit`, generated timestamp, or freshness predicate |
| `known_limitation` | Explicit blocker, unsupported contract, proof gap, or deferred behavior |
| `user_recommendation` | L0-only, unsupported, blocked, degraded, or narrow-workload-ready guidance |

### Curated LD_PRELOAD Smoke Battery

Canonical checked smoke artifact: `tests/conformance/ld_preload_smoke_summary.v1.json` (run `20261211T232700Z-rc34`, checked December 11, 2026) reports 362 passes / 0 fails / 4 skips overall, with strict 179/0/2 and hardened 183/0/2 across the curated preload smoke battery.

| Mode | Pass | Fail | Skip | Xfail | Programs exercised |
|---|---:|---:|---:|---:|---|
| `strict` | 179 | 0 | 2 | 0 | coreutils (`ls`, `cat`, `echo`, `env`, `sort`, `wc`, `date`), `python3` incl. C extensions, `busybox`, `sqlite3`, sed, grep, awk, find, tar gzip/xz, make, perl, git, a C++ runtime program, glibc `FILE`-layout / small-stack-thread / hardened-first-heal / TZ `localtime` / argp / multithreaded `fork` fixtures, `getent`, `iconv`, `node -e`, integration fixture, stress iterations |
| `hardened` | 183 | 0 | 2 | 0 | same battery with `FRANKENLIBC_MODE=hardened` |
| **Total** | **362** | **0** | **4** | **0** | The 4 skips are the optional `redis-cli --version` and `nginx -v` probes when those binaries are not installed |

| Workload family | Commands |
|---|---|
| Coreutils | `/bin/ls -la /tmp`, `/bin/cat /etc/hosts`, `/bin/echo`, `/usr/bin/env`, `/bin/sort`, `/bin/wc` |

The December 11 run used source commit `4dc2b366…`. Its raw case records require output parity for 177 strict and 175 hardened cases. They require the startup latency limit for **177 strict and zero hardened cases**. The separate hardened access benchmarks measure a different workload.

**Current L1 qualification is blocked.** A December 13 follow-up (`20261213T063610Z-2993372`, library SHA-256 `5776e3613041014b…`) enforced timing in both modes. All 352 required output comparisons matched. Fourteen hardened cases exceeded the 2× limit, including allocation during signal delivery at 31.31× host time. The [bridge plan](docs/planning/REALITY_CHECK_BRIDGE_PLAN.md) records the scope of this run.

The full smoke command now applies the same 2× startup limit in both modes by
default. Confirmation runs also compare exit status, stdout and stderr. To
check both modes against a specific build, run

```bash
FRANKENLIBC_SMOKE_LIB_PATH="$PWD/target/release/libfrankenlibc_abi.so" \
ENFORCE_PARITY_MODES=strict,hardened ENFORCE_PERF_MODES=strict,hardened \
  bash scripts/ld_preload_smoke.sh
```

Both `ld_preload_smoke.sh` and `e2e_suite.sh` request a fresh measured RCH release by default.
Set `FRANKENLIBC_TEST_LIBRARY` or `FRANKENLIBC_SMOKE_LIB_PATH` to test an existing build.
The E2E runner also accepts `FRANKENLIBC_E2E_LIB_PATH`. All supplied paths must resolve
to the same library. Use `--dry-run-manifest` with the E2E runner to inspect scenarios without building or loading a library.

With a library pin exported, run `bash scripts/ld_preload_smoke.sh --replay-startup "$trusted_run_dir" memchr_page_boundary libm_f32_sample` for named cases, or replace the names with `--required` for the full paired set. Use only a trusted prior run. The runner copies its `bin/` and `corpus/`, executes the current commands and writes `startup_replay.json` in a fresh directory. Failed or missing cases return a nonzero exit. Replay omits independent release checks and cannot qualify a release.
In the full `abi_compat_report.json`, count `perf_required` and `perf_pass` together for each mode. Both reports identify the median pair or last failed attempt in `selected_sample`. For pair 2 or 3, see `confirm-2.*` or `confirm-3.*`. Each pair includes both exits and SHA-256 hashes of the compared streams. The `coreutils_env` probe checks the injected mode and library before excluding those lines from the comparison. The runner hashes the command, `timeout`, `env`, the helper programs declared in `scripts/startup_workload.py` and the two plugin fixtures before and after timing. This covers named dependencies such as `tar` and `xz` behind a shell command. Other runtime dependencies and input data remain outside those hashes.

### Known broken or not yet freshly evidenced under preload

- Multi-threaded segment-magazine allocation throughput and `calloc` recycled-slot zeroing are wired (`bd-rc0923-epic-eeuy4f.26` and `bd-f874go`, resolved; `mtm.c` `1w`/`4w`/`8w` and `calloc` `16B..1MiB` within `2.0x` of host glibc), while deeper framing/RMW consolidation remains tracked under `bd-dcrhgl` and `bd-65p87u`.
- `fork`/exit and fork/exec page-fault overhead was reduced via zero-initialized `.bss` allocator slots (`bd-rc0923-epic-eeuy4f.25`, resolved), though strict `fork`/exit remains ~1.4x–1.5x glibc.
- Pathname `dlopen` host-fallback and `dladdr`/`dlinfo`/`dl_iterate_phdr` metadata routing are wired (`bd-rc0923-epic-eeuy4f.3`, resolved), though standalone host-free dynamic linking (`CRT`/loader ownership) remains outside interpose scope (`bd-reality-202609-lx578q.6.1`).
- Blocked-syscall cancellation (`__fl_syscall_cancel_arch` + `NATIVE_SIGCANCEL`), owned-startup `main` unwind/last-thread `exit(0)`, `CLONE_SETTLS` owned TCB / static `PT_TLS` / DTV / `rseq` isolation (`bd-reality-202609-lx578q.6.6`, resolved), and C/C++/C11/`stdio` cleanup parity are wired across hosted and `FRANKENLIBC_THREAD_NATIVE=1` backends (`bd-rc0923-epic-eeuy4f.24`, resolved); full standalone startup/allocator/replacement qualification remains tracked under `bd-reality-202609-lx578q.6.1`.
- Support-matrix source/proof promotion reconciliation (`bd-rc0923-epic-eeuy4f.37`, resolved: `4,744/4,744` valid, `0` Stubs) and integrated `L1` interpose graduation (`bd-rc0923-epic-eeuy4f.47`, resolved) are wired; standalone `L2`/`L3` replacement remains open (`bd-reality-202609-lx578q.6.1`).

---

## Architecture

```text
                                       C process
                                            │
                                            ▼
              ┌────────────────────────────────────────────────────────┐
              │ glibc-shaped extern "C" ABI                            │
              │ crates/frankenlibc-abi  (144 Rust files, ~309 kLOC)    │
              │ libc.map version script  (4,968 lines, GLIBC_2.2.5)    │
              └────────────────────────────────────────────────────────┘
                                            │
                                            ▼
              ┌────────────────────────────────────────────────────────┐
              │ runtime_policy::decide() on participating paths        │
              │  family, address, size, write, Bloom, contention       │
              │   → (SafetyLevel, RuntimeDecision)                     │
              └────────────────────────────────────────────────────────┘
                                            │
                                            ▼
              ┌────────────────────────────────────────────────────────┐
              │ Transparent Safety Membrane                            │
              │ crates/frankenlibc-membrane  (115 Rust files, ~96 kLOC)│
              │                                                        │
              │ null → tls_cache → bloom → arena → fingerprint         │
              │      → canary → bounds → policy → decision             │
              │                                                        │
              │ + 72 runtime math control kernels                      │
              │ + alien_cs primitives (SeqLock, RCU, EBR, FlatComb)    │
              │ + evidence ledger (JSONL ring buffer)                  │
              └────────────────────────────────────────────────────────┘
                                            │
              ┌─────────────────────────────┴─────────────────────────────┐
              ▼                                                           ▼
   ┌──────────────────────────┐                       ┌──────────────────────────────┐
   │ Native Rust kernels      │                       │ Raw syscall veneers          │
   │ crates/frankenlibc-core  │                       │ crates/frankenlibc-core/src/ │
   │ (209 files, generated    │                       │  syscall/  (typed wrappers)  │
   │ tables dominate size)    │                       │                             │
   │                          │                       │                              │
   │ stdio, string, math,     │                       │ io_uring, landlock, futex2,  │
   │ malloc, pthread,         │                       │ process_vm_*, scheduler,     │
   │ resolv, iconv, locale,   │                       │ getrandom, pidfd, statx,     │
   │ /etc-db parsers, etc.    │                       │ execveat, namespace ops      │
   └──────────────────────────┘                       └──────────────────────────────┘
                                            │
                                            ▼
              ┌────────────────────────────────────────────────────────┐
              │ Verification & evidence                                │
              │ crates/frankenlibc-harness  (44 modules, ~34 kLOC)      │
              │ tests/conformance/  (282 completion-contract JSONs +    │
              │                     69 CLI-contract manifests)         │
              │ scripts/  (761 top-level files including smoke tests)  │
              │ docs/proofs/  (9 proof notes; obligation mappings)      │
              │ no machine-checked proof artifacts committed yet         │
              └────────────────────────────────────────────────────────┘
```

### Workspace map

| Crate | Purpose | Approx size |
|---|---|---:|
| `frankenlibc-abi` | `extern "C"` boundary, interpose `cdylib`, version script | 144 Rust source files, ~309 kLOC |
| `frankenlibc-membrane` | TSM pipeline, healing, runtime math, concurrency primitives, evidence ledger | 115 Rust source files, ~96 kLOC |
| `frankenlibc-core` | Safe-Rust semantic kernels (`#![deny(unsafe_code)]` except for explicitly-marked SIMD/arena modules) | 209 Rust source files, ~1.19 MLOC including generated codec tables |
| `frankenlibc-harness` | Conformance CLI, fixture capture/verify, reports, evidence tooling | 44 files, ~34 kLOC |
| `frankenlibc-bench` | Criterion benches | 1 module, ~25 kLOC |
| `frankenlibc-fuzz` | 66 `cargo-fuzz` targets | — |
| `frankenlibc-fixture-exec` | Fixture execution helper | — |

The two legacy crates (`frankenlibc` and `frankenlibc_conformance`) remain in the workspace solely for migration compatibility and are not part of the runtime artifact.

---

## Design Philosophy

### 1. ABI first

This project is only interesting if existing binaries can talk to it. The ABI boundary is the contract: symbol names, calling conventions, version tags, `errno` semantics, mode semantics, and process-level behavior all flow from that.

### 2. Safety at the edge

On membrane-wired paths, the TSM classifies pointers, regions, fds, and contexts before dispatching the protected operation. Other compatibility paths, particularly strict-mode hot paths, bypass full validation. Safe-Rust implementation code alone does not establish safety for the raw C caller.

### 3. Native by default

The checked matrix has 4,482 native classifications (`Implemented + RawSyscall`) and 262 host-backed `WrapsHostLibc` rows. It lists zero `GlibcCallThrough` and zero `Stub` rows. All classifications passed source validation (`status_invalid = 0`). Semantic parity requires separate testing.

### 4. Clean-room over translation

The codebase is not a line-by-line Rust port of glibc. Behavior is driven by contracts, fixtures, and verification artifacts rather than transliterating legacy C. Reference glibc behavior is consulted from upstream sources (the same way the POSIX spec is consulted), never copied.

### 5. Evidence beats rhetoric

Support claims, mode semantics, fixture coverage, drift checks, smoke runs, and release gates all live in code and machine-generated artifacts. This README summarizes them; the source of truth is always under `tests/conformance/`, `support_matrix.json`, and the harness CLI output.

### 6. Developer transparency

Contributors write normal Rust APIs, tests, and policy tables. Some runtime-math controllers compile to compact deterministic guards on the hardened paths that invoke the kernel; strict hot paths can bypass them. Proof-oriented names do not imply machine-checked theorems: the repository currently has runtime monitors, build-time consistency checks, proof notes, and future proof obligations.

---

## Design Invariants

These invariants are maintained as the codebase grows:

| Invariant | Why it exists |
|---|---|
| Safety interpretation only gets more restrictive with new evidence | Avoids optimistic reclassification after suspicious observations |
| Runtime mode is process-wide and immutable after startup | Keeps behavior deterministic and analyzable |
| Hardened repairs are deterministic | Makes behavior replayable and auditable |
| Every exported symbol must be explicitly classified | Prevents silent unknown-support zones |
| Documentation and machine artifacts are expected to agree | Drift is treated as a bug, not a cosmetic issue |
| Bead closure should cite executable evidence | Pre-cutoff historical coverage is incomplete (282 heterogeneous completion-contract files do not bind every legacy bead); post-cutoff (`2026-10-15T00:00:00Z`) executable receipt enforcement is live via `scripts/check_closure_gate.sh` (`bd-rc0923-epic-eeuy4f.51`) |
| CLI-contract manifests are mechanically checked | The 69 files include the gate inventory. Compare command names and behavior to check coverage. |
| Clean-room implementation remains the rule | Keeps the project from degenerating into line-by-line translation |

---

## Comparison

| Dimension | glibc | musl | Sanitizers around glibc | FrankenLibC |
|---|---|---|---|---|
| Production Linux compatibility target | Native | Requires relink / different libc target | Native glibc only | Native (interpose-compatible) |
| Memory-safe implementation goal | No | No | No | Yes for native paths |
| Runtime repair mode | No | No | No | Yes — `FRANKENLIBC_MODE=hardened` |
| Per-symbol implementation census | No | No | No | Yes — `support_matrix.json` |
| Host-glibc dependency in classified surface | N/A | No | Yes | **Partial — 262 explicit `WrapsHostLibc` rows call host libc internally. 0 opaque `GlibcCallThrough`** |
| Raw syscall fallback paths | Internal | Internal | No | Explicit taxonomy: 409 `RawSyscall` |
| Auditable structured verification artifacts | Limited | Limited | Limited | Core workflow — 282 completion contracts and 69 CLI files including the inventory |
| Machine-checked proof catalog | No | No | No | Not yet; `docs/proofs/` currently holds proof notes and obligation mappings |
| Build-time matrix consistency / atomic-site inventory | No | No | No | Yes — `crates/frankenlibc-membrane/build.rs`; not a proof of the named system invariants |

---

## The Safety Lattice

The 7-state lattice in `crates/frankenlibc-membrane/src/lattice.rs` has a **diamond structure**. The enum is declared with explicit numeric discriminants (`Valid = 6`, …, `Unknown = 0`) so that the non-diamond cases of join resolve to the lower rank and of meet to the higher rank; the diamond pair itself is special-cased in both operations (`join(Readable, Writable) = Quarantined`, `meet(Readable, Writable) = Valid`):

```text
        Valid (6)
       /         \
Readable (5)  Writable (4)
       \         /
     Quarantined (3)
            │
         Freed (2)
            │
        Invalid (1)
            │
        Unknown (0)
```

`Readable` and `Writable` are incomparable peer states (a region can be one without the other).

- **Join** (new evidence arrives): always moves toward the more restrictive conclusion. Commutative, associative, idempotent.
- **Meet** (what is known to be safe): always moves toward the most permissive valid conclusion. Commutative, associative, idempotent.
- States flow **monotonically downward** on new negative evidence; once a pointer is classified `Freed`, it cannot return to `Valid`.

This monotonicity is what makes the membrane analyzable: the safety reasoning is a well-founded lattice, not a heuristic.

---

## The Galois Connection

The Galois connection in `crates/frankenlibc-membrane/src/galois.rs` formalizes the relationship between C's flat pointer model and the membrane's rich safety model:

- **Alpha (abstraction):** maps a raw C pointer + context into a `PointerAbstraction` carrying safety state, allocation base, remaining bytes, and generation counter
- **Gamma (concretization):** maps the abstract safety state back into a `ConcreteAction` (`Proceed`, `Heal`, `Deny`)
- **Soundness:** `gamma(alpha(c)) ≥ c` for all C operations; the safe interpretation is always at least as permissive as what a correct program needs

The Galois proof notes live under `docs/proofs/galois_monotonic_probability_bounds.md` and are part of the proof-obligation catalog below. They are not yet machine-checked proof artifacts.

---

## Allocator Architecture

`crates/frankenlibc-core/src/malloc/` owns the 32-size-class taxonomy (`size_class.rs`), 2 MiB-aligned superblock geometry (`slab.rs`), zero-allocation fixed magazines and bump cursors (`thread_cache.rs`), and large-mapping alignment (`large.rs`). Deployed `crates/frankenlibc-abi/src/malloc_abi.rs` executes those core primitives directly across both modes: strict small allocations run core's `FixedMagazine<31>`, `SlabBumpCursor`, and `size_class` over native segments (with host fallback for large/overflow/unknown pointers in interpose builds), while hardened `AllocationArena` backs every allocation natively through core's `SuperblockLayout` / `SuperblockDescriptor` (`2 MiB`-aligned `PROT_NONE | MAP_NORESERVE` superblocks with demand-committed `64 KiB` granules), `FixedMagazine<63>`, and a size-partitioned `LargeAllocator` native `mmap` cache with zero calls to host `memalign`/`free`.

### Size-Class System

**32 size classes** span from 16 bytes to 32,768 bytes:

| Bin range | Steps | Sizes |
|---|---|---|
| 0–7 | 16-byte | 16, 32, 48, 64, 80, 96, 112, 128 |
| 8–15 | 32-byte | 160, 192, 224, 256, 288, 320, 352, 384 |
| 16–23 | mixed (64/128/256) | 448, 512, 640, 768, 896, 1024, 1280, 1536 |
| 24–31 | widening | 2048, 2560, 3072, 4096, 8192, 16384, 24576, 32768 |

The progression is geometric in spirit but not strictly so; the larger bins jump to power-of-two-friendly steps so the LargeAllocator threshold (`MAX_SMALL_SIZE = 32 KiB`) is reached without wasting slab slots on rarely-used intermediate sizes. The table is declared as `SIZE_TABLE: [usize; NUM_SIZE_CLASSES]` in `crates/frankenlibc-core/src/malloc/size_class.rs`.

Each size class is backed by **64 KB slabs**. In this core model every allocation carries 32 bytes of fingerprint+canary metadata (`FINGERPRINT_SIZE = 24` and `CANARY_SIZE = 8` declared in `crates/frankenlibc-membrane/src/fingerprint.rs`); the allocator rounds this up to `PER_OBJECT_OVERHEAD = 64` per allocation including alignment padding (declared in `crates/frankenlibc-core/src/malloc/size_class.rs`). Hardened allocations served by the membrane's generational arena carry its SipHash fingerprint header and trailing canary (`arena.rs`). Bootstrap/reentrant allocations and the uninitialized-pipeline fallback can use other providers, even in hardened mode. Strict segment/host allocations do not carry the arena metadata. Canary-based overflow/underflow detection therefore depends on the allocation's provider and a later check being reached.

### Thread-Local Magazine Cache

Each thread maintains a magazine-based LIFO cache per size class:

- **64 objects per class per thread**, up to **2,048 cached objects** per thread total
- Thread-local alloc/free stays entirely lock-free until a magazine overflows or drains
- Overflow spills back to the sharded central allocator (16 shards, power-of-two for hash distribution)

Steady-state allocation patterns on a single thread never touch shared state.

### Large Allocation Path

Requests > 32 KB bypass the slab system:

- Dedicated `LargeAllocator` backed by `mmap`
- Page-aligned (4096-byte boundaries) with explicit base / mapped-size / user-size tracking
- Base address starts at `0x1_0000_0000` to keep large-allocation pointers visually distinct from small ones

### Generational Arena

`crates/frankenlibc-membrane/src/arena.rs` tracks allocations served by the hardened arena. Strict segment and host-fallback allocations are not arena allocations:

| Parameter | Value |
|---|---:|
| Quarantine capacity | **64 MB** (`QUARANTINE_MAX_BYTES`) |
| Shard count | **16** (`NUM_SHARDS`) |
| Per-allocation metadata | raw base, user base, user size, `u64` generation, `SafetyState` |
| UAF detection | Quarantine-state lookup before reuse; raw addresses cannot identify an old generation after same-address reuse |
| Temporal lifecycle | Live → Freed → Quarantine → Recycle |

Freed allocations enter the quarantine queue before their memory is recycled. While the record remains quarantined, arena lookup exposes that state. After same-address reuse, an old raw pointer and a new pointer supply identical address bits. The validator compares the current header with current arena metadata; neither supplies the caller's original generation. Generation changes alone therefore do not guarantee detection after reuse. This metadata check also does not protect direct C memory accesses outside libc or establish safety for a concurrent free racing with a later access.

### Fingerprint and Canary

```
[24-byte fingerprint header][user data region][8-byte trailing canary]
```

The fingerprint header is a `#[repr(C)]` struct:

| Field | Size | Content |
|---|---:|---|
| Hash | 8 bytes | `H = SipHash24(K_hdr, user_base || user_size || generation)` |
| Generation | 8 bytes | `u64` generation counter for temporal safety |
| Allocation size | 8 bytes | User-requested size as `u64` (supports allocations > 4 GiB) |

The trailing canary stores `C_tail = SipHash13(K_tail, user_base || user_size || generation || H)` in little-endian order using an independent 128-bit key `K_tail != K_hdr` drawn from the 256-bit `SYS_getrandom` process secret (`fingerprint.rs`). The key page is made read-only before publication. Because `K_tail` is cryptographically independent of `K_hdr`, reading an adjacent allocation's header hash `H` does not disclose `C_tail`. Header and canary checks detect mismatches when validation reaches them (including on warm `TLS_CACHE` hits via `validate_live_trailing_canary`, within 16 cache hits per allocation on each thread, and immediately before a checked write reaches the allocation's final 64 bytes). Under the PRF assumption on `SipHash-2-4` and `SipHash-1-3`, a single blind full-word guess has probability **2⁻⁶⁴** per tag; this is not a blanket 128-bit guarantee for an entire allocation. These checks expose corruption at a later checked operation; they do not intercept direct C writes. Strict segment/host allocations, bootstrap bypasses, key disclosure, and same-address stale-pointer reuse retain the limits described below.

### Bloom Filter

The ownership bloom filter in `bloom.rs` provides O(1) "is this pointer ours?" pre-checks:

| Parameter | Value |
|---|---:|
| Expected items | **1,000,000** (`DEFAULT_EXPECTED_ITEMS`) |
| Target false positive rate | **0.1%** (`DEFAULT_FP_RATE = 0.001`) |
| Optimal hash count | `k = (m/n)·ln(2)`, clamped to `[1, 16]` |
| Bit storage | Atomic `u64` array for thread-safe concurrent access |
| False negative rate | **0.0%** — every insertion is remembered |

The bloom filter sits early in the validation pipeline because it can reject most non-owned pointers before touching the arena or fingerprint logic.

---

## Printf Engine

`crates/frankenlibc-core/src/stdio/printf.rs` is a complete safe-Rust format engine, not a wrapper around libc's `vsnprintf`.

**Supported format directives:**

- All POSIX conversion specifiers: `%d %i %u %o %x %X %f %F %e %E %g %G %a %A %c %s %p %n %%`
- All flags: `-` (left-justify), `+` (force sign), space-sign, `#` (alternate form), `0` (zero pad)
- Width and precision: literal values and `*` (from-argument) for both
- All length modifiers: `hh h l ll z t j L`

**Design invariant:** no single format specifier can produce more than `width + precision + 64` bytes. This bounds memory growth from crafted format strings and prevents a class of denial-of-service where unbounded allocation triggers from format input.

Arguments are dispatched through a `FormatArg` enum (`SignedInt(i64)`, `UnsignedInt(u64)`, `Float(f64)`, `Char(u8)`, `Pointer(usize)`, and `Errno`) with string arguments handled out-of-band as byte slices (`crates/frankenlibc-core/src/stdio/printf.rs`). Special handling:

- `%g`/`%G` switch to `%e`/`%E` when rounding overflows the requested precision
- `%a`/`%A` hex-float exponent arithmetic is hardened against extreme inputs
- Float precision is capped at 65,535 to avoid `core::fmt` panic
- Subnormal and infinity formatting is fixture-verified against glibc

### Stdio Buffering

| Mode | Constant | Behavior |
|---|---|---|
| Fully buffered | `_IOFBF` (0) | Flush on buffer overflow |
| Line buffered | `_IOLBF` (1) | Flush on newline (`\n`) |
| Unbuffered | `_IONBF` (2) | No buffering; immediate write-through |

Default buffer size is **8,192 bytes** (`BUFSIZ`). POSIX's requirement that `setvbuf` cannot be called after I/O has started is enforced: mode is monotonically locked after the first operation. Line-buffered writes use a reverse scan (`rposition`) to find the last newline, flushing through that point and retaining the remainder. Repeated `ungetc` calls use the read buffer plus a one-byte overflow slot and preserve LIFO order until buffer capacity is exhausted (`crates/frankenlibc-core/src/stdio/file.rs`).

---

## pthread — Futex-Backed Synchronization

`crates/frankenlibc-core/src/pthread/` is a clean-room futex-backed design. fl's own mutexes (including process-shared, robust and priority-inheritance ones), condition variables and rwlocks run on it. Thread creation, join and cancellation, however, go through the host's NPTL by default when fl is preloaded into a glibc process; the native thread backend is opt-in (`FRANKENLIBC_THREAD_NATIVE=1`) and is what standalone builds use.

**Cancellation points.** glibc 2.41+ acts on a deferred cancel only when it interrupts glibc's own syscall bridge, so fl runs each blocking syscall it implements itself (read/write and their vector and positional forms, the sleeps, poll/select/epoll, accept/connect/recv*/send* including `recvmmsg`/`sendmmsg`, the waits, the signal waits, semaphores, condvars, `open` of a FIFO, `fcntl(F_SETLKW)`, `lockf`, splice/tee/vmsplice, `system`, ...) inside an asynchronous-cancel window -- glibc's own scheme before 2.41 -- and so do their `_FORTIFY_SOURCE` entry points (`__read_chk`, `__recv_chk`, `__open_2`, ...) and glibc-namespace aliases (`__read`, `__waitpid`, ...). The window opens only in a multi-threaded process (or after a thread cancelled itself) and only when the entry point was called from outside fl's image: fl's own file and socket I/O (Rust std inside getpwnam, getgrnam, getaddrinfo, lazy symbol resolution) reaches the same exported symbols, and a forced unwind started there would cross frames that cannot unwind, so glibc would abort the process. Public stdio descriptor reads/writes (`fgets`, `fread`, `fwrite`, `fflush`, `fclose`, `getline`, `getdelim`, ...) retain their public caller's cancellation admission around the underlying raw syscall while honoring GNU `fopen` `"c"` mode suppression (`stdio_abi.rs`). `thrd_sleep`, `cnd_wait`, and `cnd_timedwait` act as cancellation points (`c11threads_abi.rs`); `sem_wait`/`sem_timedwait`/`sem_clockwait` check for a pending cancel before taking an available semaphore (`semaphore_wait.rs`); `aio_suspend` waits inside `at_cancellation_point` (`unistd_abi.rs`); and the main thread can cancel itself or be cancelled by another thread under default owned startup (`tests/integration/fixture_pthread_cancel.c`). On the opt-in native thread backend (`FRANKENLIBC_THREAD_NATIVE=1`), cooperative cancellation, cleanup handlers, forced unwind, and `cancel_poll`-wired sleep/futex waits are supported, while signal-driven asynchronous interruption of arbitrary non-`cancel_poll` blocking syscalls remains open (`bd-rc0923-epic-eeuy4f.24`).

Native child waits (`wait`, `waitpid`, `wait3`, `wait4`, and `waitid`) check deferred cancellation between kernel waits lasting at most 50 ms when no caught signal handler is deliverable. A canceled waiter leaves its child available to another waiter; an acquired child event is returned even if cancellation races completion. Waits with deliverable handlers, `P_PIDFD`, or a zero selector for the caller's current process group retain the original kernel syscall and pending-request cancellation behavior. This preserves signal restart rules, pidfd identity, and process-group selection. Signal dispositions must remain stable during an active slice; arbitrary concurrent handler installation and complete native syscall interruption remain open.

### Mutex

Three types: `NORMAL` (0), `RECURSIVE` (1), `ERRORCHECK` (2). Each mutex is a five-state contract machine:

| State | Meaning |
|---|---|
| `Uninitialized` | Not yet initialized |
| `Unlocked` | Initialized, no owner |
| `LockedBySelf` | Current thread holds the lock |
| `LockedByOther` | Another thread holds the lock |
| `Destroyed` | Post-destroy; all operations fail |

The fast path is a single CAS on the uncontended case. Contended waits use bounded spin before falling through to `FUTEX_WAIT` / `FUTEX_WAKE` with `FUTEX_PRIVATE_FLAG` (`0x80`). Unlock wakes at least one waiter. Error reporting follows POSIX: `EBUSY` on double-init, `EPERM` on unlock-by-other, `EDEADLK` on recursive `ERRORCHECK` lock. The mutex ABI is **native-only** as of Phase 9; no host pthread call-through remains.

### Condition Variables

24-byte internal layout (fits within the 48-byte `pthread_cond_t` on Linux x86_64). Internal state: sequence counter, associated mutex pointer, waiter count.

Two clock modes: `CLOCK_REALTIME` (default) and `CLOCK_MONOTONIC`. Timed waits use `FUTEX_WAIT_BITSET` with `FUTEX_BITSET_MATCH_ANY` (`0xFFFFFFFF`) and `FUTEX_CLOCK_REALTIME` (`256`). Signal increments the sequence counter and wakes one waiter; broadcast wakes all.

### Read-Write Locks

Three preference modes: `PREFER_READER_NP` (0, default), `PREFER_WRITER_NP` (1), `PREFER_WRITER_NONRECURSIVE_NP` (2). Unknown kinds are sanitized to the default.

### Linux 6.7+ Extensions

Native wrappers for `futex_wake`, `futex_wait`, `futex_requeue` (Epic `bd-0ar9l`), plus shared-futex support for cross-process synchronization primitives.

### TLS Lifecycle

Full POSIX TLS key lifecycle (`pthread_key_create`, `pthread_setspecific`, `pthread_getspecific`, destructor invocation order). TLS destructors are guarded against reentrancy and panic in `dlerror`. Cross-thread `pthread_setname_np`/`getname_np` is implemented via `/proc/<pid>/task/<tid>/comm`.

---

## DNS Resolver — Native, nsswitch-Ordered

`crates/frankenlibc-core/src/resolv/` and `crates/frankenlibc-core/src/dns_transport.rs` implement native files and DNS lookup. The ABI also dispatches configured installed `libnss_*` modules through the existing host dynamic-loader bridge, extending the same source policy to names supplied by those modules.

### Resolution Order

1. Numeric IPv4/IPv6 literals are answered directly.
2. The `hosts:` line of `/etc/nsswitch.conf` decides which sources run and in what order, including `[STATUS=action]` items (`crates/frankenlibc-core/src/addrinfo/hosts_policy.rs`). `files` is `/etc/hosts`; `dns` is the native resolver below. Other sources load `libnss_<service>.so.2` and use its public hosts entry points, allowing installed modules such as `myhostname`, `mdns4_minimal` and `resolve` to answer. Missing modules remain unavailable sources, with the configured status action deciding whether to continue. A missing or unparseable file means glibc's default, `files dns`.
3. The native DNS resolver reads `/etc/resolv.conf` (`nameserver`, `search`/`domain`, `ndots`, `timeout`, `attempts`, `rotate`, `use-vc`, `trust-ad`) and queries over UDP with TCP fallback, following CNAME chains. The search-list failure rules follow glibc's `res_search`: an as-is name tried first decides the final error, a search-domain timeout stops the search, and a search-domain SERVFAIL keeps searching but leaves `TRY_AGAIN` as the fallback.

`getaddrinfo`, `getnameinfo`, `gethostbyname{,2}{,_r}` and `gethostbyaddr{,_r}` all use this one engine, so they agree within a process. `FRANKENLIBC_RESOLV_CONF`, `FRANKENLIBC_NSSWITCH_CONF` and `FRANKENLIBC_HOSTS_PATH` redirect the configuration files, for tests.

For `AF_UNSPEC` `getaddrinfo`, the module bridge tries `gethostbyname4_r` first (`nss_module.rs`), retaining mixed address families, canonical name, and IPv6 scope IDs; family-specific (`AF_INET`/`AF_INET6`) and `gethostbyname*` lookups try `gethostbyname3_r`, then `gethostbyname2_r`, then the IPv4-only `gethostbyname_r` when newer symbols are absent. Reverse lookup tries `gethostbyaddr2_r`, then `gethostbyaddr_r`. It copies names, aliases, tuples, and full address lists before releasing module scratch storage, grows that storage on ERANGE, and keeps the separate canonical-name output for `AI_CANONNAME`. A negative answer from an implemented entry point is passed to the source policy. The internal `_nss_files_*` exports remain files-only.

This is L1 interpose functionality: installed modules use the host dynamic loader, while standalone builds report external module sources unavailable until standalone `dlopen`/NSS module loading lands (`bd-rc0923-epic-eeuy4f.19` resolved the interpose `hosts:` policy and `nss_unavailable_sources` accounting).

### What's Live

- Multi-address `addrinfo` chains, `AI_CANONNAME` from the answering record
- `getaddrinfo` / `freeaddrinfo` / `getnameinfo` / `gai_strerror` (with glibc-aligned error text)
- Reverse (PTR) lookups through the same `hosts:` policy
- `getnameinfo` for local (`AF_UNIX`) sockets: local host names, numeric `localhost`, filesystem path bytes, empty services for unnamed/abstract sockets, and bounded output with `EAI_OVERFLOW` on short buffers
- `_nss_files_gethostbyname{,2,3,4}_r` / `_nss_files_gethostbyaddr_r`: files-only, compared against glibc's own exports
- `inet_pton` / `inet_ntop` with metamorphic round-trip harness coverage
- `inet_aton` / `inet_ntoa` / `htons` / `ntohs` family
- DNS compression name parsing with EFAULT-correct bounds
- Native `res_init`, `res_query`, `res_search`, `res_querydomain`, `res_mkquery` and `res_send` share the calling thread's mutable `__res_state` with the reentrant `res_n*` engine. Caller-selected endpoints, RD/AD flags, non-IN classes, suffixes, negative-answer error slots and UDP/TCP behavior are covered by `tests/conformance/global_resolver_abi.c`: 23 loopback cases passed against distinct GNU/candidate providers in strict and hardened modes on 2026-11-03. This bounded check does not qualify all resolver behavior.
- IDNA / Punycode (in `crates/frankenlibc-core/src/idna/`)
- TLS-cached pwd / grp / shadow reentrant slots (`_r` family) hardened against concurrent reseeding
- Base-64 helpers (`b64_ntop` / `b64_pton`) with golden conformance fixtures

### Native Account Files

`_nss_files_initgroups_dyn` enumerates supplementary groups from the files source, preserves the caller's existing group prefix, excludes the base group, and grows the array subject to a positive limit. Growth also preserves buffers supplied by the host allocator in hardened interpose mode; no-match and backend/allocation failures have distinct NSS statuses.

The shadow files providers (`_nss_files_getspnam_r`, `_nss_files_getspent_r`, `_nss_files_setspent`, and `_nss_files_endspent`) use native byte-oriented parsing. Enumeration retains a record for retry after `ERANGE`, lookup leaves the enumeration cursor intact, and non-UTF-8 account data is preserved. The `FRANKENLIBC_SHADOW_PATH` test/backend override is ignored in privileged execution contexts. These files providers operate independently of installed NSS modules; the dynamic-loader and standalone limitations described above still apply to the module bridge.

---

## iconv

`crates/frankenlibc-core/src/iconv/` implements about 300 encodings, including UTF-8/16/32, UCS-2, UTF-7, ASCII, ISO-8859, Windows and DOS code pages, KOI8 variants, and East Asian multibyte sets (EUC-*, Shift_JIS/CP932, BIG5, GBK/GB18030, ISO-2022-*). It also supports `//TRANSLIT` and `//IGNORE`. The [phase-1 ledger](tests/conformance/iconv_codec_scope_ledger.v1.json) is stale. It still lists Big5-HKSCS as excluded. See `PHASE1_CODEC_TABLE` in the [core module](crates/frankenlibc-core/src/iconv/mod.rs) for current codec names and aliases.

`GREEK8` selects ISO-8859-7. Use `HP-GREEK8` for the HP mapping. FrankenLibC also accepts `GB2312-1980`, `GB18030-2000` and `GB18030-2005` as aliases for the existing GB2312 and GB18030 converters. These names do not select separate historical mapping tables.

For the ten mixed single-byte and double-byte IBM EBCDIC pages, resume after `E2BIG` with the same descriptor and the updated input pointer. A shift byte may already have been written for the next character. IBM-1390 and IBM-1399 can also have a combining mark waiting for output space after the last input cell. Flush with a null input and an output buffer to emit any pending mark or final shift.

Shift_JISX0213 and Big5-HKSCS can consume a base character at the end of an input chunk without writing it yet. The next chunk may start with a combining mark that changes the encoded bytes. Keep the descriptor across chunks and flush at the end of the stream, including when the last input chunk was fully consumed.

On `E2BIG`, keep the output already written and retry from the returned input pointer with the same descriptor. A UTF-16 or UTF-32 byte-order mark may already have been written even when no input was consumed. For UTF-7 and UTF-7-IMAP, flush with a null input and retry a short flush to collect the final bytes.

When decoding ISO-2022-CN-EXT, the input pointer can still precede the shift sequence for the next character. When encoding, the output can end after a character-set designation or a shift. Keep those bytes and retry the unconsumed character. The descriptor remembers an emitted designation and can repeat a shift until the character fits.

`iconv_open` / `iconv` / `iconv_close` are native (`Implemented`) in the ABI support matrix. Strict mode accepts UTF-7 and ISO-2022-JP. Hardened mode rejects either codec as source or destination with `EINVAL`, including aliases and names with `//IGNORE` or `//TRANSLIT`. UTF-7-IMAP, ISO-2022-JP-2 and ISO-2022-JP-3 remain available. Hardened mode also clamps input and output lengths to known buffer bounds. The live errno probe checks each call’s result, cursors, remaining lengths and buffer contents. It records hardened refusals as policy decisions and excludes them from host agreement.

---

## dlfcn — Phase 1

`crates/frankenlibc-core/src/dlfcn/` runs a phase-1 native loader for supported handles and exported symbols, with explicit host-backed interpose delegation for remaining loader cases:

- Interpose (`L0/L1`): `dlopen`, `dlsym`, and `dlclose` are classified as `WrapsHostLibc`; local main-program handles and self-contained pathname ELF64 DSOs use the phase-1 native path, while remaining loader cases delegate to host `ld.so`.
- `dlerror` is native thread-local state
- The standalone interpreter and native `dlopen` reject `DT_AUDIT`, `DT_DEPAUDIT`, `DT_FILTER`, `DT_AUXILIARY` and the associated `DF_1_GLOBAUDIT`, `DF_1_LOADFLTR` and `DF_1_WEAKFILTER` flags before running application resolvers or constructors. Startup exits with status 127. Native `dlopen` returns null and names the requirement in `dlerror()`. A nonempty `LD_AUDIT` request is unsupported at ordinary standalone startup. Secure execution ignores this environment setting. Objects delegated to the host before native admission follow host policy.
- Self-contained ELF64 plugins can bind descriptor I/O and modern `stat`, `fstat`, `lstat`, `fstatat`, their `64` variants, and `statx` to the existing native ABI implementations. The metadata bindings serve both PLT/GOT relocation and caller-relative versioned lookup (`GLIBC_2.33` for modern stat names, `GLIBC_2.28` for `statx`). Legacy `__*xstat` interfaces and old-kernel `statx` fallback are outside this tested plugin scope.
- Native plugins can also import `getentropy` and the three `arc4random` APIs. Caller-relative lookup accepts `GLIBC_2.25` for `getentropy` and `GLIBC_2.36` for `arc4random`, `arc4random_buf`, and `arc4random_uniform`. Real PLT/GOT calls and kernel-fault behavior are tested on x86-64; AArch64 execution and ELF-versioned relocations are outside this test scope.
- Integer imports include `atoi`, `atol`, `atoll`, and forty narrow/wide parsers covering the legacy and `__isoc23_*` families plus their supplied `_l` variants. The legacy ABI stops before a `b`/`B` prefix marker in bases 0 and 2; C23 entrypoints retain binary-prefix support. Caller-relative lookup uses each symbol's GNU version, including the x86-64 `GLIBC_2.3.3` narrow long-long locale aliases. Live GNU comparisons exercise actual PLT/GOT imports, values, end pointers and errno on x86-64. Locale-taking parsers are qualified with C-locale handles; arbitrary locales, AArch64 execution and ELF-versioned relocations remain outside this plugin scope.
- Floating conversion, environment and algorithm imports now include `atof`, `strtod`, `strtof`, `wcstod`, `wcstof`, the x86-64 `strtold`/`wcstold` shims, `getenv`, `secure_getenv`, `setenv`, `unsetenv`, `putenv`, `clearenv`, `qsort`, `bsearch`, and `qsort_r`. These bind to the same native implementations and process environment as ordinary ABI callers. Versioned lookup uses `GLIBC_2.17` for `secure_getenv`, `GLIBC_2.8` for x86-64 `qsort_r`, and the architecture baseline otherwise. The native-memory C fixture covers PLT/GOT providers, numeric values and errno, x87 precision, environment mutation, and comparator calls and unwind. Non-x86-64 long-double imports remain outside this scope.
- Native plugins can create, duplicate, select, query and free native locale objects, and pass those handles to the six floating `_l` functions and their private aliases. `setlocale`, `localeconv` and `nl_langinfo` share the same category state as ordinary ABI callers. The public locale-taking names and `__uselocale` use `GLIBC_2.3` on x86-64; the other private aliases use the baseline version. Real PLT/GOT tests compare C and German numeric categories against GNU libc, verify function providers and version rejection, exchange locale handles with ordinary callers, and retain a plugin-created locale after unloading its creator. AArch64 execution and arbitrary locale consumers remain outside this plugin qualification.
- Byte-ctype imports cover the sixteen non-locale classification/conversion functions and the three `__ctype_*_loc` accessors used by ordinary `<ctype.h>` macros. Function lookup uses the target baseline; the table accessors use `GLIBC_2.3` on x86-64 and `GLIBC_2.17` on AArch64. PLT/GOT function and macro behavior is compared against GNU libc over the C-locale byte and signed-char table range on x86-64; arbitrary locales and AArch64 execution remain outside this plugin test scope.
- `dladdr` and `dl_iterate_phdr` are classified as `WrapsHostLibc`; standalone fallback paths remain narrower than host dynamic-linker metadata
- Hardened mode heals invalid `dlopen` flags to `RTLD_NOW` before local resolution
- Replacement-level L2/L3 forbids any residual host `dlopen`/`dlsym`/`dlclose` fallback; any such call would be a release-blocking gate failure

The loader is intentionally narrow at L1 (interpose); the broad dynamic-linking surface is one of the strategically hard areas tracked in the [Hard Parts](#hard-parts) section.

---

## System V contexts

On x86-64, `getcontext`, `setcontext`, `makecontext`, and `swapcontext` support synchronous C coroutine contexts. Naked capture/restore entries preserve the caller's stack and continuation, callee-saved registers, integer argument registers, signal mask, and x87/MXCSR control state. `makecontext` supports arguments beyond the six register slots, aligns the new stack, and captures `uc_link` when the context is prepared. A null successor uses normal process exit, including exit handlers and stream flushing.

The C/assembly protocol in `crates/frankenlibc-abi/tests/unistd_abi_test.rs` passes explicit native and independent GNU function tables through repeated switches, register checks, distinct signal/FP environments, and 0–12 argument cases. Run it with `cargo test -p frankenlibc-abi --test unistd_abi_test ucontext_protocol:: -- --nocapture`; its child processes have bounded deadlines. This is synchronous x86-64 coverage, not qualification of signal-created contexts or AArch64. Active CET shadow stacks are explicitly rejected with `ENOTSUP` before a context or thread state is changed; a shadow-stack switching backend remains unimplemented.

---

## setjmp / longjmp — Guarded Non-Local Jumps

`setjmp`/`longjmp` are inherently unsafe at the ABI level: a writable `jmp_buf` holds a stack pointer and a return address.

### Release builds (the shipped `libfrankenlibc_abi.so`)

The x86_64 release path (`setjmp_abi.rs`, naked asm) uses glibc's exact 200-byte `jmp_buf` layout and stores the saved `rbp`, `rsp` and `rip` **mangled exactly as glibc's `PTR_MANGLE`**: `rol(value ^ pointer_guard, 17)`, with the per-process random guard the loader seeds from `AT_RANDOM` at `%fs:0x30`. An attacker who overwrites a `jmp_buf` therefore cannot aim `rip`/`rsp` without knowing the guard, and buffers stay byte-compatible with glibc's own `__libc_longjmp` (used on cancellation unwind buffers). `__longjmp_chk` (`_FORTIFY_SOURCE`) enforces glibc's stack-direction rule and aborts with `*** longjmp causes uninitialized stack frame ***` on a jump into a frame that already returned. `tests/integration/fixture_setjmp_guard.c` checks all of this byte-for-byte against glibc in the preload smoke corpus (`setjmp_guard`).

The aarch64 asm mangles too. It stores the saved frame pointer (`x29`), return address (`x30`) and stack pointer (`sp`) as `value ^ pointer_guard` (`eor`, with no rotate: glibc rotates only on x86_64; glibc also leaves `x29` in plaintext). aarch64 has no fixed TCB slot for the guard the way x86_64 has `%fs:0x30`. glibc's `__pointer_chk_guard` is a `GLIBC_PRIVATE` symbol that an interposing library cannot rely on resolving. So the guard is FrankenLibC's own `__frankenlibc_pointer_guard`, which the library's `.init_array` constructor seeds from the same `AT_RANDOM` bytes glibc uses, and the asm reads through the GOT. Unlike glibc's RELRO copy, the word stays writable after startup. `__longjmp_chk` performs the same stack-direction check there. aarch64's `jmp_buf` word layout is FrankenLibC's own; it is not byte-identical to glibc's aarch64 `__jmp_buf`. So the inspection and overwritten-return-address checks live in `tests/integration/fixture_setjmp_edges.c`, under the FrankenLibC preload, rather than in the byte-compared corpus.

**aarch64 remains a bring-up target with bounded release evidence** (`bd-rc0923-epic-eeuy4f.41`–`.42`). On 2026-10-23 a linked AArch64 release library passed provider-verified C probes under QEMU in strict and hardened modes, including the ARM blocks of `fixture_setjmp_edges.c`. The qualifier checks both symbol lookups and executable call bindings; GNU FORTIFY aliases such as `longjmp` to `__longjmp_chk` must resolve to the same tested library. The release build also executed 163 FORTIFY integration tests and two raw-poll tests successfully. Full workload coverage, native ARM hardware qualification and standalone replacement remain open.

The guard metadata below is **not** in release builds: it does not fit glibc's layout, and rejecting cross-thread jumps would diverge from glibc in strict mode.

### Debug/test builds: guarded `JmpBuf`

Under `debug_assertions`/`test`, the 128-byte `JmpBuf` (16 × `u64`) reserves the first six slots for membrane metadata:

| Slot | Content |
|---:|---|
| 0 | Magic: `0x4652414E4B454E31` (ASCII `"FRANKEN1"`) |
| 1 | Context ID (unique per capture) |
| 2 | Generation (re-entrance counter) |
| 3 | Owner thread ID |
| 4 | Mode tag (`0x5354524943540001` strict — ASCII "STRICT" + `\x00\x01`; `0x48415244454E0002` hardened — ASCII "HARDEN" + `\x00\x02`) |
| 5 | Guard (rotated XOR checksum of slots 0–4) |

### Validation Before Restore

Before restoring registers, `phase1_longjmp_restore()` checks:

1. Magic and non-zero metadata (catches uninitialized buffers)
2. Mode tag matches current process mode
3. Current thread owns the buffer (catches cross-thread longjmp)
4. Guard checksum validates (catches buffer corruption)

Failure produces a typed error (`UninitializedContext`, `ForeignContext`, `CorruptedContext`, `ModeMismatch`) rather than silent undefined behavior. POSIX's `longjmp(env, 0)` → "as if `setjmp` returned 1" is normalized before restore.

---

## Process Startup

`__libc_start_main` runs before `main()` and is a high-value validation target. The implementation in `crates/frankenlibc-abi/src/startup_abi.rs` (2,207 lines at this snapshot) rejects a missing main function even when host delegation is requested. Its startup checks run in the following order.

```
1. membrane gate           — runtime_policy::decide(ApiFamily::Process)
2. validate main pointer   — null check, EINVAL + Deny on failure
3. validate argv pointer   — null check, EINVAL + Deny on failure
4. scan argv vector        — count entries up to MAX_STARTUP_SCAN, detect unterminated
5. validate argc bound     — argv_count >= normalized_argc
6. scan envp vector        — same count validation
7. scan auxv vector        — parse key/value pairs, detect truncation
8. classify secure mode    — via classify_secure_mode(&auxv_pairs)
9. call init hook
10. call main(argc, argv, envp)
11. call fini hook
12. call rtld_fini hook
```

If validation fails at any checkpoint, the startup policy decides whether to deny (abort) or fall back to host `__libc_start_main` via `host_resolve::resolve_host_symbol_raw()`. Other host-fallback chains in the codebase have their own version-symbol priority orders: `pthread_abi.rs` walks `GLIBC_2.34 → GLIBC_2.3.2 → GLIBC_2.2.5` for `pthread_create`, and `dlfcn_abi.rs` accepts any of `GLIBC_2.2.5`, `GLIBC_2.17`, or `GLIBC_2.34` from a caller's `dlvsym` request. Program-name globals (`program_invocation_name`, `__progname`) are stored as `AtomicPtr` values extracted from `argv[0]`.

### L1 CRT Proof Rollup

The L1 CRT proof rows (Epic `bd-0qjk0`) cover:

- Constructor invocation order
- Destructor invocation order
- `atexit` invocation order
- `errno` TLS isolation across threads
- Init/fini array order

All five claims have completion-contract artifacts under `tests/conformance/*_completion_contract.v1.json`. Those artifacts are evidence receipts, not machine-checked proofs; their executable strength must be inspected individually.

---

## errno

- `crates/frankenlibc-core/src/errno/` stores `errno` in a thread-local `Cell<i32>`. `__errno_location()` points to the current thread's cell. Rust code uses `get_errno()` and `set_errno()`.
- 50+ standard error constants (`EPERM`, `ENOENT`, `EINTR`, `EIO`, `ENOMEM`, `EACCES`, `EINVAL`, `EDEADLK`, `ENOSYS`, `EOVERFLOW`, …)
- `strerror_message()` returns `"Unknown error"` for unmapped codes.
- `strerror_np` and `gai_strerror` use glibc message text.

In the C locale, `wcstol(L"0b101", ..., 0)` returns zero and stops before `b`, while `__isoc23_wcstol` returns five. Narrow parsers follow the same prefix rules. Wide parsers continue past an internal scan window when whitespace, a sign or a prefix could still lead to digits. The `_l` tests use C-locale handles. The live probe checks the provider, result and end pointer in bytes for 24 legacy and 20 C23 integer parsers.

Use `-k signal` with the command below for 106 cases per process across 12 signal APIs. On Linux LP64 the first eight bytes of `sigset_t` hold all 64 signal bits. The probe fills the other 120 bytes with a nonzero pattern to detect reads that change the answer and writes beyond the mask. It checks blocked signals through `/proc/thread-self/status` after each mask change. With an invalid operation and a supplied set, `sigprocmask` returns −1 and sets `errno` to `EINVAL`. The same call to `pthread_sigmask` returns `EINVAL` directly and preserves `errno`. For GNU thread attributes the probe distinguishes a stored empty mask from an unset mask and checks the copied bytes after the caller overwrites the original.

The same probe checks 15 address and byte-order functions offline and 57 memory and string functions. It compares guarded buffers, returned pointers as byte offsets, and `errno`. The string cases cover overlapping moves, embedded NULs, padding, truncation, and copies around 32 bytes. Narrow and wide counts stay in elements. Comparisons use the sign of the result, or equality alone for `bcmp`. For 38 pthread attribute functions the probe reads settings after accepted and rejected writes, then checks them together for unintended changes. For 32 synchronization functions it checks direct results, preserved `errno` and bytes around each object. Cases include barrier count limits, serial rounds, recursive mutexes, a second thread trying held locks, and condition waits that must return with the mutex locked. These checks cover specific transitions. They do not establish fairness or progress under sustained contention. Every host function must come from the libc that supplies `__errno_location`. Replay also checks the provider recorded by `dladdr` for each promoted symbol.

Run `FRANKENLIBC_TEST_LIBRARY="$PWD/target/release/libfrankenlibc_abi.so" python3 -m pytest -q scripts/test_provenance_dag.py -k test_real_errno_probe` on Linux LP64 with glibc exposing the C23 symbols. Separate processes check glibc and both interposer modes with `errno` set to 0 and 7777. The probe checks direct errors and unchanged `errno` for `posix_fadvise`, `posix_fallocate`, their 64-bit variants and `posix_madvise`. It verifies that `POSIX_MADV_DONTNEED` preserves private memory. For reads, writes and seeks it checks guarded buffers, file contents, size and the kernel cursor, including short vectored reads, positioned I/O and append mode. Use `-k stdio` for 32 stream APIs. Each process makes 220 calls with files and nonblocking pipes to check binary transfers, pushback, EOF and error recovery, large offsets, flushed bytes and descriptor ownership after a failed close.

Floating conversions resolve `LC_NUMERIC` and `LC_CTYPE` independently. The explicit `_l` functions use their supplied native locale object without changing the calling thread's selection; ordinary functions use the current thread or global locale. Narrow parsing accepts a multibyte radix, wide parsing uses the compiled wide radix and whitespace tables, and end pointers retain their original byte or wide-character offsets. This includes the private aliases and GNU `_FloatN` variants, with real x87 and binary128 return conventions. The `conformance_diff_locale_l_variants` integration target compares native implementations against independent GNU functions using C, German and Pashto locale data, mixed categories, duplicated locale lifetimes, concurrent threads and a guard-page radix boundary. Its explicit-locale matrix includes exact and inexact inputs under all four rounding directions.

The floating parsers round the original exact decimal or hexadecimal value directly to binary32, binary64, x87 extended or binary128 precision. This preserves deciding bits that would be lost by parsing through an intermediate format, including the former hexadecimal `strtof` double-rounding defect. Conversion status distinguishes an exact subnormal from inexact underflow and reports overflow even when a directed result is finite. The ABI publishes masked sticky exception flags and `ERANGE` only after choosing the final token, preserving existing flags and preventing a discarded wide scan window from contaminating the caller's environment. GNU numeric NaN payload overflow sets `ERANGE` without a floating-point exception. Exact integer fast paths remain, including a wide integer path that constructs signed-zero bits without floating arithmetic; short ordinary decimals retain a nearest-mode division path. The `conformance_diff_strtod_edges` target compares result bits, original end pointers, errno, all four rounding directions and seeded exception flags against independent GNU functions. The locale, binary128, live long-double and native-loader targets provide additional integration coverage in strict and hardened modes on x86-64. Unmasked trap delivery, deliberately inconsistent x87/MXCSR controls, other locale datasets and aarch64 execution remain unqualified by these gates.

The shared scanf engine supports unsigned binary `%b`, including an optional `0b`/`0B` prefix in legacy, C99 and C23 modes. It follows GNU 2.43 for incomplete integer prefixes: `0x` and accepted `0b` consume the prefix but fail to match an integer, leaving the destination and a following `%n` untouched. A field containing only the leading zero still converts. GNU 2.42 accepted incomplete prefixes as zero; invalid-prefix comparisons against that older behavior will differ.

Pointer `%p` conversions share the unsigned hexadecimal scanner: they accept bare or `0x`/`0X`-prefixed digits, optional signs and GNU's case-insensitive `(nil)`, preserving the full pointer width. An incomplete `(nil)` spelling consumes its matched prefix and leaves the first mismatching character unread; a field width below five prevents that spelling from matching. The live GNU differential matrix checks numeric values, failed assignments, `%n`, stream positions and trailing characters across narrow/wide string and stream entry points in all three dialects.

Native `getline`, `getdelim` and `__getdelim` read user `fopencookie` streams through their callbacks, including pushback and embedded NUL bytes. Line input stops on existing EOF or error indicators until they are cleared; character input can retry after an error, while EOF and read permissions prevent an inappropriate callback. Descriptor line input also preserves pushback while an error is set, so it remains readable after `clearerr`. A null input buffer leaves the capacity slot output-only, including when a host stream already has an error. The `--cookie-lines` stdio qualifier exercises 88 cases per provider through the exact exported APIs, with buffering, short reads, buffer growth, errors and recovery.

---

## Runtime Math Controllers

`crates/frankenlibc-membrane/src/runtime_math/` contains ~71 controller modules. Routing is path- and mode-specific: the ABI policy's seven high-frequency hardened families return before its kernel decision, while the pointer-validation pipeline can consult a separate `RuntimeMathKernel`. A historical allocation-heavy Perl profile (2026-10-06) contained 58 runtime-math symbols in hardened mode and none in strict mode; execution in a profile does not prove that a controller changed an ABI-visible decision. That influence needs a route-specific causal test. Decision law for a call that reaches the kernel:

```
mode + context + risk + budget + pareto + design + barrier + consistency
  → Allow | FullValidate | Repair | Deny
```

Representative families already live in the runtime, not just in design docs:

| Family | Modules |
|---|---|
| Risk / sequential testing | `risk.rs`, `eprocess.rs`, `cvar.rs`, `conformal.rs`, `changepoint.rs`, `alpha_investing.rs`, `pac_bayes.rs`, `rademacher_complexity.rs` |
| Control / routing | `bandit.rs`, `control.rs`, `pareto.rs`, `design.rs`, `admm_budget.rs`, `redundancy_tuner.rs`, `loss_minimizer.rs`, `approachability.rs`, `pomdp_repair.rs` |
| Consistency / coherence | `cohomology.rs`, `higher_topos.rs`, `grothendieck_glue.rs`, `hodge_decomposition.rs`, `nerve_complex.rs`, `serre_spectral.rs`, `obstruction_detector.rs`, `derived_tstructure.rs` |
| Drift / anomaly detection | `kernel_mmd.rs`, `wasserstein_drift.rs`, `matrix_concentration.rs`, `transfer_entropy.rs`, `stein_discrepancy.rs`, `azuma_hoeffding.rs`, `bifurcation_detector.rs`, `birkhoff_ergodic.rs`, `borel_cantelli.rs`, `dispersion_index.rs`, `dobrushin_contraction.rs`, `doob_decomposition.rs`, `entropy_rate.rs`, `fano_bound.rs`, `hurst_exponent.rs`, `ito_quadratic_variation.rs`, `lempel_ziv.rs`, `ornstein_uhlenbeck.rs`, `renewal_theory.rs`, `spectral_gap.rs`, `submodular_coverage.rs` |
| Certified safety machinery | `sos_barrier.rs`, `sos_invariant.rs`, `barrier.rs`, `ktheory.rs`, `atiyah_bott.rs`, `localization_chooser.rs`, `microlocal.rs`, `lyapunov_stability.rs`, `clifford.rs`, `coupling.rs`, `equivariant.rs`, `commitment_audit.rs` (and at top-level: `hji_reachability.rs`, `mean_field_game.rs`) |
| Information / provenance | `provenance_info.rs`, `info_geometry.rs`, `malliavin_sensitivity.rs`, `operator_norm.rs` |
| Combinatorial / sampling | `sobol.rs`, `covering_array.rs`, `grobner_normalizer.rs`, `sparse.rs`, `fusion.rs` |
| Policy & evidence | `policy_table.rs` (PCPT proof-carrying policy table loader/verifier), `evidence.rs` (runtime evidence symbol record + ring buffer) |

Standalone (non-`runtime_math/`) controllers in the membrane:

- `risk_engine.rs` — Conformal nonconformity scoring per API family with 256-entry circular calibration buffer
- `check_oracle.rs` — Beta-posterior contextual bandit that learns the validation-stage ordering (greedy Weitzman index on posterior means)
- `quarantine_controller.rs` — Primal-dual quarantine-depth optimizer
- `tropical_latency.rs` — Min-plus algebra worst-case latency bounds
- `spectral_monitor.rs` — Marchenko-Pastur / Tracy-Widom phase-transition detector
- `rough_path.rs` — Depth-3 path-signature feature extraction
- `persistence.rs` — Vietoris-Rips persistent homology (0-dimensional)
- `schrodinger_bridge.rs` — Entropy-regularized optimal-transport regime-transition detector
- `large_deviations.rs` — Cramér rate-function rare-event monitor
- `padic_valuation.rs` — Non-Archimedean error calculus
- `symplectic_reduction.rs` — GIT / symplectic reduction for SysV IPC admissibility and deadlock detection
- `hji_reachability.rs` — Hamilton-Jacobi-Isaacs differential-game reachability viability controller (also referenced in the runtime-math safety family above)
- `mean_field_game.rs` — Mean-field-game Nash equilibrium congestion controller (also referenced above)

The runtime decision logic compiles to compact deterministic guards. Proof notes and the supplied-matrix consistency checks live outside the runtime hot path; they are not machine-checked proofs of the named libc invariants.

### Conformal Risk Engine

`crates/frankenlibc-membrane/src/risk_engine.rs` scores every pointer or region along three axes:

| Axis | Score contribution |
|---|---|
| Alignment deviation | `(6 - alignment) × 33` (range 0–198) |
| Size anomaly | zero → 200; > 1 MB → 250; > 64 KB → 150; small → leading zeros |
| Pointer entropy | unusual bit-count → 200; otherwise 0 |

Final score is capped at 1,000. Below `fast_threshold` skip expensive validation; above `full_threshold` trigger exhaustive checks.

Thresholds are calibrated as quantiles of a 256-entry circular buffer of recent scores. An e-process monitor accumulates evidence on the log scale; when it exceeds 10.0, the engine enters alarm mode and forces full validation until the evidence subsides.

### Check Oracle (Beta-Posterior Stage Ordering)

`check_oracle.rs` learns the ordering of validation stages at runtime from Beta posteriors over each stage's early-exit rate:

| Stage | Cost | Can reject early? | Can accept early? |
|---|---:|---|---|
| Null | 1 ns | yes | no |
| TlsCache | 5 ns | no | yes |
| Bloom | 10 ns | yes | no |
| Arena | 30 ns | yes | no |
| Fingerprint | 20 ns | yes | no |
| Canary | 10 ns | yes | no |
| Bounds | 5 ns | no | no |

Each stage maintains a `Beta(α, β)` distribution initialized to `Beta(1, 1)`. After each validation, the stage that caused early termination gets `α` incremented; stages that ran but did not terminate get `β` incremented. Every 128 calls the oracle recomputes the ordering by ranking stages by posterior-mean exit probability per nanosecond (the Weitzman / "Pandora's box" index), keeping the null check first. It does not sample from the posteriors, so it is a greedy policy, not Thompson sampling. The ordering is packed into a single `u64` (4 bits per stage) for cache-friendly storage.

---

## alien_cs — Concurrency Primitives

Membrane-gated paths need to avoid global-lock contention. The `alien_cs` toolkit in `crates/frankenlibc-membrane/src/` provides specialized lock-free and wait-free concurrency primitives without pulling `parking_lot` into the membrane crate; its presence does not mean every libc entrypoint reaches the membrane or every primitive is on a deployed hot path:

| Primitive | Source | Purpose | Size |
|---|---|---|---:|
| `SeqLock` | `seqlock.rs` | Optimistic read-side concurrency for frequently-read, rarely-written metadata | ~33 KB |
| `RCU` | `rcu.rs` | Read-copy-update for membership structures read on every call | ~31 KB |
| `EBR` | `ebr.rs` | Epoch-based reclamation for safe deferred freeing of shared metadata | ~29 KB |
| `FlatCombining` | `flat_combining.rs` | Flat combining for contended access aggregation | ~27 KB |
| `htm_fast_path` module (`HtmSite`, `HtmSiteSnapshot`, `HtmTestMode`) | `htm_fast_path.rs` (in ABI crate) | Hardware-transactional-memory acceleration with adaptive abort cooldown | ~19 KB |

Unified metrics across all primitives live in `alien_cs_metrics.rs` (~64 KB) with contention scoring, deadlock-proximity detection, and exit-pressure telemetry. The TLS validation cache is the first line of defense (1,024-entry direct-mapped); these primitives handle the cases where the cache misses and shared state must be consulted.

A dedicated Criterion benchmark suite compares flat-combining vs lock-based access patterns under controlled contention; results feed the runtime math controller for adaptive routing.

---

## New ABI Modules

Recent module additions in `crates/frankenlibc-abi/src/`:

| Module | Size | Purpose |
|---|---:|---|
| `htm_fast_path.rs` | ~19 KB | Hardware-transactional-memory fast path for alien_cs primitives |
| `owned_unwind_abi.rs` | ~222 KB | Standalone stack unwinder and compiler runtime helpers, including x86-64 binary128 arithmetic and AArch64 widening |
| `nlist_abi.rs` | ~4 KB | ELF symbol-table parsing surface |
| `efun_abi.rs` | ~12 KB | Extern "C" lock/poison recovery helpers |

These join the established families: `string_abi`, `wchar_abi`, `stdio_abi`, `stdlib_abi`, `malloc_abi`, `math_abi`, `pthread_abi`, `socket_abi`, `signal_abi`, `time_abi`, `io_abi`, `io_internal_abi`, `unistd_abi`, `process_abi`, `resolv_abi`, `inet_abi`, `locale_abi`, `iconv_abi`, `dirent_abi`, `dlfcn_abi`, `setjmp_abi`, `fenv_abi`, `termios_abi`, `fortify_abi`, `startup_abi`, `c11threads_abi`, `stdbit_abi`, `mmap_abi`, `rpc_abi`, `err_abi`, `ctype_abi`, `errno_abi`, `pwd_abi`, `grp_abi`, `poll_abi`, `resource_abi`, `search_abi`, `host_resolve.rs`, `glibc_internal_abi`, `isoc_abi`.

---

## Core /etc-DB Parsers

The /porting-to-rust epic lifted glibc's `/etc/` database parsers out of the ABI layer and into native Rust under `crates/frankenlibc-core/src/`:

| Subsystem | Source dir | Covers |
|---|---|---|
| `aliases/` | mail-aliases parser | `/etc/aliases` |
| `ether/` | Ethernet host map | `/etc/ethers` |
| `mntent/` | Mount-table entries | `/etc/fstab`, `/etc/mtab` |
| `netgroup/` | Network groups | `/etc/netgroup` |
| `getopt/` | POSIX option parser | `getopt` / `getopt_long` |
| `idna/` | IDNA / Punycode | RFC 3490 / 3492 |
| `fmtmsg/` | `fmtmsg` / `addseverity` | System V message format |
| `crypt/` | `crypt(3)` interface | password hashing |
| `ftw/` | File-tree walk | `ftw` / `nftw` (including `ftw64`) |
| `search/` | Hash/tree search | `hsearch`, `tsearch`, `lsearch` |
| `stat/` | Stat helpers | `fstat`/`stat`/`statx` decoders |
| `err/` | BSD err helpers | `err`, `errx`, `warn`, `warnx` |
| `proc_maps/` | `/proc/self/maps` parser | VMA enumeration |
| `rpc/` | XDR + RPC types | RFC 4506-compliant XDR (native), legacy-RPC safe defaults |

Each parser ships with a `cargo-fuzz` target validating malformed-input behavior.

---

## The Validate-Delegate Pattern (Where Wired)

Membrane-gated ABI entrypoints are designed around this five-step pattern:

```text
1. runtime_policy::decide()   ← membrane consults risk, mode, and context
2. check for Deny             ← blocked calls return EPERM / EFAULT immediately
3. validate inputs            ← core-layer checks on arguments
4. delegate                   ← call safe-Rust kernel or raw syscall
5. runtime_policy::observe()  ← record outcome for metrics and healing
```

This is not universal today. ABI modules also contain strict fast paths, raw-syscall veneers, substantial local ABI logic, and host-backed wrappers. `runtime_policy.rs` is the shared decision point for calls that reach it, but source inspection is required to establish each entrypoint's routing.

---

## Threat Model

FrankenLibC focuses on failures that become visible at the libc boundary.

| In scope | Why it matters |
|---|---|
| Invalid pointers and regions passed into libc calls | libc is a high-frequency choke point for memory-unsafe programs |
| Allocation misuse visible through libc APIs | allocator corruption, double-free, temporal misuse |
| Invalid or ambiguous stdio / `_IO_*` state transitions | stream state is complex and bug-prone |
| Boundary-level integrity failures | fingerprints, canaries, ownership and bounds checks |
| Drift between implementation claims and actual behavior | stale support claims are treated as a real correctness problem |

| Out of scope | Why |
|---|---|
| Arbitrary application logic bugs | the project operates at the libc boundary, not as a whole-program verifier |
| Kernel correctness | raw-syscall paths still rely on kernel behavior |
| Bugs that never cross a libc path | if libc is never involved, the membrane never gets a chance to classify the event |
| setuid/setgid binaries via `LD_PRELOAD` | the loader ignores `LD_PRELOAD` for setuid binaries (kernel security policy) |
| Full standalone replacement today | Full standalone replacement remains planned; Host glibc is still part of the deployment story for the current interpose artifact |

---

## Installation

### From source

```bash
git clone https://github.com/Dicklesworthstone/frankenlibc.git
cd frankenlibc
rustup toolchain install nightly
cargo build -p frankenlibc-abi --release
```

Output:

```
target/release/libfrankenlibc_abi.so
```

### Install into a local prefix

```bash
install -d "$HOME/.local/lib/frankenlibc"
install -m 755 target/release/libfrankenlibc_abi.so "$HOME/.local/lib/frankenlibc/"
LD_PRELOAD="$HOME/.local/lib/frankenlibc/libfrankenlibc_abi.so" /bin/echo hello
```

### System-style install

```bash
sudo install -d /usr/lib/frankenlibc
sudo install -m 755 target/release/libfrankenlibc_abi.so /usr/lib/frankenlibc/
LD_PRELOAD=/usr/lib/frankenlibc/libfrankenlibc_abi.so /bin/echo hello
```

### Requirements

- Linux (x86_64 primary; aarch64 has bounded QEMU release/interposition qualification). The x86_64 release artifact targets baseline x86-64 and picks SSE4.2/AVX2/FMA kernels at run time, so no particular CPU generation is required.
- Rust nightly with `rustfmt` and `clippy` (pinned via `rust-toolchain.toml`)
- A normal Cargo workspace; no mixed package-manager build system

---

## Quick Start

### 1. Build

```bash
cargo build -p frankenlibc-abi --release
```

### 2. Inspect the classified surface

```bash
cargo run -p frankenlibc-harness --bin harness -- reality-report \
  --support-matrix support_matrix.json \
  --output /tmp/frankenlibc-reality.json
cat /tmp/frankenlibc-reality.json
```

### 3. Run a program under strict mode

```bash
LD_PRELOAD="$PWD/target/release/libfrankenlibc_abi.so" /bin/ls
```

### 4. Run the same program under hardened mode

```bash
FRANKENLIBC_MODE=hardened \
LD_PRELOAD="$PWD/target/release/libfrankenlibc_abi.so" /bin/ls
```

### 5. Run the default repo gates

```bash
cargo check --workspace --all-targets --keep-going
cargo clippy --workspace --all-targets --keep-going -- -D warnings
cargo test --workspace
```

### 6. Run the conformance and smoke tooling

```bash
bash scripts/check_support_matrix_maintenance.sh
bash scripts/check_c_fixture_suite.sh
TIMEOUT_SECONDS=10 bash scripts/ld_preload_smoke.sh
```

The original `malloc_signal_reentry` case keeps its timing limit. Its glibc
handler only counts signals, while the candidate handler also allocates,
checks and frees a block. Use `bash scripts/ld_preload_smoke.sh --allocator-work-only`
to isolate the common work. This check also runs in the full suite. Each
of eight workers executes 250,000 operations. All eight traces must match
an independent replay in every run. Timer runs must receive signals, and
each candidate reentry signal must complete its allocation and integrity check.

`malloc-signal.json` separates the six candidate stress runs from the 18
common runs. Eight additional runs link the same optimized object with
allocation counters. Each must observe 1,000,124 worker allocations totaling
200,022,662 bytes, nine small warmups, one small allocation per reported
handler allocation and a matching number of frees. The instrumented runs
never contribute timing samples. Only common runs produce ratios against live glibc. Use the
no-timer samples for equal work. Counting runs can receive different numbers
of signals. The range shows the spread of three paired samples. A wrong
provider, timeout or failed check blocks all ratios and fails the suite.

The smoke script checks `strlen`, `strnlen`, `strcmp`, `memcmp`, `memcpy`,
`memmove` and `memset` on stack and heap buffers of 0, 1, 7, 15, 31 and 63 bytes.
Each measured hardened batch must average at most 200 ns per call. Lexical and
numeric sort100k must stay within 3× GNU libc and 2× strict mode. Run this group with
`bash scripts/ld_preload_smoke.sh --performance-only`; this scoped invocation
does not run the functional corpus. The same provider-pinned group is available
through the existing bench entrypoint:

```bash
cargo bench -p frankenlibc-bench --bench strict_hardened_overhead_harness -- \
  --deployed "$PWD/target/release/libfrankenlibc_abi.so"
```

Add `--incumbent /absolute/path/to/earlier.so` to retain a live comparison arm.
The runner retains raw warmups, measured rows, provider checks and hashes; it
returns nonzero on a missed budget or failed setup. Each benchmark output
directory must be empty so a new run cannot overwrite earlier evidence. Set
`FRANKENLIBC_OVERHEAD_HARNESS_OUT_DIR` to a fresh directory for each Cargo run.

---

## Common Commands

| Workflow | Command | What it does |
|---|---|---|
| Build interpose library | `cargo build -p frankenlibc-abi --release` | Produces `libfrankenlibc_abi.so` |
| Workspace correctness gate | `cargo check --workspace --all-targets --keep-going` | Compile validation across targets |
| Lint gate | `cargo clippy --workspace --all-targets --keep-going -- -D warnings` | Lint validation across targets |
| Test gate | `cargo test --workspace` | Unit + integration coverage |
| Repo CI gate | `bash scripts/ci.sh` | Project-standard default gate |
| Support-matrix drift check | `bash scripts/check_support_matrix_maintenance.sh` | Regenerates and validates maintenance report |
| Preload smoke test | `bash scripts/ld_preload_smoke.sh` | Real-program interposition smoke |
| C fixture suite | `bash scripts/check_c_fixture_suite.sh` | Integration-fixture validation |
| Reality report | `cargo run -p frankenlibc-harness --bin harness -- reality-report --support-matrix support_matrix.json --output /tmp/reality.json` | Machine-readable current-state summary |
| Fixture verification | `cargo run -p frankenlibc-harness --bin harness -- verify --fixture tests/conformance/fixtures --report /tmp/conformance.md` | Replays fixture packs |
| Membrane verification | `bash scripts/check_healing_oracle.sh` | Builds the library and probe on RCH and checks both modes. For local artifacts see [Quick Example](#quick-example). |
| Benchmarking | `cargo bench -p frankenlibc-bench` | Benchmarks library hot paths |
| Fuzzing (target) | `cargo +nightly fuzz run <target>` | Runs a `cargo-fuzz` target |
| aarch64 cross-compile gate | `bash scripts/check_aarch64_crosscompile.sh` | Rust checks, linked interposer, replacement and loader |
| aarch64 linked-library smoke | `FRANKENLIBC_AARCH64_ARTIFACT=/absolute/path/to/libfrankenlibc_abi.so bash scripts/run_aarch64_smoke.sh run` | Dynamic providers and C behavior in both modes, with foreign-provider controls |
| L1 dashboard freshness | `bash scripts/check_release_gate.sh` | Top-level claim coherence |

Interpretation note:

- Passing fixture / oracle / CVE-pattern scripts is evidence about the membrane and targeted scenarios.
- That is not automatically end-to-end proof that FrankenLibC would have prevented a specific exploit in an arbitrary upstream program build.
- `LD_PRELOAD`-based deployment does not apply to setuid/setgid binaries — the loader ignores `LD_PRELOAD` there.

---

## Configuration

The primary runtime knob is `FRANKENLIBC_MODE`. The broader environment inventory is machine-generated in `tests/conformance/runtime_env_inventory.v1.json`.

```bash
# Runtime behavior
export FRANKENLIBC_MODE=hardened          # strict | hardened
export FRANKENLIBC_LOG=/tmp/franken.jsonl # optional JSONL: heal/deny records + exit summary

# Build / verification convenience
export FRANKENLIBC_LIB="$PWD/target/release/libfrankenlibc_abi.so"
export FRANKENLIBC_EXTENDED_GATES=0
export FRANKENLIBC_E2E_SEED=42
export FRANKENLIBC_E2E_STRESS_ITERS=5

LD_PRELOAD="$FRANKENLIBC_LIB" /bin/echo configured
```

| Variable | Default | Notes |
|---|---|---|
| `FRANKENLIBC_MODE` | `strict` | Process-wide immutable mode selection |
| `FRANKENLIBC_THREAD_NATIVE` | `0` | Set to `1` to opt into native pthread lifecycle operations in preload mode. Standalone always uses native threads |
| `FRANKENLIBC_THREAD_DELEGATE` | `0` | Set to `1` to select host pthreads in preload mode even if native threads were requested |
| `FRANKENLIBC_THREAD_STACK_SIZE` | derived from the process stack limit | Default pthread stack size in bytes. Values below 16384 or invalid numbers use the fallback |
| `FRANKENLIBC_POLICY_TABLE` | unset | Path to a runtime policy table, validated during kernel initialization |
| `FRANKENLIBC_HEAL_LOG` | enabled | Controls the in-memory healing ring and diagnostic ledger. Set `0`, `false`, `off`, or `no` to disable those mirrors independently of file output |
| `FRANKENLIBC_HEALING_ACTION_POLICY` | unset (all actions default to `heal`) | Comma/semicolon-separated `<ActionKind\|default>=<heal\|deny\|log_only\|escalate>` per-action healing policy overrides (`ClampSize`, `TruncateWithNull`, `IgnoreDoubleFree`, `IgnoreForeignFree`, `ReallocAsMalloc`, `ReturnSafeDefault`, `UpgradeToSafeVariant`). Parsed atomically; invalid tokens leave slots unchanged |
| `FRANKENLIBC_OWNED_UNWIND_TRACE` | unset | Presence requests owned unwinder diagnostics on stderr |
| `FRANKENLIBC_OWNED_UNWIND_JSONL` | unset | Nonempty file path for owned unwinder events |
| `FRANKENLIBC_CLOSURE_MODE` | `off` | Checks the startup dependency group and newly prepared native `dlopen` groups before binding. `strict` requires strict entries. `reachable` also accepts reachable entries and eligible `dlopen` adapters. This setting is independent of the membrane mode. |
| `FRANKENLIBC_CLOSURE_ALLOWLIST` | empty list | UTF-8 file with one path, basename or SONAME per line. Bare entries and `strict:` entries apply in both active modes. Other prefixes are `reachable:`, `adapter:` (native `dlopen` only) and `allow_allocator_interpose:`. An unreadable configured file blocks qualification. |
| `FRANKENLIBC_ALLOCATOR_INTERPOSE_POLICY` | `deny` in strict closure mode, `observe` in reachable, inactive in off | Both paths accept `deny` and `observe` (alias `warn`). Startup also accepts `reexec`. Native `dlopen` also accepts `isolate` (aliases `rung15`, `adapt`), which requires adapter opt-in and is unavailable in strict closure mode. |
| `FRANKENLIBC_RUNG15_ADAPTER` | disabled | `1` or `true` enables local binding for eligible adapters. Only standalone builds allocate a separate namespace. |
| `FRANKENLIBC_CLOSURE_ADAPTER` | unset | `rung15` also enables the adapter. |
| `FRANKENLIBC_RUNG15_ADAPTER_ALLOW_UNPROFILED` | disabled | `1` or `true` permits unlisted objects to use an enabled adapter in reachable mode. |
| `FRANKENLIBC_CLOSURE_DENY_LEARN_LOG` | unset | File for best-effort JSONL records of denials, allocator exports and adapter decisions. |
| `FRANKENLIBC_CLOSURE_REEXEC_ACTIVE` | unset | Internal loop guard. The loader sets it to `1` during handoff. Its presence prevents a second handoff. |
| `FRANKENLIBC_CLOSURE_REEXEC_REQUEST` | unset | On startup refusal, append a `loader_reexec_request` record. The first request exits with code `86` unless the handoff succeeds. Ignored under `AT_SECURE`. |
| `FRANKENLIBC_CLOSURE_REEXEC_EXEC` | unset | On startup refusal, attempt to run this executable before resolvers or initializers. The loader skips handoff under `AT_SECURE` or if the loop guard is present. |
| `FRANKENLIBC_LOG` | unset | Append JSONL to a regular file. Up to 1,024 ordinary records per process per monotonic second, plus a best-effort `exit_summary` during normal teardown. See [runtime log accounting](#runtime-log-accounting) |
| `FRANKENLIBC_LIB` | unset | Tooling override for the built interpose library |
| `FRANKENLIBC_EXTENDED_GATES` | `0` | Enables heavier CI / perf / snapshot gates |
| `FRANKENLIBC_E2E_SEED` | `42` | Deterministic seed for E2E workflows |
| `FRANKENLIBC_E2E_STRESS_ITERS` | `5` | Stress iteration count for E2E scripts |
| `FRANKENLIBC_BENCH_PIN` | `0` | Benchmark-only CPU pinning control |
| `FRANKENLIBC_CLOSURE_CONTRACT_PATH` | `tests/conformance/closure_contract.v1.json` | Closure-contract gate input override |
| `FRANKENLIBC_CLOSURE_LEVEL` | auto | Closure gate target level override (`L0`..`L3`) |
| `FRANKENLIBC_CLOSURE_LOG` | `/tmp/frankenlibc_closure_contract.log.jsonl` | Closure gate evidence log destination |
| `FRANKENLIBC_HOOKS_LOADED` | `0` | Internal Gentoo hook bootstrap guard |
| `FRANKENLIBC_LOG_DIR` | `/var/log/frankenlibc/portage` | Gentoo hook directory root for generated logs |
| `FRANKENLIBC_LOG_FILE` | unset | Tooling alias path exported into `FRANKENLIBC_LOG` |
| `FRANKENLIBC_PACKAGE` | unset | Internal Gentoo package/atom context annotation |
| `FRANKENLIBC_PACKAGE_BLOCKLIST` | `sys-libs/glibc sys-apps/shadow` | Blocks `LD_PRELOAD` injection for sensitive Gentoo packages |
| `FRANKENLIBC_PERF_ALLOW_TARGET_VIOLATION` | `1` | Perf gate policy knob for target-budget enforcement |
| `FRANKENLIBC_PERF_ENABLE_KERNEL_SUITE` | `0` | Enables the additional kernel perf suite branch |
| `FRANKENLIBC_PERF_MAX_LOAD_FACTOR` | `0.85` | Host load cutoff for overloaded perf-run skipping |
| `FRANKENLIBC_PERF_MAX_REGRESSION_PCT` | `15` | Allowed perf regression threshold percentage |
| `FRANKENLIBC_PERF_SKIP_OVERLOADED` | `1` | Skips perf gate on overloaded hosts |
| `FRANKENLIBC_PHASE` | unset | Internal Gentoo phase label for hook/session logs |
| `FRANKENLIBC_PHASE_ACTIVE` | unset/`0` | Internal flag for balanced Gentoo hook teardown |
| `FRANKENLIBC_PHASE_ALLOWLIST` | `src_test pkg_test` | Limits which Gentoo phases activate FrankenLibC |
| `FRANKENLIBC_PORTAGE_ENABLE` | `1` | Global kill-switch for Gentoo Portage hooks |
| `FRANKENLIBC_PORTAGE_LOG` | `/tmp/frankenlibc-portage-hooks.log` | Gentoo hook decision log path |
| `FRANKENLIBC_RELEASE_SIMULATE_FAIL_GATE` | empty | Release dry-run test knob for injecting a named failing gate |
| `FRANKENLIBC_SKIP_STATIC` | `1` | Skips preload during static-libs Gentoo builds |
| `FRANKENLIBC_STARTUP_PHASE0` | `0` | Startup path gate for the phase-0 `__libc_start_main` flow |
| `FRANKENLIBC_TMPDIR` | unset | Tooling temp-root override; falls back to `TMPDIR` then `/tmp` |

For isolated resolver and account database tests, the following controls redirect file lookups.
The backends use their normal paths when the override is empty or startup disallows environment access.

| Variable | Default |
|---|---|
| `FRANKENLIBC_ALIASES_PATH` | `/etc/aliases` |
| `FRANKENLIBC_PASSWD_PATH` | `/etc/passwd` |
| `FRANKENLIBC_GROUP_PATH` | `/etc/group` |
| `FRANKENLIBC_SHADOW_PATH` | `/etc/shadow` |
| `FRANKENLIBC_GSHADOW_PATH` | `/etc/gshadow` |
| `FRANKENLIBC_NETWORKS_PATH` | `/etc/networks` |
| `FRANKENLIBC_PROTOCOLS_PATH` | `/etc/protocols` |
| `FRANKENLIBC_SERVICES_PATH` | `/etc/services` |
| `FRANKENLIBC_PROC_NET_ROUTE_PATH` | `/proc/net/route` |
| `FRANKENLIBC_PROC_NET_IF_INET6_PATH` | `/proc/net/if_inet6` |

For DNS queries that populate a host entry, `FRANKENLIBC_DNS_PORT` accepts a port
from 1 through 65535. Other values leave the configured server port unchanged.

---

## Worked Call Flows

These reflect the intended structure end-to-end.

### `malloc` / `free`

```
C caller
  → ABI entrypoint (malloc_abi)
    → runtime_policy::decide(ApiFamily::Allocator)
      → membrane ownership / temporal checks (arena + bloom + fingerprint)
        → deployed allocator path (ABI segment allocator or platform delegate; size classes from core)
          → evidence / metrics update
            → pointer or failure returned
```

Allocator surfaces are among the highest-risk libc areas; temporal safety and ownership checks here are load-bearing, not decorative.

### `memcpy` / string family

```
C caller
  → ABI entrypoint (string_abi)
    → pointer + region classification
      → size / bounds policy
        → strict: allow or compat-fail
          OR
        → hardened: clamp / truncate / deny
          → native string kernel (single-pass implementations)
```

Single-pass implementations for `strchr`, `strrchr`, `strspn`, `strcspn`, `strpbrk`, `strsep`, `strstr`, `strcasestr`, `strchrnul`, `strnstr`, `wcsstr`, `wcsrchr` keep the fast path tight; the membrane wraps them with bounded-region tracking for EFAULT correctness on attacker-controlled buffers.

### `fopen` / `fread` / `fwrite`

```
C caller
  → stdio_abi or io_internal_abi
    → stream lookup and buffering policy
      → native stdio path or syscall-facing path
        → seek / flush / stat / internal _IO_* compatibility
          → evidence and support reports keep claims honest
```

`_IO_*` internals (`__overflow`, `__uflow`, `__underflow`, `__woverflow`, `__wuflow`, `__wunderflow`, `_IO_flush_all_linebuffered`, `_IO_getline`) are now natively implemented; no host-libc vtable call-through remains in the classified surface.

---

## Harness CLI Reference

`cargo run -p frankenlibc-harness --bin harness -- --help` lists **68 public commands** in the default build, excluding the built-in `help` command. The `Command` enum in `crates/frankenlibc-harness/src/bin/harness.rs` defines the parser. The table covers common verification tasks.

Use `--isolate` for full `verify` and `conformance-matrix` runs. Earlier
fixtures can change stream orientation or initialize the process environment.
The JSON results separate output comparisons from `errno_check` and identify
the first failure. A required error observation can fail an otherwise matching
case. An `unspecified` verdict makes no claim about errno. Supply the matrix
from the same run to `errno-edge-report`. Historical matrices without typed
observations cannot establish error behavior.

| Subcommand | Purpose | Key output |
|---|---|---|
| `capture` | Record host glibc behavior as fixture JSON | Per-family fixture files |
| `verify` | Replay fixtures against FrankenLibC and compare | Markdown conformance report |
| `traceability` | Map fixtures to POSIX/C11 spec sections | Markdown + JSON traceability matrix |
| `reality-report` | Machine-readable snapshot of classified symbol state | `reality_report.v1.json` |
| `posix-conformance-report` | Coverage report across symbols and spec sections | `posix_conformance_report.current.v1.json` |
| `posix-obligation-report` | Obligation traceability across unit + C fixtures | `posix_obligation_matrix.current.v1.json` |
| `errno-edge-report` | Errno and edge-case prioritization | `errno_edge_report.current.v1.json` |
| `verify-membrane` | Strict/hardened healing-oracle verification | JSON healing evidence |
| `replay-classify` | Compare expected and observed outputs using the available replay tooling | One JSONL outcome |
| `evidence-compliance` | Validate a structured-log + artifact-index bundle | JSON compliance report |
| `runtime-math-linkage-proofs` | Runtime math linkage integrity | Proof JSON |
| `runtime-math-determinism-proofs` | Snapshot determinism for runtime-math controllers | Proof JSON |
| `runtime-math-hji-viability-proofs` | HJI reachability viability kernel proofs | Proof JSON |
| `runtime-math-cpomdp-feasibility-proofs` | Constrained POMDP repair-policy feasibility | Proof JSON |
| `shadow-run` | Shadow-mode comparison run (FrankenLibC vs host glibc) | Divergence JSONL |
| `fault-inject` | Targeted fault-injection campaign | Per-case evidence |
| `tail-stats` | Tail-latency distribution analysis from evidence ring | JSON statistics |

For `replay-classify`, pass `--input` and `--observed` files of at most 16 MiB
each, with exactly one nonblank JSONL record per file. Check the process exit
status before reading `--output`. An input error leaves a previous result in
place. On success, read the record's `outcome` to distinguish `pass`,
`code_failure` and `tool_failure`.

The 69 files counted by the documentation check include
`cli_contract_gate_inventory.v1.json` and 68 individual
`*_cli_contract.v1.json` manifests. The latter include the internal
`conformance-matrix-case` command. The public `regime-matrix` command has
no corresponding manifest yet. See [CLI-Contract Manifest Meta-Gates](#cli-contract-manifest-meta-gates).

### Healing Oracle Test Matrix

`verify-membrane` runs each of 14 cases in an isolated process per mode.
Strict mode uses valid controls. Hardened mode injects the conditions below.
The probe checks each symbol's provider, including the compatibility version
of `cfree` (`GLIBC_2.2.5` on x86-64 and `GLIBC_2.17` on AArch64).

| Condition | Trigger | Expected healing action |
|---|---|---|
| `NullPointer` | Null dereference through libc | `ReturnSafeDefault` |
| `UseAfterFree` | Free or reallocate a quarantined allocation | `IgnoreDoubleFree` or `ReallocAsMalloc` |
| `DoubleFree` | Free the same pointer twice | `IgnoreDoubleFree` |
| `BufferOverflow` | Copy into an undersized string buffer | `TruncateWithNull` for `strcpy`, `ClampSize` for `strncpy` |
| `ForeignFree` | Free a pointer not from our allocator | `IgnoreForeignFree` |
| `BoundsExceeded` | Size argument exceeds allocation | `ClampSize` (e.g. requested=4096, clamped=1024) |
| `ReallocFreed` | Realloc a freed pointer | `ReallocAsMalloc` (e.g. size=256) |

14 canonical test cases cover three families: `string` (`strlen`, `strcmp`, `strcpy`, `strncpy`, `memmove`, `memcpy`), `malloc` (`free`, `cfree`, `realloc`), and `stdlib` (`reallocarray`). Each case pairs a function with the unsafe condition that exercises it (e.g., `null-pointer-strlen`, `use-after-free-free`, `bounds-exceeded-memcpy`). Results are emitted as JSON with a per-case breakdown of expected vs observed healing actions.

---

## Conformance Framework

The project is organized around verification artifacts. Coverage is uneven: some claims have executable differential gates, while others have only source/manifest receipts or no historical closure binding yet.

### Completion-Contract Evidence Framework

`tests/conformance/` contains **282 files matching `*completion_contract*.json`** and **69 files matching `*cli_contract*.json`**. These artifacts are heterogeneous—147 checker scripts execute binaries or sub-gates while 120 are static receipt validators—and they do not cover every pre-cutoff legacy bead closure. Post-cutoff executable closure receipts are enforced by `scripts/check_closure_gate.sh` (`bd-rc0923-epic-eeuy4f.51`); file count alone is not proof that a legacy closed bead was implemented.

Categories include:

- Architecture: `aarch64_arch_regression_gate`, `aarch64_conformance_perf_matrix`, `aarch64_raw_syscall_tls`
- Allocator: `allocator_e2e`, `allocator_membrane_invariant`, `allocator_membrane_deterministic_sequence`, `allocator_subsystem`
- pthread: `pthread_bootstrap`, `pthread_family`, `pthread_lifecycle_unit`, `pthread_mutex_futex_core`, `pthread_mutex_semantics`, `pthread_mutex_state_invariants`, `pthread_mutex_callthrough_eradication`
- Resolver / NSS: `resolver_nss_family`, `resolver_nss_hardening`, `resolver_numeric_files`, `ns_libresolv_exports`
- iconv / locale: `iconv_locale_family`, `locale_iconv`, `iconv_codec_scope_ledger`
- printf / stdio: `printf_float_precision`, `printf_fuzz_family`, `printf_star_width_precision`, `stdio_libio_*`
- CRT / startup: `l1_crt_startup_tls`, `crt_tls_atexit_direct_link_proof`
- Runtime math: 15+ contracts covering risk, control, anomaly, certified safety
- Replacement levels: `replacement_levels` (the canonical taxonomy), `standalone_replacement_artifact` (L2/L3 packaging contract); per-level dashboard freshness scenarios live in `claim_gate_positive_negative_matrix.v1.json`
- TSM and evidence: `tsm_*`, `evidence_ledger_*`
- CLI contracts in `*_cli_contract.v1.json` and the separate gate inventory

### CLI-Contract Manifest Meta-Gates

Every `*_cli_contract.v1.json` manifest is subject to ~50 machine-checkable meta-gates pinned by Rust tests. Representative gates (Phase 16):

- Manifest is well-formed JSON with no BOM or trailing garbage
- `manifest_id` length in `[10, 80]`; `subcommand_name == manifest_id` minus the `-cli-contract` suffix
- `required_flags` and `optional_flags` are arrays, disjoint, deduplicated, and flag-only form (no `=` defaults)
- `optional_flags` ≤ 25 (sanity ceiling)
- `policy` keys are snake_case with at least one boolean rule
- `rejected_evidence_kinds` entries are snake_case array
- `jsonl_output_contract.required_fields` is a snake_case array with well-formed `record_count`
- `io_pattern` is snake_case descriptive (≥ 10 chars)
- `underlying_lib_functions` entries are Rust paths, unique, and singular form matches `plural[0]`
- `bead` field is a canonical `beads_rust` id; timestamps are valid ISO-8601 in plausible range
- Every manifest has a matching paired gate test; every paired gate test has a matching manifest
- Paired gate tests reference `env!(CARGO_MANIFEST_DIR)`
- Raw `panic!` is banned in CLI gates; harnesses return `TestResult` instead

The combined effect: a harness subcommand cannot land without its contract; a contract cannot land without its paired gate; a gate cannot panic; and every claim points at fresh evidence.

### Curated LD_PRELOAD Smoke Battery — Workloads and Failure Signatures

| Category | Programs |
|---|---|
| Coreutils | `/bin/ls -la /tmp`, `/bin/cat /etc/hosts`, `/bin/echo`, `/usr/bin/env`, `/bin/sort`, `/usr/bin/wc`, `/bin/head` |
| Integration | `tests/integration/link_test.c` (compiled and run) |
| Dynamic runtimes | `python3 -c 'print(1)'`, `busybox uname -a` |
| Optional services | `sqlite3 :memory:`, `redis-cli --version`, `nginx -v` |
| Stress | Repeated iterations (configurable, default 5) |

Failure-signature classification:

| Signature | Meaning |
|---|---|
| `startup_timeout` | Process did not exit within `TIMEOUT_SECONDS` (rc 124/125) |
| `startup_segv` | Segmentation fault (signal 11) |
| `startup_abort` | Abort (signal 6) |
| `startup_symbol_lookup_error` | Missing or incompatible symbol |
| `startup_loader_missing_library` | Dynamic library not found |
| `startup_glibc_version_mismatch` | Version symbol mismatch |
| `startup_strict_parity_mismatch` | Baseline and preload outputs differ |
| `startup_perf_regression` | Latency ratio exceeds budget (default 2×) |
| `startup_valgrind_error` | Valgrind detected memory errors |

Each case collects baseline + preload stdout/stderr, a metadata bundle (mode, exit code, failure signature, `/proc/self/maps`), and latency measurements in nanoseconds with a computed latency ratio.

### Fixture Corpus

`tests/conformance/fixtures/` contains 132 top-level JSON fixture files with 94 distinct non-empty `family` values at this snapshot. Representative families:

- Allocator: `allocator`, `stdlib_conversion`, `stdlib_numeric`, `stdlib_sort`
- String: `string_ops`, `string_memory_full`, `strlen_strict`, `string_strtok`, `memcpy_strict`
- Wide string: `wide_string`, `wide_memory`, `wide_string_ops`
- Character/errno: `ctype_ops`, `errno_ops`
- Math: `math_ops`
- Threading: `pthread_thread`, `pthread_mutex`, `pthread_tls_keys`
- I/O: `socket_ops`, `poll_ops`, `inet_ops`, `resolver`, `dirent_ops`
- Process: `process_ops`, `spawn_exec_ops`, `signal_ops`, `setjmp_ops`
- System: `time_ops`, `termios_ops`, `locale_ops`, `resource_ops`, `virtual_memory_ops`, `sysv_ipc_ops`
- Loader: `dlfcn_ops`, `elf_loader`, `backtrace_ops`
- Membrane-specific: `membrane_mode_split`, `pressure_sensing`

Each fixture supplies an expected result. A fixture pass establishes that result
for the tested path. A claim of host parity also requires an independent,
defined glibc observation. For missing, skipped or undefined comparisons,
`conformance-matrix` reports `host_parity: null` and `verify` omits that field.

The harness validates every JSON file before selecting a family or mode.
An unreadable file, empty set, unknown mode or empty execution selection
fails verification. In the JSON reports, `fixture_counts.input_cases` counts
case definitions. A `both` case contributes two executions. For example, a
strict-only matrix selects one and counts the hardened execution as skipped.
The `failed` count includes execution errors. The counts cover the full input
before the POSIX, errno and traceability reports apply their own filters.

For a failing exit on mismatches, use `verify` without `--allow-failures`
or pass `--fail-on-mismatch` to `conformance-matrix`. The other invocations
mark the report `diagnostic_only` and preserve failed rows. Neither flag
allows an incomplete input directory.

The `conformance_diff_swscanf` wide-I/O tests require GNU `C.UTF-8` and ISO-8859-1 `fr_FR` locale data. For private fixtures, set `FRANKENLIBC_TEST_LOCALE_PATH` to an existing absolute directory containing the compiled `fr_FR/` locale, accessible to the test runner. The parent passes this explicit path to its isolated children while continuing to clear inherited `LOCPATH`; a missing directory or required locale fails the tests. This supports private `localedef --no-archive` output without changing the system locale archive.

### C Integration Fixtures

`tests/integration/` contains 166 C source fixtures at this snapshot. The table shows a selection of the original fixtures.

| Fixture | What it exercises |
|---|---|
| `fixture_malloc.c` / `fixture_malloc_stress.c` | Allocation correctness and concurrent stress |
| `fixture_string.c` | String function behavior parity |
| `fixture_stdio.c` / `fixture_stdio_printf.c` / `fixture_stdio_globals.c` | Stream I/O and printf formatting |
| `fixture_socket.c` | Network socket operations |
| `fixture_pthread.c` / `fixture_pthread_mutex_adversarial.c` | Threading and adversarial mutex contention |
| `fixture_setjmp_nested.c` / `fixture_setjmp_edges.c` | Non-local jump edge cases |
| `fixture_ctype.c` | Character classification |
| `fixture_math.c` | Math function accuracy |
| `fixture_nss.c` | Name service switch |
| `fixture_io.c` | File descriptor operations |
| `fixture_startup.c` | Program initialization sequence |
| `link_test.c` | Symbol linkage validation |

### Fuzzing

`crates/frankenlibc-fuzz/fuzz_targets/` contains **66 `cargo-fuzz` targets**:

- Parser-heavy: `fuzz_printf`, `fuzz_printf_adversarial`, `fuzz_scanf`, `fuzz_regex`, `fuzz_iconv`, `fuzz_dirent`, `fuzz_resolv`, `fuzz_resolver`, `fuzz_pwd_grp`, `fuzz_fnmatch`, `fuzz_pattern_match`, `fuzz_strftime`, `fuzz_strptime`, `fuzz_wordexp`, `fuzz_getsubopt`, `fuzz_asprintf`, `fuzz_vis`, `fuzz_b64`, `fuzz_punycode`, `fuzz_argz`
- /etc-DB parsers: `fuzz_etc_db`, `fuzz_mntent`, `fuzz_locale`, `fuzz_loc_codec`
- Syscall surfaces: `fuzz_io_uring`, `fuzz_mount`, `fuzz_open_syscalls`, `fuzz_pathname`, `fuzz_read_write`, `fuzz_splice`, `fuzz_statx`, `fuzz_ioctl`, `fuzz_fcntl`, `fuzz_sched`, `fuzz_security_syscalls`, `fuzz_ptrace`, `fuzz_pidfd_timer`, `fuzz_keyring`, `fuzz_vector_io`, `fuzz_sysv_ipc`
- ABI-class: `fuzz_socket`, `fuzz_inet`, `fuzz_signal`, `fuzz_fortify`, `fuzz_setjmp`, `fuzz_dlfcn`, `fuzz_elf_loader`, `fuzz_wchar`, `fuzz_mmap`
- Concurrency: `fuzz_pthread_cond`, `fuzz_pthread_mutex`, `fuzz_pthread_rwlock`, `fuzz_pthread_keys`, `fuzz_pthread_sync_misc`, `fuzz_c11threads`
- Data: `fuzz_string`, `fuzz_malloc`, `fuzz_stdlib`, `fuzz_ctype`, `fuzz_time`, `fuzz_math`, `fuzz_xdr`, `fuzz_env`, `fuzz_errno_precedence`
- Internal correctness: `fuzz_membrane`, `fuzz_runtime_math`

A nightly fuzz campaign runner and CI gate live under `scripts/`. Each target ships with directed seed corpora extracted from real bug fixes in earlier phases.

### Metamorphic Test Harnesses

Beyond direct fixture comparison, the project ships metamorphic relations harnesses:

- `inet_pton` / `inet_ntop` round-trip invariance
- `strto*` / `snprintf` round-trip invariance
- Base-64 codec invertibility with golden checks

These catch failures that escape direct fixture comparison because the metamorphic relation must hold even when the canonical expected output is hard to enumerate.

---

## Formal Properties

| Property | Mechanism | Confidence |
|---|---|---|
| Monotonic safety degradation | Lattice join is commutative, associative, idempotent | Unit/property-test evidence plus proof notes; not machine-checked |
| Galois soundness | `γ(α(c)) ≥ c` is the intended abstraction/concretization law | Unit/property-test evidence plus proof notes; not established for every deployed ABI path |
| Allocation integrity | Hardened-arena fingerprint checks use a keyed 64-bit SipHash value | A targeted forgery is bounded by `2⁻⁶⁴` under the keyed-hash assumptions when the check is reached |
| Use-after-free detection (hardened) | Freed blocks sit in a quarantine queue; access to a quarantined block is recognised | Deterministic while the block is quarantined. A raw C pointer carries no generation, so once the address is reused a stale pointer resolves to the NEW allocation and is not detected (`arena.rs` module doc) |
| Buffer overflow detection (hardened arena allocations) | Full-width trailing canary (`SipHash-1-3` under independent `K_tail`) checked on validation (including warm `TLS_CACHE` hits), at `free`, on bounded warm-cache probes, and on checked boundary writes | Under CSPRNG-seeded (`SYS_getrandom`) dual-key independence (`K_tail != K_hdr`), a single blind guess is `2⁻⁶⁴` even if the header hash `H` is disclosed. Header disclosure alone does not reveal the tail; changed bytes are detected when a later check reaches the damaged metadata, not at the overflowing write |
| Bloom filter soundness | Zero false negatives | By construction (all insertions are remembered) |
| Healing policy coverage | Explicitly membrane-gated families map wired validation outcomes to policy actions | Partial; universal per-function/per-invalid-input completeness is not established |
| Supplied SOS-task consistency | Three supplied Gram matrices satisfy exact rational $Q = L D L^\top$ ($D \ge 0$) and monomial expansion `B(z) == sigma(z) + z^T Q z` | Checked at build time; this does not connect the polynomial variables to live allocator fragmentation, thread safety, or size-class state |
| Memory-model site inventory | Selected source files retain minimum counted atomic sites | Enforced syntactically by `build.rs`; counts do not prove that the orderings are sufficient |

### Proof Notes and Obligations Catalog

`docs/proofs/` contains 9 proof notes spanning the algebraic, probabilistic, and operational properties. They are design/proof narratives and obligation mappings, not completed machine-checked proof artifacts.

| Proof note | Property |
|---|---|
| `galois_monotonic_probability_bounds.md` | Galois connection soundness + probability bounds on undetected unsafety |
| `strict_mode_refinement.md` | Strict mode preserves compatibility-relevant semantics of host glibc |
| `hardened_mode_safety.md` | Hardened mode never increases undefined behavior; repairs are deterministic |
| `deterministic_replay.md` | Identical inputs and runtime evidence produce identical outputs across replays |
| `repair_posix_mapping.md` | Every healing action is a refinement of the underlying POSIX contract |
| `sos_barrier_soundness.md` | SOS barrier certificates synthesized at build time satisfy admissibility constraints |
| `hji_viability_kernel.md` | HJI reachability controller stays inside the safe viability kernel |
| `sheaf_global_consistency.md` | Cross-shard membrane metadata is sheaf-consistent under overlap |
| `cpomdp_feasibility.md` | Constrained POMDP repair policy is feasible under the runtime budget |

### Build-Time SOS-Task Consistency Checks

`crates/frankenlibc-membrane/build.rs` (1,726 lines at this snapshot) parses three supplied task files and checks their exact algebraic consistency.

| Task label | What the build actually checks |
|---|---|
| Fragmentation | Its supplied Gram matrix admits an exact rational $Q = L D L^\top$ ($D \ge 0$) factorization and satisfies the monomial-expanded polynomial identity `B(z) == sigma(z) + z^T Q z` |
| Thread Safety | Its supplied Gram matrix admits an exact rational $Q = L D L^\top$ ($D \ge 0$) factorization and satisfies the monomial-expanded polynomial identity `B(z) == sigma(z) + z^T Q z` |
| Size Class | Its supplied Gram matrix admits an exact rational $Q = L D L^\top$ ($D \ge 0$) factorization and satisfies the monomial-expanded polynomial identity `B(z) == sigma(z) + z^T Q z` |

Each certificate undergoes:

1. Gram matrix and explicit target polynomial (`target_constant`, `target_diagonal`) parsing
2. Exact reduced-rational (`Rational128`) $Q = L D L^\top$ ($D \ge 0$) positive semi-definiteness verification (complemented by floating-point Cholesky diagnostics)
3. Exact monomial-by-monomial polynomial expansion verifying `B(z) - sigma(z) == z^T Q z` (`verify_exact_polynomial_identity`)
4. Artifact generation as Rust `const` values and JSON soundness reports

The task files contain dimensions, budgets, target coefficients, and Gram matrices, but no mechanical proof binding those variables to live Rust allocator or concurrency state. The checks therefore validate genuine exact SOS polynomial identities on the supplied task artifacts, not end-to-end theorem proofs of the named system invariants (`crates/frankenlibc-membrane/artifacts/sos/*.task`, `build.rs::verify_exact_polynomial_identity`).

### Build-Time Memory-Model Barrier Audit

The same `build.rs` scans source files for atomic operations and verifies minimum barrier coverage:

| Source file | Expected atomic sites | Domain |
|---|---:|---|
| `ptr_validator.rs` | 4 | TSM |
| `arena.rs` | 2 | TSM |
| `tls_cache.rs` | 2 | TSM |
| `config.rs` | 15 | TSM |
| `metrics.rs` | 2 | TSM |
| `pthread/cond.rs` | 29 | futex |
| **Total minimum** | **20+** | |

If any source file has fewer matching atomic sites than expected, the build fails. This catches a decrease in the selected syntactic inventory; it does not establish that each counted ordering is correct or that every required barrier is present.

### ABI Build Script

The ABI manifest selects `crates/frankenlibc-abi/build_elf.rs`, which runs the existing `build.rs` policy checks. For Linux x86_64 interpose builds it also supplies `version_scripts/fromfp.map` version nodes for the C23 `fromfp` exports and the corresponding linker handling. This is distinct from applying the full `libc.map` to every default interpose export.

---

## Performance Model

libc is on the hot path of nearly every process. The project stages work so cheap, high-signal checks happen first and expensive reasoning is reserved for cases that deserve it.

Validation ordering rationale:

1. Trivial null / immediate-fail checks
2. Thread-local cache before global metadata
3. Bloom-style plausibility before expensive ownership lookup
4. Arena and integrity validation once plausibility is established
5. Bounds and policy checks once the object is believed to be real

The ordering preserves three properties:

- Fast paths stay fast
- Suspicious paths get deeper scrutiny
- Hardened mode costs more only when the extra scrutiny is justified

### Targets

| Operation | Target |
|---|---|
| Strict mode membrane overhead | < 20 ns/call |
| Hardened mode membrane overhead | < 200 ns/call |
| Null check (fast exit) | ~1 ns |
| TLS cache lookup | ~5 ns |
| Bloom filter check | ~10 ns |
| Arena lookup | ~30 ns |
| Fingerprint check | ~20 ns |
| Canary check | ~10 ns |
| Bounds check | ~5 ns |

### Perf Gates

`scripts/check_perf_baseline.sh` and `scripts/check_perf_regression_gate.sh` enforce a budget against rolling baselines. `FRANKENLIBC_PERF_MAX_REGRESSION_PCT` (default 15%) sets the allowed regression headroom. Overloaded hosts are detected and skipped via `FRANKENLIBC_PERF_MAX_LOAD_FACTOR` (default 0.85) to keep perf evidence trustworthy.

---

## Replacement Strategy

FrankenLibC is deliberately staged.

| Stage | Meaning |
|---|---|
| **L0 — Interpose only** | Achieved baseline; `LD_PRELOAD` deployment with host glibc still in the process |
| **L1 — Hardened interpose** | Current declared level for `LD_PRELOAD` over host glibc. Hardened startup timing blocks fresh qualification. |
| **L2 — System-Ready** | All replacement-blocking gates green; ready to ship a non-preload artifact |
| **L3 — Standalone** | Fully standalone `libfrankenlibc_replace.so`; no host-glibc deployment dependency |

To check whether the published counts and claims agree, use the bounded scope. To inspect what still blocks full replacement, run the full check.

```bash
bash scripts/check_claim_reconciliation.sh target/conformance/bounded.json --scope bounded
bash scripts/check_claim_reconciliation.sh target/conformance/full.json --scope full \
  --markdown target/conformance/full.md
```

The optional Markdown report uses the same observations as the JSON. Both scopes support it. Exit code 1 means the claim failed. Exit code 2 indicates a runner or input error.

The full check reads existing evidence without launching builds or package trials. Select the measured interposer with `FLC_GENTOO_RELEASE_LIBRARY`, its package campaign with `FLC_GENTOO_RELEASE_DATA`, and the two measured standalone libraries with `WS8_E2E_X86_ARTIFACT` and `WS8_E2E_AARCH64_ARTIFACT`. Inspect `full_claim.checks` for missing evidence and replay commands. The reader still lacks independent execution checks for several goals, including the installed soak and terminal tooling. Those goals remain incomplete even when their tracking issues are closed.

To run the controller probes during a full check, set `FLC_CLAIM_RECON_ROUTING_FIXTURES` as well. This opts into executing the selected interposer in fresh child processes. Use the directory containing the RCH-built `fixture_routing_influence/` and its build receipt. For example, after running `scripts/check_runtime_math_routing_influence_e2e.sh`, set `run` to the directory printed after “Routing observations” and use its `build` directory. If you reused an existing RCH build, use that directory instead.

```bash
FLC_GENTOO_RELEASE_LIBRARY="$interposer" FLC_CLAIM_RECON_ROUTING_FIXTURES="$run/build" \
  bash scripts/check_claim_reconciliation.sh target/conformance/routing-claim.json \
    --scope full --markdown target/conformance/routing-claim.md
```

Inspect `full_claim.checks.controller_influence.routing` for the individual string, socket and file-read trials, paired glibc measurements and the private run log. Only a matching current release build can earn credit. Bounded checks never run these probes.

The symbol taxonomy is what makes this staged model legible:

- `Implemented` + `RawSyscall` symbols apply to both artifacts.
- `WrapsHostLibc` + `GlibcCallThrough` + `Stub` symbols apply to `Interpose` only.

In `support_matrix.json`, 4,073 `Implemented` and 409 `RawSyscall` rows comprise 94.5% of the classified surface. The remaining 262 rows are host-backed `WrapsHostLibc` entries. The matrix lists zero `GlibcCallThrough` and zero `Stub` rows (`status_invalid = 0`). Integrated L1 interpose graduation was verified under `bd-rc0923-epic-eeuy4f.47` (resolved).

### Today

- Interpose shared library exists; the committed curated-workload result is the checked 2026-12-11 snapshot described above (`run 20261211T232700Z-rc34`)
- Host glibc is still part of the deployment story because the shipping artifact is interpose-first
- Support taxonomy is machine-checked and separates native rows from host-backed L1 interpose rows
- Hardened mode and verification flows are live on explicitly wired paths

### Next

- Keep the classified surface clean while closing broader preload, hardened-mode, and artifact-packaging gaps
- Tighten replacement gates so "replace-ready" is mechanically enforced
- Keep the L1 objective evidence current while burning down standalone L2/L3 host-delegation blockers (`bd-reality-202609-lx578q.6`)

### End state

- Standalone replacement artifact exists as a real product
- The project makes stronger deployment claims without hand-waving over host dependencies

---

## Subsystem Status Dashboard

Qualitative summary; numeric truth lives in `support_matrix.json` and the maintenance reports.

| Subsystem | Current state | What's there today | Main gap |
|---|---|---|---|
| `string` | Strong native ownership | Full classified surface, hardened single-pass kernels, tracked-region bound sweep, internal-alias differentials | Continued metamorphic and fuzz coverage expansion |
| `stdio` | Native end-to-end | Full printf engine, scanf, FILE I/O, `_IO_*` internals, memstreams, vis() family | Edge-case stress closure |
| `malloc` | Converged core substrate + interpose host fallback | Strict small allocations execute `frankenlibc-core/src/malloc/{size_class,thread_cache}` (`FixedMagazine<31>`, `SlabBumpCursor`) over segments with host fallback for large/overflow/unknown interpose pointers; hardened `AllocationArena` runs zero-host `2 MiB`-aligned superblocks (`slab.rs`), `FixedMagazine<63>`, and size-partitioned `LargeAllocator` native `mmap` cache (`0` host `memalign`/`free` calls). Bootstrap/reentry fallbacks remain separate | Strict large/overflow standalone replacement and residual framing reduction (`bd-dcrhgl`, `bd-65p87u`) |
| `pthread` | Mixed native + host-backed | Native mutex/condvar/rwlock paths; thread creation, join, and cancellation use host NPTL by default under preload | Native lifecycle/cancellation and stress closure |
| `resolver` | Native resolver with bounded NSS coverage | Numeric, `/etc/hosts`, nsswitch `hosts:` ordering, native UDP/TCP DNS, CNAME/PTR, multi-address addrinfo, IDNA, b64 | NSS module breadth and policy/concurrency closure (`bd-rc0923-epic-eeuy4f.19`) |
| `locale` | Native bootstrap | C/POSIX, `setlocale`, `localeconv`, `nl_langinfo`, ctype/wchar locale variants, catgets | Full localedata breadth |
| `iconv` | Broad native codec engine | About 300 `Encoding` variants, `//TRANSLIT`/`//IGNORE`, and a per-codec scope ledger; generated tables dominate source size | Per-codec conformance and deterministic table-generation closure |
| `loader / dlfcn` | Phase-1 native + host-backed interpose | Main-program handles plus self-contained pathname ELF64 DSO `dlopen`/`dlsym`/`dlclose`; native `dlerror`; host-backed `dladdr` / `dl_iterate_phdr` metadata in interpose builds | Dependency-loading, constructors, TLS, and broader replacement loader closure |
| `startup` | Phase-0 native | `__libc_start_main`, init/fini array order proofs, errno TLS isolation proof, atexit order proof | Full `csu`/TLS init-order hardening for replacement |
| `runtime_math` | Mode-dependent live code | ~71 modules; hardened profiles reach many controllers while strict hot paths can bypass the kernel; build-time supplied-matrix consistency checks, snapshot goldens, linkage checks | Continued integration and proof-quality closure |

### Hard-Parts Truth Table

- `startup`: `IMPLEMENTED_PARTIAL` — fixture-backed phase-0 startup path and native snapshot capture (`__frankenlibc_startup_snapshot`) are exported while support-taxonomy rows remain host-backed for `__libc_start_main` and `__frankenlibc_startup_phase0`. Deferred scope: full native `csu`/TLS init-order hardening and secure-mode closure campaign.
- `threading`: `IN_PROGRESS` — implemented scope: runtime-math threading routing and selected pthread semantics are live, including lifecycle and rwlock native routing. Deferred scope: close lifecycle/TLS stress beads.
- `resolver`: `IMPLEMENTED_PARTIAL` — numeric, files, and native DNS lookups plus native addrinfo-list disposal are implemented; `getaddrinfo`, `getnameinfo`, and `freeaddrinfo` remain host-backed in the support taxonomy while installed NSS modules are loaded through the host bridge. Deferred scope: NSS breadth, policy/concurrency closure, and full retry/cache/poisoning hardening campaign.
- `nss`: `IMPLEMENTED_PARTIAL` — passwd/group reentrant APIs and `_nss_files_*` have native rows while primary lookup APIs remain host-backed in `pwd_abi`/`grp_abi`, and configured hosts modules share source-order/status actions across `getaddrinfo`, `getnameinfo`, and legacy hostent APIs via `gethostbyname4_r`, `gethostbyname3_r`, `gethostbyname2_r`, `gethostbyname_r`, and `gethostbyaddr2_r`/`gethostbyaddr_r`. Deferred scope: standalone module support plus NSS concurrency/cache-coherence closure under `bd-rc0923-epic-eeuy4f.19`.
- `locale`: `IMPLEMENTED_PARTIAL` — implemented scope: bootstrap `setlocale`/`localeconv` C/POSIX path. Deferred scope: catalog, collation, and transliteration parity expansion.
- `iconv` (`IMPLEMENTED_PARTIAL`) has native `iconv_open`, `iconv`, and `iconv_close` with about 300 `Encoding` variants. Remaining work includes per-codec conformance, reconciling `tests/conformance/iconv_codec_scope_ledger.v1.json` with the runtime, and deterministic table generation.

---

## Why This Is Useful In Practice

| Scenario | Why FrankenLibC helps |
|---|---|
| Legacy C/C++ binaries | `LD_PRELOAD` lets you experiment without relinking the program |
| Security testing | Hardened mode exposes and constrains unsafe behavior that would otherwise corrupt memory silently |
| Compatibility research | The support matrix and reality reports make symbol ownership explicit |
| Differential verification | The harness compares FrankenLibC behavior against host glibc fixture packs |
| Replacement-library R&D | The taxonomy and gating model support gradual movement from interpose to standalone |
| Observability and evidence | Structured reports and maintenance artifacts make the project auditable, not anecdotal |
| Memory-safety experiments at the libc edge | The TSM is a real, instrumentable membrane — not a wrapper around something else |

FrankenLibC treats libc replacement as a staged engineering problem with explicit measurements, evidence, and safety goals.

---

## Hard Parts

The remaining hard areas are difficult for real systems reasons, not because they were forgotten:

| Hard part | Why it is hard |
|---|---|
| Full dynamic loader (`dlfcn` L2/L3) | Dynamic linking and symbol resolution are globally coupled to process behavior |
| Long-tail pthread closure | Concurrency bugs are subtle and ABI compatibility matters at the scheduling and lifecycle level |
| Full locale breadth | Locale behavior is wide, stateful, and historically intricate |
| Full iconv breadth | Codec coverage is a large-scale data and semantics problem |
| Full startup/bootstrap closure for replacement | Initialization order is unforgiving and tightly coupled to platform assumptions |
| Full standalone replace artifact | Removing the last host-glibc deployment dependencies is a product milestone, not just a symbol-count milestone |
| Multi-arch beyond x86_64 + aarch64 | Each architecture is its own obligation matrix and dispatch surface |

---

## Limitations

- The current shipping artifact is the **interpose** shared library, not a fully standalone libc replacement.
- The deployment model is `LD_PRELOAD`; setuid/setgid binaries are out of scope because the kernel loader ignores `LD_PRELOAD` for them.
- The preload smoke battery (`scripts/ld_preload_smoke.sh`), recorded in `tests/conformance/ld_preload_smoke_summary.v1.json` (`run 20261211T232700Z-rc34`, source `4dc2b366…`), reports 362 pass / 0 fail / 4 optional skips / 0 xfail across strict and hardened modes, though strict-mode short-process wall ratios remain sensitive to machine load. See `docs/planning/COMPATIBILITY.md` for workload status details.
- Hardened signal-handler bounds clamping is now active for `memcpy`/`memmove`/`memset`/`strcpy`/`strncpy`/`strlen`/`strnlen` via the lock-free, allocation-free, syscall-free fast path (`ValidationPipeline::remaining_async_signal_safe` using the `PageOracle` bitmap, lock-free signal shadow ring, `try_read` shard lookup, and header lifecycle-sentinel verification; `tests/integration/fixture_signal_hardened_clamp.c`). However, `free()` on a foreign pointer inside a signal handler still falls through to the host allocator so an interrupted frame holding arena locks or a pinned reclamation epoch cannot deadlock (bd-na6ede).
- Hardened mode is fixture-and-oracle-verified for the defined healing taxonomy; that is not a blanket production-readiness claim for arbitrary workloads.
- Performance: strict-mode overhead is budgeted at < 20 ns/call and hardened-mode at < 200 ns/call; perf gates measure rather than assume, and regressions surface in `scripts/check_perf_regression_gate.sh`.
- The README summarizes current reality; canonical truth lives in generated reports and gates.
- Linux x86_64 is the primary target; aarch64 is supported via cross-compile gates; other architectures are out of scope for v0.1.

---

## Troubleshooting

### `LD_PRELOAD` does nothing

Check that you built the ABI crate in release mode and are pointing at the actual `.so`:

```bash
test -f target/release/libfrankenlibc_abi.so
file target/release/libfrankenlibc_abi.so
```

### `cargo` fails because the toolchain is wrong

This repo uses Rust nightly:

```bash
rustup toolchain install nightly
rustup override set nightly
```

### A README claim and a machine artifact disagree

Trust the machine artifact. The most useful canonical files are:

- `support_matrix.json`
- `tests/conformance/support_matrix_maintenance_report.v1.json`
- `tests/conformance/runtime_env_inventory.v1.json`
- `tests/conformance/reality_report.v1.json`

### Hardened mode does not appear to log anything

Set a writable regular-file path explicitly. The file can include healing decisions, denials, runtime diagnostics and a final summary. Missing records alone cannot establish that the run was clean.

```bash
FRANKENLIBC_LOG=/tmp/franken.jsonl \
FRANKENLIBC_MODE=hardened \
LD_PRELOAD="$PWD/target/release/libfrankenlibc_abi.so" /bin/echo test
cat /tmp/franken.jsonl
```

### Runtime log accounting

Use an isolated directory containing all the runtime logs for **one private fork tree**.
Supply every PID from an independent observer such as a test runner, including children
that emitted no events. For example, for a parent and one child with known PIDs, run

```bash
python3 scripts/gentoo/analyze-logs.py "$log_directory" --json-only --require-complete \
  --expected-pid "$parent_pid" --expected-pid "$child_pid"
```

Read `runtime_accounting.exact` only when `complete` is true. Otherwise `exact` is
`null` and `--require-complete` exits nonzero. `processes` lists local counter deltas,
observed rows and issues by PID. No summary means unknown local activity. A quiet
child with a valid summary can have zero local repairs. The ordinary `events` histogram
counts visible rows even on incomplete runs.

* **Counter scope.** Flat `exit_summary` counters retain their cumulative values.
  For `counter_scope=image` the `counter_baseline` values are zero. For `fork` they
  are the child's inherited copy before reopening the sink, with `counter_parent_pid`
  identifying its parent. Subtract each field independently, including `seq`. A
  different thread may have been partway through an update at fork. Sequences order
  attempts within a PID and include the summary itself. `runtime_log_written_records`
  counts successful writes before the summary, including runtime diagnostics.
* **Outcomes.** `total_heals` and the seven action counters count attempts. For
  `event=repair` the `outcome` distinguishes a repair decision (`repair`), policy
  refusal (`deny`) and observation (`observe`). A decision cannot prove a later
  store completed. Separate `event=deny` rows correspond to the ABI `denials` counter.
* **Loss.** `runtime_log_dropped_records` includes rate limiting (including contention),
  admission clock failures, formatting failures and failed writes. The
  `runtime_log_rate_limited_records`, `runtime_log_admission_clock_failures` and
  `runtime_log_write_failures` subsets explain drops. `runtime_log_short_writes`
  is already included in write failures. `runtime_log_open_failures` counts failed
  opens and `healing_log_reentry_drops` counts skipped healing logs separately.
  Any loss or inconsistent count prevents an exact result. The summary bypasses
  the rate limit but its own write can fail.
* **Lifetime.** Threads share one process's counters. Private `fork`, `forkpty` and
  `daemon` children can reopen a rotated path while the parent keeps the old inode.
  Include both files (`.jsonl`, `.log` and `.jsonl.pre_fork` are scanned). Failed
  reopen can leave the inherited descriptor live. Shared file tables (`CLONE_FILES`)
  do not imply shared counters. Separate processes sharing memory (`CLONE_VM`),
  `_Fork` and raw clone paths lack a reliable private baseline. Detected ownership
  mismatches yield `unattributed`. These and legacy summaries cannot certify totals.
  Successful `exec` replaces the image, and `_exit` and fatal signals can skip
  finalizers entirely. Exclude exec, PID reuse, shared-VM processes and unobserved
  lifetimes before supplying the inventory. A PID list alone cannot reveal an
  earlier silent image or a child omitted by the observer.

### A drift gate fails after touching symbol classifications

You probably updated code or `support_matrix.json` without refreshing a canonical artifact:

```bash
bash scripts/check_support_matrix_maintenance.sh
```

### A `cli_contract` meta-gate fails after editing a harness subcommand

Re-run the manifest meta-gates and inspect the failing assertion:

```bash
cargo test -p frankenlibc-harness --test cli_contract_manifest_paired_gate_file_test
cargo test -p frankenlibc-harness --test cli_contract_manifest_jsonl_required_fields_unique_test
```

Compare the failing command's name and flags with the [harness CLI reference](#harness-cli-reference) and its individual manifest. The inventory includes internal commands.

### Build-script matrix / atomic-site check fails

The membrane crate's `build.rs` fails if supplied-matrix Cholesky verification trips or a selected source file falls below its atomic-site floor. Read the build output; the failing task or file is named. Passing is an artifact-consistency/site-count result, not a proof of the named runtime invariant.

---

## FAQ

### Is FrankenLibC a drop-in replacement for glibc today?

The practical artifact today is `libfrankenlibc_abi.so` used via `LD_PRELOAD`. The current support matrix classifies 94.5% of rows as native/direct-syscall. The committed 2026-12-11 smoke artifact (`run 20261211T232700Z-rc34`) reports 362 passes / 0 fails / 4 optional skips / 0 xfails at source `4dc2b366…`. That result covers the programs in the smoke suite. A fully standalone replacement artifact (`libfrankenlibc_replace.so`) still requires eliminating the host-backed subset and meeting the L2/L3 contracts.

### Does it implement a lot of symbols natively?

Yes. The current matrix classifies **4,744 symbols** across 4,073 `Implemented`, 409 `RawSyscall`, 262 `WrapsHostLibc`, 0 `GlibcCallThrough`, and 0 `Stub` rows. The native subset is 4,482 symbols (94.5%).

### Do the CVE validation scripts prove FrankenLibC would have prevented famous exploits?

They provide targeted evidence for specific bug patterns and synthetic scenarios. That is useful, but weaker than an end-to-end proof against an arbitrary vulnerable upstream build. `LD_PRELOAD` claims do not apply to setuid/setgid binaries, so those cases need a different deployment story.

### What does hardened mode actually do?

It lets the membrane repair or deny unsafe patterns deterministically (clamp size, truncate with NUL, ignore double-free, ignore foreign-free, realloc-as-malloc, return safe default, upgrade to safe variant) while recording structured evidence about what happened.

### Is this a clean-room reimplementation?

Yes. The architecture and implementation are spec-first and verification-driven, not line-by-line glibc translation. Reference glibc source is consulted for behavior, never copied.

### Is the runtime math real code or just naming theater?

Real code. `crates/frankenlibc-membrane/src/runtime_math/` is ~71 modules with live hardened-mode execution paths, snapshot goldens, linkage checks, and decision recordings; strict hot paths can bypass the kernel. The build performs supplied-matrix Cholesky consistency checks, while machine-checked theorem work remains future scope.

### Should I trust the README or the generated reports?

The generated reports. This README is orientation; the source of truth is `support_matrix.json`, `tests/conformance/*.json`, and harness CLI output.

### Why not just use musl?

musl solves a different problem. FrankenLibC is preserving a glibc-shaped compatibility story while adding safety, classification, and staged replacement machinery.

### Why not just use ASan or UBSan?

Sanitizers are development instrumentation; they catch bugs during testing and require recompilation. FrankenLibC is aimed at boundary-level safety and observability for deployed binaries and replacement-libc research, without requiring source access or relink.

### Why not just harden malloc and stop there?

Because libc risk is broader than allocation. String APIs, stdio, resolver paths, locale/iconv, threading, startup, and loader behavior all matter, and they all share the same membrane substrate here.

### Why are there so many JSON and JSONL artifacts?

Because the project is building machinery to reconcile implementation claims, evidence, and release readiness. The 282 completion-contract files and 69 CLI-contract files are useful bookkeeping, while `scripts/check_closure_gate.sh` enforces executable post-cutoff closure receipts (`bd-rc0923-epic-eeuy4f.51`); pre-cutoff historical closure binding remains bounded rather than retroactive.

### What does "native coverage" actually mean?

It means the share of symbols in `support_matrix.json` classified as `Implemented` (native Rust) or `RawSyscall` (direct Linux syscall). The current count is 4,482 / 4,744, or 94.5% native. The remaining surface includes 262 host-backed `WrapsHostLibc` rows, zero opaque `GlibcCallThrough` rows, and zero explicit `Stub` rows.

### What's the difference between "interpose" and "replace"?

The **interpose artifact** (`libfrankenlibc_abi.so`) is loaded with `LD_PRELOAD` alongside host glibc; the kernel still loads host glibc and FrankenLibC intercepts the symbols that programs call. The **replace artifact** (`libfrankenlibc_replace.so`, planned) would be the only libc in the process, with no host glibc loaded at all. Replace is gated by L2/L3 promotion contracts.

### How is `errno` thread-local?

Via `thread_local! { static ERRNO: Cell<i32> = ... }`. `__errno_location()` returns the pointer to the current thread's cell. The L1 CRT proof rows include explicit `errno_tls_isolation` evidence.

### What's the rule on `unsafe`?

| Crate | Policy |
|---|---|
| `frankenlibc-core` | `#![deny(unsafe_code)]` (`425` `#[allow(unsafe_code)]` / `#![allow(unsafe_code)]` attributes across `11` explicit syscall/pthread/RCU/SIMD/termios boundary files with `// SAFETY:` comments) |
| `frankenlibc-membrane` | `#![deny(unsafe_code)]` (arena/fingerprint modules `#[allow(unsafe_code)]` with `// SAFETY:` per block) |
| `frankenlibc-abi` | `#![allow(unsafe_code)]` (the ABI boundary is inherently unsafe; entrypoints mix membrane-gated delegation, raw syscalls, local ABI logic, and host-backed wrappers) |
| `frankenlibc-harness` | `#![forbid(unsafe_code)]` |
| `frankenlibc-bench` | `#![allow(unsafe_code)]` (benchmarks call `extern "C"`) |
| `frankenlibc-fuzz` | `#![allow(unsafe_code)]` (fuzz harnesses call `extern "C"`) |

Unsafe is permitted only in explicitly documented boundary modules. The TSM adds validation and repair on the entrypoints wired to it; bootstrap, strict fast paths, raw syscalls, and host-backed wrappers retain their own safety obligations.

---

## How LD_PRELOAD Interposition Works

`LD_PRELOAD` puts FrankenLibC ahead of ordinary shared library dependencies in the Linux dynamic linker's search order. A dynamically linked call such as `malloc` can then resolve to FrankenLibC. Inlined operations, local bindings and symbol versions can affect which implementation runs. The support matrix classifies 94.5% of rows as native. Host fallback paths remain in `startup_abi.rs` and `host_resolve.rs`.

FrankenLibC is usable for many experiments without relinking: same binary, same kernel, same filesystem, different libc implementation behind the ABI boundary.

Limitations of interposition:

- Functions called internally within glibc (where the linker has already bound the symbol) are not intercepted
- Some startup-critical paths run before `LD_PRELOAD` takes effect
- `LD_PRELOAD` is ignored for setuid/setgid binaries (kernel security policy)
- The interpose library must export symbols with the correct version tags

The standalone replacement link requests symbol versions from `crates/frankenlibc-abi/version_scripts/libc.map`. The resulting shared library can still contain unversioned definitions. The static archive has no dynamic symbol table. Default `cargo build -p frankenlibc-abi --release` runs `crates/frankenlibc-abi/build_elf.rs`, which supplies `version_scripts/fromfp.map` for the C23 `fromfp` version nodes on Linux x86_64 interpose builds while specific symbols carry explicit `.symver` assembly bindings.

---

## Subsystem Tour

| Subsystem | Where to look | What it covers |
|---|---|---|
| String / memory | `crates/frankenlibc-core/src/string/` and `crates/frankenlibc-abi/src/string_abi.rs` | `mem*`, `str*`, hardened single-pass kernels, internal-alias differentials |
| Stdio | `crates/frankenlibc-core/src/stdio/`, `crates/frankenlibc-abi/src/stdio_abi.rs`, `crates/frankenlibc-abi/src/io_internal_abi.rs` | File streams, buffered I/O, `_IO_*` internals (now natively implemented) |
| Allocator + pointer safety | `crates/frankenlibc-core/src/malloc/` + `arena.rs` / `fingerprint.rs` / `ptr_validator.rs` in membrane | Allocator behavior, ownership tracking, corruption detection |
| Threading | `crates/frankenlibc-core/src/pthread/` and `crates/frankenlibc-abi/src/pthread_abi.rs` | Native pthread entrypoints, futex-backed sync primitives, lifecycle |
| Resolver / networking | `resolv/`, `inet/`, `socket_abi.rs`, `resolv_abi.rs`, `inet_abi.rs` | DNS bootstrap, network-facing ABI surface |
| Locale + iconv | `locale/`, `iconv/`, `locale_abi.rs`, `iconv_abi.rs` | Locale setup, conversion, internationalization |
| Runtime math | `crates/frankenlibc-membrane/src/runtime_math/` | Risk, control, anomaly detection, certified safety, runtime decision kernels |
| Verification harness | `crates/frankenlibc-harness/` | Fixture verification, reports, evidence compliance, snapshots |

### If you only read four code areas

1. `crates/frankenlibc-abi/` — what the world sees
2. `crates/frankenlibc-membrane/` — where safety is enforced
3. `crates/frankenlibc-core/` — where libc behavior actually lives
4. `crates/frankenlibc-harness/` — how we prove what we claim

That sequence mirrors how the project itself works: claimed surface → ABI boundary → safety substrate → semantic kernels → verification and drift control.

---

## Suggested Reading Order

1. `README.md` (this file)
2. `AGENTS.md` — repo operating rules and architectural expectations
3. `support_matrix.json` — per-symbol classification
4. `crates/frankenlibc-abi/`
5. `crates/frankenlibc-membrane/`
6. `crates/frankenlibc-core/`
7. `crates/frankenlibc-harness/`
8. `tests/conformance/`
9. `scripts/check_*.sh`

---

## Packaging Contracts

- Release interpose artifact: `cargo build -p frankenlibc-abi --release` produces `target/release/libfrankenlibc_abi.so`
- Planned standalone replace artifact: `libfrankenlibc_replace.so` (L2/L3 milestone)
- Interpose deployment: `LD_PRELOAD=target/release/libfrankenlibc_abi.so <program>`
- Hardened interpose: `FRANKENLIBC_MODE=hardened LD_PRELOAD=… <program>`
- `Implemented` + `RawSyscall` symbols apply to both artifacts.
- `WrapsHostLibc` + `GlibcCallThrough` + `Stub` symbols apply to `Interpose` only.

Release-claim coherence is enforced by `scripts/check_release_gate.sh` and the L1 dashboard freshness gate.

---

## How To Evaluate Current Maturity

Do not rely on adjectives in the README. Use the artifacts.

| Question | Where to look |
|---|---|
| How much of the classified surface is native? | `support_matrix.json` and `tests/conformance/reality_report.v1.json` (94.5% in the checked taxonomy) |
| Is a symbol really implemented or still delegated? | `support_matrix.json` |
| Does the repo still reconcile code and docs? | `bash scripts/check_support_matrix_maintenance.sh` |
| Does interposition work on actual programs? | `bash scripts/ld_preload_smoke.sh` |
| Does hardened mode have explicit evidence paths? | `verify-membrane` harness output and JSONL evidence |
| Are release claims internally coherent? | `bash scripts/check_release_gate.sh` and `bash scripts/check_closure_contract.sh` |

Fast maturity check:

```bash
bash scripts/check_support_matrix_maintenance.sh
bash scripts/check_c_fixture_suite.sh
TIMEOUT_SECONDS=10 bash scripts/ld_preload_smoke.sh
bash scripts/check_release_gate.sh
```

---

## Verification Artifact Catalog

| Artifact | Role |
|---|---|
| `support_matrix.json` | Per-symbol source of truth for implementation taxonomy |
| `tests/conformance/reality_report.v1.json` | Generated snapshot of classified symbol state |
| `tests/conformance/support_matrix_maintenance_report.v1.json` | Canonical maintenance snapshot |
| `tests/conformance/support_semantic_overlay.v1.json` | Semantic overlay distinguishing full vs no-op / fallback / bootstrap / unsupported / proof-gap contracts |
| `tests/conformance/docs_semantic_claims.v1.json` | Claim-field contract enforcing README/FEATURE_PARITY discipline |
| `tests/conformance/fixtures/` | Host-libc fixture corpus for differential verification |
| `tests/conformance/c_fixture_spec.json` | Integration-fixture coverage contract |
| `tests/conformance/runtime_env_inventory.v1.json` | Machine-generated inventory of documented `FRANKENLIBC_*` env vars |
| `tests/conformance/iconv_codec_scope_ledger.v1.json` | Locked iconv phase-1 scope |
| `tests/conformance/ld_preload_smoke_summary.v1.json` | Canonical curated smoke summary |
| `tests/conformance/*completion_contract*.json` | 282 heterogeneous evidence/receipt artifacts; not universal closure proof |
| `tests/conformance/*_cli_contract.v1.json` | Per-subcommand harness CLI contracts |
| `tests/runtime_math/golden/` | Runtime-math golden snapshots |
| `target/conformance/*.json` / `*.jsonl` | Generated local evidence from harness runs |

The artifacts fall into three categories:

- **Claims** about what exists
- **Evidence** about what happened
- **Gates** that compare the two

Keeping those categories separate is what makes the repo legible.

---

## Why Memory Safety at the libc Boundary

libc is the wrong layer for "just trust the caller" and a uniquely good layer for instrumentation.

It is the wrong layer for trust because:

- C compilers cannot enforce memory safety on the operands the caller hands them, and that ignorance is what libc inherits.
- Allocation, string, stdio, and threading are the entry points where *most* memory-safety bugs surface, even when the underlying bug originated elsewhere.
- libc routines are ubiquitous in third-party binaries you do not control, and you cannot patch the C source out of existence.
- Long-lived process state (stdio buffers, allocator metadata, TLS slots, signal handlers, locale globals) makes corruption silently compound across calls.

It is a uniquely good layer for instrumentation because:

- The ABI shape is stable, well-documented, and survives across decades of binaries.
- Every nontrivial Linux program crosses it.
- It is close enough to real behavior to matter, yet abstract enough to instrument systematically.
- `LD_PRELOAD` gives you an immediate, reversible deployment story for experiments and security research.
- The boundary is a natural fingerprint point: pointers, sizes, fds, modes, and contexts all flow through it.

FrankenLibC's position is straightforward: if the ABI boundary is where the ambiguity is most concentrated, that is the right place to spend safety budget. The TSM is the engineering expression of that position.

---

## Engineering Principles

These principles are explicit, not implicit. Every decision in the repo defers to them.

1. **ABI is the contract.** Symbol names, calling conventions, version tags, `errno`, modes, secure-mode classification, and process-level semantics are *the* deliverable. Anything that breaks the contract gets backed out, no matter how clever.
2. **Make validation coverage explicit.** A membrane-gated path validates before its protected operation. Current coverage is path- and mode-specific; strict compatibility paths may bypass the full pipeline and must be documented as such.
3. **Repairs are deterministic.** Hardened mode never "tries something different" — it picks the prescribed healing action for the (family, condition) pair every time. Replay is a property, not an aspiration.
4. **Evidence is mechanical, not social.** Claims that cannot be cited from a generated artifact under `tests/conformance/` are not load-bearing. The `docs_semantic_claims.v1.json` claim-field contract enforces this for README and FEATURE_PARITY prose.
5. **Fail closed where a gate exists.** Drift, missing evidence, stale source pins, or claim/evidence disagreement should fail the responsible gate. Because historical coverage is incomplete, an unverified claim remains unproven rather than being promoted by prose.
6. **No tech debt.** No backwards-compatibility shims, no wrapper-around-wrapper layers, no `_v2` files. We are pre-1.0; the right way is the only way.
7. **Clean-room, not transliteration.** Behavior is driven by spec, fixtures, and verification artifacts. Reference glibc is consulted; never copied.
8. **No scripted bulk edits.** Every refactor is manual or routed through parallel subagents that understand the change. Regex-based source rewrites are banned because they create more correctness problems than they solve.
9. **Developer transparency.** Contributors write normal Rust APIs and policy tables. The heavy math machinery compiles to compact deterministic guards in the hot path; theorem-proving stays offline.
10. **One bead, one outcome.** Implementation work is anchored to a `bd-*` issue and closes on cited executable evidence. Post-cutoff (`2026-10-15T00:00:00Z`) closure receipts are enforced by `scripts/check_closure_gate.sh` (`bd-rc0923-epic-eeuy4f.51`), while pre-cutoff legacy closures remain bounded rather than retroactively proven by status alone.

These principles are why the project has so many JSON artifacts, so many gates, so much fixture work, and so few wrappers.

---

## Inside the Validation Pipeline

When an entrypoint invokes full pointer validation, each membrane stage has a specific job, cost target, and failure mode. The sequence below is the membrane design, not a statement that every exported ABI call executes every stage.

### Stage 0 — Runtime Policy Decision

`runtime_policy::decide()` returns `(SafetyLevel, RuntimeDecision)` on ABI paths that consult it. Startup, strict mode and selected families can take a passthrough path. The caller uses the following fields to decide what to validate and what evidence to record.

- `MembraneAction` ∈ `{ Allow, FullValidate, Deny, Repair(action) }`
- `ValidationProfile` ∈ `{ Fast, Full }`
- Policy ID, risk upper bound in parts per million and evidence sequence number (zero for unsampled decisions)

`ApiFamily` enumerates 20 call-site contexts as declared in `crates/frankenlibc-membrane/src/runtime_math/mod.rs`: `PointerValidation`, `Allocator`, `StringMemory`, `Stdio`, `Threading`, `Resolver`, `MathFenv`, `Loader`, `Stdlib`, `Ctype`, `Time`, `Signal`, `IoFd`, `Socket`, `Locale`, `Termios`, `Inet`, `Process`, `VirtualMemory`, `Poll`. The policy may choose different validation depths per family, since the cost-of-error and cost-of-overhead trade off differently for, say, `Allocator` vs `Time`.

### Stage 1 — Null Check (~1 ns)

Catches the highest-frequency, lowest-cost failure: a null pointer where one is illegal. Fast-exits with the family-specific error contract (`EINVAL`, `EFAULT`, `NULL` return, `errno` set, or `Deny`).

### Stage 2 — TLS Validation Cache (~5 ns)

Each thread carries a 1,024-entry direct-mapped cache indexed by `ptr >> 4` (16-byte granularity, masked by `CACHE_SIZE - 1`), plus four recent allocation ranges. Entries record allocation bounds, `(generation, classification)`, and per-shard cache epochs (`SHARD_EPOCHS: [AtomicU64; 16]`, `Acquire`/`Release`). A warm cache hit avoids the arena lock while still running `validate_live_trailing_canary` on live allocations, and lazy shard-epoch invalidation prevents a freed allocation from producing a stale `Valid` hit. An allocation's header and tail are also rechecked under its arena shard lock within 16 cache hits. Interior-pointer aliases share a budget; interleaved allocations cannot postpone another allocation's check, and an absent or evicted budget forces a check. Neither the epoch check nor the integrity probe protects a later caller access from a concurrent free or identifies an old raw pointer after same-address reuse. The stage timing in this heading is not a measurement of the newly added probes.

### Stage 3 — Bloom Filter (~10 ns)

`crates/frankenlibc-membrane/src/bloom.rs` provides a probabilistic "is this pointer ours?" check. Storage is an atomic `u64` array, so concurrent insertion and query work without locks. Sized for 1,000,000 expected items at 0.1% target FP, with optimal `k = (m/n)·ln(2)` clamped to `[1, 16]`. Zero false negatives by construction. The bloom answer alone is never trusted for ownership; it serves as a *reject early* filter that prevents the much more expensive arena lookup on pointers that clearly aren't ours.

### Stage 4 — Arena / Metadata Lookup (~30 ns)

`crates/frankenlibc-membrane/src/arena.rs` indexes live allocations by 16 shards. The shard is selected by `(addr >> 12) % NUM_SHARDS` (the page-frame number modulo the shard count). Since `NUM_SHARDS = 16` is power-of-two, the modulo compiles to a bit-mask. Per-allocation metadata: `(raw_base, user_base, user_size, generation: u64, SafetyState)`. The arena is the source of truth for ownership and lifetime.

### Stage 5 — Fingerprint Check (~20 ns)

For a hardened-arena allocation, the 24-byte header at `user_base − 24` carries `H = SipHash24(K_hdr, user_base || user_size || generation)` plus generation and size. If a reached check does not match the recomputation, the header has been corrupted (buffer underflow, foreign write, or an outright fake pointer). A targeted forgery is bounded by 2⁻⁶⁴ under the CSPRNG-seeded keyed-hash assumption.

### Stage 6 — Canary Check (~10 ns)

The 8-byte trailing canary at `user_base + user_size` stores `C_tail = SipHash13(K_tail, user_base || user_size || generation || H)` under an independent 128-bit key `K_tail != K_hdr` and is checked on both cold validations and warm `TLS_CACHE` hits. Verification takes the tail location from trusted arena metadata, never from a corrupted header's size. Checked hardened string/memory writes that reach the allocation's final 64 bytes force an immediate integrity recheck, even on a warm cache hit. A mismatch when the check is reached reports that bytes past the allocation end changed, withdraws the usable extent, and invalidates cached aliases. Strict segment/host allocations do not carry this metadata, and an unchecked raw write is not intercepted at the instant it happens.

### Stage 7 — Bounds + Policy Check (~5 ns)

Final per-call check: does the proposed access fit inside `[user_base, user_base + user_size)`? Does the operation respect the current `SafetyState` (e.g., write to a `Readable`-only region is denied)? Does the runtime policy say `Allow` here?

### Decision

The validation pipeline returns a pointer-classification outcome, while the runtime-policy layer can choose `Allow`, `FullValidate`, `Repair`, or `Deny` on calls routed through it. Individual ABI entrypoints decide how those results affect delegation. Hardened callers can apply wired repairs and call `runtime_policy::observe()`; strict hot paths may bypass the kernel entirely. Source-level routing, not this generic diagram, is authoritative.

The ordering is not arbitrary. Stages 1-3 are cheap, can reject early, and remove the bulk of "obviously not ours" cases. Stages 4-6 are more expensive but cryptographically strong. Stage 7 is policy-aware. The oracle ranks stages by posterior-mean exit probability divided by cost—a greedy Weitzman-style index, not Thompson sampling—and re-packs the ordering into a single `u64` (4 bits per stage) every 128 calls.

---

## Allocator: The Math Behind the Geometry

This section describes the core slab/magazine allocator model under `crates/frankenlibc-core/src/malloc/`. The deployed ABI allocator does not currently call that model: strict mode uses the ABI segment allocator with host fallback, and hardened mode uses the membrane arena (`crates/frankenlibc-abi/src/malloc_abi.rs`).

### Why 32 size classes?

Fewer classes waste memory (large internal fragmentation); more classes inflate metadata cost and dilute slab reuse. Industry experience (jemalloc, tcmalloc, mimalloc) converged on ~30-40 classes for general workloads. FrankenLibC's 32 classes follow a piecewise-arithmetic progression: linear within each decade, doubling the step at each decade boundary. The result keeps the *internal* fragmentation per allocation bounded at ~12.5% in the small-class range and ~25% in the large-class range, while preserving slab-level efficiency.

### Slab geometry

| Property | Value |
|---|---|
| Slab size | 64 KB |
| Slab header | Page-aligned metadata block |
| Per-slab free list | Compact intrusive linked list |
| Per-slab usage counter | Tracks live count for partial/full classification |

`size_class.rs` declares `PER_OBJECT_OVERHEAD = 64` (fingerprint + canary + alignment padding). The per-class object count is `64 KiB / (size + 64)`: roughly 819 objects per slab at the 16-byte class, 341 at 128 bytes, 40 at 1,536 bytes, and 1 at 32 KiB (which is the LargeAllocator threshold). The free list lives in the unused portion of each object, so the steady-state intrusive overhead beyond the fingerprint and canary is zero.

### Magazine cache eviction policy

Each thread's magazine is a LIFO stack per class. On overflow:

1. Half of the magazine is bulk-transferred to the sharded central allocator
2. The transfer is one atomic batch operation, with no per-object lock acquire
3. The other half remains thread-local

On drain (empty magazine):

1. Half a magazine is bulk-fetched from the central allocator
2. The shard is chosen by thread-affinity hash
3. Affinity reduces contention without requiring strict pinning

The 64-objects-per-class threshold is chosen so that bulk transfers amortize the central-allocator lock acquisition across enough objects that the per-object overhead falls below the membrane overhead budget.

### Large-allocation path (deep dive)

`LargeAllocator` is a parallel allocator just for requests > 32 KB:

- Each allocation is a separate `mmap` with 4096-byte page alignment
- Base address starts at `0x1_0000_0000` to visually segregate the address space
- Tracked metadata: `(base, mapped_size, user_size)`, where `mapped_size` may exceed `user_size` due to page rounding
- `munmap` returns pages directly to the kernel. Retained deallocation metadata does not distinguish an old raw pointer from a new allocation if the same address is mapped again.

### Pre-TLS bump allocator

Bootstrap and reentrant allocations that cannot use the normal or host allocator use a linear bump arena without TLS or allocator locks. Its storage is reserved on first use through a raw anonymous `mmap` using `PROT_NONE` and `MAP_NORESERVE`, then promoted to read/write in 64 KiB granules before the atomic allocation cursor advances. The reservation is 8 MiB in the interposition build and 256 MiB in standalone mode; allocations within it remain until process exit. Exhaustion or a failed permission upgrade falls back to separately tracked, reclaimable overflow mappings.

Untouched reservation pages avoid the writable-data charge that the former static buffer imposed at startup. The full virtual reservation still counts toward `RLIMIT_AS`, and each committed granule needs available `RLIMIT_DATA` and memory budget. Lazy commitment reduces initial data usage; it does not guarantee success under every resource limit.

---

## Generational Arena: Lifecycle State Machine

Every allocation owned by the hardened generational arena moves through this lifecycle:

```
                    alloc()
                      │
                      ▼
                  ┌────────┐
                  │  Live  │ ◄── most operations
                  └────────┘
                      │
                    free()
                      ▼
                  ┌────────┐
                  │ Freed  │ ── generation += 1
                  └────────┘
                      │
              enqueue into shard quarantine
                      ▼
                  ┌──────────────┐
                  │ Quarantined  │ ── physical memory still mapped
                  └──────────────┘   but logically inaccessible
                      │
              quarantine drain
              (when quarantine bytes > QUARANTINE_MAX_BYTES,
               or epoch advances past safe-reclaim threshold)
                      ▼
                  ┌─────────┐
                  │ Recycle │ ── pages or slab slot returned
                  └─────────┘    to the allocator
```

Three properties of this lifecycle matter:

1. **Generation counters identify arena events, not pointer provenance.** Allocation and free advance a `u64` counter (which can wrap). A separately retained old generation can be compared with current metadata, but ordinary C pointers carry only an address. After same-address reuse, address-only lookup returns the new occupant. The arena's quarantine regression test and deterministic reissue model exercise this boundary; they are unit evidence, not a formal proof or a deployed reuse test.
2. **Quarantine residence makes freed state observable to validation.** A retained arena record identifies the allocation as `Quarantined`. That does not intercept direct caller accesses or ABI paths that bypass validation, including strict `memcpy`. The normal hardened copy path separately checks known bounds and can clamp its copy length; this is not an all-path temporal guarantee.
3. **Quarantine draining is bounded across the whole arena.** A free drains its shard's oldest entries while the arena as a whole holds more than `QUARANTINE_MAX_BYTES = 64 MB` or more entries than the controller's depth (arena-wide totals, `arena.rs` `drain_quarantine_into`; gate `quarantine_budget_is_global_across_shards`). Until 2026-10 these limits were applied per shard, so 16 shards could hold ~1 GB. The cap covers quarantined blocks only: live allocations and blocks awaiting deferred reclamation are additional memory.

Arena draining updates metadata under the shard lock. The validation pipeline then retires drained backing blocks through EBR (epoch-based reclamation); its full arena-validation path pins an epoch while reading metadata. That guard ends with validation and does not protect a later caller memory access from a racing free.

---

## Fingerprint Cryptography

Why SipHash-2-4 specifically:

- **Designed for short messages.** Allocation metadata is tens of bytes; this is SipHash's sweet spot.
- **Keyed.** A 256-bit process secret (`32` bytes) is drawn once per process from the Linux kernel CSPRNG via direct `SYS_getrandom` with flags 0 and split into two domain-separated 128-bit keys: `K_hdr` (`bytes[0..16]`) for the 24-byte header hash `H = SipHash24(K_hdr, ...)` and `K_tail` (`bytes[16..32]`, `K_tail != K_hdr`) for the 8-byte trailing canary (`fingerprint.rs`). Short reads and `EINTR` are handled; entropy or memory-protection failure terminates initialization instead of falling back to process identifiers, timestamps, addresses, or `/dev/urandom`.
- **Immutable publication.** Raw syscalls allocate the key page and make it read-only before an atomic pointer publishes it. Concurrent or signal-reentrant initializers discard only their unpublished losing mappings; fork inherits the published keys. Initialization does not depend on an allocator, TLS, or a lock held by an interrupted thread.
- **Fast.** SipHash-2-4 and SipHash-1-3 run in a handful of cycles per 8-byte block on x86_64; the per-call cost stays within the membrane budget. The extra keyed hash and periodic arena checks add work; their end-to-end overhead requires measurement on the actual build and workload. Earlier stage-cost estimates do not qualify this implementation's performance.
- **Strong against differential attacks.** SipHash-2-4 protects the allocation header and SipHash-1-3 authenticates the trailing canary under an independent secret key. The header hashes three 64-bit words and the tail hashes four.

The 24-byte header layout is `[hash:8][generation:8][size:8]`, immediately before the user region:

- The size occupies bytes `p - 8` through `p - 1`, serialized in little-endian order
- The generation binds the current metadata to an allocation lifetime; raw pointers still cannot identify an old lifetime after same-address reuse
- The hash `H = SipHash24(K_hdr, user_base || user_size || generation)` binds size and generation to the user allocation address

Trailing canaries compute `C_tail = SipHash13(K_tail, user_base || user_size || generation || H)` under the independent 128-bit key `K_tail != K_hdr`, replacing the earlier `h XOR 0xDEADBEEFCAFEBABE` affine mask (which leaked the canary whenever an adjacent header hash `H` was read) and the historical `h XOR rotate_left(h, 32)` rank-32 fold. Under CSPRNG key initialization and the SipHash PRF assumption, disclosing `H` gives no advantage in forging `C_tail`. Full header bytes are compared with trusted arena size and generation before the tail is checked, including on `free`. When `free` finds a corrupt header or tail, it still retires the allocation into quarantine; hardened audit records describe withdrawal of its usable extent, not reversal of the earlier corrupting write.

For an undisclosed CSPRNG-seeded key pair `(K_hdr, K_tail)`, a single blind full-word guess has success probability `2⁻⁶⁴` for the header tag and `2⁻⁶⁴` for the trailing canary independently of `H` disclosure. This remains distinct from birthday collisions across many allocations, replay of an intact allocation's metadata, overwriting bytes with identical values, repeated oracle attempts, direct writes outside checked libc calls, bootstrap/signal bypasses, concurrent free, and same-address stale-pointer reuse. A read-only key page is not a secrecy boundary against arbitrary reads or an attacker able to change page protections. Independent keys do not establish a universal `2⁻¹²⁸` allocation-safety bound.

The fingerprint and canary together are a *detection* mechanism, not an *exclusion* mechanism for an attacker who has already achieved arbitrary write. The membrane's job is to make corruption visible, not to make it impossible.

---

## Runtime Mode Resolution: The Bootstrap State Machine

Mode is a process-wide invariant. Once `STRICT` or `HARDENED`, no code path can flip it. The CAS state machine:

```
state ∈ { UNRESOLVED (0), RESOLVING (255), STRICT (1), HARDENED (2), OFF (3) }

  UNRESOLVED ──CAS──► RESOLVING ──read env──► STRICT | HARDENED | OFF
                          │
                          │ (reentrant call during resolution)
                          ▼
                    Passthrough decision returned;
                    bootstrap completes; thread retries.
```

The `RESOLVING` state exists because the very first membrane call during process startup may itself need to allocate, read a TLS slot, or call into stdio, all of which would re-enter the membrane. To avoid deadlock or infinite recursion, the CAS to `RESOLVING` is taken once, and any reentrant call sees `RESOLVING` and returns a safe passthrough decision so the resolving thread can finish reading the environment and complete the CAS to the terminal state.

After the terminal state is reached, every subsequent call observes the resolved mode with a single `Relaxed` atomic load. No further synchronization is needed because the value is now an invariant.

`FRANKENLIBC_MODE` parsing accepts: `hardened`, `repair`, `tsm`, `full` → `HARDENED`. Anything else (including unset, malformed, or unrecognized) → `STRICT`. The conservative default is intentional: a misconfigured environment never silently grants more authority to the membrane.

---

## The Native Syscall Layer

`crates/frankenlibc-core/src/syscall/` contains typed Rust wrappers for every syscall surface FrankenLibC uses. Highlights:

- **Generic dispatch:** `syscall0` through `syscall6` wrap `core::arch::asm!` on x86_64 and aarch64
- **Per-family wrappers:** typed signatures for each syscall family with `errno` extraction (`-EAGAIN` → `EAGAIN`, propagated through `set_abi_errno`)
- **Linux 6.7+:** futex2 (`futex_wake`, `futex_wait`, `futex_requeue`), `process_madvise`, `process_mrelease`, `personality`, `landlock_*`, `io_uring_setup` / `_enter` / `_register`
- **Filesystem:** `statx`, `execveat`, `openat2`, `name_to_handle_at`, `open_by_handle_at`, `fchmodat2`
- **Process:** `pidfd_open`, `pidfd_send_signal`, `pidfd_getfd`, `clone3`
- **Memory:** `mremap`, `mlock2`, `mbind`, `set_mempolicy`, `get_mempolicy`, `memfd_create`
- **Scheduling:** `sched_setaffinity`, `sched_getaffinity`, `sched_setattr`, `sched_getattr`
- **Random / time:** `getrandom`, `clock_nanosleep`, `clock_adjtime`
- **IPC:** `semop`, `msgsnd`, `msgrcv`, `shmat`, SysV ID space tracked through the symplectic-reduction controller
- **Namespaces / mount:** `unshare`, `setns`, `mount`, `umount2`, `move_mount`, `fsopen`, `fsmount`, `fsconfig`

The wrappers are intended to carry explicit safety documentation. The membrane build script does not audit this syscall directory: its atomic-site inventory scans a selected file list and only checks source-pattern counts, not the correctness of wrapper orderings.

As of Phase 9, **zero `libc::syscall` callthroughs remain** in the ABI surface (Epic `bd-h5x`). The library talks to the kernel directly.

---

## Membrane Concurrency Architecture

Each `alien_cs` primitive solves a specific contention shape. Knowing which to reach for is a load-bearing design skill in the membrane.

| Primitive | Use when… | Avoid when… |
|---|---|---|
| **`SeqLock`** | Reads are 100× more common than writes; the protected value is small (one or two cache lines); readers can tolerate retry under writer contention | Writes are frequent; the value is large; readers need wait-freedom |
| **`RCU`** | The protected structure is a long-lived membership graph (e.g., live-allocation index, registered-callback set) read on every call; updates are infrequent and structural | Updates are point-mutations (use `SeqLock` instead); memory cost of versioned copies is unacceptable |
| **`EBR`** | Safe deferred reclamation of any pointer that may still be reachable by a reader; combines with RCU and SeqLock | The cost of a fully grace-period-bounded scheme (e.g., QSBR) is not tolerable |
| **`FlatCombining`** | Many threads contend for the same critical section, and the critical section is short; a single combining thread can do everyone's work in one batch | The work per request is asymmetric; combining doesn't amortize |
| **`htm_fast_path::HtmSite`** | The transaction fits in the CPU's HTM commit budget; conflicts are rare; the fallback path is correct | The architecture lacks HTM (graceful fallback); workload exhibits adversarial conflict patterns |

Unified metrics across all primitives live in `alien_cs_metrics.rs`: contention scores, deadlock-proximity indicators, exit-pressure telemetry, abort rates (for HTM), grace-period durations (for EBR), and combiner throughput (for FC). The runtime math control plane reads these metrics and adapts validation routing accordingly.

The TLS validation cache sits *in front of* these primitives because every membrane call is hot. The primitives handle the cases where the cache misses and global state must be consulted.

---

## Risk Engine Math

Conformal nonconformity scoring without distributional assumptions:

For each incoming pointer `p` with context `(family, size, alignment)`:

```
score(p) = αlign_score(p) + size_score(size) + entropy_score(p)
        capped at 1000
```

- `alignment_score = (6 − log₂(alignment)) × 33`, range `[0, 198]`; penalizes misalignment proportional to how far from `8`-byte aligned the pointer is
- `size_score` = lookup table: `0 → 200`, `> 1 MiB → 250`, `> 64 KiB → 150`, otherwise `clz(size)`
- `entropy_score` = `200` if the pointer's bit-count is at one of the distribution tails, else `0`

A 256-entry circular buffer tracks recent scores. Thresholds are quantile-calibrated:

- `fast_threshold = Q_{1-α}` for `α = 0.01` (1% target false-skip rate); scores below this skip expensive validation
- `full_threshold = Q_{1-α/4}`; scores above this trigger exhaustive checks
- Recalibration runs every `N = 64` observations or on alarm

An e-process-inspired monitor accumulates likelihood-ratio evidence on the log scale. When it crosses the configured alarm threshold, the engine requests `Full` validation. The implementation clamps `log(e)` to `[-20, 50]` and uses fixed-point updates (`runtime_math/eprocess.rs`), so the production state is a bounded sequential alarm heuristic; the repository does not claim the unclamped anytime-valid guarantee for this implementation.

The math here is conformal prediction (Vovk et al. 2005) wrapped around a per-family conformal risk-control envelope. The validation-depth decision ends up calibrated against the observed call distribution instead of against a hand-picked threshold that ages badly.

---

## Check-Oracle Ordering Math

The check oracle orders the validation stages by a greedy index over Beta posteriors.

State per stage `s` (declared as `f64` for differential updates):

- `α_s, β_s` ∈ ℝ⁺, initialized to `(1.0, 1.0)` (uniform Beta(1,1) prior)
- `cost_s` — fixed ns budget per stage

Update after each call:

- If stage `s` caused early termination: `α_s += 1`
- For every other stage that ran but did not terminate: `β_s += 1`

Reordering every `K = 128` calls:

```
For each stage s:
  p_s = α_s / (α_s + β_s)      (posterior-mean exit probability)
  index_s = p_s / cost_s       (Weitzman index)
sort stages descending by index_s, null check pinned first
pack into u64 (4 bits per stage)
```

The packed ordering is read on every membrane call with a single atomic load and unpacked branchlessly. Ranking by `p/cost` is the optimal order for independent stages with known exit probabilities (Weitzman's index); using posterior means instead of posterior samples makes it greedy — it never deliberately explores a stage its current estimate ranks low. Thompson sampling (draw `θ_s ~ Beta(α_s, β_s)`, rank by `θ_s / cost_s`) is the natural upgrade if exploration turns out to matter.

---

## The libio (`_IO_*`) Compatibility Surface

glibc binaries built before C11 frequently reference internal libio symbols: `__overflow`, `__uflow`, `__underflow`, `_IO_getline`, `_IO_flush_all_linebuffered`, `_IO_putc`, `_IO_getc`, `_IO_fwide`, `_IO_file_xsputn`, and dozens more. These are *not* in the C standard, but they exist in `libc.map` because real programs link against them.

In earlier phases these were `GlibcCallThrough` (the membrane delegated to the host libc's `_IO_*` routines). In Phase 6 (per the CHANGELOG) and continued through Phase 9, every `_IO_*` symbol in the classified surface was nativized:

- Native streams normally receive glibc-layout handles whose public flag, offset, orientation, and read/write-window fields are mirrored for common inline/gnulib access. Internal state lives in a separate Rust registry, and handle-table exhaustion falls back to legacy synthetic IDs; this is partial field compatibility, not wholesale `_IO_FILE_plus` equivalence (`stdio_abi.rs::alloc_stream_handle`).
- The vtable-style dispatch (`__overflow` → buffer-grow-and-write) is replaced by an explicit method dispatch on the Rust `Stream` type.
- Line-buffered semantics use the reverse-scan optimization (`rposition`) to keep flush cost proportional to the last newline, not the buffer size.
- The `unget` path supports LIFO byte pushback for `ungetc` correctness.

This matters because a non-trivial fraction of dynamically-linked Linux programs (especially those built against glibc < 2.34) call into these internals directly during startup. A FrankenLibC interpose that didn't classify these explicitly would silently fall back to host glibc for stdio, hiding host-backed behavior from the support taxonomy.

---

## Modern Math Stack — Reference Card

The runtime math subdirectory is not decorative. Each module exists because the project's design audit (`AGENTS.md`) requires the membrane to draw from a diverse, modern mathematical toolkit, and each subsystem must justify its decisions against at least three distinct math families. The full enumerated stack:

1. Abstract interpretation + Galois maps for pointer / lifetime domains
2. Separation-logic-style heap invariants for allocator and concurrency boundaries
3. SMT-backed refinement checks for strict vs hardened semantics
4. Decision-theoretic loss minimization for hardened repair-policy selection
5. Anytime-valid sequential testing (e-values / e-processes) for regression monitoring
6. Bayesian change-point detection for drift in performance and repair-rate behavior
7. Robust optimization targeting worst-case tail latency
8. Constrained POMDP policy design for hardened repair decisions
9. CHC + CEGAR proof loops with automatic counterexample fixture generation
10. Equality-saturation superoptimization with SMT equivalence certificates for hot kernels
11. Information-theoretic provenance tag design
12. Wasserstein distributionally robust control + CVaR tail-risk optimization
13. Barrier-certificate invariance constraints on runtime action admissibility
14. Iris-style concurrent separation-logic for lock-free / sharded metadata
15. Hamilton-Jacobi-Isaacs reachability analysis for attacker-controller safety boundaries
16. Sheaf-cohomology diagnostics for global metadata consistency across overlapping local views
17. Covering-array + matroid combinatorics for high-order conformance interaction coverage
18. Probabilistic coupling + concentration bounds
19. Mean-field game control for thread-population contention dynamics
20. Schrödinger-bridge entropic optimal transport for stable policy regime transitions
21. Sum-of-squares certificate synthesis (SDP-backed) for nonlinear invariants
22. Large-deviations rare-event analysis for catastrophic failure budgeting
23. Persistent-homology topology-shift diagnostics for anomaly class detection
24. Rough-path signature embeddings for long-horizon trace dynamics
25. Tropical / min-plus algebra for compositional worst-case latency bounds
26. Primal-dual operator-splitting with convergence certificates for online constrained tuning
27. Conformal prediction / risk-control methods for finite-sample decision guarantees
28. Spectral-sequence and obstruction-theory diagnostics for cross-layer consistency defects
29. Semigroup / group-action / representation-theory methods for canonical behavior normalization
30. Gröbner-basis constraint normalization for reproducible proof kernels
31. Noncommutative probability + random-matrix tail control for burst concurrency risk
32. Serre spectral-sequence methods for multi-layer invariant lifting
33. Grothendieck site / topos / descent / stackification for local-to-global coherence
34. Atiyah-Singer families index and K-theory transport for compatibility integrity
35. Atiyah-Bott localization for fixed-point compression of proof / benchmark obligations
36. Clifford / geometric algebra + Spin/Pin symmetry for SIMD / alignment correctness
37. Microlocal sheaf-theoretic propagation (Kashiwara-Schapira) for unwind / signal fault-surface control
38. Derived-category t-structure decomposition for process-bootstrap ordering invariants
39. Geometric invariant theory + symplectic reduction for SysV IPC admissibility and deadlock elimination
40. Non-Archimedean (p-adic valuation) error calculus for exceptional floating-point regimes
41. Optimal experimental design + sparse recovery for low-perturbation profiling
42. Higher-topos internal logic and descent diagnostics for locale / catalog coherence
43. Representation-stability and equivariant transport methods for cross-ISA syscall semantic alignment
44. Commitment-algebra + martingale-audit methods for tamper-evident session / accounting traces

**Branch-diversity rule:** every major subsystem milestone uses at least 3 distinct families, includes at least one obligation each from conformal statistics, algebraic topology, abstract algebra, and Grothendieck-Serre methods, and is capped so no single family dominates more than 40% of obligations.

The list is not a "we used all the math" trophy. The design audit rejects shortcuts: every safety, performance, or admissibility decision must be expressible in at least one rigorous, citable framework, and the framework must be diverse enough to surface trade-offs the original designer might not have seen.

---

## Evidence Ledger and Replay

`runtime_math/evidence.rs` defines a structured evidence-record type: `(timestamp, family, decision, latency_ns, healing_action, controller_state_hash)`. The lock-free ring records adverse kernel decisions and sampled non-adverse decisions; it is not one record per libc call, and calls that bypass the kernel do not appear.

Two consumers matter most:

1. **Membrane metrics:** `metrics.rs` exposes 14 process-wide aggregate counters for validations, cache/bloom/arena/fingerprint/canary outcomes, and selected healing categories. They are not keyed by `(family, decision, profile)`; family/symbol labels are supplied only when exporting a snapshot.
2. **Replay verifier:** the JSONL record format is declared in code (`crates/frankenlibc-membrane/src/runtime_math/evidence.rs`); the gate config lives in `tests/conformance/runtime_evidence_replay_gate.v1.json` and is consumed by the harness's `validate-runtime-evidence-rows` subcommand. This is how `deterministic_replay.md` is operationalized into a gate.

Bead `bd-fp4tm.6` ("workload evidence loop handoff") landed the end-to-end pipeline in Phase 13.

---

## Test Type Glossary

Tests in this repo come in four distinct *kinds*. They are not interchangeable.

| Kind | What it proves | Where it lives |
|---|---|---|
| **Unit** | One Rust module behaves correctly on its own contract | inline `#[cfg(test)]` in every component crate |
| **Fixture / Differential** | FrankenLibC output for a given input matches host glibc output for the same input | `tests/conformance/fixtures/` (132 JSON files; 94 distinct non-empty `family` values at this snapshot) |
| **Metamorphic** | An algebraic relation holds between two related calls (round-trip, monotonicity, commutativity) even when the absolute output is hard to enumerate | `tests/conformance/*_metamorphic_*.v1.json` |
| **Property-based** | A randomized invariant holds across thousands of generated inputs | `proptest` harnesses under each crate's tests |
| **Fuzz (coverage-guided)** | The implementation does not crash, hang, or violate memory safety on adversarial input | `crates/frankenlibc-fuzz/fuzz_targets/` (66 targets) |
| **Integration (C)** | A real C program linked against the produced `.so` works correctly | `tests/integration/**/*.c` (166 source fixtures at this snapshot) |
| **Smoke (`LD_PRELOAD`)** | A real binary runs under interposition with output and latency parity | `scripts/ld_preload_smoke.sh` |
| **Healing-oracle** | Hardened mode applies the prescribed healing action for each unsafe condition | `verify-membrane` harness CLI |
| **Snapshot / golden** | A generated artifact (runtime-math kernel output, fixture pack, evidence ledger) hasn't drifted | `tests/runtime_math/golden/` + `scripts/snapshot_gate.sh` |
| **Closure / release gate** | Top-level project claims remain internally coherent | `scripts/check_release_gate.sh`, `scripts/check_closure_contract.sh` |
| **Meta-gate** | A CLI contract manifest itself is well-formed and matches its paired test | ~50 pinned Rust tests under `crates/frankenlibc-harness/tests/cli_contract_*` |
| **Proof note / obligation** | A mathematical property is specified with rationale, evidence hooks, and pending mechanization scope | `docs/proofs/*.md` (9 proof notes) + `tests/conformance/proof_obligations_binder.v1.json` |

Each kind has a different cost / signal trade-off. Cheap kinds (unit, property) run on every commit; expensive kinds (fuzz, proof-note / obligation regeneration, full preload smoke) run on schedule or on demand.

### Checking the scope of a proof

Run the solver gate first, then compare the results with the release obligations in the port plan and the proof targets in architecture section 3.3.

```bash
bash scripts/check_proof_obligations.sh
python3 scripts/gentoo/proof_binder_validator.py --scope full \
  --output target/conformance/proof-scope.json \
  --source-log target/conformance/proof-scope.jsonl
```

The JSONL records identify each requirement by document and reviewed statement digest. List numbers and line spans help locate the text. An exact match compares the statements only. Check the binder disposition and execution evidence separately. For example, PO-12 covers the architecture's interaction coverage target, while the port plan also requires a proof of minimum campaign size.

The default bounded check validates binder integrity and reports exclusions. Full certification fails while any requirement lacks proof, including when a solver proves only a narrower statement. A solver record alone cannot establish that Loom ran.

---

## Cargo Profile and Build Configuration

The workspace inherits Cargo's release defaults (`opt-level = 3`, `lto = false`, `codegen-units = 16`, `strip = false`). The `frankenlibc-abi` package keeps **`codegen-units = 1`** as its release baseline. Each math and terminal speed implementation now emits its symbol version in the same module, so experiments can split modules across ELF objects.

Run `scripts/rch_build_preflight.sh --self-test` to test worker selection offline. Run `scripts/rch_build_preflight.sh x86_64` or `scripts/rch_build_preflight.sh aarch64` to check live capacity without starting a build. Exit code 2 means the check blocked dispatch. The JSON result gives the reason.

The preflight and release commands use the same disk check on the dispatcher (`sbh check --need 20G`). Inspect `dispatcher_disk` for the result and `candidates` for each worker’s limits. When a worker reports CPU reservations across dispatchers, `build_cpu_available_slots` shows how many slots remain. A full worker cannot qualify even if the local RCH daemon shows idle slots. RCH checks capacity again at dispatch.

To compare ABI compiler memory use, run one build at a time from the repository root. Start with `units=1` and use a fresh output directory for each run. Counts of `4`, `8` or `16` enable ThinLTO for the library build. The standalone loader keeps its own profile.

```bash
units=1
scripts/rch_build_preflight.sh --build-interpose "target/conformance/interpose-$units" "$units"
scripts/rch_build_preflight.sh --build-standalone x86_64 "target/conformance/standalone-x86-$units" "$units"
scripts/rch_build_preflight.sh --build-standalone aarch64 "target/conformance/standalone-arm-$units" "$units"
```

The one-unit control builds all three library formats from the manifest. Cargo skips cross-crate LTO when the outputs include an `rlib`, so the multi-unit experiments select only the shared library with `cargo rustc --crate-type cdylib`. For interposition, RCH runs the dependency-free driver in `tools/abi_codegen` to preserve the clean Git checkout and source receipt.

Before starting the ABI compiler, the worker checks the actual crate types, codegen units, LTO mode, optimization level, TLS descriptor flag and four compiler threads. CPU and target-feature overrides would change the baseline ISA. Response files could hide those overrides. Either causes the worker to stop before compilation. The log records the observed settings on the `FLC_CODEGEN` line so the receiver can repeat the check.

The AArch64 replacement library links with LLD through `aarch64-linux-gnu-gcc`. The driver must locate GCC’s `crtbeginS.o` and `crtendS.o` for DSO finalization and unwind tables. The library link skips glibc’s `crti.o` and `crtn.o`. Cross-compiling C fixtures still requires target headers.

Each command checks capacity before dispatching to RCH. Read `library_build.jsonl` in the run directory for the result, compiler peak RSS in KiB, wall time in milliseconds and library size in bytes. An unavailable measurement stays empty. All three builds audit the library’s versioned exports. Standalone builds also verify the loader. WS8 verification and Debian packaging require the one-unit release configuration. A successful comparison alone does not qualify a release.

To exercise the retained standalone builds without rebuilding Rust, run the following from the same revision with the same `units` value.

```bash
scripts/check_ws8_e2e_standalone_verification.sh --probe-measured x86_64 "target/conformance/standalone-x86-$units" "$units"
scripts/check_ws8_e2e_standalone_verification.sh --probe-measured aarch64 "target/conformance/standalone-arm-$units" "$units"
```

Each command checks the measurement against the selected build, reruns the ABI audit, then links and executes the provider and versioned termios probes. It checks the inputs again after execution. Each run prints a fresh report path under `target/conformance/ws8-probe-*`. Read `build.status` for the individual experiment. The overall release status stays blocked pending full verification.

To check whether a compiler change altered what programs can link against, compare two builds of the same profile and architecture. For example, after building with one and four codegen units, run

```bash
scripts/abi_audit.sh \
  --compare-to target/conformance/interpose-1/cargo-target/release/libfrankenlibc_abi.so \
  --library target/conformance/interpose-4/cargo-target/release/libfrankenlibc_abi.so
```

For a standalone pair, add `--profile standalone-replace` and use the two `release/libfrankenlibc_replace.so` paths. The audit checks the candidate against the current inventory even if both files export exactly the same symbols. The report’s `comparison.changes` lists changes in public bindings, data and TLS sizes, version definitions, SONAME and ordered dependencies. Function addresses and code sizes can differ.

For the x86-64 interposer, compare the measured runs from the same commit before choosing a codegen setting. Use an empty output directory.

```bash
python3 -B scripts/check_membrane_access.py target/conformance/interpose-4 \
  --compare-codegen 4 --incumbent target/conformance/interpose-1 \
  --output target/conformance/latency-4
```

The runner verifies both builds and compares ELF bindings before timing. It preloads each library in strict and hardened modes and checks the addresses returned by `dlvsym` against the loaded ELF for the terminal speed and `fromfp` families. The release callers also exercise both versions of each API where Python supports the calling convention. The eight completed runs appear in `benchmark.json` under `versioned_calls`.

RCH compiles the C caller. Each round runs host glibc and both interposers in strict and hardened modes. The runner checks providers and output, then compares each candidate time with the baseline time from the same round. A median ratio above 1.02 fails that case. Across the two modes, the seven short operations on stack and heap buffers at six lengths yield 168 comparisons. Two 100,000-line sorts and a Python JSON and regex workload bring the total to 174, or 176 when Node.js is available. The original short-call and sort budgets still apply.

For standalone builds, run the comparison on the target architecture. The two builds must have identical loader bytes.

```bash
python3 -B scripts/check_membrane_access.py target/conformance/standalone-x86-4 \
  --standalone --compare-codegen 4 --incumbent target/conformance/standalone-x86-1 \
  --output target/conformance/standalone-latency-4
```

The standalone runner launches the C caller and GNU sort through each build's loader. It checks the providers and live process mappings, then applies the same paired limit to 172 comparisons across both modes. The Python and Node.js workloads run only with the interposer.

`benchmark.raw.jsonl` contains the timings, including two excluded warmup rounds. `benchmark.json` records the paired ratios, live glibc comparisons, compiler measurements and post-run build checks. For exploratory comparisons, `--benchmark --incumbent` takes two library files in place of run directories and leaves `codegen_builds` empty. Only the one-unit build can enter release replay and promotion.

The default target is **baseline x86-64** (`.cargo/config.toml` adds no target features). Its SSE4.2/AVX/AVX2/AVX-512 string and memory kernels and AVX2+FMA math variants require runtime dispatch. `scripts/check_baseline_isa.sh` qualifies an actual artifact using an objdump allow-list, C fixtures and selected programs under `qemu-x86_64 -cpu Nehalem` and `-cpu qemu64`. Source configuration alone is not that artifact qualification. The `release-x86-64-v3` profile (`cargo build -p frankenlibc-abi --profile release-x86-64-v3`, output in `target/release-x86-64-v3/`) enables `+avx2,+fma` for A/B benchmarking and requires those CPU extensions; it is not the default release artifact.

To compare CPU compatibility across measured builds, compile the C and C++ fixtures once on RCH and reuse the same executables for each build.

```bash
fixtures=target/c_fixture_suite/baseline-1
scripts/check_c_fixture_suite.sh --build-dir "$fixtures"
scripts/check_baseline_isa.sh --measured target/conformance/interpose-1 1 --reuse-dir "$fixtures"
scripts/check_baseline_isa.sh --measured target/conformance/interpose-4 4 --reuse-dir "$fixtures"
```

Each measured run verifies the build and library before and after testing. It compares strict and hardened exit codes, stdout and stderr with the native run on both CPU models. Full extended CI runs this check on its one-unit release. For a standalone diagnostic, set `LIB` to an interposer path and omit `--measured`.

If RCH stops partway through compilation, repeat `--build-dir` to finish the missing fixtures. Both options check the worker receipt, command, sources, local headers and executable. Use a fresh directory after changing inputs. `--reuse-dir` never requests a build.

`Cargo.toml` declares the workspace edition as **Rust 2024** (nightly required, pinned via `rust-toolchain.toml` to `nightly-2026-08-31`). The membrane and core crates set `#![deny(unsafe_code)]` at the crate root and selectively `#[allow]` it per-module with mandatory `// SAFETY:` comments.

The ABI crate declares its `[lib]` block as `crate-type = ["cdylib", "staticlib", "rlib"]`. The `cdylib` output is `libfrankenlibc_abi.so` for `LD_PRELOAD`. The `staticlib` is `libfrankenlibc_abi.a` for static linking. Other workspace crates use the `rlib`.

---

## Workspace Dependencies

The workspace deliberately keeps the external dependency graph small. Every dependency must justify its presence at the libc layer.

| Crate | Why it's here |
|---|---|
| `parking_lot` | Fast non-poisoning `Mutex` / `RwLock` for `frankenlibc-abi` (`stdio_abi`, `dlfcn_native`, `runtime_policy`) and legacy `frankenlibc` |
| `blake3` | Runtime-math PCPT policy-table digest verification (`policy_table.rs`) and harness golden snapshot hashing |
| `sha2` | Conformance fixture digesting for tamper-evidence |
| `md-5` | Legacy hash compatibility for specific MD5-keyed fixture lookups |
| `serde` + `serde_json` + `serde_yaml` | Conformance fixture and report serialization |
| `regex` | POSIX regex back-end where the native regex engine doesn't apply |
| `tracing` | Optional diagnostics behind the `runtime-tracing` cargo feature (off by default; unrelated to `FRANKENLIBC_LOG`) |
| `thiserror` | Ergonomic error types in the harness crate |
| `clap` | CLI argument parsing in the harness binary |
| `criterion` | Benchmark framework in `frankenlibc-bench` |
| `libc` | C ABI type definitions (e.g., `c_int`, `pid_t`, `mode_t`) plus explicit interpose/test host-bridge callsites (`host_resolve.rs`, `util.rs`, `errno_abi.rs`, `segment_mapping.rs`, debug `startup_abi.rs`). Native syscall paths use `crates/frankenlibc-core/src/syscall/` |
| `libm` | Pure-Rust math implementations for `math_abi` cross-platform determinism |
| `asupersync-conformance` | Build-tooling-only: deterministic conformance orchestration |
| `ftui-harness` | Build-tooling-only: TUI-driven harness output for diff/snapshot inspection |

The two companion crates (`asupersync-conformance`, `ftui-harness`) are explicitly **not runtime libc dependencies**. They are build/test orchestration crates, off the hot path entirely.

---

## Code Style Policy

| Crate | `unsafe` policy | Notes |
|---|---|---|
| `frankenlibc-core` | `#![deny(unsafe_code)]` | `425` `#[allow(unsafe_code)]` / `#![allow(unsafe_code)]` attributes across `11` explicit syscall/pthread/RCU/SIMD/termios boundary files with `// SAFETY:` comments |
| `frankenlibc-membrane` | `#![deny(unsafe_code)]` | Arena / fingerprint / page-oracle modules `#[allow]` with `// SAFETY:` |
| `frankenlibc-abi` | `#![allow(unsafe_code)]` | ABI boundary is inherently unsafe; entrypoints use path-specific membrane, raw-syscall, local, or host-backed logic |
| `frankenlibc-harness` | `#![forbid(unsafe_code)]` | The test harness never needs unsafe |
| `frankenlibc-bench` | `#![allow(unsafe_code)]` | Benchmarks call `extern "C"` |
| `frankenlibc-fuzz` | `#![allow(unsafe_code)]` | Fuzz harnesses call `extern "C"` |

Rules:

1. Unsafe is permitted only in explicitly documented boundary modules
2. Every unsafe block must have a `// SAFETY:` comment stating its invariants and preconditions
3. Core algorithmic behavior stays in safe Rust
4. The TSM hardens the paths wired to it; unsafe ABI, bootstrap, raw-syscall, and host-wrapper paths remain explicit review obligations

No script-based bulk source rewrites are permitted (AGENTS.md). Manual edits or parallel subagents only.

---

## Use Cases By Reader

### For operators and platform engineers

You have a production Linux fleet and want to experiment with safety or observability on glibc-linked binaries without rebuilding them. Build `libfrankenlibc_abi.so`, start with `FRANKENLIBC_MODE=strict` on non-critical workloads, and treat the current artifact as pre-production. `FRANKENLIBC_LOG` records heals, denials, and an exit summary; allowed calls and paths that bypass the kernel are not logged (`runtime_policy.rs`).

### For security researchers

The hardened-mode healing oracle (`verify-membrane`) is the right starting point. It deliberately triggers each unsafe condition and emits structured per-case JSON. You can write new oracle cases by adding fixtures to `tests/conformance/fixtures/`. The fuzz targets in `crates/frankenlibc-fuzz/fuzz_targets/` exercise 66 surfaces with tracked directed seed corpora under `crates/frankenlibc-fuzz/corpus/<target>/seed_directed_*` (generated hex-hash corpus entries stay gitignored); reproduce any target from the separate fuzz sub-workspace via `cargo +nightly fuzz run --fuzz-dir crates/frankenlibc-fuzz <name>` or `cargo run --manifest-path crates/frankenlibc-fuzz/Cargo.toml --bin <name> -- -runs=16 crates/frankenlibc-fuzz/corpus/<name>` (note `fuzz_setjmp` requires a release build without `debug_assertions`, and privileged/kernel-feature syscall targets confine or return `EPERM`/`ENOSYS` in unprivileged sandboxes).

### For libc/Rust developers

The crate layout mirrors how the system works: ABI → membrane → core → harness. Read in that order. Every public symbol is classified in `support_matrix.json`. `cargo doc --workspace --no-deps --open` builds the local API docs.

### For conformance auditors

`bash scripts/ci.sh` is the canonical default gate. `bash scripts/check_release_gate.sh` checks top-level claim coherence. `cargo run -p frankenlibc-harness --bin harness -- reality-report` generates a machine-readable current-state snapshot. The 282 completion-contract JSON files are heterogeneous bookkeeping artifacts; the 69 CLI-contract JSON files describe the harness CLI surface.

### For language / API designers

The validate-delegate pattern, the safety lattice, the runtime policy chokepoint, and the meta-gate framework for CLI contracts are all reusable design patterns. They are also small enough to read end-to-end in an afternoon.

### For people curious whether this is real

Run the curated preload smoke battery: `TIMEOUT_SECONDS=10 bash scripts/ld_preload_smoke.sh`. It executes real binaries under both modes and reports pass/fail with structured failure-signature classification. Then look at `tests/conformance/ld_preload_smoke_summary.v1.json`.

---

## CI Quality Gates

The default gate is `bash scripts/ci.sh`, which runs:

1. `cargo fmt --check`
2. `cargo check --workspace --all-targets --keep-going`
3. `cargo clippy --workspace --all-targets --keep-going -- -D warnings`
4. `cargo test --workspace`
5. A measured RCH release build of the x86-64 interposer, followed by preload caller tests and provenance checks
6. Repo-standard drift checks (`scripts/check_*.sh` for support-matrix, runtime env, claim fields)

CI prints the build directory under `target/abi-release-*`. To repeat just the release caller tests without recompiling, use that directory or a trusted one-unit `--build-interpose` run from the current commit. For example, after the one-unit comparison above, run

```bash
scripts/ci.sh --test-interpose target/conformance/interpose-1
```

The command writes a new checksum and JUnit report under `target/abi-callers-*`. Before and after testing, it checks the current Git revision and build inputs, the RCH log, the compiler measurement and the exact library returned by the worker. A missing measurement, a peak above 6 GiB or a changed library blocks the run. Use `scripts/rch_build_preflight.sh --verify-interpose RUN_DIR` to check the build alone. The smoke regeneration gate still requests its own fresh build.

On x86-64, the caller tests resolve both return types for the 32 versioned `fromfp` functions. Full CI with `FRANKENLIBC_EXTENDED_GATES=1` also runs `scripts/check_fromfp_versions.sh PATH_TO_LIBRARY`. This compiles the C caller through RCH and requires host libm with `GLIBC_2.43`. A separate process without preloading records the reference values. The test compares those bytes against strict and hardened output, including all 16 bytes of every binary128 result. The caller-only replay skips C compilation.

The image tests compare glibc with both preload modes in private Bubblewrap (`bwrap`) network namespaces with identical `/etc` files. A silent socket tests timeouts and NSS fallback. A separate loopback DNS server disagrees with `/etc/hosts` and records every IPv4, IPv6 and reverse question. The tests compare UDP and TCP reply bytes, return values, `errno`, `h_errno` and the resolver state's error slot across eight resolver APIs. Only the caller loads the candidate library. The locale tests use GNU `localedef --add-to-archive` to package compiled `C.utf8` data under two private names with different decimal points. They check `strtod` results and end pointers, names in mixed and saved locales, multibyte decoding, and locale state after a failed selection. Two images with different widths for U+20AC must also produce different `wcwidth` results and audit hashes. Set the library as under **XDR tests** and run `python3 -B -m pytest -q tests/integration/test_preload_release.py -k 'resolver or locale'`. Use `-k resolver_live` for the responding DNS server alone.

| Gate | What it checks |
|---|---|
| `check_support_matrix_maintenance.sh` | Symbol classification drift between source and the maintenance report |
| `check_c_fixture_suite.sh` | Spec coverage, RCH compilation and required ELF imports for the C and C++ fixtures (166 `.c` files exist at this snapshot) |
| `check_conformance_fixture_pipeline.sh` | Fixture capture, replay, and verification round-trip |
| `ld_preload_smoke.sh` | Real-program interposition in both modes |
| `check_allocator_e2e.sh` | Concurrent alloc/free with glibc parity diff |
| `check_cve_uaf_validation.sh` | CVE manifest/trigger presence, C-trigger compilation, declared pattern/action coverage; it does not execute a vulnerable upstream program |
| `check_cve_heap_overflow_validation.sh` | Heap-overflow manifest/trigger presence, C-trigger compilation, declared CWE/action coverage; it does not execute an end-to-end exploit |
| `check_anytime_valid_monitor.sh` | Sequential testing monitor correctness |
| `check_changepoint_drift.sh` | Bayesian change-point detection |
| `check_pressure_sensing.sh` | Runtime pressure sensing |
| `check_regression_detector.sh` | Performance regression detection |
| `check_perf_baseline.sh` + `check_perf_regression_gate.sh` | Performance budget enforcement |
| `check_math_governance.sh` + `check_math_retirement.sh` | Runtime math module lifecycle |
| `check_iconv_table_generation.sh` | Encoding table determinism |
| `check_runtime_math_linkage_proofs.sh` | Runtime math linkage integrity |
| `check_aarch64_crosscompile.sh` | aarch64 architecture gate |
| `check_release_gate.sh` | Top-level release-claim coherence |
| `check_release_dossier.sh` | Release dossier completeness |
| `check_closure_contract.sh` | Closure contract enforcement |
| `check_packaging.sh` | Packaging artifact correctness |
| `snapshot_gate.sh` | Runtime math golden snapshot integrity |
| `check_setjmp_native.sh` | Checks the actual providers of the jump functions and exercises nested jumps and signal masks under `LD_PRELOAD` in both modes |

The architecture is that every claim has an owning gate, and gates fail closed.

---

## Gentoo Portage Integration

`docs/gentoo/` and the `FRANKENLIBC_PORTAGE_*` env vars together implement a "let the Gentoo ebuild test phase run under FrankenLibC" workflow:

- `FRANKENLIBC_PORTAGE_ENABLE` (default `1`) is the kill switch
- `FRANKENLIBC_PHASE_ALLOWLIST` (default `src_test pkg_test`) limits which ebuild phases get the preload
- `FRANKENLIBC_PACKAGE_BLOCKLIST` (default `sys-libs/glibc sys-apps/shadow`) prevents preload during sensitive package builds where the host libc itself is being rebuilt
- `FRANKENLIBC_SKIP_STATIC` (default `1`) skips preload when static-only libs are being built
- `FRANKENLIBC_LOG_DIR` (default `/var/log/frankenlibc/portage`) collects structured per-build evidence
- `FRANKENLIBC_PORTAGE_LOG` records hook decisions for debugging

The bundle gives you a real-world stress test surface: run any Gentoo ebuild's test phase under hardened mode and harvest the evidence ledger. This is what surfaces edge cases that the curated smoke battery doesn't cover.

---

## What Makes The Membrane "Transparent"

Most "safer libc" projects are either (a) a wrapper that you must adopt by changing your code, or (b) a sanitizer that needs recompilation and shifts behavior visibly. FrankenLibC's TSM is transparent in a specific technical sense:

- **Caller-invisible at the ABI boundary.** Interposed calls retain the C symbol and calling convention; errno and return-value parity are established only where the relevant source path and differential gate cover them.
- **Deterministic on bounded paths.** Given the same validated inputs and controller state, repair selection is deterministic. The repository does not establish machine-independent replay for every syscall-, time-, scheduling-, or RNG-dependent path.
- **Auditable where instrumented.** Heal and deny outcomes can be written to `FRANKENLIBC_LOG`, and process-exit summaries expose aggregate counters. Fast-path decisions are not all emitted as individual records.
- **Mode-specific.** Strict mode prioritizes compatibility and often bypasses the membrane; hardened mode enables selected validation and repair paths. The documentation does not claim that every hardened divergence is already specified or fixture-covered.

The math underneath (Galois maps, sheaf consistency, conformal risk, greedy posterior-mean stage ordering, SOS-oriented consistency checks, …) is *not* in the call path that contributors see. Contributors write normal Rust, add a fixture, run the gates. Some controllers execute on hardened paths, strict hot paths bypass the kernel, and other machinery runs at build time or remains in proof notes. That's what the "developer-transparency contract" in `AGENTS.md` is about.

---

## Frequently-Asked Questions, Part 2

### What's the lifecycle of a closed bead?

```
   bd-xxxxx created
        │
        ▼
   in_progress  ←─ claimed by agent
        │
        │ implementation lands
        ▼
   evidence artifact produced
   (e.g., *_completion_contract.v1.json)
        │
        ▼
   `br close <id> --reason "..."`
        │
        ▼
   `br sync --flush-only` (export to .beads/*.jsonl)
        │
        ▼
   git commit including bead id in subject
        │
        ▼
   audit gate scans for binding artifact
        │
   ┌────┴────┐
   │         │
binding   no binding
present?  artifact?
   │         │
closed!   reopen + flag in audit
```

The current compliance machinery joins `.beads/issues.jsonl` with completion-contract artifacts and durable closure receipts. Pre-cutoff historical coverage is incomplete (about 215 of 7,423 legacy closed beads covered and 2,089 empty legacy closure reasons); treat the diagram as the intended lifecycle rather than proof that every pre-cutoff closure has a binding artifact. `scripts/check_closure_gate.sh` (Check 5, delivered in `bd-rc0923-epic-eeuy4f.18` and backfilled with durable repo-tracked receipts in `bd-rc0923-epic-eeuy4f.51`) enforces verifiable commit/artifact and gate-outcome evidence on all beads closed after `2026-10-15T00:00:00Z`, all 68 `crates/frankenlibc-harness/tests/*_cli_contract_test.rs` suites resolve the `harness` binary fail-closed via `CARGO_BIN_EXE_harness`, and the 267 `scripts/check_*completion_contract*.sh` checker scripts are classified into **147 `executes`** (gates that execute binaries, C fixtures under `LD_PRELOAD`, or sub-gates, including the top 30 user-impact `malloc`, `stdio`, `string`, `pthread`, `locale`, `loader`, and `resolver` contracts) and **120 `receipt`** (static manifest/source-anchor validators).

### Why is the membrane in its own crate?

Three reasons:

1. **Compile-time safety policy.** `#![deny(unsafe_code)]` with per-module exceptions is cleaner at crate scope.
2. **Build-time consistency checking.** The membrane crate's `build.rs` verifies supplied Gram matrices and inventories selected atomic sites. Keeping the membrane in its own crate gives `build.rs` a clean compilation unit to scan.
3. **Dependency direction.** The ABI crate depends on the membrane and the core; the core depends on the membrane; the membrane has no internal dependencies. This DAG makes circular concerns impossible.

### Why so many env vars?

Most of the `FRANKENLIBC_*` vars exist for *gates*, not runtime behavior. The runtime-relevant knobs are essentially just `FRANKENLIBC_MODE` and `FRANKENLIBC_LOG`. The rest configure Gentoo hooks, perf budget enforcement, closure gates, E2E test harnesses, and packaging flows. They are listed in [Configuration](#configuration) above for completeness.

### Why do you keep talking about beads?

Because the work tracking is part of the auditability story. The intended chain is commit → bead → evidence → claim, and `[bd-xxxxx]` subjects make that join possible. Historical coverage is not complete, as the closure-audit gap above documents; absence of a binding artifact must therefore be treated as missing evidence, not inferred success.

### How does the project consult reference glibc behavior?

`AGENTS.md` lists `legacy_glibc_code/` as a notional reference location, but no such directory is checked into this repository. The clean-room rule (also in `AGENTS.md`) is the binding constraint: read upstream glibc to understand what behavior you need to match, then implement from spec; never translate line-by-line. Behavioral parity is enforced via fixtures captured from a real glibc install at build/test time, not by copying source.

### What's in `target/conformance/`?

Generated artifacts from local harness runs and maintenance gates. They are written out for inspection but are not checked into git (they're the *output* of evidence-producing tools, not the input).

### Does it work on macOS or Windows?

Not currently. Linux is the target. The membrane's syscall layer, futex usage, ELF version scripts, and `LD_PRELOAD` story are all Linux-specific. A macOS port would need `DYLD_INSERT_LIBRARIES`, `mach_*` calls, and a totally different version-script story; Windows would need DLL-injection and Win32 API surfaces. Out of scope for v0.1.

### Why pre-1.0?

Because L2 and L3 (standalone replace) aren't done. v1.0 is reserved for that milestone.

### How big does this project want to get?

The classified surface is already 4,744 symbols, which is the practical glibc surface most programs care about. The remaining work is in *semantic depth* per family (full iconv breadth, full locale data, full NSS backends, dynamic loader) and in the L2/L3 standalone-replace artifact, not in adding more symbols.

---

## Deployed Call Trace: `p = malloc(64)`

The deployed path is mode-dependent (`crates/frankenlibc-abi/src/malloc_abi.rs::malloc`):

```
1. The dynamic linker resolves `malloc` to FrankenLibC's ABI symbol.
2. Reentrant/bootstrap calls bypass the membrane and use the bootstrap path.
3. In strict mode:
   a. The common path calls `strict_small_or_host_allocate`.
   b. Small allocations (`<= 32 KiB`) are served by the ABI segment engine using
      `frankenlibc-core::malloc::{size_class, thread_cache::{FixedMagazine<31>, SlabBumpCursor}}`;
      large/overflow/unknown pointers in interpose builds fall back to the host allocator.
   c. Strict segment allocations omit the hardened arena's fingerprint/canary metadata.
   d. Most strict calls return without invoking the runtime-math kernel. A
      proof-carried fast-path configuration can call `runtime_policy::decide`
      for evidence before performing the same segment-or-host allocation.
4. In hardened mode:
   a. `runtime_policy::decide(ApiFamily::Allocator, ...)` runs.
   b. `Deny` returns NULL with ENOMEM; otherwise the global validation
      pipeline's `allocate` method calls the generational arena.
   c. The arena obtains backing memory natively via `frankenlibc-core::malloc::{slab, thread_cache::FixedMagazine<63>, large::LargeAllocator}`
      (`2 MiB`-aligned superblocks for `<= 32 KiB` and size-partitioned native `mmap` cache for `> 32 KiB`,
      with zero calls to host `memalign`/`free`), writes the 24-byte fingerprint header and
      domain-separated 8-byte trailing canary, and registers the allocation in the bloom filter
      and page oracle (`ptr_validator.rs::allocate`).
   d. `runtime_policy::observe` records the routed outcome.
```

Both deployed modes now execute `frankenlibc-core/src/malloc/` primitives directly (strict segments use `size_class` + `FixedMagazine<31>` + `SlabBumpCursor`; hardened `AllocationArena` uses `slab` + `FixedMagazine<63>` + `LargeAllocator` with zero host allocator calls), while strict interpose builds still retain host fallback for large/overflow/unknown pointers. No latency number is asserted here without a same-invocation benchmark against the live path.

---

## Deployed Call Trace: `free(p)`

```
1. `free(NULL)` returns immediately on the strict passthrough path.
2. Segment-owned pointers are retired by `segment_free`; an owned-invalid
   segment pointer follows the strict glibc-style diagnostic/abort path.
3. Tracked host-fallback pointers are returned to the host allocator. Unknown
   pointers in strict mode are also delegated to the host for compatibility.
4. Only an arena-owned pointer reaches `free_membrane_path`:
   a. the allocator runtime policy can deny the operation;
   b. `ValidationPipeline::free_with_size` asks the arena to verify/retire the
      allocation and schedules drained blocks for EBR reclamation;
   c. header or canary corruption is reported and the already-damaged block
      is still retired into quarantine; hardened auditing records a zero
      usable extent, while double/foreign frees use their own healing actions;
   d. `runtime_policy::observe` and allocator stage telemetry record the result.
```

A raw C pointer carries no generation. A repeated free while an arena slot remains quarantined is detectable; after same-address reuse, address-only lookup resolves the new occupant. Strict segment misuse does not return `EFAULT`: detected invalid frees use the allocator diagnostic path, while some unknown pointers are deliberately delegated to host glibc (`malloc_abi.rs::free`, `arena.rs` module documentation).

---

## A Complete Call Trace: `pthread_mutex_lock(&m)`

```
1. C caller calls `pthread_mutex_lock(&m)`.
2. ABI entrypoint in pthread_abi.rs runs:
   a. runtime_policy::decide(ApiFamily::Threading, ptr=&m, ...) →
      typically {Allow, Fast} for an established mutex.
3. The native mutex implementation in
   `crates/frankenlibc-core/src/pthread/mutex.rs`:
   a. Reads `state` field of the mutex with Acquire ordering.
   b. If state is Unlocked: CAS Unlocked → LockedBySelf →
      uncontended fast path, return 0.
   c. If state is LockedByOther:
      - Bounded spin (configured count, defeats trivial contention)
      - If still locked, fall through to FUTEX_WAIT with
        FUTEX_PRIVATE_FLAG (0x80).
      - Linux kernel wakes us when an unlocker hits FUTEX_WAKE.
      - Loop: re-attempt CAS.
   d. If state is LockedBySelf and type is RECURSIVE:
      - Increment recursion counter, return 0.
   e. If state is LockedBySelf and type is ERRORCHECK:
      - Return EDEADLK.
4. On unlock:
   a. CAS LockedBySelf → Unlocked, then FUTEX_WAKE one waiter.
5. runtime_policy::observe(...) records latency.
```

The same code path implements `NORMAL`, `RECURSIVE`, and `ERRORCHECK` semantics by branching on the type tag in the mutex struct. Both `PTHREAD_MUTEX_INITIALIZER` (static) and `pthread_mutex_init` (dynamic) initialize the state to `Unlocked`. The state machine refuses operations on `Destroyed` mutexes.

---

## POSIX Correctness: Edge Cases Worth Highlighting

POSIX is full of subtle requirements that programs assume but documentation often glosses over. The membrane and core kernels are written to *those* requirements, not the casual ones.

### EINTR Discipline

Every system call that can be interrupted by a signal returns `-1` with `errno = EINTR`. POSIX requires user code to either retry or fail. FrankenLibC's stdio (`fread`, `fwrite`, `getc`, `putc`) and core syscall wrappers (`read`, `write`, `recv`, `send`, `poll`) implement explicit EINTR retry loops in the right places (after I/O operations, not after blocking syscalls that the caller wants to be interruptible).

### Errno Preservation on Success

POSIX prescribes `errno` is not set to zero on success and not modified except by explicit failure. FrankenLibC respects this: every native kernel either calls `set_abi_errno(code)` on failure or leaves `errno` untouched. Inadvertent `errno=0` writes on success paths would corrupt programs that test `errno` after a sequence of calls.

### Partial Writes

`write()` may return fewer bytes than requested without setting `errno`. Stdio's `fwrite` loops over partial writes until the buffer is fully drained or an error occurs. This is the right contract for `fwrite` (which has no short-write return value), but it's implemented carefully so that `EINTR` mid-loop doesn't lose buffered bytes.

### `ungetc` LIFO Ordering

POSIX guarantees at least one byte of pushback and returns pushed bytes in reverse order. `StdioStream::ungetc` first rewinds the existing read buffer; when that is unavailable it uses a one-byte overflow slot, and repeated calls can move the prior overflow byte into buffer space. The implementation therefore supports more than one byte when buffer capacity permits and preserves LIFO order (`crates/frankenlibc-core/src/stdio/file.rs::ungetc`).

### `setvbuf` Lock-After-First-IO

POSIX forbids `setvbuf` after any I/O has occurred on the stream. The buffer mode is monotonically locked after the first operation; subsequent `setvbuf` calls return `EBUSY` rather than silently corrupting buffer state.

### `realloc(p, 0)` Implementation Choice

POSIX gives implementations choice here (free + return null, or behave as malloc). FrankenLibC consistently treats `realloc(p, 0)` as `free(p)` and returns `NULL` with `errno=0`. The choice is documented in the semantic overlay.

### `fopen` Mode Strings

The `"b"` (binary) and `"x"` (exclusive create) mode characters are parsed and honored. `"x"` maps to `O_EXCL | O_CREAT`; without `O_EXCL`, opening an existing file with `"wx"` would race against a concurrent creator.

### `gai_strerror` Text Alignment

Phase 16 aligned `gai_strerror` output text byte-for-byte with glibc, because some programs use it as a key for error-message dispatch. Off-by-one wording differences silently broke those programs.

### `errno` Across `dl_iterate_phdr`

Iterating program headers must not clobber `errno` set by the caller. The interpose `dl_iterate_phdr` preserves this invariant while delegating metadata enumeration to the host dynamic linker.

### Float Formatting Edge Cases

`%g` with very small numbers can produce exponential form that exceeds the requested precision; FrankenLibC's printf engine switches `%g`→`%e` (and `%G`→`%E`) automatically when this happens, matching glibc. Subnormal floats round-trip correctly. `NaN` payload bits are preserved across float arithmetic where the IEEE 754 spec permits.

These are the kinds of things that distinguish "passes the smoke test" from "ships as a libc replacement."

---

## Locking Discipline

Every shared resource has a documented synchronization primitive. The choice of primitive per resource follows the trade-off matrix in [Membrane Concurrency Architecture](#membrane-concurrency-architecture).

| Resource | Protection | Why |
|---|---|---|
| Arena per-shard map (live allocations) | `ArenaMutex<ArenaShard>` (raw Linux futex) | Writes are point mutations; lock granularity is one of 16 shards without `parking_lot` reentrancy |
| Arena quarantine queue | Same futex-backed `ArenaMutex` | Co-locates with the arena writes that produce quarantine entries |
| Bloom filter bitmap | Lock-free atomic `u64` array | Concurrent insertion via `fetch_or`; query via plain load |
| TLS validation cache | Thread-local `Cell`; per-shard epochs `SHARD_EPOCHS: [AtomicU64; 16]` | No locks needed; per-shard invalidation via `Release`/`Acquire` epochs |
| Page-oracle L1 chunk filter | Atomic `u64` words | Monotone (no removal); concurrent `fetch_or` |
| Page-oracle L2 bitmaps | `BravoRwLock` (lock-free read-mostly variant) | L2 entries are read on every check, written rarely |
| ABI strict segment allocator | Atomic free-lists + per-segment spin/CAS locks | Deployed strict fast path avoids global allocator locks |
| Core slab/large allocator model | Single-owner `&mut MallocState` (`core/src/malloc/`) | Safe model state; caller supplies synchronization when shared |
| Mutex internal state | Atomic `u32` + futex | Lock-free uncontended path |
| Condvar internal state | Atomic sequence + futex bitset | Lock-free signal/broadcast |
| Stdio `FILE` struct | `parking_lot::Mutex` (per FILE) | One lock per stream; `flockfile`/`funlockfile` map to it |
| `errno` | Thread-local `Cell<i32>` | No synchronization needed by definition |
| Mode resolution | Atomic `u8` with CAS state machine | One-time initialization; readers are lock-free after |
| Runtime-math controller state | Mixture of seqlock and atomics | Single-writer-per-controller, many readers |
| Evidence ledger ring buffer | Lock-free MPSC | Producers are membrane threads; consumer is the harness |
| Healing-policy registry | `Arc<...>` + RCU-style epoch | Effectively read-only after init |
| Galois map state | Pure-function, no state | Stateless mapping |

The pattern is consistent: contention-prone resources use lock-free primitives; rarely-mutated resources use ordinary mutexes; per-thread state uses thread-locals.

---

## Errno Propagation Discipline

`errno` is a global per-thread integer that programs read to figure out *why* a call failed. Getting it right is harder than it looks.

The FrankenLibC discipline:

1. **One canonical setter:** `set_abi_errno(code)` in `crates/frankenlibc-abi/src/lib.rs`. Every ABI entrypoint funnels failures through this. Centralizing the writes prevents "forgot to set errno" bugs.
2. **Failure paths always set, success paths never touch.** Successful operations leave `errno` exactly as the caller left it. This matters because programs sometimes do:
   ```c
   errno = 0;
   x = strtol(str, &end, 10);
   if (errno) { /* parse error */ }
   ```
3. **Membrane Deny paths set errno too.** It's easy to forget that a denied call also needs an errno value. Every Deny return goes through `set_abi_errno`.
4. **Raw syscall paths translate kernel error codes.** `-EAGAIN` from `read(2)` becomes `errno = EAGAIN; return -1`, never propagated as a Rust `Result` to the caller.
5. **The TLS errno cell survives across FFI boundaries** because it's accessed through `__errno_location()` returning a stable pointer per thread.

Bead `bd-h5x` (raw-syscall migration) was specifically structured to land errno discipline at the same time as the syscall conversions; the two are inseparable.

---

## The Semantic Overlay

`support_matrix.json` says what a symbol *is*. The semantic overlay says what a symbol *means*.

A symbol with `status: "Implemented"` could be:

- **Full** — Native Rust does the full POSIX behavior, byte-for-byte
- **No-op** — Symbol is exported (for ABI compatibility) but does nothing on purpose (e.g., `mallinfo` returns zeros because we don't track those statistics in the new allocator)
- **Fallback** — Implements a documented degraded contract (e.g., `__cyg_profile_func_enter` returns success but doesn't profile)
- **Bootstrap** — Implements the minimum required for process startup, deferred broader coverage (e.g., phase-1 iconv; phase-0 startup)
- **Unsupported** — Exported but always returns an error (e.g., features that are POSIX but not supported on Linux)
- **Proof-gap** — Implemented but lacks a proof-note / obligation entry or future mechanized artifact (a tracked debt)

These five buckets live in `tests/conformance/support_semantic_overlay.v1.json`. The `docs_semantic_claims.v1.json` contract prevents prose in this README or `FEATURE_PARITY.md` from promoting taxonomy ownership to full semantic parity by accident.

"Native coverage" measures implementation ownership. The current native subset is 94.5%. The semantic inventory tracks behavioral evidence separately.

---

## Three-Tier Allocator

The diagram below shows the three-tier allocator model in `crates/frankenlibc-core/src/malloc/` paired with membrane metadata concepts. As detailed in [Deployed Call Trace: `malloc(64)`](#deployed-call-trace-malloc64), deployed `malloc` in `crates/frankenlibc-abi/src/malloc_abi.rs` does not call this core slab/magazine model: strict mode uses the ABI segment allocator with host fallback, while hardened mode allocates through the membrane's generational `AllocationArena` (`arena.rs`).

```
                       malloc(n)
                          │
                          ▼
              ┌────────────────────────┐
              │ Membrane validation    │
              └────────────────────────┘
                          │
                  size_class = bucket(n)
                          │
        ┌─────────────────┼─────────────────┐
        ▼                 ▼                 ▼
   n ≤ 32 KiB?      thread magazine    n > 32 KiB?
        │           hit (LIFO pop)         │
        ▼                                  ▼
   ┌──────────┐                       ┌──────────────┐
   │ Slab     │                       │ LargeAllocator│
   │ allocator│                       │ (mmap path)  │
   │ (32 size │                       │              │
   │ classes) │                       │ 4 KiB-aligned│
   └──────────┘                       │ 1<<32 base   │
        │                             └──────────────┘
        ▼                                  │
   64 KiB slab                             ▼
   intrusive free list                Direct mmap
        │                             of (n + 32 + page rounding)
        ▼                                  │
   Fingerprint header                      ▼
   + user region                      Same fingerprint
   + trailing canary                  + canary discipline
        │                                  │
        ▼                                  │
   Arena insert                            │
   (shard hash)                            │
        │                                  │
        ▼                                  ▼
   Pointer returned ◄────────────────────────
```

In the core model, three tiers address bimodal workloads: most allocations are small and short-lived (favor thread-local magazines), some are large and slab-incompatible (favor `mmap`), and the central allocator only needs to handle the spillover. For the deployed `.so`, safety evidence must identify the actual allocation provider (segment allocator, host fallback, pre-TLS bump arena, or hardened `AllocationArena`), metadata registration, runtime mode, and validation path. The tier name alone does not establish equivalent failure detection, especially for bootstrap, strict segment, and host-backed allocations.

---

## Replacement-Level Promotion Gates

Each level promotion is gated by a specific set of evidence requirements. The contracts live in `tests/conformance/replacement_levels.json`.

### L0 → L1 (Hardened Interpose)

Required:

- Curated `LD_PRELOAD` smoke battery tracked by `tests/conformance/ld_preload_smoke_summary.v1.json`; green strict+hardened status is required before broad workload-ready promotion
- `verify-membrane` healing oracle passes all 14 cases in both modes
- All `*_completion_contract.v1.json` artifacts present for closed beads
- All `*_cli_contract.v1.json` manifests pass meta-gates
- `support_matrix.json` has zero unclassified symbols
- Perf gate: hardened-mode overhead < 200 ns/call on the membrane budget
- Drift: documentation and machine artifacts agree on every claim field

### L1 → L2 (System-Ready)

Additional requirements:

- Zero residual host-glibc symbol references in the produced `cdylib` (validated by `nm`-based gate)
- A fully exercised owned-unwinder ABI (`owned_unwind_abi.rs`), with no host libgcc fallback
- Full `iconv` codec coverage matching at minimum the `iconvdata` subset shipped by glibc-2.40
- NSS plugins implemented or documented unsupported with explicit semantic overlay
- Full pthread closure including barrier, spinlock, named semaphore, and cancellation cleanup handlers
- Full dynamic loader: `dlopen` of arbitrary shared libraries without host `ld-linux` fallback
- Startup proof rows for `__libc_start_main` extended to cover full `csu` + TLS init-order hardening

### L2 → L3 (Standalone)

Additional requirements:

- Replacement artifact (`libfrankenlibc_replace.so`) builds and runs without `LD_PRELOAD` (used as the *primary* libc for a test process)
- Multi-arch: at minimum x86_64 and aarch64 produce passing artifacts
- Distribution packaging contract: `scripts/check_distribution_packaging_contract.sh` produces a Debian `.deb`, installs it into an isolated dpkg root, and runs prefix-smoke checks against the installed `libfrankenlibc_replace.so`
- Long-tail stress: 24-hour soak tests across the curated workload set without divergence
- Performance: hardened mode within 2x of strict mode on the same live membrane-overhead workloads, with host-glibc hot-path baselines retained as context

"Standalone replace" is not a binary claim; it's a sequence of evidence-backed promotions, each of which closes a specific class of dependency on the host. That is the point of the staged-promotion structure.

---

## What We Deliberately Didn't Build

Not every libc concern belongs in scope. Listing the non-goals explicitly is part of the design contract.

- **A whole-program verifier.** The membrane operates at the libc boundary. Application-level memory bugs that never cross libc are invisible to it. This is by design; a whole-program verifier is a different project.
- **A sanitizer for development.** ASan, UBSan, MSan, and TSan are excellent at compile-time instrumentation. FrankenLibC is not trying to compete with them; it operates on already-compiled binaries via interposition.
- **A kernel sandbox.** seccomp, Landlock, namespaces, and capability systems live in the kernel. FrankenLibC is userland; it consumes kernel facilities, it doesn't replace them.
- **A drop-in libc for setuid binaries.** The kernel ignores `LD_PRELOAD` for setuid; an alternative deployment story is needed for those. We don't pretend otherwise.
- **macOS or Windows.** Out of scope for v0.1.
- **A modified kernel ABI.** Every syscall path goes through the standard Linux ABI; we don't require kernel patches.
- **A new memory-safety language.** Rust is the implementation language. C is the interface. We don't propose changes to either.
- **A new build system.** Standard Cargo. No bespoke build infrastructure beyond `build.rs` for supplied-matrix consistency checks and an atomic-site inventory.
- **A new package manager or distribution.** The WS-8.3 package gate produces a conventional Debian package for validation, not a new package manager or distro.
- **An eBPF agent.** eBPF observes the kernel from the inside; FrankenLibC observes libc from the outside. Complementary, not competing.

"What we didn't build" is the same discipline as "what we *can* finish". Bounding the scope tightly is what makes the L2 and L3 promotions achievable rather than aspirational.

---

## Interpose vs Replace: The Technical Differences

The two artifacts solve different problems even though they share most of the same code.

| Property | Interpose (`libfrankenlibc_abi.so`) | Replace (`libfrankenlibc_replace.so`) |
|---|---|---|
| Deployment | `LD_PRELOAD` alongside host glibc | Drop-in replacement (remains planned); host glibc not loaded |
| Process map | Both `libc.so` (host) and `libfrankenlibc_abi.so` mapped | Only `libfrankenlibc_replace.so` mapped |
| Startup | Host glibc handles `_start`; we intercept after | We own `_start` and the dynamic linker handoff |
| Loader | Host `ld-linux.so` resolves symbols; we hijack at the symbol-resolution layer | Own loader path or compatible system loader |
| TLS init | Host glibc sets up TLS; we use our own keys for membrane state | We initialize the entire TLS layout |
| Unwinding | Host libgcc may participate | Owned unwinder (`owned_unwind_abi.rs`) only |
| `errno` storage | Our TLS cell + glibc's TLS slot are both live | Only our TLS cell |
| `dlopen`-able by program | Host glibc still does some of it | We do all of it |
| `LD_PRELOAD` ignored for setuid | Yes (kernel policy) | N/A — we *are* libc |
| Symbol resolution for internals | Mix of native (in the classified surface) and host (for non-classified or pre-bound symbols) | All native or out-of-scope |

The interpose artifact is what you can use *today*. The replace artifact is the L2/L3 milestone. The classified native subset applies to both artifacts; the host-backed `WrapsHostLibc` subset is interpose-only and must be eliminated before a standalone replace claim.

---

## The Bead-Tracker Workflow

`beads_rust` (`br`) is the project's local-first issue tracker. It is **not** GitHub Issues; the `.beads/issues.jsonl` is a checked-in JSONL file that's the source of truth, with a derived SQLite DB cache for the TUI.

The tracker integration is part of the auditability story:

```
Bead is created:        br create --title "..." --type=task --priority=2
Bead is picked up:      br update bd-xxxxx --status=in_progress
Work happens:           code lands; named gates execute; evidence is cited
Bead is closed:         br close bd-xxxxx --reason "Completed; see <gate/result>"
Tracker is flushed:     br sync --flush-only  → .beads/issues.jsonl
Commit lands:           git commit -m "[bd-xxxxx] ..."
Audit gates scan the portions of closure history for which executable
coverage exists. Completion-contract files are heterogeneous receipts;
they are not universal proof of implementation or execution.
```

The bead ID conventions:

- `bd-<random>` for a one-off task
- `bd-<random>.<n>` for a child of a parent epic
- `bd-<random>.<n>.<m>` for a grandchild (audit-debt cleanup)
- `bd-<random>.bind` for a binding-evidence-only child
- `bd-<random>.close` for an explicit closure-evidence child

This structure is what makes `[bd-xxxxx]`-prefixed commit messages mechanically scannable. The pattern is documented in `AGENTS.md` and enforced by the audit gates.

---

## Conformance Fixture Format

A conformance fixture is normally a top-level JSON file under `tests/conformance/fixtures/`, with its family named in the JSON `family` field. Schematically:

```json
{
  "schema_version": "v1",
  "family": "string_ops",
  "source_commit": "<git rev-parse HEAD>",
  "generated_at_utc": "2026-05-15T20:14:00Z",
  "host_libc": "glibc-2.38",
  "cases": [
    {
      "id": "memcpy/aligned/small",
      "fn": "memcpy",
      "args": {
        "dst": {"type": "bytes", "size": 64, "fill": "AA"},
        "src": {"type": "bytes", "size": 64, "fill": "BB"},
        "n": 32
      },
      "expected": {
        "return": "dst",
        "dst_after": {"prefix": "BB×32", "suffix": "AA×32"}
      }
    },
    ...
  ]
}
```

`capture` runs each case against host glibc to populate `expected`. `verify` runs each case against FrankenLibC and compares against `expected`. Differences are categorized:

- **Exact match** — pass
- **Allowed divergence** — declared in `oracle_precedence_divergence.v1.json` (e.g., locale-data differences)
- **Bug** — fail, with the specific case and divergence noted

This pattern lets the project add a new behavior contract by *capturing* it from glibc once, then asserting parity in CI forever after.

---

## Cross-Architecture: aarch64 Today

x86_64 is the primary target. aarch64 has source branches, a Rust type-check gate, and bounded linked-release QEMU evidence. The aarch64-specific completion contracts describe intended coverage:

- `aarch64_arch_regression_gate_completion_contract.v1.json` — Ensures aarch64 builds remain green
- `aarch64_conformance_perf_matrix_completion_contract.v1.json` — Performance parity matrix
- `aarch64_raw_syscall_tls_completion_contract.v1.json` — TLS layout differences and raw-syscall correctness

The cross-compile gate (`scripts/check_aarch64_crosscompile.sh`) checks the core and ABI crates with `--target aarch64-unknown-linux-gnu`. Use `--check-only` for frontend checks or `--interpose-only` for just the interposer. The default RCH job builds both release profiles and the freestanding interpreter on one worker. It audits both export tables and checks that the replacement and loader have no dynamic dependencies.

Release links use the same capacity preflight as WS8. If no worker qualifies, inspect `target/conformance/rch_build_preflight.log.jsonl`. Each library gets its own Cargo target directory. The worker records compiler memory, elapsed time and the ELF digest in `target/conformance/<run_id>/library_build.jsonl`. Before publishing either library, the caller checks the returned files against the compiler logs, the source revision and the 6 GiB memory limit.

For an isolated baseline, run `bash scripts/check_aarch64_crosscompile.sh --codegen-units 1`. Repeat with `4`, `8` or `16` to build both shared libraries with ThinLTO. The loader uses the same command in every run. Each explicit count puts the products and report in a new `target/conformance/<run_id>-cgu<N>` directory, leaving the default cross-compile outputs untouched. Compare each library with its baseline using `python3 -B scripts/audit_abi_exports.py --profile <interpose|standalone-replace> --library <candidate> --compare-to <baseline>`.

Run `bash scripts/check_aarch64_full_parity.sh` to test the three artifacts in `target/aarch64_crosscompile`, including 56 math bindings in both modes. Set `AARCH64_CROSSCOMPILE_TARGET_DIR` to select another build. If the default directory is absent, the runner looks for the standalone package build under `target/aarch64-standalone`. For individual files use `AARCH64_INTERPOSE_SO`, `AARCH64_STANDALONE_SO` and `AARCH64_LD_SO`. Verification requires all 28 cases in 26 families. Only an explicit `--capture-fixtures` writes reference data.

`scripts/run_aarch64_smoke.sh` qualifies an explicit linked AArch64 library. It checks ELF architecture and exports, builds dynamic C probes, verifies both lookup and call-binding providers, and executes allocator/string, constructor, TLS/thread, FORTIFY, raw-I/O and jump cases in strict and hardened modes. Volatile function pointers keep compiler inlining from replacing the memory and printf operations being tested. Partial foreign interposers must be rejected; missing tools/artifacts, compile failures, static probes and timeouts cannot qualify. Generated sources, binaries and logs are retained.

The 2026-10-23 release artifact (`sha256:6445302cfa3a3abf93b85188567ad200674e1305f95d177fb88f810837070650`) passed 26 named-provider checks and 48 behavior checks per mode, with both fortified and unfortified callers. A renamed library also passed, including its ARM jump-edge cases. An eight-case acceptance run verified these positives and rejection of missing artifacts, wrong architecture, missing compiler, compile failure, static-only execution and compiler timeout. The artifact was built through RCH from `5e9008051` plus the recorded ARM repair overlay; exact commands and receipts are attached to `bd-rc0923-epic-eeuy4f.41`. This is L0 interposition evidence, with full ABI differential coverage and hardware performance still unqualified.

What's *not* yet done on aarch64:

- Full ABI-fixture differential coverage (the fixture corpus is x86_64-captured)
- Hardware-transactional-memory fast path (HTM is x86-specific; aarch64 needs its own LSE / SVE equivalents)
- Broad production-workload `LD_PRELOAD` smoke run (the curated real-program battery is x86_64-only today)

RISC-V, MIPS, and others are explicitly out of scope for v0.1.

---

## Performance: What We Measure and How

The performance discipline is "measure, don't assume."

**Membrane overhead per call.** Criterion benches in `crates/frankenlibc-bench/` measure the validation-pipeline cost. Target: < 20 ns strict, < 200 ns hardened. The checked baseline does **not** generally meet that target: `runtime_math/strict/decide` is 187.404 ns and membrane `validate_known` is 4,331.049 ns strict / 3,499.877 ns hardened (`scripts/perf_baseline.json`, generated 2026-05-05). Those are historical baseline measurements, not a fresh HEAD benchmark.

**End-to-end latency.** The preload smoke harness records baseline (host glibc) and preload (FrankenLibC) wall-clock latency for each program. The latency ratio is the headline number; > 2× is a perf regression that fails `startup_perf_regression`.

**Allocator throughput.** `fixture_malloc_stress.c` runs concurrent alloc/free against multiple threads and compares operation counts to glibc.

**String kernels.** Per-byte throughput for `memcpy`, `memmove`, `memset`, `strlen`, `strchr`, `strstr` measured at small / medium / large sizes; the membrane overhead is amortized over the data movement.

**Concurrency primitives.** Bench matrix in `frankenlibc-bench` measures flat-combining vs lock-based access patterns at controlled contention levels.

**Perf budget enforcement.** `scripts/check_perf_regression_gate.sh` compares the current run against rolling baselines stored in `scripts/perf_baseline.json` (with the schema spec at `tests/conformance/perf_baseline_spec.json`). `FRANKENLIBC_PERF_MAX_REGRESSION_PCT=15` is the default budget. Overloaded hosts (load average > 0.85 × CPU count) get skipped via `FRANKENLIBC_PERF_SKIP_OVERLOADED=1` to keep the evidence trustworthy.

What we *don't* measure (yet):

- Real production application latency at p99 (needs broader workload coverage)
- Cache-line collision behavior in the fingerprint header layout (known not-yet-tuned area)
- HTM commit success rates under real contention (needs production-shape workloads)

---

## Comparison to Other Safer-libc Approaches

| Approach | Mechanism | Scope | FrankenLibC contrast |
|---|---|---|---|
| **AddressSanitizer (ASan)** | Shadow memory + compile-time instrumentation | Whole program, dev-time | We operate at runtime on already-compiled binaries; no shadow memory |
| **MemorySanitizer (MSan)** | Uninitialized-read detection via shadow memory | Whole program, dev-time | Same — we don't need source or recompilation |
| **MTE (Memory Tagging Extension)** | Hardware-tagged pointers | Allocator-level, requires HW support | We tag in software via SipHash fingerprint; portable; doesn't need MTE |
| **Capsicum / pledge** | Capability- or pledge-based syscall restrictions | OS-level | Complementary; we don't restrict syscalls, we validate libc usage |
| **gVisor** | User-mode kernel that intercepts syscalls | Kernel-replacement sandbox | We don't replace the kernel; we sit one layer up |
| **mimalloc / tcmalloc / jemalloc** | Drop-in safer allocator | malloc-only | We replace much more than malloc; allocator is just one of dozens of families |
| **GrapheneOS hardened_malloc** | Hardened allocator with guard pages | malloc-only | Similar threat model for malloc; we extend the discipline across the libc surface |
| **musl libc** | Cleaner C reimplementation of libc | Whole libc | We implement large safe-Rust cores behind an unsafe ABI and add selected membrane hardening; glibc-shape compatibility and staged replacement remain works in progress |
| **uclibc / dietlibc** | Smaller libc for embedded | Whole libc | Different target; we're not embedded |
| **picolibc / newlib** | Bootstrap libc for embedded | Whole libc | Different target |
| **Wuffs (Wrangling Untrusted File Formats Safely)** | Safe-by-construction parsers | File-format parsing | Inspirational for parser-class hardening; we apply similar discipline at libc boundary |
| **CHERI** | Capability-machine architecture | HW + OS + compiler | Strictly stronger memory-safety model at the cost of HW; FrankenLibC's current shipping interpose artifact is x86_64, while aarch64 remains cross-build/porting work |

FrankenLibC's intended niche sits at the intersection of glibc-shape compatibility, safe-Rust implementation cores, path-specific runtime enforcement, evidence-driven verification, and staged replacement. The current artifact demonstrates parts of that design as an x86_64 interposer; it does not yet establish universal binary compatibility, memory safety, or standalone replacement.

---

## The Evidence Ledger Record Format

Each runtime decision can emit a structured evidence record. The on-disk format is a fixed-size 256-byte binary symbol (`EvidenceSymbolRecord` declared in `crates/frankenlibc-membrane/src/runtime_math/evidence.rs`, magic `"EVR1"`, with a 64-byte header carrying epoch ID, sequence number, seed, family, etc., a 128-byte symbol payload, and a 32-byte reserved auth-tag slot). For human/tooling consumption the harness's `decode-evidence` and `validate-runtime-evidence-rows` subcommands deserialize records into JSONL with fields like:

```jsonl
{"ts_ns":1747843200000000123,"epoch_id":42,"seqno":42891,"family":"Allocator","decision":"Heal","healing_action":"IgnoreDoubleFree","validation_profile":"Full","latency_ns":137,"ptr":"0x55a2c3d40140","size":64,"generation":7}
```

(Field-name shapes shown are illustrative; the binary format declares the bytes — see `EVIDENCE_HEADER_SIZE = 64`, `EVIDENCE_SYMBOL_SIZE_T = 128`, `EVIDENCE_RECORD_SIZE = 256` in source.) The ring buffer is sized so that ~1 second of activity fits at the expected rate; backpressure is handled by overwriting the oldest record (the consumer is responsible for keeping up). The replay verifier reads JSONL and asserts that a fresh process produces an identical sequence given the same inputs. Replay is how `deterministic_replay.md` becomes operationally testable.

---

## The Membrane Build Script: A Closer Look

`crates/frankenlibc-membrane/build.rs` is 1,726 lines at this snapshot. It performs three jobs at compile time.

### Job 1: Supplied SOS-Task Consistency

For each of three task labels (fragmentation, thread safety, size class), the build script:

1. Loads a dimension, budget, target polynomial (`target_constant`, `target_diagonal`), and pre-supplied Gram matrix from a `.task` file
2. Validates the matrix shape and numeric fields
3. Runs exact reduced-rational (`Rational128`) $Q = L D L^\top$ ($D \ge 0$) PSD verification alongside floating-point Cholesky diagnostics
4. Expands every monomial of $z^\top Q z$ in exact rational arithmetic and verifies `B(z) - sigma(z) == z^T Q z` (`verify_exact_polynomial_identity`)
5. Emits constants plus a JSON consistency report

A failure at any of these steps fails the build. Because the task files do not bind polynomial variables to live Rust allocator or concurrency state, this catches malformed or algebraically invalid SOS certificates; it does not prove the task label's runtime system property.

### Job 2: Memory-Model Barrier Audit

The script scans specific source files and counts atomic operations:

```
ptr_validator.rs    expected ≥ 4
arena.rs            expected ≥ 2
tls_cache.rs        expected ≥ 2
config.rs           expected ≥ 15
metrics.rs          expected ≥ 2
pthread/cond.rs     expected ≥ 29
total minimum       ≥ 20+
```

Counts below threshold fail the build. This catches decreases in the selected syntactic atomic-site inventory, but it does not show that a counted operation has the right ordering or that every required barrier is present.

### Feature-Flag Enforcement

The crate root—not `build.rs`—emits a `compile_error!` if the `runtime-math-production` feature isn't enabled (`crates/frankenlibc-membrane/src/lib.rs`):

```
frankenlibc-membrane requires the `runtime-math-production` feature
(runtime math kernel is mandatory).
```

This makes accidentally building a non-membrane-enforced library impossible.

---

## Three Sources of Truth

When the README, FEATURE_PARITY.md, and the code disagree, the order of trust is:

1. **`support_matrix.json`** — Per-symbol classification. The maintenance script regenerates the maintenance report from this. If a symbol is `Implemented` in the matrix and `GlibcCallThrough` in code, the build fails the drift gate.
2. **`tests/conformance/*.v1.json`** — Generated reports from the harness. These reflect the *behavior* of the current code against host glibc fixtures.
3. **Documentation** — README, FEATURE_PARITY.md, AGENTS.md. These are summaries; they aim to be accurate but they can lag, and when they do, the gate is the arbiter.

The `docs_semantic_claims.v1.json` claim-field contract enforces this: any claim in README or FEATURE_PARITY.md must map onto a field in the source of truth. Prose that names a number without a corresponding source-of-truth field is a drift bug.

---

## The Bootstrap Problem and How We Solve It

A libc has a unique bootstrap problem: the libc code itself needs allocations, TLS, atomics, and synchronization, but those facilities are themselves implemented by libc. Naïve initialization deadlocks.

FrankenLibC's solution has four layers:

### Layer 1: Pre-TLS Bump Allocator

Before `pthread_key_create` is callable, code that needs to allocate (`dlerror`, dl-init, the `__libc_start_main` validation envelope) uses a lazy `PROT_NONE` + `MAP_NORESERVE` bump arena (8 MiB interpose / 256 MiB standalone) committed in page chunks on demand. The bump pointer is an atomic offset; allocations from it are never freed. This breaks the "membrane allocation requires TLS cache requires allocation" cycle by giving early code a non-membrane allocation path.

### Layer 2: Reentrancy Guards in Hot Paths

`dlerror` is a famous source of reentrant TLS panic. The implementation wraps the TLS access in a reentrancy guard: if we detect that we're already inside `dlerror` on this thread, we return a pre-computed error string instead of recursing. The same pattern is used in `malloc` (per-thread reentry guard prevents allocator-from-allocator recursion under sanitizer-style inspection).

### Layer 3: The Resolving Mode Window

When the very first membrane call lands, it discovers `state == UNRESOLVED`. It CAS's `UNRESOLVED → RESOLVING`, reads `FRANKENLIBC_MODE` from the environment, parses it, and CAS's to the terminal state. *During* that window, any reentrant call (e.g., from `getenv` itself, which might be needed for the mode lookup) sees `RESOLVING` and returns a safe passthrough decision. The terminal state, once reached, is read with a single `Relaxed` atomic load: invisible cost on the steady-state hot path.

### Layer 4: Startup Phase Markers

`FRANKENLIBC_STARTUP_PHASE0` env var and the corresponding atomic flag let the membrane recognize when it's still in `__libc_start_main`'s validation envelope and apply different validation policy (essentially: pass through trivial calls, only validate suspicious ones). This avoids a "membrane wants to instrument printf to log its decision, but printf needs the allocator, which the membrane is currently validating" recursion.

These are first-class design constraints, not bolt-on hacks. The bootstrap problem is *the* hardest part of writing a libc.

---

## A Complete Call Trace: `printf("%d %s\n", 42, "hello")`

```
1. C caller jumps to PLT entry for `printf`; loader resolves to
   FrankenLibC's `printf`.
2. ABI entrypoint in stdio_abi.rs runs runtime_policy::decide(
     ApiFamily::Stdio, ptr=&stdout, size=0, ...).
3. ABI calls into the native printf engine in
   crates/frankenlibc-core/src/stdio/printf.rs:
   a. Parse the format string "%d %s\n" into directive nodes:
      [Directive::Conversion(Spec{conversion=d, width=0, prec=-1, …}),
       Directive::Literal(" "),
       Directive::Conversion(Spec{conversion=s, …}),
       Directive::Literal("\n")]
   b. For %d: pop one i64 from va_args → 42. Format into a stack
      buffer with bound = width + prec + 64. Emit "42".
   c. For " ": emit literal.
   d. For %s: pop one *const c_char from va_args → "hello\0". Validate
      the pointer through the membrane (it must be readable and the
      first byte through the implicit NUL must be in a tracked region).
      Emit "hello".
   e. For "\n": emit literal.
4. The emit sink is `stdout` (a FILE*) — engine routes bytes to its
   buffer subsystem:
   a. stdout's buffer mode is line-buffered (because stdout is a TTY)
      → use BufMode::Line.
   b. Bytes accumulate until the "\n" arrives.
   c. On newline, `rposition` finds the last newline; the range
      [0..=last_nl] flushes via `write(STDOUT_FILENO, ...)`.
   d. Bytes after last_nl (none in this case) remain in the buffer.
5. Each `write` call goes through io_abi → runtime_policy::observe →
   raw syscall veneer in core/src/syscall/.
6. EINTR is handled by retry loop; partial writes are handled by loop
   until the buffer is fully drained.
7. printf returns the count of bytes written.
```

Correctness invariants exercised by this path: format-string parsing is bounded so a crafted format cannot exhaust memory; the `%s` pointer validation prevents reading past unmapped memory; line-buffered `rposition` flush keeps the cost proportional to the last newline; the EINTR retry preserves POSIX semantics.

---

## A Complete Call Trace: `getaddrinfo("example.com", "80", ...)`

```
1. C caller calls getaddrinfo with node="example.com", service="80".
2. ABI entrypoint in resolv_abi.rs:
   a. runtime_policy::decide(ApiFamily::Resolver, ...)
   b. Validate the node, service, hints pointers via membrane.
3. Native resolver in resolv_abi.rs + core/src/resolv/ + dns_transport.rs:
   a. Try to parse "example.com" as an IPv4 or IPv6 literal → fail.
   b. Consult the `/etc/nsswitch.conf` `hosts:` source policy (`files dns`
      by default when missing or unparseable), honoring `[STATUS=action]`
      rules (`core/src/addrinfo/hosts_policy.rs`):
      - `files`: scan `/etc/hosts` (or `FRANKENLIBC_HOSTS_PATH`), matching
        hostname and aliases across all address records.
      - `dns`: query the native DNS resolver (`core/src/resolv/` and
        `dns_transport.rs`) using `/etc/resolv.conf` (`nameserver`, `search`/
        `domain`, `ndots`, `timeout`, `attempts`, `rotate`, `use-vc`,
        `trust-ad`) over UDP with TCP fallback and CNAME chain resolution.
      - configured external NSS sources in L0 interpose mode: load
        `libnss_<service>.so.2` via `nss_module.rs` (`gethostbyname4_r` for
        `AF_UNSPEC`, or `gethostbyname3_r` → `gethostbyname2_r` →
        `gethostbyname_r`) and copy results out of scratch storage.
   c. Parse "80" against `/etc/services` (or as a numeric port literal) and
      build the native `addrinfo` chain — one node per `(family, socktype,
      protocol)` combination.
4. Return EAI_NONAME (-2) / configured failure status if no source succeeds,
   or 0 with a populated addrinfo chain.
5. The caller frees the chain via freeaddrinfo, which is also
   native and walks the chain releasing each node.
```

A few design choices in this trace are worth pointing out:

- **`nsswitch.conf`-ordered resolution**: `files`, native UDP/TCP `dns`, and installed `libnss_*` modules share one source-ordering and `[STATUS=action]` policy (`addrinfo/hosts_policy.rs`). Standalone builds report dynamic module sources unavailable while keeping `files` and native `dns`.
- **`/etc/hosts` and `/etc/nsswitch.conf` caching**: configuration reloads when file metadata (`len`, `mtime`, `ino`) changes; `FRANKENLIBC_HOSTS_PATH`, `FRANKENLIBC_NSSWITCH_CONF`, and `FRANKENLIBC_RESOLV_CONF` override paths for isolated tests.
- **Multi-address support** for `addrinfo` chains preserves `AI_CANONNAME` and IPv6 scope IDs. For family-specific `/etc/hosts` lookups, set `multi on` in `/etc/host.conf` to include additional matching addresses.
- **Service parsing** handles both numeric strings ("80") and named services ("http") via `/etc/services` lookup.
- **`gai_strerror` text** is byte-aligned with glibc (Phase 16) because some programs key error-handling on the exact string.

---

## Inside `runtime_policy::decide()`

The ABI passes six arguments to [the policy entry point](crates/frankenlibc-abi/src/runtime_policy.rs). The following sketch shows how it chooses a route. An ABI function can also bypass this entry point.

```
inputs:
  family            ∈ ApiFamily  (Allocator, Stdio, Threading, …)
  addr_hint         usize
  requested_bytes   usize
  is_write          bool
  bloom_negative    bool
  contention_hint   u16

Startup
  Before runtime initialization, return the current mode and passthrough.

Strict mode
  Skip kernel startup for ordinary strict calls.
  Selected families can report observations to an initialized kernel.
  The caller still receives a passthrough decision.

Hardened mode
  A passthrough family can return early.
  With runtime math disabled, return Allow with the Full profile.
  An applicable FFI-PCC certificate can supply a decision.
  A policy override or family escalation can prevent that shortcut.

Cached decisions
  Eligible high-frequency families can reuse a cached decision.
  A policy override bypasses this cache.
  A cached Deny requires a fresh decision for the actual request.

Kernel path
  Guard against reentry and preserve errno.
  On reentry or an unavailable kernel, return passthrough.
  Otherwise consult the kernel using the mode and request context.
  Refresh the family cache or escalation state in hardened mode.
  Record the decision for diagnostics.

Return (SafetyLevel, RuntimeDecision)
```

The action and validation profile have distinct roles. For example, disabling runtime math in hardened mode skips the adaptive decision while retaining the full validation profile. Independent bounds, canary and quarantine checks still depend on the calling path.

`observe()` runs after a routed call completes, feeding `(family, profile, latency_ns, denied)` back into the controller state. The e-process component uses likelihood-ratio-style updates, but its production log value is clamped to `[-20, 50]`; neither that bounded process nor the controller combination is claimed here to retain a formal anytime-valid guarantee (`runtime_math/eprocess.rs`).

---

## Memory-Model Atomic Ordering

The membrane uses every atomic ordering primitive Rust offers, and the choices matter. The discipline:

| Operation | Ordering | Reason |
|---|---|---|
| Read of cached mode (after init) | `Relaxed` | Mode is immutable post-init; any thread sees the terminal value |
| CAS to initialize mode | `AcqRel` | Establishes happens-before with the env read |
| TLS-cache per-shard epoch (`SHARD_EPOCHS[s]`) | `Release` (writer), `Acquire` (reader) | Reader must see shard mutations that preceded the writer's epoch bump |
| Bloom filter `fetch_or` | `Relaxed` | Insertion is monotone; concurrent operations commute |
| Bloom filter `load` (query) | `Relaxed` | Query tolerates seeing an old state because the filter is monotone |
| Mutex state CAS (uncontended path) | `Acquire` (lock), `Release` (unlock) | Standard mutex semantics |
| Arena `next_generation` `fetch_add` | `Relaxed` (uniqueness; happens-before via `ArenaMutex`, `SHARD_EPOCHS`, and EBR) | Monotonic counter supplies unique IDs while shard lock + epochs publish slot state |
| Metrics counters | `Relaxed` | Counter accuracy doesn't need ordering |
| Evidence ledger seqno | `AcqRel` | Consumer must see the ledger entry the producer wrote |
| Runtime-math snapshot read | `Acquire` (cross-controller) | Avoid torn reads across controllers |
| Quarantine drain release | `SeqCst` (rare) | Quarantine drain must serialize with all readers |

Wrong ordering here can surface only under heavy multi-thread load and resist reproduction. The `build.rs` check enforces minimum atomic-operation source-pattern counts in selected files; it can catch removal of a counted site but cannot detect an ordering changed from `Acquire` to `Relaxed` or prove that the table is complete.

---

## Versioned Symbol Linking

An ELF caller can request a particular version of a function. For example, on x86-64, the older `fromfp@GLIBC_2.25` returns an integer and the C23 `fromfp@@GLIBC_2.43` returns a floating-point value. The double `@@` marks the default definition for a new unversioned reference. Calling the wrong one changes how the caller receives the result.

The `versions!` macro in `crates/frankenlibc-abi/src/fromfp_abi.rs` emits explicit bindings for both implementations. For `fromfp` the assembly expands to

```asm
.symver fromfp,fromfp@GLIBC_2.25,remove
.symver __frankenlibc_c23_fromfp,fromfp@@GLIBC_2.43,remove
```

The `remove` directive keeps the implementation names out of the public interface. The interposer link supplies the version nodes through `fromfp.map`. The standalone replacement link uses `libc.map`.

Inspect the shared object you plan to use. For the default x86-64 build, run

```sh
so="${CARGO_TARGET_DIR:-target}/release/libfrankenlibc_abi.so"
readelf --dyn-syms --wide "$so" | grep -E ' (fromfp@|__longjmp_chk|printf$)'
readelf --version-info --wide "$so"
scripts/abi_audit.sh --library "$so"
```

On x86-64 Linux, `scripts/check_ws8_e2e_standalone_verification.sh --build` selects `scripts/link_replacement.py` for the standalone library and checks the ELF before issuing the build receipt. For a manual build with `standalone,owned-tls-cache,owned-unwind-stub`, use a fresh target directory and add `--config 'target.x86_64-unknown-linux-gnu.linker="scripts/link_replacement.py"'` to the Cargo build from the repository root. Set `replacement_so` to the resulting library path.

On x86-64 Linux, `packaging/build-deb.sh` requests a measured release from RCH and publishes `target/libfrankenlibc_0.1.0-1_amd64.deb` after testing it. Use `--output` to choose an unused path. To reuse an existing WS8 release, pass the directory that contains its `release/` subdirectory. The builder checks the source revision, input hashes, measurements and both binaries, then reruns the ABI audit.

```sh
packaging/build-deb.sh --from-build target/conformance/ws8_e2e --output target/standalone.deb
packaging/test-deb-install.sh --from-build target/conformance/ws8_e2e target/standalone.deb
```

The installation test extracts the package into a private directory under `target/` and runs `/bin/dash` with the extracted loader in strict and hardened modes. It checks which files the shell actually mapped. Only run it on a trusted package. Omitting `--from-build` from the installation test checks runtime behavior without asserting that the package matches the current source.

For a deeper installation test using distribution binaries, run

```sh
packaging/test-deb-install.sh --sqlite --pipeline target/standalone.deb
```

- `--sqlite` runs `/usr/bin/sqlite3` with write-ahead logging. A reader keeps its snapshot while a writer rolls back one change and commits another. The reader then starts a new transaction and checks the updated rows. After a truncating checkpoint, a third process reopens the database and runs an integrity check.
- `--pipeline` connects `grep | sort -u | wc` with kernel pipes. It checks all three exit codes and verifies the line, word and byte counts after filtering and deduplication.

Each option compares both runtime modes with the host programs. The test keeps the extracted package in `root/` and the databases, application libraries and process maps in a sibling `runtime/` directory. It needs permission to read its own children’s `/proc/<pid>/syscall` and `/proc/<pid>/maps` on Linux.

The WS8 `--check` and `--json` modes require a trusted amd64 package in `WS8_E2E_PACKAGE` and an x86-64 host with dash, sqlite3, grep, sort and wc. After the provider and termios probes pass, the gate runs the shell and both workloads on the extracted runtime. The report records the observations and map paths under `distro_package.workloads`. The `--preflight` mode leaves the package unopened.

With `FRANKENLIBC_DISTRIBUTION_LOADER` set, `scripts/check_distribution_packaging_contract.sh` runs the same programs in addition to its linked C probe. It queries the isolated dpkg database for the installed version and ownership of both binaries and all eight library aliases. The WS8 `--real-workloads` suite uses that installation for its linked programs, including the C++ fixtures, and independently checks a second extraction against the build hashes.

The suite builds its C and C++ programs through RCH. For installed programs it sends the worker the application libraries and the installed providers for their indirect dependencies. The executable keeps the original installation paths in its interpreter and inherited RPATH. Each build directory contains the RCH log and, after verification, a `compile.json` with the input and output hashes. The POSIX CLI and binary128 comparisons each link one compiled object against both providers.

The full suite also requires GNU coreutils for `echo`, `cat`, `head`, `wc` and `sort`. It prefers `/usr/bin/gnu<name>` where available and otherwise checks `/usr/bin/<name>`. It verifies each program’s GNU version banner before using the same executable for the host and packaged runs.

To link a program against an extracted standalone Debian package, point `--runtime-dir` at its installed loader and library directory. For example, with the package extracted under `/opt/fl`, a SQLite application can link through the project CRT using

```sh
python3 scripts/link_standalone.py --runtime-dir /opt/fl/usr/lib/frankenlibc \
    --library /opt/app/lib/libsqlite3.so.0 -o query -- query.c -O2
```

Supply each application library with a separate `--library`. For C++ set `CC=g++` and include `libstdc++.so.6`. The driver checks the installed aliases, then checks versioned imports in each application library and the final executable against the named providers. A matching version in a different library cannot satisfy the request. The driver also checks AArch64 variant calling conventions and unversioned vector imports from `libmvec.so.1`. A failed check leaves any existing executable in place.

The package and AArch64 test directory link `libc.so.6`, `libm.so.6`, `libpthread.so.0`, `libdl.so.2`, `librt.so.1`, `libutil.so.1`, `libanl.so.1` and `libresolv.so.2` to one file. Startup checks the version requested through each name even when it maps the shared file only once. The self-contained WS8 tests also alias `libmvec.so.1`, `libgcc_s.so.1` and `libcrypt.so.1`. Standalone `dlopen` checks file identity before treating `libcrypt.so.1` or `libcrypt.so.2` as a runtime link. A separate image provider keeps its own handle and symbol versions. The FrankenOS image must supply its own compiler runtime, unwinder, C++ library and libcrypt. The WS8 links for those providers cannot qualify that image.

The executable embeds absolute paths, with the runtime directory first in the inherited ELF `RPATH`. Link in the final installation location and relink after moving the files. This mode rejects libraries with their own `RPATH` or `RUNPATH`. The separate `--interpreter` and `--libc` options still require explicit providers for every dependency.

The replacement library's linker driver, `scripts/link_replacement.py`, uses `cc` and LLD. It separates rustc's unversioned exports from the names assigned by `libc.map`. The x86-64 overrides in `crates/frankenlibc-abi/version_scripts/x86_64.json` come from the public dynamic symbol tables of glibc 2.43's `libc.so.6` and `libm.so.6`. Linking uses the checked-in data. To compare it with another reference, run `scripts/link_replacement.py --capture DIR NEW_FILE` with both libraries in `DIR`. Functions with a single historical version and no default, such as `__log_finite@GLIBC_2.15`, retain that binding. For names with a default, the driver adds compatibility aliases only for functions sharing the default's address in the reference. Older versions with distinct entry points still need individual implementations and tests.

For AArch64, `packaging/build-aarch64.sh --standalone` and the cross-compile gate select the same driver with `aarch64-linux-gnu-gcc`, LLD and `rust-objcopy` or `llvm-objcopy` supporting `--set-symbol-visibility`. The driver uses `version_scripts/aarch64.json` and a GLIBC_2.17 baseline. To compare versions, run `scripts/link_replacement.py --capture-aarch64 /usr/aarch64-linux-gnu/lib NEW_FILE`. When hidden weak compiler fallbacks collide with public Rust functions, the driver adjusts only those bindings in a temporary archive copy. The stack guard initializer binds locally so it cannot overwrite the host loader's read-only guard. Run `python3 scripts/test_abi_audit.py -v` with the cross tools and QEMU installed to exercise the linker and a small AArch64 consumer.

`bash scripts/check_ws8_e2e_standalone_verification.sh --build-aarch64` requests the AArch64 library and loader from an RCH worker with the cross tools and Rust sources for the pinned nightly. The caller verifies the pair under `target/conformance/ws8_e2e_aarch64`. Cross execution needs `qemu-aarch64` and a sysroot (default `/usr/aarch64-linux-gnu` for this build).

Both WS8 builds link the allocator and termios probes through RCH. The worker needs GCC for x86-64 or Clang with AArch64 Linux headers and binutils for AArch64. WS8 checks the worker's hashes for the fixture, its local headers, the startup assembly and the replacement library. Before execution it verifies the returned executable's interpreter, library search path and dependencies against the caller's installation. Moving the runtime requires relinking the probes.

Both build modes run nine cases using the probe’s embedded library search path. Each case checks the loaded files’ device and inode numbers and matches 11 function addresses to the library’s default ELF definitions and executable file offsets. A second probe calls all five `cf*speed` functions with both the baseline speed codes and the numeric baud rates introduced in GLIBC_2.42. Both probes contribute to `build.status`. The overall status stays blocked until a separate `--check` run verifies both architectures, the distribution package and the companion tests. See `--help` for the required paths.

```sh
scripts/abi_audit.sh --profile standalone-replace --library "$replacement_so"
```

On x86-64, `tests/conformance/fixtures/unwind/gcc_runtime.c` exercises both generations of the GCC comparison helpers, binary128 arithmetic, unsigned 64-bit conversions and 128-bit division with remainder. The arithmetic kernels use round-to-nearest, ties-to-even. The fixture does not establish support for other rounding modes, exception flags or traps. `python3 scripts/test_abi_audit.py` checks the host program and its imports. Run the WS8 `--real-workloads` gate to exercise the installed replacement in both modes.

On AArch64, `scripts/check_aarch64_full_parity.sh` links the same fixture object against GNU libgcc and the standalone replacement. It checks the `GCC_3.0` imports for `__extendsftf2` and `__extenddftf2`, then compares all 128 result bits and the floating-point status flags in both modes. Cases include subnormals, signed zeros, infinities and signaling NaNs.

The audit writes a JSON report under `target/abi-audit-*/` and exits with status 3 on drift. It checks names, versions, default flags, types, bindings, visibility and the addresses of compatibility aliases. A parent relationship between version nodes does not create symbol aliases. Set `report` to the printed path to see differences by name and hidden definitions in the regular symbol table.

```sh
jq '{name_drift, non_exported_definitions}' "$report"
```

For example, `libc.map` requests `__longjmp_chk` at `GLIBC_2.11`. The x86-64 replacement built from `ca498f4ab` exported plain `__longjmp_chk` and the host loader's versioned lookup failed. In a preload process, FrankenLibC's own `dlvsym` can satisfy the same request through `dlfcn_fortify.rs`. Check the provider with `dladdr` as well as the dynamic symbol table when diagnosing a lookup.

---

## The Page Oracle: A Closer Look

`crates/frankenlibc-membrane/src/page_oracle.rs` is a two-level page bitmap that answers "is this page ours?" in O(1).

### Layer 1 (L1): Chunk Presence Filter

The address space is sliced into 16 MiB chunks (4096 pages × 4 KiB/page; `decompose(page) = (page / PAGES_PER_L2, page % PAGES_PER_L2)`). The chunk index is conceptually `addr >> 24` since `2^24 = 16 MiB`. L1 is a 65,536-bit bloom-style presence filter (`[AtomicU64; 1024]`) where each chunk index is mixed through a MurmurHash-3-style finalizer and then folded into a single bit. Each bit means "some chunk hashing here may have an L2 bitmap published."

L1 is monotone: bits only turn on, never off. Consequences:

- Concurrent `fetch_or` produces no torn updates
- A zero L1 bit is sufficient evidence that no allocation lives in any chunk hashing here (skip the L2 lookup)
- A one L1 bit may be a false positive; promotion to L2 is required for confirmation

### Layer 2 (L2): Per-Chunk Page Refcount Array

When the allocator publishes a page that lives in a chunk the L1 has flagged, an L2 entry is created tracking the individual 4 KiB pages within that chunk. The implementation uses an `[AtomicU32; PAGES_PER_L2]` refcount array (16 KiB per chunk; the source-comment shorthand says "512-byte bitmap" but the actual struct is an atomic-refcount array, supporting up to 2³² independent ownership claims per page). L2 maps are stored in a `HashMap<usize, Arc<L2Bitmap>>` under a `BravoRwLock` (a lock-free read-mostly RwLock variant) so concurrent readers don't contend.

### The Bravo RW Lock

`BravoRwLock` is a reader-biased RwLock that augments a conventional reader/writer lock with a visible-readers table. Readers hash their thread identity with the lock address to claim a slot in the table and bypass the base lock entirely; writers revoke the reader bias, acquire the base lock, then wait for the visible readers to drain before mutating. The technique is from Dice & Kogan, *BRAVO — Biased Locking for Reader-Writer Locks* (USENIX ATC 2019). Source lives in `crates/frankenlibc-membrane/src/bravo.rs`. It's used in the membrane wherever read-mostly access patterns dominate; the page oracle is the canonical example.

### Performance vs Arena Lookup

| Path | Cost |
|---|---|
| Bloom filter alone | ~10 ns |
| Page oracle L1 hit (zero bit) | ~5 ns |
| Page oracle L1 + L2 (one bit, but page not set) | ~15 ns |
| Page oracle L1 + L2 hit | ~20 ns |
| Full arena shard lookup | ~30 ns |

The oracle is in the pipeline because for unknown pointers (no TLS cache hit, no fingerprint header), it provides a cheaper "definitely not ours" rejection than a full arena scan.

---

## Generation Counter Discipline

Each arena slot has a `u64` generation counter. The counter increments every time the slot transitions `Quarantined → Recycle`. A pointer carrying the old generation cannot validate against the new occupant.

### Overflow analysis

A `u64` counter overflows after `2⁶⁴ ≈ 1.8 × 10¹⁹` increments. At one million allocations per second per slot (extreme), that's `5.8 × 10⁵` years of continuous saturation per slot. In practice the counter ages much more slowly because slots are reused only after quarantine eviction.

Even under adversarial workloads, generation overflow is not a practical concern; by the time a counter could wrap, the process has been alive for cosmic-timescale durations. The earlier `u32` design (replaced in Phase 6) had a meaningful wrap-around concern; the `u64` upgrade closed it.

### Why generation must outlive the slot

If a slot transitions through `Live(gen=N) → Freed(gen=N) → Quarantine(gen=N) → Recycle → Live(gen=N+1)`, each new occupant receives a fresh generation from `next_generation.fetch_add(1, Ordering::Relaxed)` before its record is inserted under the shard's futex-backed `ArenaMutex`, while `SHARD_EPOCHS[shard]` (`Release`/`Acquire`) and EBR synchronize cache invalidation and backing-memory reclamation across threads.

---

## `.beads/issues.jsonl` — A Checked-In Tracker

The bead tracker is not GitHub Issues. It's a JSON Lines file checked into `.beads/issues.jsonl` and accessed via the `br` (beads_rust) CLI.

Schematic of a bead record:

```json
{
  "id": "bd-h5x",
  "title": "Eliminate libc::syscall callthrough surface",
  "status": "closed",
  "priority": 1,
  "type": "epic",
  "created_at": "2026-03-22T12:00:00Z",
  "updated_at": "2026-05-09T18:30:00Z",
  "closed_at": "2026-05-09T18:30:00Z",
  "dependencies": ["bd-..."],
  "parent": null,
  "summary": "...",
  "labels": ["raw-syscall", "membrane", "phase9"],
  "completion_artifact":
    "tests/conformance/syscall_migration_completion_contract.v1.json",
  "evidence_commits": ["8f96a740", "c62c4770", "..."]
}
```

`br ready --json` returns the unblocked, highest-priority items. `bv --robot-triage` returns graph-aware analysis (PageRank, critical path, bottleneck detection, cycle detection). `br close <id>` flips the status and bumps `closed_at`. `br sync --flush-only` re-serializes the bead database to JSONL without invoking git (commits stay manual).

The JSONL format is intentional: line-oriented, diff-friendly, easy to mine with `jq`, and survives merge conflicts gracefully (each bead is one line, so the merge surface is per-bead, not the whole tracker).

---

## Multi-Agent Workflow Layer

The repository has a five-figure commit history produced by a human maintainer working in tandem with coding agents. The coordination layer:

| Tool | Role |
|---|---|
| `br` (beads_rust) | Local-first issue tracking with dependency graph; the `bd-*` IDs in commit subjects |
| `bv` | Graph-aware triage engine over beads (PageRank, critical path, cycles, k-core) |
| `cass` | Cross-agent session search; lets a new agent find what a previous agent solved |
| `mcp-agent-mail` | Inboxes, file reservations, threaded messages between concurrent agents |
| `cm` | Procedural memory for AI coding agents; learns from past sessions |
| `ntm` | Multi-tmux orchestration for a swarm of panes |
| `ubs` | Pre-commit bug scanner |
| `rch` | Remote compilation offload across worker VPSes |
| `dsr` | Doodlestein Self-Releaser — fallback release infrastructure |
| `slb` | Two-person rule guard for destructive commands |
| `sbh` | Disk-pressure defense for AI coding workloads |

The combination supports a high change rate. The safeguards reduce collision and stale-claim risk, but they are not proofs: closure coverage is incomplete, file reservations are advisory, and every executable gate still has to be observed.

None of this tooling is in the runtime artifact; it's purely the *development* workflow, and most of it lives outside this repository in companion projects under `/dp/`.

---

## Reproducibility and Determinism

A safety-critical libc must be deterministically replayable. The mechanisms:

1. **Fixed RNG seeds** for any randomized path that goes through tests. `FRANKENLIBC_E2E_SEED=42` is the default.
2. **Fixed clocks where appropriate.** Test harnesses use a frozen monotonic clock; the membrane uses real clock in production but emits `ts_ns` to the evidence ledger so traces can be aligned post-hoc.
3. **Evidence replay verifier.** `tests/conformance/runtime_evidence_replay_gate.v1.json` and the replay tool re-run a recorded decision sequence against a fresh process and assert match.
4. **Controller snapshot hashing.** Every runtime-math controller's state is hashable to a BLAKE3 digest; the evidence record carries the hash so replay can verify the same controller state at each decision point.
5. **Deterministic supplied-matrix artifact generation.** The build script checks and emits the same Gram-matrix-derived constants for identical task inputs; this is reproducibility of the artifact, not proof of the task label's system invariant.
6. **Deterministic fixture-pack format.** Fixtures are JSON with stable key ordering; capture is rerun-stable.
7. **No `HashMap` iteration in test-relevant paths.** Where ordering matters for reproducibility, `BTreeMap` is used.

The `deterministic_replay.md` proof note captures the intended property: same inputs + same evidence + same controllers → same outputs.

---

## Failure-Mode Catalog

Every category of detectable issue and what surfaces it:

| Failure | Detected by | Action |
|---|---|---|
| Null pointer to libc | Membrane stage 1 (null check) | `EINVAL` / `ReturnSafeDefault` |
| Use-after-free in quarantine window (hardened) | Arena state `Quarantined` | `IgnoreDoubleFree` / `ReturnSafeDefault` / `Deny` — UAF visible without segfault |
| Use-after-free after the address is reused | Not detectable: the pointer resolves to the current allocation | — |
| Buffer overflow through a libc call (hardened) | Bounds check vs `user_size` before the copy | `ClampSize` / `TruncateWithNull` |
| Buffer overflow by the program's own writes (hardened) | Trailing canary mismatch at `free` | Reported (`FreedWithCanaryCorruption`); the free proceeds |
| Buffer underflow | Fingerprint header mismatch | `EFAULT` |
| Double-free | Generation mismatch in arena | `IgnoreDoubleFree` |
| Foreign-free (pointer not from us) | Bloom + arena absence | `IgnoreForeignFree` |
| Out-of-bounds size argument | Bounds check vs `user_size` | `ClampSize` |
| Realloc of freed pointer | Arena state `Freed` / `Quarantined` | `ReallocAsMalloc` |
| Cross-thread `longjmp` | Owner-thread guard check (debug/test builds only) | `ForeignContext` error |
| Mode-tag mismatch (`longjmp` from wrong mode) | Mode tag check (debug/test builds only) | `ModeMismatch` error |
| Corrupted `JmpBuf` | Guard checksum check (debug/test builds); release: glibc pointer mangling, so an overwritten `rip`/`rsp` demangles to junk | `CorruptedContext` error (debug); crash instead of hijack (release) |
| Use of destroyed mutex | Mutex state `Destroyed` | Return `EINVAL` |
| Recursive `ERRORCHECK` mutex lock | Mutex state `LockedBySelf` + type | Return `EDEADLK` |
| Unlock by non-owner | Mutex state check | Return `EPERM` |
| Validation under alarm | E-process exceeds threshold | Force `Full` profile |
| Drift between code and artifact | Maintenance gate | Fail build |
| Stale source commit in evidence | Closure-gate freshness check | Fail gate |
| Closed bead without binding artifact | Audit gate | Reopen / flag |

The table describes intended and implemented handling, but not every row has an independent executable negative control today. Treat a row as a claim to verify against its cited source/gate; post-cutoff executable closure receipts are enforced by `scripts/check_closure_gate.sh` (`bd-rc0923-epic-eeuy4f.51`), while pre-cutoff legacy rows must still be inspected individually.

---

## Why Branch Diversity Matters

The design audit (`AGENTS.md`) requires that every major subsystem milestone uses at least 3 distinct math families, including at least one from conformal statistics, algebraic topology, abstract algebra, and Grothendieck-Serre methods. No family can dominate more than 40% of obligations.

This isn't aesthetic discipline. It's structural risk management. A concrete example:

**SIMD/alignment correctness for `memcpy` variants** could be approached purely from algorithm-engineering ("just write good SIMD code"). The branch-diversity rule forces the design to also consider:

- **K-theory transport** (`ktheory.rs`): does the SIMD variant produce semantically-equivalent results across architectures (x86_64 AVX2 vs aarch64 NEON)? K-theory frames this as a question of whether the variant preserves the symbol-level commutative diagram.
- **Clifford / geometric algebra** (`clifford.rs`): are the alignment and overlap edge cases correctly handled? Clifford algebra naturally expresses the rotational symmetries SIMD register layouts exploit.
- **Atiyah-Singer families index**: cross-platform compatibility integrity. Are the SIMD ABI signatures stable under the platform's symbol-versioning rules?
- **Equivariant transport** (`equivariant.rs`) — Representation stability across ISAs: does the SIMD variant produce identical observable effects under the architecture's vector-register equivalence class?

Approaching the same problem from four genuinely different mathematical traditions surfaces edge cases that any single tradition misses. The K-theory view catches symbol-versioning bugs. The Clifford view catches alignment bugs. The Atiyah-Singer view catches compatibility-class bugs. The equivariant view catches cross-ISA observable-effect bugs.

This is the discipline behind the runtime-math controller catalog: every controller exists because some failure mode needs it, and the failure modes themselves are diverse enough that no single mathematical framework covers them all.

---

## What Real Programs Use From libc

A frequency profile of how typical Linux programs exercise libc, as observed from the curated smoke battery and Gentoo Portage runs:

| Family | Approximate share of total libc calls |
|---|---:|
| String / memory (`memcpy`, `strlen`, `memcmp`, `strcmp`, …) | 35% |
| Allocator (`malloc`, `free`, `calloc`, `realloc`) | 15% |
| stdio (`printf`, `fwrite`, `fread`, `fopen`, `fclose`) | 12% |
| File descriptors (`read`, `write`, `close`, `lseek`, `fcntl`, `ioctl`) | 10% |
| Time / clock (`time`, `gettimeofday`, `clock_gettime`) | 6% |
| pthread (`mutex_lock`, `mutex_unlock`, `cond_wait`, `cond_signal`) | 5% |
| signal (`signal`, `sigaction`, `kill`, `raise`) | 4% |
| process (`fork`, `execve`, `wait`, `exit`) | 3% |
| socket / inet | 3% |
| dirent / dlfcn | 3% |
| Everything else (`locale`, `iconv`, `setjmp`, `termios`, `resolv`, etc.) | 4% |

These percentages vary wildly by workload, but the top-5 (string/memory + allocator + stdio + I/O + time) consistently dominate. Those subsystems are where the project invested the most native ownership work first, and where the hardened-mode repair actions matter most.

It also explains where the membrane's TLS validation cache and bloom filter pay for themselves: the hot families (string, allocator) have predictable access patterns that the cache catches with high hit rate, so the global metadata path is reserved for the rare cases that actually need it.

---

## Performance: Cache-Line Layout

False sharing is a real concern in a multi-threaded library where the membrane state is touched on every call. The discipline:

- **The arena's 16 shards** are laid out so each shard's mutex + free-list head live on separate cache lines. A thread allocating in shard 7 doesn't invalidate shard 3's cache line.
- **The bloom filter's `u64` words** are loaded with `Relaxed` ordering so concurrent producers and consumers don't interfere; the array is sized to leave each thread's typical hash range in its own cache lines.
- **The TLS cache** is per-thread (no false sharing by construction).
- **Metrics counters** are sometimes per-thread when contention proves measurable; otherwise atomic with `Relaxed`.
- **The runtime-math controller state** is structured so the hottest fields (mode, current risk threshold, current bandit choice) fit in one cache line, while colder state (controller histories, calibration buffers) is on separate lines.
- **The mode state machine** atomic is placed on its own cache line because it's read on every membrane call.

Cache-line layout is verified empirically through benchmark variance: a 64-byte alignment shift on a hot atomic can change throughput by 5-15% on the membrane budget, which is enough that we measure and don't assume.

---

## Why Rust 2024

The workspace edition is Rust 2024 (`edition = "2024"` in `Cargo.toml`, nightly pinned via `rust-toolchain.toml` to `nightly-2026-08-31`). The specific `#![feature(...)]` gates declared in `crates/frankenlibc-abi/src/lib.rs` are:

- **`c_variadic`** — Lets ABI entry points accept C-style `...` varargs (printf, scanf, syscall variants, etc.) directly in Rust signatures.
- **`rtm_target_feature`** — Enables the x86 Restricted Transactional Memory target-feature gate so the HTM fast path can declare `#[target_feature(enable = "rtm")]`.
- **`stdarch_x86_rtm`** — Exposes `core::arch::x86_64::{_xbegin, _xend}` for the hardware-transactional-memory fast path.
- **`thread_local`** — Enables the `#[thread_local]` attribute on static items for the TLS-cache and errno paths (faster than the `thread_local!` macro form for cross-FFI access).

Edition 2024 also brings `unsafe extern "C"` defaults (which make the FFI boundary explicit in syntax) and tighter `unsafe_op_in_unsafe_fn` checking. The nightly pin is not "we use exotic features"; it's "we need the four `#![feature(...)]` gates above for x86 HTM and varargs, and a frozen nightly date for predictable codegen."

---

## What's In `host_resolve.rs`

`crates/frankenlibc-abi/src/host_resolve.rs` (~23 KB) is the controlled host-glibc resolution surface. It exists because certain runtime paths still need to ask the host glibc for specific symbols (*not* the classified surface) for:

- `dlvsym_next` lookups during the `__libc_start_main` host-fallback chain
- Version-symbol resolution for compatibility shims that need `@@GLIBC_x.y` precision
- One-time bootstrap discovery of host-loader state for the phase-0 startup envelope

`host_resolve.rs` centralizes much of the bootstrap and versioned host lookup logic. Membrane checks and runtime evidence vary by caller. The support matrix records 262 `WrapsHostLibc` rows, verified against the host-delegation census (`status_invalid = 0`).

This is the practical difference between the L1 interpose artifact and the future L2/L3 replace artifact: the replace artifact removes `host_resolve.rs` entirely, since by definition no host glibc is loaded.

---

## A Complete Call Trace: `pthread_cond_wait(&cv, &m)`

```
1. C caller holds mutex m and calls pthread_cond_wait(&cv, &m).
2. ABI entrypoint in pthread_abi.rs runs runtime_policy::decide(
     ApiFamily::Threading, ptr=&cv, ...).
3. Native condvar in core/src/pthread/cond.rs:
   a. Validate that &cv has the FrankenLibC condvar magic and that
      its 24-byte layout is intact (fits in pthread_cond_t's 48 bytes).
   b. Read the condvar's sequence counter `seq_before` with Acquire
      ordering.
   c. Atomically increment the waiter counter.
   d. Atomically store &m as the associated mutex pointer (or verify
      it matches if already set — POSIX requires the same mutex across
      all waiters).
   e. Call pthread_mutex_unlock(&m) — this is non-trivial because the
      unlock + futex wait must be atomic with respect to a concurrent
      signal/broadcast.
   f. Invoke FUTEX_WAIT_BITSET on the condvar's seq field with
      FUTEX_BITSET_MATCH_ANY (0xFFFFFFFF) and FUTEX_CLOCK_REALTIME
      (256) if CLOCK_REALTIME, FUTEX_CLOCK_MONOTONIC for monotonic.
      The wait condition: seq == seq_before.
   g. Kernel parks the thread until a signaler bumps the seq.
   h. On wake, atomically decrement the waiter counter.
   i. Call pthread_mutex_lock(&m) to re-acquire.
4. runtime_policy::observe(...) records the latency.
5. Return 0.
```

Signal/broadcast on the other side:

```
1. pthread_cond_signal(&cv):
   a. Atomic increment of cv.seq with Release ordering.
   b. FUTEX_WAKE on the seq address, wake count = 1.
2. pthread_cond_broadcast(&cv):
   a. Atomic increment of cv.seq with Release ordering.
   b. FUTEX_WAKE on the seq address, wake count = INT_MAX.
```

The sequence counter is the crucial detail. Without it, a signal that arrives between the waiter's mutex unlock and futex wait would be lost; with it, the futex wait predicate `seq == seq_before` fails (because the signaler already bumped seq), and the syscall returns immediately. The membrane validates the condvar's struct integrity on every call so a stack-allocated condvar that's later overwritten by an unrelated write surfaces as a `CorruptedContext` error rather than mysteriously losing wakeups.

---

## A Complete Call Trace: The Very First Call After `LD_PRELOAD`

`LD_PRELOAD` is set and the program starts. Before `main`, before even `__libc_start_main`, something has to handle the dynamic linker's symbol resolution requests. Here is what happens for the very first FrankenLibC-resolved call:

```
1. Kernel execs the binary; ld-linux.so starts up.
2. ld-linux.so walks DT_NEEDED entries: libc.so.6, optional libpthread,
   etc.
3. LD_PRELOAD prepends libfrankenlibc_abi.so to the search order.
4. ld-linux.so resolves symbols. The first symbol it actually needs
   from libc is typically `__libc_start_main` (for the C runtime
   bootstrap).
5. Looking up `__libc_start_main`: ld-linux.so finds it at
   `__libc_start_main@@GLIBC_2.34` in libfrankenlibc_abi.so.
6. ld-linux.so binds it. Now the BFD's PLT entry for
   __libc_start_main points at FrankenLibC's symbol.
7. Kernel jumps to the binary's _start.
8. _start calls __libc_start_main(main, argc, argv, ...).
9. FrankenLibC's __libc_start_main runs:
   a. Check FRANKENLIBC_STARTUP_PHASE0 atomic flag → false initially.
   b. CAS the flag to true; from now on, membrane policy applies
      relaxed validation (passthrough for trivial calls).
   c. Mode resolution: read FRANKENLIBC_MODE.
      - The state machine is at UNRESOLVED.
      - CAS UNRESOLVED → RESOLVING.
      - getenv("FRANKENLIBC_MODE") — this itself may need the
        allocator, which we haven't fully validated yet.
      - The membrane sees us in RESOLVING and returns passthrough
        decisions for any reentrant calls.
      - Parse the env value: "hardened" → HARDENED, anything else →
        STRICT.
      - CAS RESOLVING → STRICT or HARDENED. Mode is now immutable.
   d. Validation envelope:
      - argv pointer null check.
      - Scan argv up to MAX_STARTUP_SCAN entries; detect unterminated.
      - argc bound: argv_count >= normalized_argc.
      - envp same.
      - auxv: walk key/value pairs, detect truncation.
      - classify_secure_mode(&auxv_pairs): are we running with
        AT_SECURE set? If so, restrict accordingly.
   e. If any validation step fails, the startup policy decides
      between (i) abort outright, or (ii) fall back to host glibc's
      __libc_start_main via the version-symbol chain
      (GLIBC_2.34 → GLIBC_2.17 → GLIBC_2.2.5) discovered through
      host_resolve.rs::host_dlvsym_next_raw.
   f. Run init hooks, then main(argc, argv, envp).
   g. After main returns, run fini and rtld_fini hooks.
10. After bootstrap, each entrypoint follows its implemented routing; only
    explicitly membrane-gated paths run the full validation pipeline.
```

The bootstrap-deadlock-avoidance is everywhere in this flow: the `STARTUP_PHASE0` flag tells the membrane to be permissive; `RESOLVING` state lets `getenv` work without recursing; the pre-TLS bump allocator handles allocations before TLS is alive; the version-symbol fallback chain handles cases where our `__libc_start_main` rejects the call but the host's might accept it. Each piece is small; the combination is what makes the bootstrap work without locking up.

---

## XDR: An RFC 4506 Native Implementation

XDR (External Data Representation, RFC 4506) is what RPC and NFS speak on the wire. glibc historically exported ~68 XDR symbols (`xdr_int`, `xdr_long`, `xdr_string`, `xdr_array`, `xdr_pointer`, `xdr_reference`, `xdr_union`, and many more), each wrapped around glibc's internal XDR machinery.

Phase 5 (per the CHANGELOG) replaced the XDR surface with Rust implementations split between `crates/frankenlibc-core/src/rpc/` (safe codecs/types) and `crates/frankenlibc-abi/src/rpc_abi.rs` (C ABI stream/callback glue: Native XDR plus deterministic legacy RPC safe defaults and bounded transport/service implementations). Key design choices:

- **Function-per-type encoding pattern** — each basic XDR type has a dedicated `xdr_<type>` function (`xdr_int`, `xdr_long`, `xdr_string`, etc.); complex types compose via `xdr_array`, `xdr_pointer`, `xdr_union`, and a shared `XDR` stream state. No encoder/decoder trait abstraction is layered over them; the API mirrors glibc's C-style entry points one-for-one.
- **Bounded recursion** — `xdr_pointer` and `xdr_union` track recursion depth and refuse to recurse beyond a configured limit. This defeats the "4 GB XDR DoS" bug Phase 10 discovered: a malicious payload with deeply-nested pointers would have exhausted the stack.
- **`elsize=0` rejection** — `xdr_array(eltsize=0, ...)` returns `false` (XDR failure) rather than computing nonsense. Phase 10's fuzz_xdr campaign caught this case explicitly.
- **No external state** — every XDR call is stateless beyond the explicit stream pointer. No global lookup tables, no per-process registries.
- **XDR tests** — `xdr_abi_test` covers native round trips. On GNU/Linux, run the `unistd_abi_test` binary with filters `nis_xdr::known_records_cross_decode_encode_and_free` and `nis_xdr::ypall_borrows_binary_fields_and_honors_early_stop` to compare all 31 NIS codecs with versioned `libnsl.so.1` symbols. Set `FRANKENLIBC_TEST_LIBRARY` to the release shared object on the test machine to check its exports directly. Missing exports and symbols inherited from dependencies fail the test. Without that variable the tests use the linked Rust implementation. Run the full `nis_xdr` filter in a debug build for allocation failures and retries.

The XDR implementation is also a clean-room example: the safe core provides typed helpers, while the exported C surface deliberately follows function-per-type entrypoints and explicit stream state. It is not organized around a public encoder/decoder trait abstraction.

---

## Detecting Buffer Overflow End-to-End

Concrete scenario: a 64-byte allocation that the caller writes 70 bytes into.

### Byte layout

```
Offset within slab:
  base+0   ──────────────────── 24-byte fingerprint header
                                 [hash:u64 | gen:u64 | size:u64=64]
  base+24  ──────────────────── start of user region
  base+24..base+88              ← user_size = 64 bytes
  base+88  ──────────────────── 8-byte trailing canary (overwritten on overflow)
  base+96  ──────────────────── next slab object's fingerprint header
```

### The overflow

Caller has `p = base + 24`. An unchecked raw write of 70 bytes covers `[base+24, base+94)`, which is 6 bytes past the user region, overwriting bytes `base+88..base+94` of the canary. A hardened, membrane-gated `memset(p, 0x42, 70)` can instead clamp the write to the known 64-byte bound.

### Detection on the next free or validation

When `free(p)` or a reached validation probe checks this allocation's metadata:

- The fingerprint header at `base..base+24` is unchanged (the overflow was forward, not backward).
- The 8-byte trailing canary at `base+88..base+96` is compared against `SipHash13(K_tail, user_base || user_size || gen || H)`.
- If the overwritten bytes differ from their authenticated values, the canary doesn't match (because 6 of its 8 bytes were overwritten).
- A membrane-gated copy can clamp/truncate **before** an out-of-bounds write when it knows the allocation bound. If the program performed the raw write itself, `free(p)` reports `FreedWithCanaryCorruption` but still retires the block; it does not retroactively return `TruncateWithNull` or `EFAULT` (`arena.rs`, `malloc_abi.rs`).
- Corruption of a neighboring hardened-arena header can be detected when that neighboring allocation is later validated. Strict segment/host allocations do not carry these fingerprint/canary fields.

### Why this is structural

Detection requires a reached integrity check. `free` checks the arena metadata and tail; warm-cache validation checks within 16 hits per allocation on each thread, and checked writes reaching the final 64 bytes force a probe immediately. Other cache hits can return before probing. A program that performs an unchecked raw overflow and exits without another reached check may never report the corruption. The six-byte overflow above does not touch the neighboring header; a larger overflow could, and that neighbor would need its own later check.

For a hardened-arena block whose canary is checked, an undisclosed 64-bit tag has a single blind-guess bound of `2⁻⁶⁴` under the keyed-hash assumptions. Independent header and tail keys do not turn this example, arbitrary memory corruption, or neighboring-allocation checks into a blanket `2⁻¹²⁸` guarantee.

---

## Detecting Double-Free End-to-End

Concrete scenario: a caller frees the same pointer twice.

### First `free(p)`

- Membrane validates: fingerprint matches, canary matches, SafetyState is `Valid`. Allow.
- Allocator bumps generation `N → N+1`. SafetyState transitions `Valid → Freed → Quarantined`.
- Slot enters the shard's quarantine queue. TLS cache entry for `p` is invalidated.

### Second `free(p)`

- ABI runtime policy decide for `ApiFamily::Allocator`.
- Membrane validation: TLS cache miss (just invalidated). Arena lookup returns the slot, now in state `Quarantined`, generation `N+1`. The caller is presenting generation `N` (encoded in their stale knowledge of `p`).
- Actually the *caller* doesn't carry the generation in the pointer; the *arena* has recorded that the generation was bumped. The mismatch is implicit: the pointer is now associated with a slot whose state is `Quarantined`.
- Hardened mode returns `Heal(IgnoreDoubleFree)`. Strict mode's deployed allocator path does not translate this into `Deny(EFAULT)`; when FrankenLibC detects allocator misuse it follows the glibc-style abort/diagnostic path described in the runtime-modes table (`malloc_abi.rs`).
- Structured evidence record is emitted to the ledger.

### Why this is meaningful

In glibc, double-free corrupts allocator state. The corruption may surface as a segfault on the *next* allocation, or as silent heap corruption that persists for arbitrary later calls. The actual point of failure is detached from the buggy call.

In FrankenLibC's hardened mode, the double-free is caught *at the offending call site*, the allocator state is preserved, and the evidence record names the exact call and the prior `free` that invalidated the slot. This is the difference between "memory corruption manifests as a crash later" and "double-free is observable as a typed error at the point of the bug."

---

## Building the cdylib: What `cargo build -p frankenlibc-abi --release` Actually Does

```
1. Cargo reads workspace Cargo.toml and the ABI crate's Cargo.toml.
2. The ABI crate declares:
     build = "build_elf.rs"
     [lib]
     crate-type = ["cdylib", "staticlib", "rlib"]
   and the workspace Cargo.toml sets a package override:
     [profile.release.package.frankenlibc-abi]
     codegen-units = 1
   so versioned `.symver` assembly bindings share a single ELF object.
3. Cargo compiles all transitive dependencies (membrane, core,
   parking_lot, blake3, …) in release mode.
4. The membrane crate's build.rs runs:
   a. Supplied SOS-task consistency checks (3 matrices, Cholesky verification).
   b. Memory-model barrier audit (≥20 atomic sites across 6 files).
   c. The membrane crate root (`src/lib.rs`) enforces the mandatory
      `runtime-math-production` feature via `compile_error!`.
5. The ABI crate's build_elf.rs runs:
   a. Invokes `build.rs` policy checks (including standalone replacement
      guard checks when the `standalone` feature is enabled).
   b. On Linux x86_64 interpose builds, emits
      `cargo:rustc-cdylib-link-arg=-Wl,--version-script=.../fromfp.map`
      for C23 `fromfp` version nodes, while specific symbols carry
      explicit `.symver` assembly directives.
6. rustc compiles each crate to `.rlib` or `.so` artifacts.
7. The linker combines them:
   - cdylib output: target/release/libfrankenlibc_abi.so
   - `opt-level = 3` (Cargo's release default) with `codegen-units = 1`
     for `frankenlibc-abi`; workspace-wide LTO and strip remain disabled
     by default.
```

Run `scripts/check_setjmp_native.sh` to test the shared library. The script uses the library pinned by CI or requests a measured interpose build through RCH. Set `FRANKENLIBC_TEST_LIBRARY` to an absolute path to test an existing build. Each C caller must reject a run with the preload omitted before its strict and hardened results count.

---

## Symbol Visibility Discipline

ABI entrypoints use several path-specific patterns. Many functions validate or consult runtime policy before delegating, while bootstrap, strict compatibility, raw-syscall, and host-wrapper paths deliberately differ. The deployed `malloc` in `malloc_abi.rs`, for example, rejects oversize requests, handles allocator re-entry/bootstrap, then selects a strict segment/host path or a hardened arena path; it does not delegate to the core allocator shown in older design sketches.

A membrane-routed entrypoint generally identifies its `ApiFamily`, calls the current `runtime_policy::decide` API with integer address/size hints, inspects `decision.action`, dispatches to the selected implementation, and calls `runtime_policy::observe` with `decision.profile`, the selected validation profile. The exact control flow and error mapping are entrypoint-specific.

This validate-dispatch-observe pattern does not describe every exported function:

- `#[no_mangle]` keeps the symbol name as-is so the dynamic linker can resolve it.
- `pub extern "C"` exports with C calling convention; `extern "C"` blocks in Edition 2024 are `unsafe` by default, so the FFI boundary is syntactically marked.
- The `.symver` directive (emitted via inline assembly or `link_section`) attaches the GLIBC version tag.
- Membrane-routed bodies aim to keep validation, dispatch, and observation explicit; bootstrap and compatibility paths have additional state handling.

Phase 5's Symbol cleanup removed 175 duplicate `#[no_mangle]` symbol definitions that had accumulated as the surface grew. The audit gate scans for accidental duplicates because two symbols with the same name would create a linker error or, worse, silent ambiguity.

---

## The Bench Infrastructure

`cargo bench -p frankenlibc-bench` runs Criterion benchmarks against the membrane and core kernels. The infrastructure:

- **Pinning**: `FRANKENLIBC_BENCH_PIN=1` sets the `taskset` mask to pin benches to specific CPUs, avoiding cross-CPU jitter.
- **Frequency lock**: benches are typically run after `cpupower frequency-set --governor performance` to keep the CPU at its rated frequency.
- **Warmup**: Criterion's default warmup elapses `3.0s` of dummy iterations before timing.
- **Statistical analysis**: each benchmark reports mean, median, std dev, slope, and 95% confidence interval. Criterion is good enough to detect ~1% regressions reliably on a tuned host.
- **Comparison vs baseline**: `scripts/check_perf_regression_gate.sh` compares the run against `scripts/perf_baseline.json`. A regression beyond `FRANKENLIBC_PERF_MAX_REGRESSION_PCT` (default 15%) fails the gate.
- **Skip on overloaded host**: `FRANKENLIBC_PERF_SKIP_OVERLOADED=1` causes the gate to abstain if `loadavg/cpus > FRANKENLIBC_PERF_MAX_LOAD_FACTOR` (default 0.85). This keeps the evidence trustworthy — a perf run on a busy host generates noise, not signal.

Bench groups cover:

- Membrane hot-path overhead (per-call cost for each `ApiFamily`)
- String kernels (per-byte throughput for `memcpy`/`memmove`/`memset`/`strlen`/`strchr`/`strstr`)
- Allocator (size-class hit rate, magazine pressure, large-allocation latency)
- Concurrency primitives (flat-combining vs locking under controlled contention)
- printf format engine (per-directive cost)
- Runtime math controllers (snapshot cost, decision-step cost)

---

## Time and y2038

A signed 32-bit `time_t` rolls over in January 2038. Linux provides 64-bit time interfaces for filesystem timestamps, sockets, signals and futexes.

- **`time_t` is `i64`** — matches the kernel's 64-bit time interfaces on supported platforms.
- **`struct timespec` and `struct timeval`** use the kernel-canonical layout.
- **Native `clock_gettime`** for `CLOCK_REALTIME`, `CLOCK_MONOTONIC`, `CLOCK_PROCESS_CPUTIME_ID`, `CLOCK_THREAD_CPUTIME_ID`, `CLOCK_BOOTTIME`, `CLOCK_REALTIME_COARSE`, `CLOCK_MONOTONIC_COARSE`, `CLOCK_MONOTONIC_RAW`.
- **vDSO acceleration** for `clock_gettime` and `gettimeofday` (the kernel exposes these in the vDSO mapping; we use them when present rather than syscalling).
- **`strftime` / `strptime`** are native; locale-aware where the locale data supports it.
- **`mktime`** and **`localtime`/`localtime_r`** honor the `TZ` environment variable and the `/etc/localtime` zone file.
- **`difftime`** subtracts integer timestamps before rounding the interval to `f64`. Adjacent seconds remain distinguishable beyond ±2⁵³.
- **Monotonic invariance**: `CLOCK_MONOTONIC` time never moves backward, even across `clock_settime` calls. The implementation is a kernel passthrough; we don't second-guess kernel-provided monotonic time.

Use `-k calendar` with the [live errno probe](#errno) to check 13 calendar functions on Linux LP64. The 156 calls per process cover leap days, normalization, both sides of daylight saving transitions, and the difference between a valid timestamp of −1 and a failed conversion. The probe checks the returned pointer, calendar fields, UTC offset, zone name, formatted bytes including the NUL, and `errno` where applicable. It uses glibc as the reference for extended years and range errors. On failure it checks the bytes around the destination and excludes unspecified contents inside it.

Pre-2038-rollover legacy callers that expect `time_t` = `int32_t` still work via the ABI version tags, but the native implementation always operates on 64-bit values internally to avoid the rollover.

---

## Linux Syscall Quirks

Some kernel-ABI quirks the native syscall layer encodes:

- **`-errno` return convention**: Linux syscalls return `-errno` for failures; FrankenLibC's syscall wrappers translate to `errno` set + return `-1` (libc convention) at the seam.
- **Restartable syscalls**: certain syscalls (`read`, `write`, `recv`, `send`, etc.) can return `EINTR` when interrupted. The stdio and pthread layers wrap with explicit retry loops where POSIX requires.
- **`futex` with `FUTEX_PRIVATE_FLAG (0x80)`**: tells the kernel the futex is process-local. Cheaper than a shared-process futex. Used by all our pthread primitives.
- **`SYS_clone` argument order varies by architecture**: x86_64 has `(flags, stack, parent_tid, child_tid, tls)`; aarch64 has `(flags, stack, parent_tid, tls, child_tid)`. The native wrapper has per-arch dispatch.
- **`signalfd_siginfo` layout** is kernel-fixed and 128 bytes; we use the kernel-canonical layout.
- **`SIGRTMIN` may be `32` from the kernel's perspective but `34` from libc's perspective** (the kernel reserves 32 and 33 for NPTL). FrankenLibC reports `SIGRTMIN = 34` to match glibc behavior.
- **`O_TMPFILE`** must be combined with `O_DIRECTORY | O_RDWR`; the kernel rejects `O_TMPFILE` alone. The native `open` family encodes this.
- **`statx` STX_* mask bits**: requesting `STX_BTIME` doesn't guarantee the filesystem can provide birth time. The `stx_mask` return value tells you what was actually filled in.
- **`io_uring_setup` SQE/CQE sizes** changed in Linux 5.19+; the wrapper version-detects.

These quirks aren't documented in the C standard or POSIX; they're documented in `man 2 <syscall>` and confirmed by reading the kernel source. The native syscall wrappers have `// SAFETY:` comments explaining each one.

---

## Real Bugs the Fuzz Campaign Caught

A non-exhaustive list of bugs surfaced by `cargo-fuzz` campaigns and fixed in the corresponding bead-tracker entries:

- **4 GiB XDR DoS** (`fuzz_xdr`): An adversarial XDR payload could request a 4 GB allocation through `xdr_array`. Fix: cap at a configurable maximum.
- **`xdr_array` `elsize=0` OOB read** (`fuzz_xdr`): An array with zero-sized elements would compute `count × 0 = 0` allocation size but then index past it. Fix: reject `elsize=0`.
- **printf `%g` precision panic** (`fuzz_printf`): A precision of 65,536 caused `core::fmt` to panic on a length calculation. Fix: cap precision at 65,535.
- **`format_g` exponent overflow** (`fuzz_printf`): `%g` with very small numbers could overflow the requested precision in scientific notation. Fix: auto-switch `%g`→`%e`.
- **Malloc reentrancy panic** (`fuzz_malloc`): Per-thread reentry from inside an allocator callback. Fix: per-thread reentry guard.
- **`atfork` lock-holding deadlock** (`fuzz_pthread_sync_misc`): `on_exit` and `at_quick_exit` handlers held a lock while executing user callbacks that could re-enter. Fix: swap-extract handlers from the protected vector before calling them.
- **`strftime` integer overflow** (`fuzz_strftime`): A very large year combined with a `%Y` directive could overflow a signed integer. Fix: saturate at INT_MAX.
- **`fnmatch` quadratic blowup** (`fuzz_fnmatch`): Certain patterns with `*` and bracket expressions had worst-case `O(2^n)` behavior. Fix: bound the backtrack depth.
- **`snprintf` truncation off-by-one** (`fuzz_printf`): When the formatted output exactly equals the buffer size, the trailing NUL was sometimes overwritten. Fix: explicit NUL-write after truncation.
- **`getaddrinfo_a` reentrancy** (manual review during `fuzz_resolv`): The async glibc-compat variant had a race in the result-list mutation. Fix: rewrite the linked-list mutation under a mutex.

These entries are historical bug reports tied to bead work and fuzz targets. Some have completion-contract receipts, but the repository does not currently prove one-to-one binding evidence for every listed fix; inspect the cited target, commit history, and executable regression before relying on a particular claim.

---

## The Galois Map in Code

`gamma(alpha(c)) >= c` is the soundness condition. In code:

```rust
// α: abstraction — concrete C pointer → abstract safety state
fn alpha(ptr: *const c_void, context: &CallContext) -> PointerAbstraction {
    if ptr.is_null() {
        return PointerAbstraction::null();
    }
    // 1. Consult the bloom filter, arena, fingerprint, canary
    // 2. Synthesize the (safety_state, allocation_base, remaining_bytes,
    //    generation) tuple
    let metadata = consult_membrane(ptr, context);
    PointerAbstraction {
        state: metadata.safety_state,
        base: metadata.allocation_base,
        remaining: metadata.user_size - (ptr as usize - metadata.user_base),
        generation: metadata.generation,
    }
}

// γ: concretization — abstract safety state → concrete action
fn gamma(abs: PointerAbstraction, op: Operation) -> ConcreteAction {
    match (abs.state, op) {
        (SafetyState::Valid, _) => ConcreteAction::Proceed,
        (SafetyState::Readable, Operation::Read { .. }) => ConcreteAction::Proceed,
        (SafetyState::Readable, Operation::Write { .. }) => ConcreteAction::Deny,
        (SafetyState::Writable, Operation::Read { .. }) => ConcreteAction::Proceed,
        (SafetyState::Writable, Operation::Write { size }) if size <= abs.remaining
            => ConcreteAction::Proceed,
        (SafetyState::Writable, Operation::Write { size }) if size > abs.remaining
            => ConcreteAction::Heal(HealingAction::ClampSize {
                requested: size,
                clamped: abs.remaining,
            }),
        (SafetyState::Quarantined | SafetyState::Freed, _) => ConcreteAction::Deny,
        (SafetyState::Invalid | SafetyState::Unknown, _) => ConcreteAction::Deny,
    }
}
```

The soundness condition `γ(α(c)) ≥ c` says: for any concrete C operation, the action γ-returns is at least as permissive as what a correct program needs. "Permissive" is defined by the lattice ordering on actions (`Proceed > Heal > Deny`), and "correct program" is one whose actual access stays within the bounds we've recorded.

The proof note in `docs/proofs/galois_monotonic_probability_bounds.md` works through this for each operation type. The stated property isn't decoration; it's the reason the membrane is intended to be *transparent*. A correct program should not see a different observable behavior under the membrane than it would under plain glibc.

---

## Performance Counters and Observability

Membrane decisions feed three sinks, at different granularities:

1. **Atomic membrane counters** (`metrics.rs`): 14 process-wide totals for validation stages and selected heals, incremented with `Relaxed` ordering. They are not a `(family, decision, profile)` cube; the snapshot exporter accepts family/symbol labels for the emitted row.
2. **Evidence ledger record** (`runtime_math/evidence.rs`): a record with `(ts_ns, family, decision, latency_ns, healing_action, ptr, size, generation, controller_snapshot_hash, seqno)` for every adverse decision (Repair/Deny) the runtime-math kernel makes, and for one in 16384 of its other decisions (`RuntimeMathKernel::decide`, cadence-gated because recording hashes and publishes into the ring). Calls that never reach the kernel (the release fast paths of hot families) are not recorded. Lock-free MPSC ring buffer.
3. **`FRANKENLIBC_LOG` JSONL stream** supports `tail -f` or `jq` for bounded repair, denial and diagnostic records. Check [runtime log accounting](#runtime-log-accounting) before interpreting totals or a quiet file.

Telemetry hooks available on membrane/runtime-policy paths include:

- validation-stage outcomes where the call site publishes them (cache, bloom, arena, fingerprint, canary)
- heal and deny outcomes on wired paths
- sampled runtime-math controller snapshot hashes and latency observations
- mode-resolution, quarantine, cache-epoch, and bloom events where explicitly instrumented
- fixture/oracle/replay assertions produced by their respective test tools

What's *not* instrumented:

- Per-allocator-byte allocation counts (would be too noisy)
- Per-string-byte processing counts (same)
- Internal-controller intermediate values (only the snapshot hash is recorded)

The deployed file stream records every heal and deny; it does not currently emit allowed decisions. The separate runtime-math evidence ledger retains its one-in-16384 sample of non-adverse decisions.

---

## The Runtime Math Research vs Production Feature Flag

The membrane crate has two feature gates:

```toml
[features]
default = ["runtime-math-production"]
runtime-math-production = []
runtime-math-research = ["runtime-math-production"]
```

`runtime-math-production` enables the live runtime-math control plane compiled into the normal artifact. It is mandatory because the membrane crate root (`src/lib.rs`), not `build.rs`, emits `compile_error!` when it is absent.

`runtime-math-research` is additive: it enables additional controllers, experimental modules, and richer telemetry that are useful for offline analysis but not yet ready for the production hot path. Research-feature controllers may have higher latency, broader instrumentation, or incomplete evidence/proof artifacts. The release artifact is built with `runtime-math-production` only.

This split lets the project develop new controllers (e.g., a new e-process variant, a new HJI safety controller, a new conformal scoring scheme) without enabling them in the production feature. Promotion is expected to use the math-governance gate (`scripts/check_math_governance.sh`) plus cited executable evidence; a completion-contract receipt alone is insufficient.

---

## `parking_lot` vs `std::sync::Mutex`

`std::sync::Mutex` is poison-aware: if a thread panics while holding the lock, subsequent acquisitions return a `PoisonError` and the application must explicitly recover. That is the right default for application code but the wrong default for a libc; a poisoned libc mutex would propagate failures up through the entire process.

`parking_lot::Mutex` is *not* poison-aware. A panic while holding the lock unlocks it, and the next acquirer proceeds normally. For `frankenlibc-abi` boundary registries (`stdio_abi`, `dlfcn_native`, `runtime_policy`), this avoids poisoning process-wide ABI tables if an internal panic occurs; `frankenlibc-membrane` avoids `parking_lot` altogether in favor of its raw-futex `ArenaMutex` and lock-free `alien_cs` primitives.

Other reasons `frankenlibc-abi` uses `parking_lot`:

- **Smaller footprint**: `parking_lot::RawMutex` is 1 byte (so `Mutex<T>` adds only 1 byte plus padding to `T`); `std::sync::Mutex` includes a poison flag and platform-specific fields.
- **Faster uncontended path**: `parking_lot` uses an inline CAS without entering the kernel.
- **Adaptive parking**: contended waiters spin briefly before parking, optimizing for short-critical-section workloads.
- **Fair RwLock semantics** are available via `RawRwLock` if needed.

We use `parking_lot::Mutex` and `RwLock` in `frankenlibc-abi` where non-poisoning locks fit, while `frankenlibc-membrane` uses its futex-backed `ArenaMutex` and `alien_cs` primitives (`SeqLock`, `RCU`, `EBR`, `FlatCombining`, `BravoRwLock`) so membrane hot paths never depend on `parking_lot`.

---

## What's in `tests/runtime_math/golden/`

The runtime-math golden snapshots are reference outputs for each controller's deterministic behavior. Each snapshot is a JSON file under `tests/runtime_math/golden/<controller>_<scenario>.json` containing:

- The controller name and config
- The input sequence (deterministic, seeded)
- The output decision sequence
- The internal state after each input
- The final state hash (BLAKE3 digest)

The snapshot gate (`scripts/snapshot_gate.sh`) re-runs the controller against the same inputs and asserts byte-for-byte output equality. Any drift fails the gate, even a single differing decision.

This is how the runtime-math code stays *deterministic* despite being numerically intricate. Changes to a controller require regenerating the snapshot, which forces a code review of every observable behavior change. Hidden numerical changes that affect runtime decisions cannot land silently.

The checked golden directory currently contains one JSON snapshot (`kernel_snapshot_smoke.v1.json`) plus its checksum manifest. It does not provide per-controller coverage for all ~71 modules. Snapshot regeneration must not be used to bless unexplained drift; the relevant executable gate and behavioral change still need review.

---

## Unsafe-Code Policy and Audit Limits

Crate-level linting narrows where `unsafe` may appear, but it does not replace semantic review of every unsafe invariant:

1. **The membrane crate** sets `#![deny(unsafe_code)]` at the crate root. Specific boundary modules opt back in with `#[allow(unsafe_code)]`. A `// SAFETY:` comment is required by project policy, but rustc's lint alone does not validate the comment or guarantee one exists.
2. **The core crate** does the same.
3. **The harness crate** sets `#![forbid(unsafe_code)]` — no unsafe at all, even with `#[allow]` attempts.
4. **The ABI crate** necessarily permits unsafe FFI glue. Entrypoints currently mix membrane-gated delegation, raw syscalls, local ABI logic, and host-backed wrappers; not every body is minimal or validate-delegate.
5. The `build.rs` atomic-site inventory counts selected source patterns. It is not an unsafe-block audit and cannot establish synchronization correctness.

The structure reduces the audit surface. Manual/source-aware review, targeted concurrency testing, and executable gates remain necessary.

---

## Comparison: What's in This Repo vs What's in Companion Crates

To keep the runtime artifact lean, several capabilities live in companion crates that are build-time tools, not runtime dependencies:

| Capability | Location | Why outside the main repo |
|---|---|---|
| Deterministic async runtime with conformance orchestration | `/dp/asupersync` (companion) | Generic infrastructure usable by many projects |
| TUI framework for diff/snapshot harness output | `/dp/frankentui` (companion) | Same |
| Beads/`br` tracker | `/dp/beads_rust` (companion) | Generic issue tracker |
| MCP Agent Mail server | `/dp/agent-mail` (companion) | Multi-project coordination layer |
| `cass` cross-agent session search | `/dp/cass` (companion) | Session indexing service |
| RCH (remote compile helper) | `/dp/rch` (companion) | Build-offload tooling |
| DSR (release infrastructure) | `/dp/dsr` (companion) | Release tooling |
| UBS (ultimate bug scanner) | `/dp/ubs` (companion) | Pre-commit scanner |

The repo `/data/projects/frankenlibc` contains only what's needed to *build, test, and run* FrankenLibC. The companion crates are pulled in via their published crates.io versions (`asupersync-conformance = "=0.5.0"`, `ftui-harness = "0.3.1"`) as build-tooling dependencies, never as runtime libc dependencies.

This separation also makes the dependency graph explicit: the default runtime `libfrankenlibc_abi.so` crate graph depends on `parking_lot`, `blake3`, `sha2`, `md-5`, `serde` + `serde_json`, `libc` (types only), and `libm` (plus optional `tracing` when `runtime-tracing` is enabled), keeping test/TUI companion crates strictly in `[dev-dependencies]` / harness tooling.

---

## Project Health Snapshot

Selected project health snapshot:

| Dimension | Status |
|---|---|
| Snapshot basis | Counts below are derived from the current working tree; historical smoke/perf rows retain their artifact dates |
| Classified ABI surface | 4,744 symbols including 4,482 native/direct-syscall rows (94.5%), 262 host-backed wrapper rows (5.5%), and 0 explicit stub classifications (0%) |
| Crates | 6 active main-workspace members (`membrane`, `core`, `abi`, `harness`, `bench`, `fixture-exec`) + 2 legacy (`frankenlibc`, `frankenlibc_conformance`) + 1 separate fuzz sub-workspace (`frankenlibc-fuzz` with 66 targets) |
| Tracked Rust files in `crates/` | 2,960 |
| `crates/frankenlibc-abi/src/` | 144 Rust files, 309,445 lines |
| `crates/frankenlibc-membrane/src/` | 115 Rust files, 96,786 lines |
| `crates/frankenlibc-core/src/` | 209 Rust files, 1,194,419 lines including generated codec tables |
| Runtime math controllers | 72 modules |
| `cargo-fuzz` targets | 66 |
| Conformance fixtures | 132 JSON files; 94 distinct non-empty `family` values |
| C integration fixtures | 166 |
| Completion contracts | 282 (267 checker scripts: 147 `executes`, 120 `receipt`) |
| CLI contracts | 69 |
| CLI meta-gates per contract | ~50 |
| Proof notes / obligations | 9 (not yet machine-checked) |
| Top-level shell/scripts files | 764 files under `scripts/` |
| GNU ld version script | 4,968 lines, `GLIBC_2.2.5` |
| Membrane `build.rs` | 1,726 lines (exact rational SOS polynomial verification + atomic-site inventory) |
| Historical `LD_PRELOAD` snapshot | 362 pass / 0 fail / 4 optional skips across strict and hardened modes, plus 0 xfail (`run 20261211T232700Z-rc34`, source `4dc2b366…`). The historical timing check covered strict mode only. |
| December 12 retest with timing required in both modes | 350 passed, 12 hardened timing failures and 4 optional skips. All 352 required output comparisons matched. Release library SHA-256 prefix `36e409b7276c0c07`. |

---

## Glossary

| Term | Meaning |
|---|---|
| TSM | Transparent Safety Membrane |
| `Implemented` | Symbol path is natively owned in FrankenLibC |
| `RawSyscall` | Symbol path goes directly to Linux syscalls rather than host glibc |
| `WrapsHostLibc` | Native wrapper that still calls host libc symbols internally (262 in the checked taxonomy) |
| `GlibcCallThrough` | Symbol still depends opaquely on host glibc for behavior (0 in that snapshot) |
| `Stub` | Deterministic unsupported/failure contract (0 taxonomy rows in that snapshot; not proof that every other fallback/no-op semantic has reached full parity) |
| `strict` | Compatibility-first runtime mode (default) |
| `hardened` | Repair/deny-capable runtime mode |
| reality report | Generated report summarizing current classified symbol state |
| maintenance report | Canonical artifact used to detect support-matrix drift |
| interpose artifact | `libfrankenlibc_abi.so`, used via `LD_PRELOAD` |
| replace artifact | Planned standalone libc artifact with no host-glibc deployment dependency |
| completion contract | A heterogeneous `*_completion_contract.v1.json` evidence receipt intended to bind a claim/bead; executable strength varies and historical coverage is incomplete |
| CLI contract | `*_cli_contract.v1.json` manifest for a harness subcommand |
| meta-gate | Pinned Rust test that validates a CLI contract or other artifact against ~50 invariants |
| bead | An issue tracked by `beads_rust` (`br`) under `.beads/`; ID format `bd-xxxxx` |
| alien_cs | The membrane's lock-free / wait-free concurrency primitive toolkit (SeqLock, RCU, EBR, FlatCombining) |
| evidence ledger | Structured runtime evidence for heal/deny outcomes and sampled allowed decisions on paths that reach the kernel |
| L0 / L1 / L2 / L3 | Replacement-level promotion stages |
| PCPT | Proof-Carrying Policy Table (`policy_table.rs`) |

---

## Appendix: Important Files

| Path | Why it matters |
|---|---|
| `README.md` | Top-level project overview |
| `AGENTS.md` | Repo operating rules and architectural expectations |
| `CHANGELOG.md` | Capability-milestone history (Phases 1–16) |
| `support_matrix.json` | Per-symbol implementation taxonomy |
| `Cargo.toml` | Workspace definition and top-level dependencies |
| `crates/frankenlibc-abi/` | ABI boundary and interpose shared library |
| `crates/frankenlibc-membrane/` | Safety membrane, healing, runtime math, alien_cs |
| `crates/frankenlibc-core/` | Safe semantic kernels |
| `crates/frankenlibc-harness/` | Verification and evidence tooling |
| `crates/frankenlibc-membrane/build.rs` | Exact rational SOS polynomial checks + atomic-site inventory |
| `crates/frankenlibc-abi/version_scripts/libc.map` | GNU ld version script (`GLIBC_2.2.5`) |
| `tests/conformance/` | Canonical reports, fixtures, completion contracts, CLI contracts |
| `tests/conformance/fixtures/` | Host-libc fixture corpus |
| `tests/integration/` | C integration fixtures linked against `libfrankenlibc_abi.so` |
| `tests/runtime_math/golden/` | Runtime-math golden snapshots |
| `docs/proofs/` | 9 proof notes / obligation narratives (Galois, lattice, refinement, SOS, HJI, sheaf, CPOMDP, replay, repair mapping); no machine-checked proof artifacts yet |
| `scripts/check_support_matrix_maintenance.sh` | High-signal drift gate |
| `scripts/ld_preload_smoke.sh` | Curated smoke battery |
| `scripts/check_release_gate.sh` | Release-claim coherence |
| `scripts/check_aarch64_crosscompile.sh` | aarch64 architecture gate |

---

## About Contributions

> *About Contributions:* Please don't take this the wrong way, but I do not accept outside contributions for any of my projects. I simply don't have the mental bandwidth to review anything, and it's my name on the thing, so I'm responsible for any problems it causes; thus, the risk-reward is highly asymmetric from my perspective. I'd also have to worry about other "stakeholders," which seems unwise for tools I mostly make for myself for free. Feel free to submit issues, and even PRs if you want to illustrate a proposed fix, but know I won't merge them directly. Instead, I'll have Claude or Codex review submissions via `gh` and independently decide whether and how to address them. Bug reports in particular are welcome. Sorry if this offends, but I want to avoid wasted time and hurt feelings. I understand this isn't in sync with the prevailing open-source ethos that seeks community contributions, but it's the only way I can move at this velocity and keep my sanity.

---

## License

FrankenLibC is available under the terms in [LICENSE](LICENSE), currently `MIT License (with OpenAI/Anthropic Rider)`.
