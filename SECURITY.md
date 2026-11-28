# FrankenLibC Security Model

FrankenLibC is an interpose-first Rust libc that tries to turn memory-unsafe libc boundary interactions into deterministic, auditable outcomes instead of silent corruption. This document describes the security properties the repository is trying to provide today, the mechanisms used to provide them, and the limits of those claims.

## Current Scope

The current shipping artifact is the preload library `target/release/libfrankenlibc_abi.so`. Security claims in this document apply to supported FrankenLibC-managed libc entrypoints running in that interpose model. They do not imply that FrankenLibC is already a full standalone libc replacement.

## Threat Model

### In Scope

| Threat | Why it is in scope |
| --- | --- |
| Invalid pointers passed into libc APIs | The membrane exists specifically to classify and gate unsafe pointer traffic at the ABI boundary. |
| Allocation misuse visible through libc | Double-free, stale frees, foreign frees, and size abuse often surface through allocator-facing libc calls. |
| Boundary-visible buffer misuse | Fingerprints, canaries, bounds metadata, and ownership checks can detect corruption before it compounds. |
| Ambiguous or malformed runtime state at the libc edge | Strict and hardened modes must make deterministic decisions instead of letting undefined behavior propagate. |
| Drift between claimed behavior and actual behavior | The repo treats stale docs, stale gates, and stale evidence as correctness and security problems. |

### Out of Scope

| Threat | Why it is out of scope |
| --- | --- |
| Arbitrary application logic bugs | FrankenLibC is not a whole-program verifier. |
| Kernel vulnerabilities or syscall ABI bugs | Raw-syscall paths still trust kernel behavior. |
| Memory corruption that never crosses a libc path | The membrane only sees calls that pass through FrankenLibC-managed entrypoints. |
| Microarchitectural side channels | Timing, cache, and speculative-execution hardening are not a core guarantee today. |
| Full standalone replacement security claims | The replace artifact remains a future milestone. |

### Attacker Model

FrankenLibC assumes buggy or adversarial callers may:

- pass null, dangling, foreign, or out-of-bounds pointers
- repeat frees, misuse realloc-family APIs, or hand libc inconsistent sizes
- trigger malformed mode or state transitions across string, malloc, stdio, locale, resolver, and related families

FrankenLibC does not assume the kernel, CPU, or the entire application is maliciously contained by the library.

## Runtime Modes

| Mode | Goal | Security posture |
| --- | --- | --- |
| `strict` | Compatibility-first behavior | Preserve ABI-compatible behavior for supported paths and avoid repair rewrites. |
| `hardened` | Safety-first behavior | Validate, repair, or deny invalid patterns instead of allowing undefined behavior to proceed. |

Mode selection is process-wide and immutable after initialization via `FRANKENLIBC_MODE=strict|hardened`.

## Safety Guarantees

These guarantees are strongest for membrane-managed allocations and supported ABI families.

| Guarantee | Mechanism | Bound / property |
| --- | --- | --- |
| Temporal safety on managed allocations | Generational arena plus quarantine queue | Same-slot use-after-free detection is intended to be exact via generation mismatch. |
| Spatial integrity on managed allocations | CSPRNG-seeded (`SYS_getrandom`) dual-key SipHash (`K_hdr` 24-byte header `SipHash-2-4` plus independent `K_tail != K_hdr` 8-byte trailing canary `SipHash-1-3`, verified on cold path, `1-in-16` warm `TLS_CACHE` hits, near-tail writes, and `free`) | Undetected corruption or forgery probability is bounded by `<= 2^-64`; leaking all 24 header bytes gives zero advantage on `K_tail`. |
| Safety-state monotonicity | Safety lattice in `crates/frankenlibc-membrane/src/lattice.rs` | Join is commutative, associative, and idempotent; new negative evidence only moves toward more restrictive states. |
| Sound C-to-safe projection | Galois connection in `crates/frankenlibc-membrane/src/galois.rs` | `gamma(alpha(c)) >= c` for correct C behavior. |
| Deterministic invalid-input handling in hardened mode | Policy-driven repair or deny decisions | Covered families map invalid classes to fixed repair actions or deterministic error returns. |
| Auditability | Metrics, structured logs, and evidence artifacts | Every repair or denial path is expected to emit machine-readable evidence. |

### Pointer Validation Pipeline

The membrane validation path is ordered to reject or classify obviously unsafe inputs quickly:

1. null check
2. TLS cache probe
3. bloom-filter ownership precheck
4. arena lookup
5. fingerprint verification
6. canary verification
7. bounds validation

Fast exits are part of both the performance model and the security model: the library should reject or classify invalid inputs before unsafe state is used downstream.

## Healing Actions

The current explicit healing vocabulary lives in `crates/frankenlibc-membrane/src/heal.rs`.

| Healing action | Typical trigger | Hardened-mode result | Tradeoff |
| --- | --- | --- | --- |
| `ClampSize` | Oversized or inconsistent length/size inputs | Reduces the requested size to a safe bound | Prevents overflow at the cost of truncating the caller's request |
| `TruncateWithNull` | String operations that need bounded safe output | Produces a shortened, explicitly terminated result | Preserves memory safety but may lose trailing data |
| `IgnoreDoubleFree` | Repeated free of the same managed allocation | Converts repeat free into a counted no-op | Avoids heap corruption but hides a caller bug behind evidence |
| `IgnoreForeignFree` | Free against memory not owned by FrankenLibC | Rejects ownership transfer and returns safely | Prevents allocator corruption but does not fix the caller |
| `ReallocAsMalloc` | Realloc-family misuse that cannot safely preserve the old object | Treats the operation as a fresh allocation | Preserves progress with different allocation semantics |
| `ReturnSafeDefault` | Invalid input where safe continuation is still possible | Returns a deterministic safe fallback value | Favors containment over caller intent |
| `UpgradeToSafeVariant` | API family has a safer bounded variant available | Routes to the safer implementation contract | May change the internal execution path to preserve safety |

### Quarantine Behavior

Quarantine is a core temporal-safety mechanism even though it is not a standalone `HealingAction` variant. Freed managed allocations move through quarantine before reuse so that stale references are more likely to fail validation before memory is recycled.

## Audit Trail and Evidence

Security decisions are supposed to be observable, not implicit.

### Evidence Surfaces

- `crates/frankenlibc-membrane/src/metrics.rs`
  Atomic counters for validations, cache behavior, and healing activity.
- `crates/frankenlibc-membrane/src/evidence_ledger.rs`
  Structured evidence retention surface for security-relevant records.
- `crates/frankenlibc-membrane/src/runtime_math/evidence.rs`
  Deterministic decision/evidence record encoding for runtime decision paths.
- `tests/conformance/hardened_repair_deny_matrix.v1.json`
  Machine-readable mapping from invalid-input classes to deterministic hardened outcomes.
- `tests/cve_arena/results/paired_mode_evidence.v1.json`
  Paired strict vs hardened evidence for adversarial security scenarios.
- `tests/cve_arena/results/libarchive_qualification_v1/`
  Portable clean-room 4-arm `(H, S, F, P)` counterfactual qualification bundle (`libarchive-confined-archive-worker-v1`), independently verifiable via `bash tests/cve_arena/report.sh --qualification tests/cve_arena/results/libarchive_qualification_v1 --verify`.
- `tests/cve_arena/results/zlib_qualification_v1/`
  Second independent real upstream C codebase portable clean-room 4-arm `(H, S, F, P)` counterfactual qualification bundle (`zlib-confined-gzip-worker-v1`, `madler/zlib` `CVE-2022-37434`), independently verifiable via `bash tests/cve_arena/report.sh --qualification tests/cve_arena/results/zlib_qualification_v1 --verify`.

### Bounded Application Security Qualification (`libarchive-confined-archive-worker-v1`)

The repository ships a reproducible, confined 4-arm `(H, S, F, P)` real-application counterfactual bundle under `tests/cve_arena/results/libarchive_qualification_v1/` (`tests/cve_arena/qualification_manifest.v1.json`) against unmodified upstream `libarchive` revisions compiled at `-O2`:

- **Primary Cases (`S08–S09`, `S13–S14`):**
  - `S09_zip_cd_68000_overflow` (`libarchive v3.8.7`, commit `ded82291ab41`, `CVE-2026-45308` / `GHSA-xgqq-r5j8-3mch` ZIP central-directory heap overwrite): x86_64 `DR0` hardware watchpoint confirmed out-of-bounds heap write at `+65536` in both `H` (`stock glibc`) and `S` (`FRANKENLIBC_MODE=strict`), while `F` (`FRANKENLIBC_MODE=hardened`, `6` watchpoints armed, `watchpoint_triggered=false`) clamped the oversized `memcpy` (`ClampSize`) and quarantined the resulting truncated archive in staging (`published=false`, `safe_rejection_in_tested_case` / per-case `profile_accepted`).
  - `S14_rar_lzss_64_oob_read` (`libarchive v3.7.9`, commit `8a7a9cc527fd`, `CVE-2025-5915` / `GHSA-6vpf-5947-22g5` RAR LZSS window heap over-read): hardware read/write watchpoint confirmed out-of-bounds read across a neighbor guard block in `H` and `S`, while `F` (`2` watchpoints armed, `watchpoint_triggered=false`, `synthetic_marker_disclosed=false`) contained the read and rejected the malformed archive (`safe_rejection_in_tested_case` / per-case `profile_accepted`).
- **Benign Corpus (`S10`), Lifecycle (`S16–S17`), Holdouts (`S23`) & Tamper Revocation (`S18–S19, S24`):**
  - `5/5` multi-format benign archive conversions passed independent stock-glibc `v3.8.8` validation (`S10`), `6/6` supervisor crash/timeout/quota/symlink/hardlink/validator-rejection controls exposed `0` published outputs (`S17`), `5/5` adversarial holdouts behaved deterministically (`S23`), clean-room bundle relocation passed with zero machine-local paths (`S18–S19`), and 1-byte bundle/manifest edits fail closed as `revoked` or `superseded` (`S24`).
- **Integrated `S22` Disposition (`profile_accepted_bounded` — `16/16` Acceptance Keys Pass, `S15=true`):**
  - Across `30` randomized paired blocks (`S15`) on fresh `target/release/libfrankenlibc_abi.so` (`sha256=d3af63cd84b36cac73e9175d491ac64f7498e94b382c65138e4f51d15b17de03`), `F/H` wall-time ratio measured **`1.3023x`** point (`strict/stock` `1.3243x`, 95% CI `[1.2084, 1.476]`) with 95% bootstrap CI **`[1.1434, 1.4922]`** — comfortably inside the manifest's unchanged `<= 2.0x` operator gate (`S15=true`, `16/16` acceptance keys `true`, `conjunction_satisfied=true`), so the integrated `S22` profile disposition in `s22_disposition.json` is **`profile_accepted_bounded`**.
- **Explicit Scope Exclusions:**
  - `strict` mode (`FRANKENLIBC_MODE=strict`) exhibited baseline memory harm in both `S09` and `S14` (`observed_harm` / `detected_after_harm`).
  - Compiler-inlined direct pointer writes that never cross a libc symbol (`S23_holdout_boundary_inlined_direct_write_bypass`) trigger the hardware watchpoint and are classified **`unsupported`**.
  - Clamped overlong archive writes (`S11`) produce structurally truncated outputs that **require** external supervisor staging validation and non-publication.
  - Both primary CVEs in `libarchive_qualification_v1` exercise `libarchive` (write vs read boundaries); a second independent upstream C codebase (`zlib`) is qualified separately below.

### Second Independent Application Security Qualification (`zlib-confined-gzip-worker-v1`)

To establish cross-application evidence beyond `libarchive`, the repository also ships a portable, confined 4-arm `(H, S, F, P)` counterfactual bundle under `tests/cve_arena/results/zlib_qualification_v1/` (`tests/cve_arena/zlib_qualification_manifest.v1.json`) against unmodified upstream `madler/zlib` revisions compiled at ordinary `-O2` (dynamically linked to `malloc`, `free`, `memcpy`, `memmove`, `memset`):

- **Primary & Secondary Cells (`S09`, `S14` — `CVE-2022-37434` / `GHSA-cfmr-vrgj-vqwv`, CVSS `9.8`, `zlib v1.2.12` commit `21767c654d31` vs patched `v1.2.13` commit `04f42ceca40f`):**
  - `S09_zlib_inflate_extra_512_overflow` (`extra_max=512, offset=+2`) and `S14_zlib_inflate_extra_768_plus_one_overflow` (`extra_max=768, offset=+1`): chunked gzip `FEXTRA` headers trigger `inflate.c`'s unsigned underflow (`extra_max - len` wrapping to `~4 GiB`) in `zmemcpy`/`memcpy`. `H` (`stock glibc`) crashes fatally with `SIGSEGV` (`signal=11`, glibc AVX2 `memcpy` faults reading `~4 GiB` past `src` before storing `dst`), `S` (`FRANKENLIBC_MODE=strict`) triggers BOTH the external x86_64 `DR0` hardware write watchpoint (`hit_count=1`) AND `SIGSEGV`, while `F` (`FRANKENLIBC_MODE=hardened`, `armed_count=1`, `watchpoint_triggered=false`, `ClampSize` clamps to `0` bytes) completes cleanly (`rc=0`) and emits decompressed output byte-identical to patched `v1.2.13` (`P` and `PF`, independently verified out-of-process under stock glibc `v1.2.13`).
- **Benign Corpus (`S10`), Corrupt-Stream Quarantine (`S11`), Lifecycle (`S17`), Holdouts (`S23`) & Tamper Revocation (`S18–S19, S24`):**
  - `5/5` benign gzip corpus cells passed independent stock-glibc `v1.2.13` validation (`S10`), truncated/corrupt gzip input failed closed unpublished (`S11`), `6/6` supervisor failure/escape controls exposed `0` published outputs (`S17`), `5/5` adversarial holdouts behaved deterministically (`S23`), clean-room relocation passed with `0` machine-local paths (`S18–S19`), and 1-byte `.so`/manifest/bundle mutations or wrong-provider substitution (`libm.so.6`) fail closed (`superseded` / `revoked`, `S24`).
- **Integrated `S22` Disposition (`profile_accepted_bounded` — `16/16` Acceptance Keys Pass, `S15=true`):**
  - Across `30` randomized paired blocks (`S15`) on `target/release/libfrankenlibc_abi.so` (`sha256=8a891ecbbbb24ca94b3ad231aa54b3e527d557d0175da3dc15bea0cbe2029ad1`), `F/H` wall-time ratio measured **`1.3482x`** point (`strict/stock` `1.1446x`, 95% CI `[1.0873, 1.1988]`) with 95% bootstrap CI **`[1.3035, 1.3943]`** — well inside the `<= 2.0x` operator gate (`S15=true`, `16/16` acceptance keys `true`, `conjunction_satisfied=true`), yielding `s22_disposition.json` = **`profile_accepted_bounded`**.
- **Explicit Honest Non-Coverage Boundaries:**
  - `strict` mode (`FRANKENLIBC_MODE=strict`) exhibited baseline memory harm (`DR0` watchpoint + `SIGSEGV`) across all overflow cells.
  - Far-offset pointer arithmetic jumping completely past the managed allocation slot/trailing canary (`S23_holdout_boundary_zlib_far_offset_foreign_dst`, `dst = extra + 1024` on `malloc(512)`) appears foreign to provenance-free C libc validation (`memcpy` clamps only `src`), triggering `DR0` in `F` (`armed=1, hits=1` vs `PF` `armed=1, hits=0`) and is honestly classified **`unsupported`**.
  - Compiler-inlined direct pointer stores bypassing libc symbols (`S23_holdout_boundary_inlined_direct_write_bypass`) trigger `DR0` and are honestly classified **`unsupported`**.
  - Qualification applies to dynamically linked ordinary `-O2` `zlib` paths under confinement; static binaries and custom non-malloc arenas remain out of scope.

### Expected Structured Fields

Security-relevant runs are expected to log:

- `trace_id`
- `mode`
- `api_family`
- `symbol`
- `decision_path`
- `healing_action`
- `errno`
- `latency_ns`
- `artifact_refs`

### Operator Verification Path

Useful commands for checking the current security posture:

```bash
bash scripts/check_structured_logs.sh
bash scripts/check_cve_paired_mode_runner.sh
cargo run -p frankenlibc-harness --bin harness -- verify-membrane --mode both --output /tmp/healing.json
```

## Formal Properties

The project explicitly claims the following mathematical or construction-level properties for the membrane design:

- Safety-state joins are commutative, associative, and idempotent.
- Safety classification only becomes more restrictive when new negative evidence appears.
- `gamma(alpha(c)) >= c` is the intended soundness relation between flat C behavior and the richer membrane model.
- Managed-allocation integrity relies on fingerprint and canary verification with the documented `2^-64` collision-style bound.
- Generation counters are intended to make same-slot stale-reference detection exact for managed allocations.
- Healing policy coverage is intended to be machine-checkable rather than left to ad hoc fallback code.

These are design and implementation claims tied to specific modules and gates. They are not a claim that every theorem has already been independently machine-proven across the entire libc surface.

## Limitations

FrankenLibC improves security at the libc boundary, but it does not remove the need for precise scoping.

- It cannot repair corruption that occurs entirely outside FrankenLibC-managed entrypoints.
- It does not make arbitrary application code memory-safe.
- It still depends on kernel behavior for raw-syscall-backed operations.
- It does not currently claim side-channel resistance.
- Performance budgets such as `<20ns` strict and `<200ns` hardened are engineering targets, not a universal guarantee on every host and workload.
- The current production surface is still interpose-first; full standalone replacement remains unfinished.
- Some proof and evidence surfaces are stronger than others. The documented guarantees should be read together with the active gates and artifacts, not as a promise that every possible libc path already has complete closure evidence.

## Security Posture Summary

FrankenLibC's security model is: classify unsafe boundary traffic early, refuse to trust raw pointers blindly, preserve compatibility in `strict`, contain damage in `hardened`, and emit enough evidence that repairs and denials can be audited after the fact. The strongest current guarantees are at the membrane boundary for managed allocations and supported hardened invalid-input classes. Everything outside that envelope is explicitly out of scope until the implementation and gates say otherwise.
