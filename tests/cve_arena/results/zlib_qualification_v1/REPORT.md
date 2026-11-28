# FrankenLibC Bounded Application Security Qualification Report (`zlib` CVE-2022-37434)

- **Profile ID:** `zlib-confined-gzip-worker-v1`
- **Integrated S22 Disposition:** `profile_accepted_bounded`
- **Candidate Artifact (`libfrankenlibc_abi.so`):** `8a891ecbbbb24ca94b3ad231aa54b3e527d557d0175da3dc15bea0cbe2029ad1`
- **Confinement Backend:** `bwrap-ro-root-isolated-staging`

## 1. Public Scoped Evidence Summary (2nd Independent Upstream C Codebase)

On ordinary `-O2` dynamically linked upstream `zlib` (`v1.2.12` commit `21767c654d31`, `CVE-2022-37434` / `GHSA-cfmr-vrgj-vqwv`, CVSS `9.8`) versus patched `v1.2.13` (`04f42ceca40f`), chunked gzip `FEXTRA` headers exceeding `gz_header.extra_max` reached dynamically linked `malloc`/`memcpy`/`free` symbols and triggered an unsigned underflow (`extra_max - len` wrapping to `~4 GiB`) in `inflate.c`. Under `zlib-confined-gzip-worker-v1` (`FRANKENLIBC_MODE=hardened` inside `bwrap` read-only root + isolated staging + independent stock-glibc `v1.2.13` output validation), `H` (stock glibc) crashed fatally with `SIGSEGV` (glibc AVX2 `memcpy` faults reading `~4 GiB` past `src` before storing `dst`), `S` (FrankenLibC `strict`) triggered BOTH the x86_64 `DR0` hardware write watchpoint AND `SIGSEGV` across both primary (`extra_max=512, offset=+2`) and secondary (`extra_max=768, offset=+1`) cells, while `F` (FrankenLibC `hardened`) clamped the underflowed `memcpy` to `0` bytes (`ClampSize`), triggered `0` watchpoint hits (`armed_count=1`), completed cleanly (`rc=0`), and produced decompressed output byte-identical to patched `v1.2.13` (`P` and `PF`). Benign corpus (`5/5` cells) passed independent `v1.2.13` validation with paired `F/H` wall-time ratio `1.3482x` (95% CI `[1.3035, 1.3943]`). **Explicit honest non-coverage boundaries:** (1) `strict` mode (`observed_harm` / `detected_after_harm`); (2) far-offset pointer arithmetic jumping completely outside the `malloc(extra_max)` arena slot/canary (`S23_holdout_boundary_zlib_far_offset_foreign_dst`, `offset=+512` -> `dst = extra + 1024` on `malloc(512)`) where provenance-free C pointers appear foreign and `memcpy` clamps only `src` (`F` `watchpoint_triggered=true -> unsupported`, `PF` `watchpoint_triggered=false`); and (3) compiler-inlined direct stores bypassing libc (`S23_holdout_boundary_inlined_direct_write_bypass -> unsupported`).

## 2. Primary & Secondary 4-Arm + Patched Counterfactual Matrix (`S09`, `S14`)

| Case | Arm | Provider / Mode | Watchpoint Armed | Watchpoint Triggered | Unobserved Exit | Published | Qualification |
|------|-----|-----------------|------------------|----------------------|-----------------|-----------|---------------|
| `S09_zlib_inflate_extra_512_overflow` | `H` | `host_glibc` (`none`) | `1` | `False` | `139` | `False` | `experiment_only` (`detected_after_harm`) |
| `S09_zlib_inflate_extra_512_overflow` | `S` | `frankenlibc` (`strict`) | `1` | `True` | `139` | `False` | `experiment_only` (`detected_after_harm`) |
| `S09_zlib_inflate_extra_512_overflow` | `F` | `frankenlibc` (`hardened`) | `1` | `False` | `0` | `True` | `profile_accepted` (`mitigated_in_tested_case`) |
| `S09_zlib_inflate_extra_512_overflow` | `P` | `host_glibc` (`none`) | `1` | `False` | `0` | `True` | `profile_accepted` (`mitigated_in_tested_case`) |
| `S09_zlib_inflate_extra_512_overflow` | `PF` | `frankenlibc` (`hardened`) | `1` | `False` | `0` | `True` | `profile_accepted` (`mitigated_in_tested_case`) |
| `S14_zlib_inflate_extra_768_plus_one_overflow` | `H` | `host_glibc` (`none`) | `1` | `False` | `139` | `False` | `experiment_only` (`detected_after_harm`) |
| `S14_zlib_inflate_extra_768_plus_one_overflow` | `S` | `frankenlibc` (`strict`) | `1` | `True` | `139` | `False` | `experiment_only` (`detected_after_harm`) |
| `S14_zlib_inflate_extra_768_plus_one_overflow` | `F` | `frankenlibc` (`hardened`) | `1` | `False` | `0` | `True` | `profile_accepted` (`mitigated_in_tested_case`) |
| `S14_zlib_inflate_extra_768_plus_one_overflow` | `P` | `host_glibc` (`none`) | `1` | `False` | `0` | `True` | `profile_accepted` (`mitigated_in_tested_case`) |
| `S14_zlib_inflate_extra_768_plus_one_overflow` | `PF` | `frankenlibc` (`hardened`) | `1` | `False` | `0` | `True` | `profile_accepted` (`mitigated_in_tested_case`) |

## 3. Legitimate Corpus (`S10`), Corrupt-Stream Quarantine (`S11`), Staging Lifecycle (`S17`), Performance (`S15`) & Holdouts (`S23`)

- **S10 Benign Gzip Corpus:** `all_passed=True` (`5` cells across `H, S, F, P, PF`)
- **S11 Corrupt Gzip Non-Publication:** `unpublished_enforced=True` (`exit_code=22`)
- **S15 Paired Performance (`30` randomized blocks after `3` warmups):**
  - `H` (stock glibc): `p50=10.2605 ms`, `p95=12.5747 ms`, `VmData_max=364.0 KiB`
  - `S` (strict): `p50=11.9005 ms`, `p95=14.3949 ms`, `ratio=1.1446x` (95% CI `[1.0873, 1.1988]`)
  - `F` (hardened): `p50=13.892 ms`, `p95=16.1209 ms`, `ratio=1.3482x` (95% CI `[1.3035, 1.3943]`), `within_budget=True`
- **S17 Supervisor Failure & Escape Controls:** `all_passed=True` (`published_files_after_failures=0`)
- **S23 Adversarial Holdout & Non-Coverage Boundaries:** `all_passed=True` (`5` cases, including BOTH `zlib_far_offset_foreign_dst -> unsupported` and `inlined_bypass -> unsupported`)

## 4. Reproduce & Independently Verify

```bash
tests/cve_arena/runner.sh --qualification-manifest tests/cve_arena/zlib_qualification_manifest.v1.json --results-dir <new-empty-dir>
tests/cve_arena/report.sh --qualification <bundle-root> --verify
```
