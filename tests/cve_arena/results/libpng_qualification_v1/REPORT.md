# FrankenLibC Bounded Application Security Qualification Report (`libpng` CVE-2026-22695)

- **Profile ID:** `libpng-confined-png-worker-v1`
- **Integrated S22 Disposition:** `profile_accepted_bounded`
- **Candidate Artifact (`libfrankenlibc_abi.so`):** `90d75c96ac4e86a4e46b367f04d5195cebfc09909a41f21b25cc60488e5cc178`
- **Source Commit:** `5c24d4699b4f61833925882104eab11ce15f618f`
- **Confinement Backend:** `bwrap-ro-root-isolated-staging`

## 1. Public Scoped Evidence Summary (3rd Independent Upstream C Codebase)

On ordinary `-O2` dynamically linked upstream `libpng` (`v1.6.51` commit `49363adcfaf0`, `CVE-2026-22695`) versus patched `v1.6.54` (`02f2b4f4699f`), simplified-API decoding of interlaced 16-bit PNG images into 8-bit formats with documented negative bottom-up `row_stride` reaches `png_image_read_direct_scaled()` (`pngread.c`) and invokes dynamically linked `memcpy(output_row, local_row, (size_t)row_bytes)` with signed-to-unsigned wraparound (`~2^64` bytes). Under `libpng-confined-png-worker-v1` (`FRANKENLIBC_MODE=hardened` inside `bwrap` read-only root + isolated staging + independent stock-glibc `v1.6.54` output validation), `H` (stock glibc) corrupted heap metadata and crashed fatally (`SIGABRT`/`SIGSEGV`), `S` (FrankenLibC `strict`) triggered the x86_64 `DR0` hardware write watchpoint and crashed (`SIGSEGV`), while `F` (FrankenLibC `hardened`) clamped every wrapped `memcpy` to the exact arena-backed `local_row` / destination extent (`ClampSize`), triggered `0` watchpoint hits (`armed_count>=1`), completed cleanly (`rc=0`), and produced decoded pixel bytes identical to patched `v1.6.54` (`P` and `PF`). Benign corpus (`5/5` cells) passed independent `v1.6.54` validation with paired `F/H` wall-time ratio `1.3566x` (95% CI `[1.2763, 1.4317]`). **Explicit honest non-coverage boundaries:** (1) `strict` mode (`observed_harm` / `detected_after_harm`); (2) compiler-inlined direct pointer stores bypassing libc (`S23_holdout_boundary_inlined_direct_write_bypass -> unsupported`); and (3) direct C scanline pixel-loop writes bypassing libc (`S23_holdout_boundary_libpng_direct_pixel_loop_bypass -> unsupported`).

## 2. Primary & Secondary 4-Arm + Patched Counterfactual Matrix (`S09`, `S14`)

| Case | Arm | Provider / Mode | Watchpoint Armed | Watchpoint Triggered | Unobserved Exit | Published | Qualification |
|------|-----|-----------------|------------------|----------------------|-----------------|-----------|---------------|
| `S09_libpng_neg_stride_64x2_rgb_underflow` | `H` | `host_glibc` (`none`) | `1` | `True` | `134` | `False` | `experiment_only` (`detected_after_harm`) |
| `S09_libpng_neg_stride_64x2_rgb_underflow` | `S` | `frankenlibc` (`strict`) | `2` | `True` | `139` | `False` | `experiment_only` (`detected_after_harm`) |
| `S09_libpng_neg_stride_64x2_rgb_underflow` | `F` | `frankenlibc` (`hardened`) | `6` | `False` | `0` | `True` | `profile_accepted` (`mitigated_in_tested_case`) |
| `S09_libpng_neg_stride_64x2_rgb_underflow` | `P` | `host_glibc` (`none`) | `1` | `False` | `0` | `True` | `profile_accepted` (`mitigated_in_tested_case`) |
| `S09_libpng_neg_stride_64x2_rgb_underflow` | `PF` | `frankenlibc` (`hardened`) | `5` | `False` | `0` | `True` | `profile_accepted` (`mitigated_in_tested_case`) |
| `S14_libpng_neg_stride_96x4_rgba_underflow` | `H` | `host_glibc` (`none`) | `1` | `False` | `134` | `False` | `experiment_only` (`detected_after_harm`) |
| `S14_libpng_neg_stride_96x4_rgba_underflow` | `S` | `frankenlibc` (`strict`) | `1` | `True` | `139` | `False` | `experiment_only` (`detected_after_harm`) |
| `S14_libpng_neg_stride_96x4_rgba_underflow` | `F` | `frankenlibc` (`hardened`) | `1` | `False` | `0` | `True` | `profile_accepted` (`mitigated_in_tested_case`) |
| `S14_libpng_neg_stride_96x4_rgba_underflow` | `P` | `host_glibc` (`none`) | `1` | `False` | `0` | `True` | `profile_accepted` (`mitigated_in_tested_case`) |
| `S14_libpng_neg_stride_96x4_rgba_underflow` | `PF` | `frankenlibc` (`hardened`) | `1` | `False` | `0` | `True` | `profile_accepted` (`mitigated_in_tested_case`) |

## 3. Legitimate Corpus (`S10`), Corrupt-PNG Quarantine (`S11`), Staging Lifecycle (`S17`), Performance (`S15`) & Holdouts (`S23`)

- **S10 Benign PNG Corpus:** `all_passed=True` (`5` cells across `H, S, F, P, PF`)
- **S11 Corrupt PNG Non-Publication:** `unpublished_enforced=True` (`exit_code=20`)
- **S15 Paired Performance (`30` randomized blocks after `3` warmups):**
  - `H` (stock glibc): `p50=9.7875 ms`, `p95=12.385 ms`, `VmData_max=428.0 KiB`
  - `S` (strict): `p50=11.171 ms`, `p95=14.6411 ms`, `ratio=1.1508x` (95% CI `[1.0805, 1.2375]`)
  - `F` (hardened): `p50=13.492 ms`, `p95=16.4404 ms`, `ratio=1.3566x` (95% CI `[1.2763, 1.4317]`), `within_budget=True`
- **S17 Supervisor Failure & Escape Controls:** `all_passed=True` (`published_files_after_failures=0`)
- **S23 Adversarial Holdout & Non-Coverage Boundaries:** `all_passed=True` (`5` cases, including BOTH `inlined_bypass -> unsupported` and `direct_pixel_loop_bypass -> unsupported`)

## 4. Reproduce & Independently Verify

```bash
tests/cve_arena/runner.sh --qualification-manifest tests/cve_arena/libpng_qualification_manifest.v1.json --results-dir <new-empty-dir>
tests/cve_arena/report.sh --qualification <bundle-root> --verify
```
