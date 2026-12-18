# FrankenLibC — Reality-Check Bridge Plan

> **Canonical single plan document.** Always revise in place; never create `REALITY_CHECK_BRIDGE_PLAN_v2.md` or parallel plan files.
> **Original assessment:** 2026-09-08 at commit `3bf05e3a` (`bd-reality-202609-lx578q`).
> **Second pass:** 2026-09-23 (`bd-rc0923-epic-eeuy4f`).
> **Third pass:** 2026-11-08 at commit `a71d465dab4a1588e6e0162f418c215ecd9c9301`.
> **Fourth pass:** 2026-11-11 at commit `fffd52ad2` (fresh release `libfrankenlibc_abi.so` build + live gate/smoke/RLIMIT probes + adversarial ABI/membrane/core/closure audit).
> **Fifth pass:** 2026-11-25 at commit `a981c3c1a` (`324` commits past `fffd52ad2`; `112` beads closed since 2026-11-11; diagnosed `52.6x` `SYS_gettid` storm and materialized `25` `[RC-202611]` beads).
> **Sixth pass:** 2026-12-10 at commit `0a607188f` (`360` commits past `a981c3c1a` spanning Waves 31–43; all `25` `[RC-202611]` beads + `VR.1` closed Nov 25–26, then `~300` Wave 31–43 commits landed with `0` bead updates; full 26-gate empirical sweep + live ELF/`dynsym`/GOT/`RLIMIT_DATA`/same-invocation `sort`/`python3`/`owned-tls-cache` benchmarks + deep code audits of `WrapsHostLibc`/stubs/TSM/runtime-math/proofs/standalone/AArch64/harness + 3 ambition rounds + 5 plan-space refinement passes).
> **Seventh pass:** 2026-12-12/13 ET at `2e7f46a32eadb5ba0d7e6277bcdee7546b47669e` (+26 commits since December 10, followed by VR.48–VR.87 verification follow-ups through December 13).
> **Eighth pass:** 2026-12-14/15 ET at `1f218b48193b7dae4ad50ced0a128ab96040f71a` (+148 commits past `2e7f46a32`; full 27-gate live sweep + live ELF/`abi_audit`/healing/CVE/standalone `dash`+`sqlite3`+`python3`+uutils execution + paired same-invocation micro/macro incumbent benchmarks + deep source audits of proof inflation, mixed-build semantic receipts, UCR-33 loader failure, 66-target fuzz exclusions, monolithic `frankenlibc-abi` RCH OOM pressure, tracker queue starvation, 3 ambition rounds, and 5 plan-space bead refinement passes). All references to HEAD in earlier passes mean their respective audit commits.
> **Ninth pass:** 2026-12-18 at `864ef74aea9d02e52f9a0e6735fdef23d8f33a83` (+191 commits). Source checks and new runs of retained executables are distinguished below.
> **Current assessment:** 2026-12-18 at `544a7579888e183b3d9ab5b21bf3fe6f1fe89d63`. The December 18 sections form one assessment. The intervening commits since `864ef74ae` changed only this plan and the tracker. Queue counts in earlier sections describe their respective snapshots.
> **Security qualification planning:** 2026-11-08 (`32986af21`), executed 2026-11-11 (`VR.15` / `libarchive-confined-archive-worker-v1`), closed 2026-11-12 as honestly `not_qualified` (`14/15` pass, `S15=false`: 95% CI upper `2.1116x > 2.0x`); re-qualification and 2nd/3rd-codebase expansion tracked below.
> **Scope:** Close the remaining gap between FrankenLibC's vision (`README.md`, `AGENTS.md`, `PROPOSED_ARCHITECTURE.md`, `PLAN_TO_PORT_GLIBC_TO_RUST.md`, `FEATURE_PARITY.md`, `DEPLOYMENT.md`) and executed reality at HEAD across all replacement levels (`L0` → `L1` → `L2` → `L3`).

---

## Independent recheck · Which calls actually ran?

**Hold promotion.** The previous assessment correctly found false passes but overestimated what the harness exercised. A reported mode can differ from the actual ABI mode. The null-buffer fixture passed a non-null pointer. A real host result can erase evidence of a mismatch. These findings concern the retained x86-64 harness `dcd824971c0d` and corresponding source paths inspected at `544a75798`. VR denotes `bd-reality-202609-lx578q`.

Two fresh runs produced the same outcomes across 98 commands and 861 result rows each. These include repeated controls. Sixteen additional GDB runs traced the actual calls. The inputs below are private selections from `tests/conformance/fixtures/printf_conformance.json` or controlled additions in that format. Each matrix run used `--fail-on-mismatch`. The case counts describe these targeted checks only.

### Requested mode versus observed mode

Keep only `snprintf_exact_fit`, change its mode to `both`, and retain literal `hello`, capacity 6 and return 5. Run direct `verify` and `conformance-matrix --mode both --fail-on-mismatch`. For each runner, observe the ABI `snprintf` entry, `runtime_policy::MODE_STATE` and the strict literal shortcut. The default orchestrator expands the case to strict and hardened requests within one process. Changing the argument used for fixture policy cannot change its immutable ABI mode.

| Startup environment | Reported results per direct runner | ABI state on the two calls | Strict shortcut visits |
|---|---|---|---|
| Unset | Both pass | 1 and 1, strict twice | 2 |
| Strict | Both pass | 1 and 1, strict twice | 2 |
| Hardened | Both pass | 2 and 2, hardened twice | 0 |

The direct matrix also issued two passing startup events in each run. Its `in_process_mode_argument` comes from requested rows in `crates/frankenlibc-harness/src/bin/harness.rs:6270–6312`. The mode constants and strict predicate are in `crates/frankenlibc-abi/src/runtime_policy.rs:43–46,4020–4027`. In separate single-mode controls with the opposite parent environment, the isolated child of each runner executed the requested mode. Each strict child entered the shortcut once and neither hardened child did. This positive control covers four children. Child startup environment evidence alone cannot prove execution for every call.

**VR.137 and VR.138** require separate mode initialization where necessary, actual readback and matching process, provider, mode and case evidence. Retain the output comparison as a distinct result even if the mode claim must be withheld. Test both runners, the feature-off path and contradictory startup records. Keep the existing immutable mode rule.

### Two observations lost before the verdict

**Null destination.** The original `snprintf_null_buffer` asks for a null pointer at size zero with `%d` and 12345. Compare it with the same input lacking the buffer key. Both passed in both runners. The direct traces showed non-null destinations and size zero on both the implementation and glibc calls for both inputs. In `crates/frankenlibc_conformance/src/lib.rs:7493–7540`, `execute_snprintf_case` allocates at least one byte on either side and passes the vector address. Only the separate typed caller established the null case in the earlier assessment. VR.131–134 must check the actual pointer class, return 5 and no write on the non-null control. Never pair null with positive capacity.

**A host disagreement that exits zero.** Use a strict `sprintf` fixture with a literal format, no conversions and the following expectations. The adapter removes L on the implementation side. The host decoder in `crates/frankenlibc_conformance/src/lib.rs:747–778` interprets trimmed, case-insensitive output text as reference availability. The two faults combine.

| Literal format and actual host output | Expected text | Result in direct and isolated verification and both matrix routes |
|---|---|---|
| `UNSUPPORTED_HOST_ORACLE` | `UNSUPPORTED_HOST_ORACE` | Exit 0. Implementation matched the typo. Host parity was absent even though the executor recorded a mismatch note. |
| `UNSUPPORTED_HOST_ORACLEX` | `UNSUPPORTED_HOST_ORACEX` | Exit 1 on host parity. Appending X kept the host observation visible. |
| `UNSUPPORTED_HOST_ORACLE` | `UNSUPPORTED_HOST_ORACLE` | Exit 1 on output. The implementation still lost L. |

Independent `%s` controls made both sides return identical text. Seven real values including `SKIP`, `UB`, `UNSUPPORTED_HOST_ORACLE` and case or whitespace variants lost parity. All three X-suffixed controls retained agreement. A hardened candidate-only run separately showed the absence case. VR.73, VR.127–128 and VR.135–136 must distinguish actual strings from typed non-observations throughout the pipeline. After repairing the literal adapter, continue testing the recorded disagreement directly at the comparison boundary.

### Correction to the isolation experiment

The eleven-case lower bound below describes a historical model only. It assumes a shared mixed-mode process and forces two hardened iconv cases into separate children. Eleven of the 21 edges span different modes. More importantly, `execute_iconv_case` at `lib.rs:15356–15369` explicitly models denied opens when the process lacks hardened admission. In the strict process the two rows displayed errno 22 but lacked a measurement. With hardened startup both passed together in a direct process with observed return −1 and errno 22. The two cases do not require individual child processes on that evidence.

We withheld both double-close rows from new execution pending definedness review. The remaining 99 cases contained 55 strict and 44 hardened rows. Each result below repeated twice.

| Execution | Failed rows | What remains to prove |
|---|---:|---|
| One direct process, unset or strict | 10 | Eight output differences and two missing errno observations. Some labels are inconsistent with the process mode. |
| One direct process, hardened | 8 | The two errno observations now exist. Strict labels still lack matching startup. |
| One matching process per mode | 4 strict and 4 hardened | Every one of ten within-mode pairs separately reproduced the second output failure. All individual controls and isolated pairs passed. |
| Two batches per mode, 51 + 4 strict and 40 + 4 hardened | 0 | All 99 rows passed. Two successful `iconv_open` returns still differed against per-case isolation after removing run-local thread IDs. |

These are training cases. The split reused the observed failures. No equivalence, optimality or speed claim follows. VR.129–130 remain optional. Compare verified modes first, then handle lifetimes, checkpoints, order and previously unseen interactions. Keep the two missing-argument count fixtures out of any old full-corpus replay. Full-corpus work requires VR.131 to establish safe binding before dispatch.

### Separate regression in the launch checks

`scripts/check_runtime_mode_evidence_logging_coverage.sh --validate-only` exited 1 with `source_token_missing`. Its completion checker exited 1 with `source_checker_failed`. One of 27 required text occurrences across seven campaigns was absent. Commit `32032bf0a` added a runner argument after the May closures of bd-0agsk.11 and bd-0agsk.11.1. The current launcher in `scripts/c_fixture_suite.sh:484–513` still sets the mode and now includes logging, a selected preload, fixture environment and optional runner. A failed text check does not establish a missing mode assignment.

VR.139–140 track this later regression separately from VR.137–138. Keep all seven campaigns, demonstrate the old and new decisions on valid and broken invocations, and require a verified child. A source comment or a mode field alone must never suffice. No existing gate was relaxed.

### Execution order and remaining limits

Start VR.137 and VR.139 independently alongside VR.131 for safe argument binding. VR.138 verifies the actual mode before VR.59, VR.113 and VR.134 use those results. VR.140 checks the launcher before VR.69 can accept its evidence. VR.136 now also requires the VR.73 reference tests. The release path through VR.122 includes all four additions and excludes the optional scheduler.

Across this recheck, four Beads were added and 16 existing records were strengthened. No prior status changed. The 7,764 records include 84 open, 23 in progress, nine explicitly blocked, 7,644 closed and four tombstones. Sixteen tasks are ready. The tracker tools and a separate topological traversal found no cycle. Every dependency target exists. The five stale assignments and nine verification comments still flagged by tracker health are outside these changes. Neither target had an eligible build worker among 12 candidates, and the 20 GiB storage check failed. The probes do not qualify a fresh build.

## Fourth ambition round · What can a passing test distinguish?

**Hold promotion.** A passing comparison can hide changed bytes. The earlier three rounds reduced disagreements, separated evidence by scope and worked backwards from the release decision. This round changes one observation at a time and requires an independent consumer to notice. VR means `bd-reality-202609-lx578q`.

### A reproducible false positive

Take the single `sprintf_f_negative_zero` case from `tests/conformance/fixtures/printf_conformance.json` in a private fixture directory. Keep format `%f`, the negative-zero input and strict mode. Change only expected `-0.000000` to `0.000000`. Run `harness verify --fixture DIR --report FILE` with and without `--isolate`. Both runs exited zero, returned the minus sign and accepted its absence with `numeric_tolerance_match`. In the opposite direction keep the original expectation and supply positive zero. Both runners accepted that as well. Preserve the sign bit when preparing JSON.

**Caller identity matters.** At `36685a67f`, `crates/frankenlibc_conformance/src/lib.rs:7542–7614` implements the fixture named `sprintf` with a 4096-byte `snprintf` call. It removes every `L` from the implementation format when trying to accommodate long double. The retained harness and separate exported-function probes establish different facts. These are fresh runs of retained executables on x86-64 under the C locale. Source inspection at the audited commit does not establish a fresh binary build.

| Experiment on retained harness `dcd824971c0d` | Direct | Isolated | What it establishes |
|---|---|---|---|
| 21 original strict single-double format cases | 21 accepted | 21 accepted | Independent calls to host glibc and retained interposer `740c2f381f59` in strict and hardened modes agreed on all 21 texts. Provider addresses were resolved with dladdr. Return length, NUL and untouched suffix were checked. |
| Change only each expected string | 18 of 21 accepted | 18 of 21 accepted | The three rejected controls kept both full commands red. Running the 18 surviving mutations alone gave exit zero twice. The exact byte comparison rejected all 21 wrong values. |
| Keep expectations and change the input or format in six selected cases | 6 of 6 accepted | 6 of 6 accepted | Sign, precision, exponent case, zero padding, plus sign and one final digit can change while the result remains green. These intentionally inconsistent fixtures test the verifier. They do not estimate the error rate of deployed printf. |
| Inspect the original upper-case NaN case | Pass, displayed `nan` | Pass, displayed `NAN` | The direct path normalizes its diagnostic copy before storing the report value. Distinguish the comparison from how its evidence is rendered. |
| Raise only the expected integer by one in each of nine `snprintf` cases | 9 accepted, exit 0 | 9 accepted, exit 0 | All originals also passed. Eight rows pair output and return. One tests a null buffer at size zero. The first aggregate also accepted two changed `%n` counts. Those two rows lack valid call evidence and are excluded from live replay. |
| Literal `^a$` against `a` and an explicit pattern with an ungrouped alternative matching only the prefix of `a-extra` | Both accepted | Both accepted | The loader loses the distinction between literal and pattern. Checking that a regex begins and ends with anchor characters does not require the entire match to span the string. The anchored positive and ordinary mismatch behaved as expected. |
| Supply `HELLO` as a literal format | Output `HEO` | Output `HEO` | Correct expectation failed on output. Changing it to `HEO` failed host parity. The fixture transformation itself corrupts this control. |
| Render bytes fe versus ff, then embedded bytes 61 00 62 versus literal text `[97,0,98]` | Both pairs collapse | Both pairs collapse | Both members of each pair passed with identical displayed values. Capture bytes before UTF-8 replacement or array rendering in `render_printf_buffer`. |

Two independent runs of the 21-case experiment produced identical comparison and provider tables. A further 152 single-case commands reproduced the batch outcomes in both runners. Each runner saw 21 original strings, 21 changed expectations, six changed inputs, nine original and nine altered returns and ten literal, pattern and byte challenges. All 18 wrong strings and all six changed outputs accepted by each runner carried `numeric_tolerance_match`. In `verify.rs:289–385` floating-looking text can take a tolerance path. In `asupersync_orchestrator.rs:246–264` and `bin/harness.rs:5699–5751` the representations used after the match differ. Keep numerical tests, reviewed patterns and exact string contracts distinct. Literal formatted output includes its signs, padding and exponent spelling. Never infer the comparison rule from the characters it produced.

**Check the whole call.** In `crates/frankenlibc-harness/src/fixtures.rs:379–411`, the first applicable output representation wins, even when complementary fields must also be checked. The null-buffer case becomes an empty string. Both count-store fixtures supply an empty argument vector. The empty branch of `run_impl_snprintf` supplies no integer pointer, although the formatter can consume one. Treat the two historical results as evidence of missing checks only. Never replay a missing variadic argument. Require a validated type vector and actual guarded count storage before dispatch. A test of zero must start with a nonzero sentinel.

**Independent positive controls.** A bounded, typed ctypes caller resolved the provider with `dladdr` and called the actual symbols. Each run covered 30 `sprintf` and 39 `snprintf` calls per provider configuration. Host glibc and interposer `740c2f381f59` under strict and hardened settings each passed all 69 checks. These include the 21 original formats, a literal L, `%%L`, a C long double, the byte collisions and real `int *` stores of 0 and 5. The nine return cases used `snprintf` only. The original, repeat and final checked runs agreed byte-for-byte on the recorded results including protected prefix and suffix checks. Errno was logged without an assertion. The first probe printed failures without failing its process. The final checker requires the exact symbol and case inventories and rejects mismatched results. Nine altered or incomplete proofs failed that check. A compiled C caller, build correspondence, symbol versions, mode readback and target-specific checks remain necessary for qualification.

### Three changes worth testing

1. **Typed observations and paired negative controls.** Use the declared output contract to select equality. Record the untouched comparison input once and derive diagnostics separately. Preserve numeric tolerance where the contract permits it. Require a changed output and an unchanged control through the same provider and reporting route. Extend the existing healing work with a write permission consumed by the destination operation, and verify denial before the first store. A final byte comparison alone cannot exclude a write followed by restoration.
2. **Isolation guided by counterexamples.** In the six-pack reproducer, 20 observed pair conflicts plus the loader pair have a matching of nine disjoint edges. Nine selected endpoints cover every recorded edge. Two other iconv failures occur alone. In a model with one shared process and isolated singletons this proves a minimum of eleven isolated cases for those constraints. It proves nothing about unseen interactions. Execute the full reference alongside any trial. Add newly discovered multi-case conflicts without pretending they are pairwise.
3. **Evidence that demonstrates sensitivity.** For the affected formatter, deny and package decisions, bind an accepted control and a rejected challenge to the observed field and its source. Use the existing trace and build identities. A crash, unrelated failure or missing result provides no credit. Preserve distinct statuses for measurement, authorization and proof. Disable the affected claim on ambiguity. A valid bounded result elsewhere must remain available.

**The scheduling experiment did not earn a speed claim.** Six alternating comparisons and six more after tightening the input checks gave 101 passes each for full isolation and a 90 shared plus 11 isolated trial. Every trial still differed on two successful `iconv_open` handle values after normalizing per-run thread IDs. Reuse of a numeric address cannot establish handle identity. Check allocation, use, close, alias and failure relationships before treating handles as equivalent. The experiment excluded suite checkpoints, used different process and report layouts and reused the training packs. Keep full isolation as the reference. Require unseen packs, complete reporting, replay, equal work, live timings and conservative fallback before any rollout.

The second series bound 117 source files to the previous evidence archive. Of 86 selected pair trials, 66 passed, including six with execution order reversed from the index. Each of the 20 conflicts had a passing predecessor and only the expected second output failure. The separate hardened then strict loader pair failed strict host parity. All nine targets passed individually. The two remaining direct singletons failed on errno and passed via the isolated route, which also changes invocation and transport. The bound assumes every recorded edge demands separation and both singletons require the isolated route. It is conditional on those constraints. Further checks must reconstruct mandatory checkpoint identities and multiplicities. An empty child event list or fixed IO category cannot prove them.

### Priorities and evidence required

These are planning estimates, scored from 1 to 5. Value multiplies impact, confidence and reuse and divides by effort and adoption friction. Merit divides impact times confidence by effort. Fit uses symptom, architecture, project, proof readiness and operability with weights 30/25/20/15/10. The second fit omits project and uses 35/25/20/20. Re-score after each independent change. The existing release thresholds remain in force.

| Priority and work | Value inputs | Value | Merit | Fit inputs | Fits |
|---|---|---:|---:|---|---|
| S · Preserve declared effects, VR.131–134, VR.125–128 and VR.108–109 | 5,5,4,3,2 | 16.67 | 8.33 | 5,5,5,4,4 | 4.75 / 4.60 |
| A · Demonstrate sensitivity of the release reader, VR.135–136 | 5,4,4,4,2 | 10.00 | 5.00 | 5,4,5,3,4 | 4.35 / 4.15 |
| B · Test a smaller isolation schedule, VR.129–130 | 3,3,3,4,3 | 2.25 | 2.25 | 3,4,4,2,3 | 3.30 / 3.05 |

**S · Preserve declared effects.** Start with VR.131 for safe calls and the complete observation, and VR.133 for route identity. Then implement the comparator and the report separately. Require all 21 incorrect strings, six changed outputs and 11 incorrect integers to fail on the intended field while retaining eligible positives. The external byte check rejected 21 of 21 wrong strings. It is a reference for the selected examples. For string denial separately, require zero stores including same-value or restored writes and a positive control that observes a store. A call-local permission can be consumed once within the approved span. Denial never creates one. Keep strict bypasses explicit. No allocation on the new hot path. For the offline pilot cap each observation at 64 KiB, use one attempt and a 20 s process limit. Oversize or incomplete observations require a separately qualified path. Keep the affected claim blocked on rollback.

**A · Challenge the reader.** Freeze eligible inputs before execution. Retain the accepted control and recompute the expected change independently after changing one field. Bind the input, reader, provider, target, mode and raw result to both decisions. Reject unrelated failures and missing controls. For package tests, withhold one real observed identity without shrinking the denominator, even when rounding masks the difference. For denial, witness the first store. Require one correct rejection per pilot field. Limit each offline batch to 256 trials, 64 MiB input, 60 s and no automatic retry. Expose pending work and withhold that scope on exhaustion or rollback. VR.136 feeds VR.122. A blocked full decision preserves valid bounded outcomes.

**B · Test the schedule in shadow.** A traced 21-case isolated run issued 43 execve calls including helpers. Wait4 accounted for 56.88% of traced syscall time. Forty CPU samples and a peak RSS observation of 30,236 KiB are exploratory. First require zero unexplained differences on unseen packs, permutations and higher-order failures. Limit planning to 4096 vertices, 65,536 conflicts, 64 MiB, 100 ms and one attempt. Revert to full isolation on overflow, novelty, drift or conflict. Only after equivalence test the incumbent in the same invocation, including planning and complete reports. Proposed experiment thresholds are p50 and p95 below the incumbent, p99 no higher and no additional peak memory. Partition timing alone earns no credit. VR.130 requires VR.113 and VR.128 and remains outside the release decision.

**Common proof and rollback.** Keep raw observations access-controlled. Record a trace and digest, requested and observed symbol, baseline, action, independent counterexample, changed fields, reason, exit and replay command. Show the difference in plain language, then the field comparison, then the raw replay and its assumptions. Preserve input order, tie breaks, float bits and seeds except for a named intervention. Check permutations against actual execution order. Unit tests and real end-to-end commands must execute nonzero cases. Stage one change in shadow, then one bounded canary after its independent gate. Repeat the combined checks for interference before widening scope. The writer acts per call, the comparator per observation and the release reader offline. No online feedback into libc. On disagreement keep both reports and refuse the affected authorization.

For prioritization only, if a false authorization costs 1000 and a needless hold costs 1, expected loss favors approval only when the probability of invalid evidence is below 1/1001. These targeted trials supply no calibrated probability. Required invariants always apply. No statistical override follows from this example.

Design sources are the Alien CS Graveyard sections 0.19, 3.10, 5.1, 5.3, 5.8, 6.12 and 6.15 on evidence, replay, typestate, single-use authority, local reasoning and counterexample reduction, and the FrankenSuite summary's FrankenLibC and project decision contracts. Reuse the locked serde_json, proptest and asupersync-conformance tooling and standard ordered collections. The finite witness needs no new solver or runtime dependency. The case counts above come from this checkout and the retained probes.

### Review and handoff for round four

| Independent check | Disposition |
|---|---|
| Compare declarations with loader precedence | Preserve complementary fields in VR.131–132. Split the safe nine-case replay from historical count-store reports. |
| Check actual caller and argument types | VR.133–134 cover the real symbols and adapter separately. Pin ELF identity and relative offsets across address randomization. |
| Reverse the mutation and isolate every case | VR.125–126 preserve valid numeric tolerances and require whole-output patterns only when declared. |
| Trace every report boundary | VR.127–128 cover byte loss before rendering, matrix redaction and missing host data. VR.112–113 require checkpoint coverage. |
| Check stores before observing final bytes | VR.108–109 include same-value writes and restoration. |
| Try to falsify the schedule certificate | Seven mutations were rejected, including a changed loader outcome, omitted predecessor, reversed order, isolated and singleton changes, dropped index row and reserialized source. VR.129–130 stay optional. |
| Check the release reader and its rollback | VR.135–136 bind each pilot challenge to the actual reader. VR.69 and VR.122 consume the relevant independent tests. |
| Reconcile the graph with both tools and an independent traversal | All 7,760 unique records resolve, with no cycle. All 12 additions and 10 updated records retain open work. No existing status changed. |

The queue now has 80 open, 23 in progress, nine explicitly blocked, 7,644 closed and four tombstones. Fourteen tasks are ready, including VR.131, VR.133, VR.135 and optional VR.129. VR.122 reaches 97 active prerequisites and VR.9 reaches 70. Keep VR.88 on the build path and VR.108 and VR.118 on the existing product path. Producer tasks need local regression evidence. Their separate test tasks gate promotion. Five stale in-progress issues and nine open issues with verification comments still fail tracker health outside the changed set. Both target preflights found zero eligible workers out of 12. Storage was below the 20 GiB check. No code change, fresh build, performance win or release approval follows from this planning pass.

## December 18 follow-up at `f1099c169`

**Hold promotion.** The interposer has useful, repeatable successes within the measurements below. Do not rely on the Portage environment switch to disable it through the supplied templates. Keep the system loader and libc. No installed production candidate was identified. VR denotes `bd-reality-202609-lx578q`.

### Can every current task succeed while the product still falls short?

Yes. The 92 active records at intake include the ten additions from the ninth pass. None requires an explicit zero to survive the installed Portage configuration. The task requiring real Gentoo qualification had already closed. The parent epic calls for a final audit, but its workload task does not reconcile all the independent outcomes. These omissions matter even if every scheduled build succeeds.

| # | Additional testable commitment | Intake assessment and location | Change and independent decision |
|---|---|---|---|
| 17 | Disable preload on demand and restrict it to eligible phases (README lines 2613–2624, DEPLOYMENT lines 163–169) | PARTIAL, NO_BEAD. The hook honors zero. Both `configs/gentoo/{portage-bashrc,frankenlibc.bashrc}` set it to one at line 9. | P0 M · Respect the switch before invoking `frankenlibc::phase_enter`. Verify before, during and after a child, including the actual image entrypoint and inherited state. |
| 18 | Decide each release tier from the real packages and regressions it covers (Gentoo package selection, `release-gates.json`, bd-2icq.17) | WRONG_APPROACH, no active owner. `scripts/gentoo/release_gate.py:213–252` promotes summary counts without package identities. Missing levels are skipped at lines 367–369. | P1 L · Reopen bd-2icq.17. Separate simulations from evidence, require the complete applicable records and derive all four metrics independently. Replay real campaigns and deliberately incomplete ones. |
| 19 | Tell operators which of the full project's guarantees have actually been earned (port plan phases 4–5, VR parent acceptance) | PARTIAL. The twelve repository checks, a workload decision and a full implementation claim have different scopes. | P1 L · Keep the bounded VR.9 result. Add a separate, independently verified reconciliation for the full claim. A successful subset must leave every missing requirement visible. |

**Would completing the intake tasks suffice for each goal?** For goals 1–3, 5–7, 9–10 and 13–16, the specified checks could settle the named, bounded decisions if executed on a matching build. They do not predict the result. For 4 and 8, the remaining surface and service tasks can still identify unimplemented behavior. For 11 and 12, a valid deferral or a measurement of no effect can complete a tracking task while the theorem or control objective remains open. Goals 17–20 lacked an active end-to-end acceptance check. Judge the final result by the evidence for each requested scope.

### What the operator would actually see

* With a private mount at the documented library path, both templates reset `FRANKENLIBC_PORTAGE_ENABLE=0`. After `pre_src_test`, four segments of the retained x86-64 library appeared in the child’s maps. The direct hook preserved zero and mapped none. An enabled case mapped four. Blocklisted glibc, static-libs, binary merge and compile all mapped none. The clean shell had no preload after exit. These were eight isolated Bash trials with `/bin/cat /proc/self/maps`, without running emerge or changing the host configuration.
* `python3 scripts/gentoo/release_gate.py --level all --data-dir data/gentoo` exited 0 for 20, 20 and 100 required packages using the same five simulated packages. An empty selected directory also passed because a repository-wide fast summary won precedence. All three tracked summaries and a newer local summary say `dry_run=true`. The resulting decisions say `dry_run=false`.
* With the global fast input hidden, an empty directory failed as it should. The tracked five-package simulated performance file passed. A one-package synthetic performance file plus a simultaneous report of 99 regressions passed all levels with zero reported regressions. A config containing an empty gates object gave exit 0 with zero decisions. The existing `tests/gentoo/test_release_gate.py` suite passed 36 tests and 12 subtests. The dry run in `scripts/check_release_gate.sh` exercises the plumbing. Its separate repository checks still fail as recorded below.

### Revision 1 · Reduce each discrepancy to a falsifiable case

The retained `dcd824971c0d` harness ran six unchanged packs separately, once per runner. It reported 11 failures across 101 direct observations and zero across 101 isolated observations. These account for all eleven non-glob disagreements below. Removing all other cases made nine pass. The two hardened iconv denials still lacked an observation in the direct runner. An isolated child recorded return −1 and errno 22 in each. Identical rendered text hid the difference.

| Minimal input or intervention | Fresh observation | Decision and implementation target |
|---|---|---|
| Put the checked narrow printf and wide printf cases together in fortify wave 05. Repeat with vprintf and vwprintf in wave 06, then vscanf and wscanf in stdio wave 02. | Each wide case passes alone. Two narrow mode variants per wide case trigger 12 failures in total. | VR.112/.113 · Trace stream orientation on actual entry and exit. Contain stateful calls, preserve the normal single-process path for independent cases and compare real outputs. |
| Pair a time_clock_wave01 environ case with ctime or ctime_r in either mode. | Eight failing pairs. Environment shape changes. | VR.112/.113 · Record presence and shape before and after each call, without dumping values. Check the effect of timezone initialization independently. |
| Evaluate every subset of loader_edges containing strict double close. | Of 64 subsets including the singleton, exactly the 32 with hardened double close failed strict host parity. | VR.72/.73 · Make the nonportable second close an explicit policy test. Require independent defined open/use/close controls and distinct handles per case. |
| Run either hardened iconv denial by itself and compare `errno_check` fields. | Direct gives unreviewed and unavailable. Isolated gives exact and matched. | VR.74/.75 · Trace the selected executable and observation channel through `runner.rs::execute_case`, `verify.rs::ErrnoCheck` and the isolated child. Alter only errno and require both paths to fail. |

Across 86 same-pack trials with an earlier input row, 20 failed only the target. Reversing those 20 inputs left all 20 failing. Both `asupersync_orchestrator.rs:45–61` and the isolated loop in `bin/harness.rs:5576–5598` sort by function, name and mode. Exercise a reversed schedule **after** sorting. Log actual order, worker, mode and executable identity before attributing a cause. The reduced runs establish interactions in a retained tool. They do not prove a defect in a new libc build.

### Revision 2 · Keep evidence from different scopes separate

| Consumer | Where a plausible result overstates coverage | Acceptance test and consequence |
|---|---|---|
| An operator selecting eligible packages | The exclusion check passed at 6/100. One Tier 1 and two Tier 2 atoms are excluded, including glibc. A rule requiring 100 preload successes would contradict the blocklist. | Keep dispositions for all 100. Separate baseline build success, eligible instrumented tests, reviewed exclusions, alternate checks and unresolved rows. Never inject into excluded packages to make a percentage. Require a reviewed denominator for each metric or block the decision. |
| A release engineer assessing native coverage | A fresh scratch census found 236 distinct candidates including 63 macro stubs, 88 constants, 21 errno stubs and 64 no-ops. It reports 235 with contracts and zero undocumented Implemented candidates. The 31 XDR macros have fallback contracts. | VR.102/.103, .58/.59 · Review every candidate individually. A documented rejection can satisfy a fallback contract. Native XDR needs independently checked wire bytes, decode state, error handling and cleanup. Keep valid constants with a cited specification and a direct test. |
| A user relying on the CLI | All 68 visible commands returned usable help on the retained tool, as did the hidden matrix helper. A nonexistent command exited 2. Only 67 public names intersect the contract set. | VR.62/.63 · Test required arguments, malformed input, execution and report contents separately. Check both name sets and distinguish internal subprocesses. No credit for the 67 commands beyond the checks actually run. |
| A reviewer evaluating controller influence | Two 512-step `regime-matrix` runs produced identical ablation reports and six matching snapshot hashes each. The 70-module report labels 14 drivers and 56 advisory modules. `kernel_snapshot.rs:624–656` runs four group interventions per regime and mode. | VR.106/.107 · Reconcile the module set by identity. Test individual and interacting decisions on matched traces. Ten routed rows had nonzero advisory action deltas. Both routing-off controls had zero. This demonstrates a group effect, with individual attribution still open. |

Qualify exact tiers using the selected campaign directory. Show the real requested level, image, mode, workload and underlying file paths. Reject ambient summaries. Run the existing dry-run smoke separately and label it as simulation. The config requires two approvals, a justification, tracking and follow-up within seven days for an override. An override may change authorization only. It must leave the failed evidence visible and cannot earn a technical pass.

### Revision 3 · Work backwards from the decision

**20. Count a real test only when there is an observed test result.** PARTIAL, NO_BEAD at intake, P1 L. The two lanes in `docs/gentoo/test-analysis.md` depend on the disable switch and on independent sample identities. In `scripts/gentoo/test-runner.py:39–88`, an absent or empty log with process exit 0 counted as a single pass. A timeout after a pass line counted as a pass. The comparator classified pass → timeout and pass → skip as neutral, failure → missing as improvement. Its standalone counterpart in `compare-results.py` also compares failure sets. A mode with no observations can therefore appear better than the baseline.

Run the producer tests in a private writable fast-results directory. Two tests initially hit the read-only checkout. With the output redirected, 71 tests and 12 subtests passed across the runner, fast validation and release suites. The resulting fresh five-package dry run was enough to make a real CLI invocation pointed at an empty directory pass all three tiers. The CLI marked its output as a real run. No Gentoo image was installed. This exercise used the actual parser and consumer on controlled inputs. It did not build a package.

Apply these rules at the producer, consumer and independent replay.

1. **Keep identity and outcome distinct.** Freeze eligible package and test IDs, repeated occurrences, build, mode, configuration and source before the comparison. Preserve excluded, missing, skipped, aborted, unparseable and observed outcomes separately. For each expected ID require exactly one disposition. Never infer a pass from absence. An improvement requires an observed failure followed by an observed pass on the same ID. Preserve an early pass when a process times out, and mark the run incomplete.
2. **Measure missing evidence.** For an eligible set of size N, with P known passes and U unresolved outcomes, the pass fraction lies between P/N and (P+U)/N. N = 0 blocks. If even the upper bound misses a threshold, fail. If the threshold is attainable but records are missing, block. Require the complete records for qualification even when the lower bound clears the threshold. Compare integer products before rounding. Five known passes out of twenty certify only 25% as a lower bound. Five *simulated* results certify zero real passes.
3. **Keep paired work equal.** Compare actual baseline and instrumented children in the same campaign. Check image, flags, input, test IDs, exclusions, provider and result equivalence first. Reject zero durations. Preserve raw durations, ordering, host and per-pair differences. Apply the existing tier statistic and limit, and show uncertainty by resampling paired packages as units. Do not treat repeated invocations of one package as independent packages. Profile a demonstrated regression before attempting an optimization.
4. **Test sensitivity to one changed input.** Start with a complete case. Remove one observation, duplicate another so totals still match, swap the selected library, change only errno, shift an approval past expiry or contaminate one baseline. Require the exact affected decision to change and all independent decisions to stay stable. Preserve both the original decision and each counterexample. A simulation may test this logic without qualifying any build.

### Execution order for the additional work

| Start independently | Verify through | Time for implementation + review | What the next consumer may use |
|---|---|---|---|
| VR.118 · Honor Portage controls | VR.119 | 4 + 3.5 h | Actual child mappings and environment transitions in the installed template. Check the switch first because it also selects the baseline. |
| VR.123 · Keep original process and test outcomes | VR.124 after VR.119 | 7 + 5 h | Comparable baseline and instrumented trials. Implement the parser and contrast tests while the image is unavailable. |
| bd-2icq.17 · Reopened release consumer | VR.120 after VR.124 | 10 + 7 h | Independent tier decisions and all underlying failures. Build the counterexamples immediately. No qualified pass without real eligible trials. |
| VR.121 · Show bounded and full decisions separately | VR.122 | 7 + 6 h | Join VR.9 to VR.59, .61, .65, .71, .119 and .120. Require explicit evidence from .6.1, .6.2, .6.3, .6.20, bd-dge0xz, bd-iconv-ledger-runtime-uum4fv, bd-fos-ucr-33-xb3 and bd-38x82.4. Parent-child grouping alone does not ensure the tests executed. |

These are planning estimates, 49.5 engineer-hours across four pairs. The earliest finish along the Gentoo verification dependencies alone takes 19.5 hours of sequential work with parallel implementation and no wait. The six-hour final review also waits on other work, including the actual 24-hour soak. These estimates omit queueing, acquiring the environment, building packages and rerunning failed campaigns. Do not start a soak before freezing and verifying the installed candidate.

### Proof inventory and limits of the evidence

I compared the statements at port plan lines 1138–1185 and architecture lines 254–316 with the 24 binder entries. The unit here is a **source occurrence**. Two documents can describe related obligations. A topic match establishes where to look for evidence. It does not establish a proof.

| Source | Candidate entries by subject | No dedicated entry |
|---|---|---|
| Port plan, 21 occurrences | 1–14 match PO-01 through PO-14 by topic. 16, 17, 20 and 21 correspond to PO-15, PO-16, PO-17 and PO-21. | 15 entropy, 18 topology shifts, 19 signature stability |
| Architecture, 29 occurrences | 1–3 correspond to PO-01 through PO-03. 4–13 correspond to PO-05 through PO-14. 15, 16 and 19 correspond to PO-15, PO-16 and PO-17. | 14, 17 and 18 cover the same three themes. 20–29 add conformal validity, obstructions, canonical forms, contention tails, arithmetic compatibility, spectral convergence, descent, index constraints, localization and Clifford equivalence. |

Of 50 occurrences, 16 have no dedicated row, 26 lead to deferred entries and eight lead to four entries marked discharged. The seven executed solver entries include three other statements, PO-22 through PO-24. The remaining binder-only topics are PO-18 through PO-20. Check actual domains before granting credit. For example, PO-05 covers hardened malloc, string and stdio. The architecture quantifies over all reachable abstract states. PO-12 names interaction coverage without the plan's minimum-size bound.

An especially useful substitution test is **number 20**. The plan means tropical latency composition, the architecture means conformal validity and the binder means Gentoo release qualification. PO-20 is deferred. Its referenced artifact is the threshold configuration itself. Reject the config as evidence of package execution and a package campaign as a substitute for proof.

As a first check for the ready VR.114 work, I tested the comparison data in scratch space. It accepted the inventory in both orders. It rejected deletion, duplication, equal-count substitution, changed wording, two incorrect topic assignments, expanded scope and unsupported proof credit. This tests consistency against the manual mapping. The independent production validator and the proofs themselves remain open.

### Review outcome and handoff

The assessment retains the 16 checks below and adds 17–20 above. I used the Beads branch of the workflow. The short-list alternative applies to projects without Beads. The three revisions above fed back into the same tracker. Five subsequent reviews covered the following.

| Review | Result |
|---|---|
| 1 · Completeness | VR.9 reached 62 active prerequisites through blocking edges at intake. Explicitly connect the full review to eight additional runtime and soak owners. Keep VR.9 scoped. |
| 2 · Scheduling | Let configuration, parser, release consumer and scope reconciliation begin in parallel. Only their independent acceptance joins wait for live inputs. Keep bounded outputs and show the untested scopes. |
| 3 · Test quality | Add explicit unit, end-to-end, observation and failure requirements. An execution trace confirmed the isolated iconv case invokes `/proc/self/exe conformance-matrix-case --function iconv --mode hardened`. The two exits were 1 direct and 0 isolated. |
| 4 · Integration | Attach the source-to-binder comparison and PO-20 substitution to the proof and release tasks. Preserve a blocked verdict for incomplete lifetimes and missing channels. |
| 5 · Consistency | Recheck nine implementation and independent test pairs, including the five below. All pair edges are present. No prior dependency was lost. No further change to the reviewed tasks was needed. |

**Final queue.** Seven new issues, VR.118–.124, and the reopened bd-2icq.17 bring the tracker to 7,748 rows. There are 7,644 closed, 68 open, 23 in progress, nine blocked and four tombstones. VR.122 reaches 87 active prerequisites by blocking edges. Do not equate this with percent complete. Other records include alternative performance investigations, standing warnings and downstream work. The independent final decision must check results even if an organizational epic is closed.

* Both `br --no-db dep cycles` and `bv --robot-insights` found no active cycles. `bv --robot-triage` counted 32 actionable records. `br --no-db ready --limit 0` returned ten open choices, bd-2icq.17 and VR.88, .108, .110, .112, .114, .116, .118, .121 and .123. The graph plan ranks VR.88 first with six direct downstream tasks. The forecast cannot establish a delivery date.
* Start with VR.118 for the broken operator control and VR.108 for unintended string writes. Keep VR.88 on the build path. On recheck, `sbh check --need 20G` saw 9,698,410,496 free bytes. Each RCH preflight rejected 12/12 workers, nine for build disk pressure and three for insufficient build disk. There is no fresh Cargo result, admitted release binary, installed Gentoo trial or completed soak in this assessment.
* The ambition contract, claim control matrix and claim reconciliation passed with writable scratch outputs. The bridge import check failed. A parsed comparison of the generated and stored data found a source timestamp change from June 2 to June 3 on all 110 feature-gap rows. The ten backlog rows agree. The tracker health check still flags five stale in-progress records and nine open records with verification comments. VR.98/.99 retain these checks. No task was closed.
* Local follow-up evidence lives in `target/conformance/reality-continuation-KQ8Yiycb`. It includes the fresh dry-run counterexample, isolated child maps, reduced case inputs and reports, solver comparison, CLI outcomes and graph diagnostics. These files are local observations. Reproduce the campaigns on an admitted candidate before promoting a release.

## Ninth pass — 2026-12-18 at `864ef74ae`

**Hold promotion.** The useful boundary is an experimental, per-process interposer on a named build with a host fallback. The declared L1 objective is blocked. Neither the general replacement claim nor a current production deployment is established. Keep the system libc and loader in place. In this section VR means `bd-reality-202609-lx578q`.

### Five decisions

1. **What works?** The retained x86-64 interposer matched 12 small programs in each mode. All 28 default healing controls passed, all 28 failed against the wrong provider, and the scoped deployed overhead check passed. A standalone C caller passed nine workloads on each of native x86-64 and emulated AArch64. These are useful, bounded results.
2. **What breaks?** Two string operations wrote data while reporting a deny. A fork inherited the parent's counts. Eleven fixture outcomes changed with process isolation. A separate pair changed with the contents of `/tmp`. The current release aggregate failed seven required checks. A successful isolated fixture run can coexist with all these failures.
3. **What blocks a decision on today's source?** Local storage failed the 20 GiB floor. Neither architecture had an admitted RCH worker. Even a fresh build would still need source and receipt reconciliation, defined reference comparisons, both-mode timing, independent release checks and an installed workload campaign.
4. **Would completing every existing issue deliver the vision?** No. At intake there were 7,645 closed, 50 open, 23 in progress, 9 blocked and 4 tombstones. Closing the 82 active rows as written could leave the five acceptance gaps below. An 85% milestone, a reviewed deferral and a successful smoke test each allow outstanding requirements.
5. **What lacked explicit ownership?** The effect of each healing override, local versus inherited and dropped events, independence of fixtures from the runner environment, coverage of proof statements outside the binder, and the three artifacts required per subsystem. The adjacent tasks address parts of these problems. None required the complete checks below.

### Vision checklist and route to acceptance

WORKING denotes an exercised result within the named scope. PARTIAL and UNPROVEN indicate respectively an observed limit and insufficient evidence. STUB identifies a confirmed placeholder. NO_BEAD refers to the intake graph. Estimates S/M/L/XL describe the size of the remaining work, with XL spanning multiple subsystems. Priorities order decisions and do not assign release dates.

| # | Testable commitment and source | Assessment and evidence | Required change, independent exit and owners |
|---|---|---|---|
| 1 | Reproduce release profiles on baseline machines (AGENTS, README build instructions) | UNPROVEN. No admitted builder. The retained ARM unit log even reports 0 passed and 284 filtered. | P0 L · VR.88 → .89. Measure peak RSS below 6 GiB and record worker, inputs, features and output digests. Execute the baseline ISA gate and nonempty native and QEMU checks for both profiles. Reject mismatched profiles and empty filters. |
| 2 | Interpose on glibc programs with identical defined outputs (README workload table) | PARTIAL. The 24 local comparisons passed, but Python maps include host libc. | P0 L · VR.34/.35, .48/.49. Run the entire preload suite on the exact candidate, pin providers and enforce both mode lists. Missing timing or a substituted host must block the objective and the aggregate. |
| 3 | Match ABI names, versions, types and bindings (port plan phase 5) | PARTIAL. All five retained ELF audits exited 3. Even the matching x86 interpose count has a stale inventory digest. | P1 L · VR.52/.53. Reconcile source, matrix, maps and compiled ELF independently for each profile. Reject a changed version, object binding, TLS type or alias with unchanged totals. |
| 4 | Complete POSIX and required GNU semantics in Rust (README support taxonomy, FEATURE_PARITY) | STUB for 31 XDR declarations, PARTIAL overall. Zero explicit Stub labels. The stored inventory leaves all 4,750 declared names unresolved after quarantine. | P1 XL · VR.42/.43 → .58/.59, .102/.103. Freeze the required set including missing interfaces. Exercise each eligible implementation against reference effects, including XDR wire round trips. Publish native, syscall, fallback and unsupported sets separately. |
| 5 | Verify every fixture with attributable return, errno, bytes and state (README conformance, AGENTS) | PARTIAL. 3,475 outcomes, only 354 provider-observed comparisons in the isolated green run. | P0 L · VR.55, .72–.77, .84/.85. Require an independent reference for defined calls and an explicit policy oracle elsewhere. Reject skipped cases, substituted traces, copied references and errno-only mutations. See gap C. |
| 6 | Honor strict inputs and deterministic hardened decisions on each route (README modes, architecture layers A/B) | WORKING for the retained 14 defined controls and 14 default injections. PARTIAL for override, bootstrap, signal and bypass paths. | P0 XL · VR.66/.67. Join every sensitive route to a provider, lifetime and observable. Check bounds, reuse, reentry and bypass with separate strict and hardened oracles. See gaps A/B. |
| 7 | Meet startup and steady-state budgets (README performance, AGENTS) | PARTIAL. Short batch and sort limits passed here. Startup remains unqualified. | P1 XL · VR.36/.37, .90–.93, bd-2g7oyh. Keep both startup limits at 2× and independent strict/hardened call budgets. Profile on the deployed path, verify equal work, then remeasure each change against live glibc. |
| 8 | Own startup, ABI services, TLS, FILE, unwind, locales and NSS (architecture §3.6, stdio plan §9) | PARTIAL. Aliases changed three loader failures to successes. The bare pair could not resolve private loader symbols. | P1 XL · VR.6.1–.3, .6.16/.17/.20, bd-dge0xz and bd-iconv-ledger-runtime-uum4fv. Verify native constructors, cancellation and Rust Drop, FILE handoff, locale state and resolver behavior with host symbols unavailable. Include failure and cleanup paths. |
| 9 | Run real programs under the installed replacement, including AArch64 (README replacement levels) | PARTIAL. 18 standalone process checks passed. Direct loader invocation failed for three uutils programs in both modes. | P1 XL · VR.6.18/.19, .100/.101, bd-fos-ucr-33-xb3. Verify installed PT_INTERP, maps and loader denial before initialization. Exercise TLS descriptors, context, exceptions and at least 25 ARM families, then run native hardware checks. |
| 10 | Qualify retained security evidence and soak the installed build (DEPLOYMENT, README L2/L3) | UNPROVEN. Three old bundles verified only for the previous digest. The local soak report measured one iteration under 0.1 s. | P1 XL · VR.46/.47, .9, bd-38x82.4. Re-execute three four-arm campaigns, revocation controls and the full 86,400 s workload set. Reject truncated, divergent and cross-build runs. |
| 11 | Prove release obligations and concurrency claims (port plan §Proof Obligations, architecture §3.3) | PARTIAL. Z3 gate passed 7/24 with 17 deferred. No Loom schedules were observed in that run. | P2 XL · VR.40/.41, .70/.71, .96/.97. Bind actual production types, schedules and counterexamples to each scope. Require a real ordering mutant to fail. See gap D. |
| 12 | Justify runtime controllers and replay state (README reproducibility, architecture layer E) | PARTIAL. Static replay and reverse-round gates pass. Bounded replay constructs a kernel from captured inputs. Two closure contracts are missing. | P2 L · VR.56/.57, .80/.81 via .98/.99, .106/.107. Retain independent process traces, state commitments, estimator bounds, ablations and ARM witnesses. Reject reordered or missing steps and distinguish observation from decision influence. |
| 13 | Execute the complete fuzz inventory (README test layers) | PARTIAL. All 66 tracked corpora are readable. The inventory run executed zero targets. | P2 L · VR.61, .104/.105. Run every tracked target in its permitted environment, count seed executions, deepen the 44 below advisory depth and distinguish the six restricted targets from passes. |
| 14 | Keep asupersync and frankentui in tooling and expose usable inspection (port plan tooling section) | WORKING for the dependency gate and retained tooling feature probe. PARTIAL for CLI and UI. Two 68-name sets disagree. | P2 M · VR.62–.65. Exercise public commands and negative exits, distinguish internal helpers, drive the terminal UI and compare its parity, latency and healing displays to raw records. |
| 15 | Promote only current, complete, reproducible results (port plan phases 4–5, AGENTS evidence rules) | PARTIAL. New release orchestration propagates failures. A separate level checker exits zero with a blocked objective. | P0 XL · VR.94/.95, .98/.99 → .68/.69 → .9. Require the exact required sets and provenance at every join. Re-earn missing evidence on admitted builds. See gap E. |
| 16 | Confine unsafe Rust to reviewed boundaries (AGENTS unsafe policy) | PARTIAL. The core allow-list check passed. Core and membrane deny unsafe by default. The harness library forbids it. A count cannot establish soundness of every precondition. | P1 L · VR.52/.53, .66/.67. Review the 425 exemptions across 11 core files against the boundary allow-list, including combined attributes. Reject unreviewed expansion and exercise pointer, lifetime, ISA and reentry assumptions per path. |

### What the measurements establish

The audit revision was the tip of both remote refs. The remote advertised zero tags. No deployed fleet or installed release was identified. No new library was built. The first local capacity check reported 16,729,657,344 bytes free. The first x86-64 and AArch64 preflights each rejected 11 workers for build-volume pressure and one for health. These are admission failures, not observed compiler failures. Re-run `sbh check --need 20G` and `scripts/rch_build_preflight.sh` for each architecture before compiling.

The local run directory is `target/conformance/reality-20261218-4cwFfKVO`. It is scratch evidence, outside version control. Hashes below are SHA-256 prefixes. Rebuild and retain full identities for qualification. Read-only checkout checks used private writable output directories. Two checks that normally write tracked reports were rerun with private destinations. The resulting reverse-round and claim-reconciliation checks passed.

#### The same 3,475 cases can give four different verdict sets

I ran `harness verify --fixture tests/conformance/fixtures --report PATH` with and without `--isolate` using harness `dcd824971c0d`. All 132 packs parsed, containing 2,880 cases before expansion. Every run had 3,475 unique traces and zero skips. The four comparable runs used writable private scratch and shared memory. The initial read-only run had 133 failures and is excluded from product counts.

| Private /tmp | Direct | Isolated | Reports under `gates/`, each with .json, .md and .suite.json |
|---|---:|---:|---|
| Empty at setup | 3,462 passed, 13 failed | 3,473 passed, 2 failed | `fixtures-rw`, `fixtures-isolate` |
| One visible control file at setup | 3,464 passed, 11 failed | 3,475 passed, 0 failed | `fixtures-control`, `fixtures-control-iso` |

Joining by trace found identical input and expectation fields across runs. Only `glob_star_strict` and `glob_star_hardened` changed with the file. The fixture fixes the expected result of `/tmp/*` at 0. With no match the result was 3. See `regex_glob_ops.json:58,78` and `frankenlibc_conformance/src/lib.rs:26758`. The eleven remaining verdict differences were four wide checked-print cases, two wide scanf cases, two environ cases, two iconv denials and one strict double-close. The two iconv checks changed from unavailable errno to observed 22. Review the defined domain of the double-close before attributing a libc defect. No causal claim about the other predecessors follows from isolation alone.

The green primary JSON had 354 comparisons with a provider observation, 909 comparisons without one and 2,212 without a comparison. It reported 840 matched errno checks and 2,635 unspecified. The separate asupersync suite had zero checkpoints on every isolated row versus three per direct row. See `frankenlibc-harness/src/bin/harness.rs:5563–5656`. Preserve the richer primary evidence in both projections. This campaign executes harness adapters and cannot certify a particular deployed ELF.

#### Hardened behavior and accounting

On ELF `740c2f381f59`, run `harness verify-membrane --library LIB --probe PROBE --mode both --fail-on-mismatch` with probe `99878a1d5abb` from `tests/integration/fixture_malloc.c`. Both files are under `ci-artifacts/` by digest. Each hardened case rerun separately with a writable `FRANKENLIBC_LOG` produced one repair and one summary. Strict controls produced only a summary. The oracle itself uses a counter delta. Substitution of host libc failed all 28 cases. The separate provider-checked `fixture_string` passed 10 tests per mode. `fixture_iconv_flags --verify-provider` exited zero in both modes.

For each action use a fresh process with `LD_PRELOAD=LIB`, `FRANKENLIBC_MODE=hardened`, `FRANKENLIBC_LOG=UNIQUE_PATH`, `FRANKENLIBC_HEALING_ACTION_POLICY=ACTION=deny` and `PROBE --healing-case CASE LIB`. The table shows observed matching prefix lengths from `policy.jsonl`. A prefix of zero alone cannot prove all bytes stayed unchanged.

| Case | Action | Heal | Deny | Escalate |
|---|---|---:|---:|---:|
| buffer-overflow-strcpy | TruncateWithNull | 7 | 7 plus NUL at 7 | 7 |
| buffer-overflow-strncpy | ClampSize | 8 | 8 | 8 |
| bounds-exceeded-memcpy | ClampSize | 8 | 0 | 8 |
| bounds-exceeded-memmove | ClampSize | 8 | 0 | 8 |

All four deny records said `outcome=deny`. The strcpy summary counted one heal and zero denials. At the audit revision `string_abi.rs:8234–8467` copies and terminates before recording truncation. Lines 8534–8793 choose bounds and pad independently. Compare `heal.rs:843–892`, where the two policy helpers reduce the allowed payload to zero on denial. This explains the risk in current source without assuming the retained binary matches it.

The separate `onefork.jsonl` experiment issued one bounded hardened null-strlen fixture action before a fork, then let both processes finish normally. Both summaries reported one written record and one heal, despite a single action. The existing `scripts/c_fixture_suite.sh:444–468` deliberately checks cumulative values. Preserve that historical meaning and add a local contribution for aggregation. In `burst.jsonl` the same action repeated 5,000 times produced 1,024 written plus 3,976 limited records. The limiter explained every dropped event in this run. The unconditional README promise is too broad. See `runtime_log.rs:37`, `heal.rs:1206` and `runtime_policy.rs:4931`.

#### Binary identity, real callers and ABI

The x86-64 interposer matched host exit code, output and stderr for echo, ls, sort, grep, gnuwc, Git, Perl, SQLite, Python with extensions, getent, iconv and dash under `LC_ALL=C` and `TZ=UTC`. See `workloads.jsonl`. A separate Python maps sample shows the candidate plus host libc, libm and libgcc_s. Treat this as coexistence. Export auditing used `bash scripts/abi_audit.sh --library LIB --profile PROFILE --json-only`. Counts include versions. A diagnostic count is neither a missing-function count nor a count of broken applications.

| Retained file and profile | Actual / expected entries | Diagnostics | Report under target/abi-audit-*/abi_audit.json |
|---|---:|---:|---|
| x86-64 interpose `740c2f381f59` | 4,809 / 4,809 | 1, stale semantic source digest | `6dgy8zit` |
| x86-64 standalone-replace `fef39602579a` | 4,832 / 5,046 | 8,669 | `k3t6m9xw` |
| x86-64 extracted package `dd45597fd882` | 4,836 / 5,046 | 8,673 | `o064uxkm` |
| AArch64 interpose `e1ef880bffdf` | 4,773 / 4,774 | 20 | `org90wxi` |
| AArch64 standalone-replace `beaba1b228b5` | 4,755 / 5,005 | 8,680 | `rec_g0e4` |

Three tests answer different loader questions.

* **Library search.** The bare `target/standalone_rc5` pair `f908874a5b2c` and `fef39602579a` failed SQLite, Python and dash in both modes with unresolved `_rtld_global_ro` or `_dl_argv`. The adjacent build receipt names different library bytes, `dd45597f`. With the same actual pair in `target/conformance/rc88-native-j2RTvKke/runtime` and its aliases, those three matched. A Python maps sample showed the owned loader and replacement without a mapped host libc. That observation covers one process.
* **Application identity.** Running echo, ls and sort through the explicit loader path in the alias bundle failed with utility-name checks. The executable was seen as the loader. Retest using the real installed interpreter path before blaming individual libc functions.
* **Owned interpreter.** The retained `target/gentle-arm.1VqG4d7u/dual-probes-Snm9bkB6` callers used the extracted x86-64 package (`dd45597f`, loader `f908874a`) and ARM pair (`beaba1b2`, loader `779a0b8d`). Each passed string, memory lifecycle, formatted stdio and boundary cases in both modes plus hardened error handling. `scripts/ws8_build.py::evaluate_probe` checked maps and provider addresses. Use `x64-*.json` and `arm-*.json`. Earlier `x86-*.err` rows reflect the test mount hiding the interpreter. Re-exposing its directory read-only removed that setup error. QEMU user-mode execution and an extracted package do not qualify native ARM memory ordering or a clean system install.

#### Performance, proof and qualification limits

* `scripts/check_membrane_access.py::deployed_benchmark` ran directly with retained caller `f313fc7dcab7` and matching fixture source `bf6bccd38cd2`, interposer `740c2f38` and live GNU libc 2.43. On one CPU, two warmups and nine measured rounds gave 858 raw rows. Four operations × six lengths (0, 1, 7, 15, 31, 63), 200,000 calls per batch, gave a worst hardened batch mean of **28.80 ns** against 200 ns. Hardened sort100k lexical ratios were **2.142× host, 1.878× strict**. Numeric ratios were **1.266× host, 1.244× strict**. Limits are 3× and 2× respectively. All six workload binding checks and the wrong-provider control were present. These are batch and workload metrics, with no tail or startup claim. See `deployed/benchmark.json` and `benchmark.raw.jsonl`.
* The separate `paired.jsonl` sample used three rotating host/strict/hardened rounds per signal arm with caller `760f2eae089f`. All eight × 250,000-operation worker digests matched across arms. Median paired no-timer ratios were 1.193× and 1.341× host. Counting-handler ratios were 1.184× and 1.665× with variable signal counts. Neither measures handler allocations. Retain the original stress limit and run the complete replay and allocation-count controls in README lines 1067–1083. The old 75.6× stress result and this equal-work observation cannot establish an improvement.
* `check_proof_obligations.sh` executed Z3 5.5.0. The report counts 1,017,346 assertions and 16 rejected mutants. PO-01, PO-02 and PO-03 remain deferred. PO-09 recorded zero schedules. The script reads `FRANKENLIBC_LOOM_SCHEDULES_EXPLORED` from the environment, so require a linked execution log before crediting a schedule count. The current Loom test imports production types. `runtime_math/mod.rs:1445` lists 14 decision drivers and 56 advisory observers. Classification, the six reverse-round joins and four milestone diversity checks do not prove causal influence. `runtime_evidence_verifier.rs:1115` exercises a bounded kernel reconstruction. The static replay gate passing does not prove complete live trace replay.
* `tests/cve_arena/report.sh --qualification DIR --verify --check-candidate-lib LIB` verified the recorded libarchive, libpng and zlib bundles against `90d75c96ac4e` at recorded source `5c24d4699`. All three rejected `740c2f381f59` as superseded. These were receipt checks, with no fresh vulnerability campaign. `check_soak_artifact_freshness.sh` failed on stale artifact and source. The local `ws8_soak.report.json` says `orchestrator_smoke_passed` after 0.08566 s.

#### Release gate reconciliation

The aggregate reached all 12 required repository checks. Packaging, host-delegation census, runtime environment inventory and both replacement guards passed. These checks do not install a package or prove native ownership. Separate pytest runs passed 84 tests plus 15 subtests (provenance, tracker and release) and 51 tests plus 38 subtests (log parser and proof binder). The nine worker-preflight tests also passed. The release script's own 36 tests overlap the first group.

| Failed required check | Direct finding and next decision |
|---|---|
| Closure | 155/167 accepted, 12 missing execution contracts. VR.98 now lists the seven additional iconv and memchr closures alongside VR.56/.57/.60/.80/.81. Require the exact executable evidence. |
| Evidence ledger | Digests disagree for reality report entry 39 and maintenance entry 40. Reconcile source and regenerate only from reviewed inputs. |
| Provenance | 872 legacy matrix and 3,405 other historical receipts are quarantined. Inventory validation passes with zero live rows. Promotion correctly fails. |
| Documentation | README lines 4254/4256 undercount ABI by 25 lines and overcount core by 29. The unsafe allowance check passes. |
| Strict maintenance | The stored source `155a06e9d` predates ABI change `9006f7913`. Rebuild before certifying new labels. |
| Stub census | Stored census is stale. Its 236 AST/macro candidates and 61 comment flags require review. The separate AST scan found zero todo or unimplemented calls in the three runtime source trees but 31 `xdr_stub!` invocations. `unistd_abi.rs:12378` returns constant XDR_FALSE, including `xdr_ypall` labelled Implemented. |
| Semantic drift | Declared exports, profile membership or unknown contracts differ. The stored classes (4,073 Implemented, 409 RawSyscall, 262 WrapsHostLibc) total 4,744. Only 1,205 link to fixtures. The 26 broader blockers include seven without symbol rows. The inventory includes six additional conditional declarations. Zero credited full semantics under quarantine measures evidence availability. |

`check_replacement_levels.sh` passed eight script checks while its report recorded seven satisfied obligations and one blocked. Run `20261211T232700Z-rc34` timed 177 strict and zero hardened cases. The later README run records 14 hardened timing failures. Enforce the structured result, both mode sets and the same binary identity. `check_release_gate.sh:36–49` omits this level check and tracker health. A green configuration validator cannot replace either decision.

Additional checks narrowed the uncertainty.

* With `FLC_FIXTURE_REUSE_DIR` pointed at the retained `fixtures67c` cache and `FRANKENLIBC_TEST_LIBRARY` plus `E2E_EXPECTED_LIBRARY_SHA256` pinned to `740c2f38`, the startup selection contract passed. `scripts/ws8_build.py::check_contract_fixture` accepted all 20 caller/mode pairs. Startup, string, math, NSS, I/O, stdio, printf, malloc and allocator stress accounted for 128 counted tests in total. Both iconv flag runs matched independent host stdout. All 20 missing-preload controls returned 2. See `contract-replay.log`. These include the earlier startup and string tests.
* `check_self_healing_dispatch_contract.sh` points to blank lines 105 and 323 in `heal.rs`. `check_user_visible_diagnostics.sh` reports four discrepancies over `__overflow`, `sysctl` and `pthread_cancel`. The bridge import check failed. A parsed comparison of all 110 feature rows identified only the source freshness timestamp changing from June 2 to June 3. VR.99 now covers these supplemental issues. The separate ambition contract passed, as did 13 positive and 56 negative claim checks. Neither validates live behavior.
* `check_fuzz_corpus_quality.sh --tracked-only` ignored 3,090 local hash files. Its 83 warnings include a corpus-depth problem. Seed execution was disabled. The six restricted targets concern io_uring, keyring, mount, ptrace, security syscalls and setjmp. The tooling contract reported both build features enabled. Comparing help to the 68 distinct CLI contract names found public `regime-matrix` absent and internal `conformance-matrix-case` present. `explainability_workbench.rs::render_ftui` provides rendering. Interactive inspection remains unverified.

### Work missing at intake

| Gap | Scope and ownership boundary | Exit condition |
|---|---|---|
| A · P0 | A route map does not enforce action overrides. Check the actual string write before certifying a denial. | Every denied destination is byte-identical to entry, including padding and terminator. Positive controls must still copy. |
| B · P1 | The existing sink and fork tests deliberately count inherited actions. Define the accounting a consumer can safely aggregate. | Count each local event once, retain inherited history separately and distinguish limited, lost and missing-finalization cases. |
| C · P1 | Complete input discovery does not make execution independent of order or the host filesystem. | Reconcile direct and isolated outcomes by trace on controlled empty and populated filesystems, reversed order and repeated runs. |
| D · P2 | Stable binder IDs alone do not enumerate both design documents. | Account for every original statement with explicit scope, evidence or owned residual. Block full proof credit for any residual. |
| E · P1 | Semantic receipts and aggregate performance exist separately. | Require strict behavior, hardened policy and a benchmark delta for the same subsystem and build before advancing it. |

### Execution order and acceptance rules

The five NO_BEAD gaps now have ten issues. Each pair has a separate verifier. Times are planning estimates in engineer-hours before build waits or soak. Start the five implementation tasks independently. Coordinate changes to the common healing, fixture and release files before editing them.

| Gap | Implementation → independent check → existing consumer | First discriminating experiment | Failure and fallback |
|---|---|---|---|
| A | VR.108 → .109 → .67, 7 + 5 h | Compare the whole destination before and after each denied call, then change only an interior byte or the NUL. Require default copies to succeed. | Any denied write disqualifies that route. Keep valid strict behavior and explicitly document the unsupported override until corrected. |
| B | VR.110 → .111 → .67, 6 + 4.5 h | Issue a parent-only event, then fork under rate pressure. Compare independent issued counts to local deltas for private, shared and incomplete lifetimes. | An ambiguous generation or missing summary is incomplete. Keep historical totals and bounded signal handling intact. |
| C | VR.112 → .113 → .68, 7 + 5 h | Replay the four cells above, reverse predecessors and reduce each differing prefix. Mutate a checkpoint and swap two trace outcomes without changing totals. | Block the affected inference, preserve every case and separate unstable setup from a repeatable ABI difference. |
| D | VR.114 → .115 → .71 and .69, 5 + 3.5 h | Map 21 plan and 29 architecture occurrences to the 24 binder IDs by statement and domain. Exchange plan 15 (entropy) and PO-15 (SOS) as a negative control. | Explicit deferrals survive. Missing or partial implications prevent a full claim. Require no theorem outside the declared scope of a bounded claim. |
| E | VR.116 → .117 → .68, 6 + 4.5 h | Try advancing a measured string workload alongside a second family missing a benchmark, then exchange family reports. | Only a complete scoped claim can pass. Keep collecting individual receipts while the release remains blocked. |

**Decision rules.** A false approval can authorize an unwanted write or an unsupported deployment. An unresolved row costs a rerun. Prefer a specific blocked result over accepting ambiguous evidence. The following rules are proposals for the new work, separate from the observed measurements.

1. **Check the effect before crediting a decision.** A denied copy permits zero destination stores. The retained strcpy case produced seven payload bytes plus the terminator. Check before committing either operation, including the zero-payload edge. Preserve strict ordering, return positions, errno, guards and signal-safe constraints. An independent write witness changes this decision.
2. **Conserve event counts.** For a quiescent private fork, local equals cumulative minus inherited. The observed tree gives `(1 − 0) + (1 − 1) = 1`. For the burst, `5,000 = 1,024 written + 3,976 dropped`. All 3,976 limited events are already included in dropped. Reject subtraction underflow, unclassified gaps or shared-state ambiguity. Use a generation and sequence within a run. Both summaries in the example had sequence 2.
3. **Measure interference with paired inputs.** Compare required and observed trace sets in both directions, then join by trace and input digest. Here the symmetric difference in IDs was zero. Changing isolation shifted 11 verdicts in each filesystem condition. Changing file presence shifted two in each runner. Repeat under stable controls. A different result after changing two factors at once cannot isolate either cause.
4. **Preserve quantified scope.** For each statement subtract the union of demonstrated witness domains from its required domain. Accept a union only when its assumptions are compatible and its implications are reviewed. Keep an explicit residual for uncovered cases. Plan items 18 and 19 concern topological shifts and signature stability. Binder PO-18 and PO-19 concern diversity and governance. Equal numbering proves nothing about equivalence.
5. **Keep the denominator independent.** For each identity require the predeclared obligations to be covered in all three applicable evidence sets. Empty inputs, a self-comparison, missing provider, wrong build, zero samples or missing mode are ineligible. A single green sort run supplies no evidence for a different family. Preserve negative results and publish which claims change when the new rule is applied.

**Sequence for the next run.** First restore capacity and remeasure VR.88, the top graph dependency with six downstream issues. The second preflight still rejected all 12 workers on each target, with ten under disk pressure, one short of disk and one unhealthy. Local free space was then 12.7 GiB. Keep the 20 GiB floor. While waiting, prioritize VR.108 and VR.112 because both have reproducible counterexamples. In parallel, reconcile the 12 closure records under VR.98 and review the reported stale and disputed tracker rows. Earlier CI references in legacy issues are historical. Run repository gates through local /dsr and admitted RCH workers.

After admission, build and hash one candidate per supported profile. Run the exact unit targets through RCH with nonzero test counts and use `--keep-going` for broad Cargo checks. Preserve all failed targets. Re-run both host and candidate with the same environment, input digests and binding observations. Record case, family, symbol/version, mode, provider, source tree, caller and library digests, command, status, raw result and first divergence in JSONL. Include timeouts, skips and failed controls. Re-run original gates before claiming a repair. For performance, capture the profile first, change one measured cause at a time and verify unchanged outputs and ordering before comparing live paired samples. Keep the prior qualified artifact available if any limit fails.

VR.68/.69 should report L1 separately from the deeper requirements. Full semantic parity still depends on VR.59 and full proof coverage on VR.71 even if the bounded decision succeeds. VR.9 brings the measured workload, install and soak evidence together. The final cross-check is a clean replay with one deliberately missing requirement from each lane. The affected claim must fail even if aggregate counts are unchanged.

### Tracker and review record

The three revisions to this assessment separated execution from historical claims, added counterexamples to the initially green results, and turned those counterexamples into independent acceptance checks. Five reviews covered scope, dependency direction, falsifiable tests, integration and final graph consistency. The last review found no missing links among the ten new issues. It did not resolve the older tracker warnings.

* **Coverage.** Reviewed every active row against the checklist. The five new pairs total an estimated 53.5 engineer-hours. This estimate covers those issues alone. It excludes restoring build capacity, completing the wider backlog, compilation and wall-clock soak.
* **Execution.** `br --no-db ready --limit 0` grew from VR.88 alone to six open choices, adding VR.108, .110, .112, .114 and .116. `bv --robot-triage` counts 28 actionable issues under its broader definition. Use the six-item ready list for new claims. The graph forecast cannot schedule the real 24-hour soak or account for worker admission.
* **Verification.** All ten additions are reachable as prerequisites of VR.9. Each verification task depends on its implementation. All prior blocking edges were preserved. Both `br --no-db dep cycles` and `bv --robot-insights` found zero active cycles. `bv --robot-plan` still ranks VR.88 first. No active dependency refers to a missing issue.
* **Residuals.** The 7,741 rows now comprise 7,645 closed, 60 open, 23 in progress, 9 blocked and 4 tombstones. No status changed. `scripts/check_tracker_health.py` still reports five stale in-progress rows and nine verification comments on open issues. Review their actual evidence, including any standing warnings or external blockers, before changing status.

The assessment changed planning and tracking only. It supplies no new release build, fresh workspace Cargo results, production qualification, performance improvement claim or authorization to replace the system library.

## Eighth Pass — Historical Reality Assessment & Bridge Plan (2026-12-14/15 at `1f218b481`)

**Deployment boundary remains experimental per-process `LD_PRELOAD` interposition (L0/partial L1 — L1 promotion BLOCKED, L2/L3 UNPROVEN at HEAD).**

Between the Seventh Pass (`2e7f46a32`, 2026-12-12) and current `HEAD = 1f218b48193b7dae4ad50ced0a128ab96040f71a` (2026-12-14 17:40 ET), **148 commits** landed on `main` and **16 beads** closed. Genuine breakthroughs landed in source — notably exact byte-ctype bitmasks (`c9aa9ddb2`), 28/28 deployed healing oracle pass (`VR.51`), exact finite-state `ExactFirstCrossingFamilyBank` sequential monitor (`ed34f6240`), native NSS action arrays (`1f218b481`), standalone execution of unmodified `dash` and `python3 + sqlite3 + math` with zero host glibc mappings, and 709/709 QEMU-TCG AArch64 checks (`653c84fc1`).

Yet direct execution of 27 repository gates, live binary audits, standalone loader probes, paired incumbent benchmarks, and source-code forensics at `1f218b481` exposes **eight structural crises** that prevent honest promotion to L1, L2, or L3:

1. **Every compiled `.so` artifact on disk is 57–62 commits behind HEAD, and release ABI builds are OOM-killing RCH workers.**
   - `target/release/libfrankenlibc_abi.so` (`90d75c96ac4e86a4...`, Dec 13 17:39, ~`5c24d4699`), `target/standalone_rc5/libfrankenlibc_replace.so` (`fef39602579a8324...`, Dec 13 19:39), and `target/aarch64_rc7/*` (`653c84fc1`, Dec 13) ALL predate 57–62 commits including `a4e4b460b` (TFmode helpers), `7b35df6bb`/`a64aa21b5` (`GLIBC_2.42` termios speeds), `0451cf08c` (stdio cancellation), and `1f218b481` (native NSS).
   - Both `0451cf08c` and `1f218b481` explicitly document *"the ABI compiler was killed under memory pressure and the executor disconnected"*. `frankenlibc-abi` has grown to **305,762 LOC** compiled with `codegen-units = 1`, while `rch status` reports **18% build command success rate**, 8 workers under storage pressure, `wsurf` offline, and local `sbh check --need 20G` failing (`/` 12.9% free).
2. **11 canonical repository gates are RED at `HEAD = 1f218b481`, plus `abi_audit.sh` fails on both built x86-64 binaries.**
   - Red gates observed live: `docs_semantic_claims` (7 README count/line drifts + `smoke_commit_distance = 157`), `support_matrix_maint --strict` & `host_delegation_census` (stale census), `closure_gate` (**5/156 post-cutoff closures `UNPROVEN`: `VR.56`, `VR.57`, `VR.60`, `VR.80`, `VR.81`** — *"missing_execution_contract (prose is not a result)"*), `evidence_ledger` (3 artifact hash mismatches), `replacement_guard interpose` (1 profile error) & `replacement_guard replacement` (2 profile errors), `check_semantic_contract_drift.sh` (`exhaustive_export_surface: fail`), `stub_todo_debt_census` (stale), `runtime_env_inventory` (drift), `check_packaging` (7 assessment + 24 blocker mismatches), `check_soak_artifact_freshness` (79,258s stale).
   - `abi_audit.sh` exits `3` (DRIFT) on BOTH built binaries: `libfrankenlibc_abi.so` (`90d75c96`: 25 errors — 5 `cf*speed` + 4 leaked Rust helpers fixed only in newer source) and `libfrankenlibc_replace.so` (`fef39602`: **8,674 errors** — `4,227` symbol-version mismatches + 10 `LOCAL HIDDEN` TFmode/int128 helpers).
3. **Total tracker queue starvation (`br --no-db ready == []`) and code-vs-tracker split-brain.**
   - Out of 7,697 JSONL records (7,634 closed, 4 tombstones, 59 non-closed), **22 are `in_progress`** (6 stale 75–110 days: `bd-02gcfy`, `bd-65p87u`, `bd-iadpgg`, `bd-2g7oyh`, `bd-dcrhgl`, `bd-counted-instruments-blocked-ql5i1h`), **6 are `blocked`**, and **all 31 `open` beads wait on them** — leaving **0 ready tasks** for autonomous workers. Meanwhile 5 bead pairs (`VR.40/.41`, `VR.42/.43`, `VR.46/.47`, `VR.6.18/.6.19`, `VR.6.16/.6.17`) received verification comments for commits landed Dec 13 while remaining `open` (blocked on `VR.34` or each other).
4. **Textbook Proof-Class Inflation in `ca498f4ab` (forbidden by AGENTS.md RULE 0.5).**
   - `crates/frankenlibc-membrane/tests/loom_concurrency_proofs.rs` does **NOT import `frankenlibc_membrane` at all** — it model-checks 4 hand-written 25-line toy structs ("Mirrors `EbrCollector::pin`..."). Breaking real `ebr.rs`/`seqlock.rs`/`rcu.rs`/`tls_cache.rs` cannot fail `loom_concurrency_proofs.rs`.
   - `tests/conformance/proof_obligations_binder.v1.json` marks `PO-01` ("Strict Refinement Theorem", `families: ["all"]`) and `PO-02` ("Hardened Safety Theorem", `families: ["all"]`) as `discharged` via 63–77 line Z3 tautologies (`ite(latched, cur, req) == cur`; `min(req, rem) <= rem`). 14/24 proof obligations remain `deferred`.
5. **Semantic Promotion Receipt Contamination in `5c24d4699`.**
   - `tests/conformance/semantic_promotion_receipts.v1.json` claims `4,053/4,744` (`85.4%`) `full_semantics` at `source_commit = 653c84fc1`, YET binds `candidate_libc_sha256 = b0240ce6...` (the **Dec 11** binary from `4dc2b366b` — mixed-build mismatch!) AND promotes **872 of 4,277 symbols** via `oracle: "conformance_matrix_strict_hardened"` sourced from the broken historical `conformance_matrix.v1.json` (2,392 false `SKIP/true` flags and 862 errno failures).
   - Meanwhile `stub_todo_debt_census.v1.json` exposes **239 hidden AST/macro stubs** (`91 constant_return`, `64 void_noop`, `63 macro_stub`, `21 errno_constant_stub`), **66 comment stubs**, **31 `xdr_stub!` calls**, **143 `ENOSYS` returns**, **10 interpose-unapproved host callthroughs** (`getgrgid`, `getgrnam`, `getpwnam`, `getpwuid`, `freeaddrinfo`, `getaddrinfo`, `getnameinfo`, `ns_sprintrr`, `ns_sprintrrf`, `sigsetjmp`), and **262 `WrapsHostLibc` replacement blockers** — all masked behind `support_matrix.json`'s headline `Stub: 0`.
6. **Severe Hardened Performance Cliffs Block BOTH L1 Promotion and L3 Targets (Live Paired Measurements on `90d75c96`).**
   - **Macrobench (3 paired trials each):**
     - `malloc_signal_reentry`: host `26.9ms` | strict `22.5ms` (`0.83×`) | hardened **`2036.0ms` (`75.59×` host, `90.67×` strict)** — root cause: `malloc_abi.rs:10217` gives strict mode lock-free TLS `FixedMagazine<31>` while hardened mode drops through `malloc_slow` → `malloc_membrane_path` → `pipeline.allocate()`/`free_with_size()`, causing 208,907 futex syscalls across 16 `ArenaMutex` shards + `BravoRwLock` + EBR + global quarantine.
     - `memchr_page_boundary`: host `22.5ms` | strict **`49.5ms` (`2.20×` — violates strict `<=2.0×`!)** | hardened **`214.4ms` (`9.53×` host, `4.33×` strict)** — root cause: `memchr_validating` (`string_abi.rs:6484`) misses `try_decide_certified_string_pcc` on bloom-negative `mmap` pages and invokes full `entrypoint_scope` + `decide()` 5.2M times.
     - `fork_mt`: host `526.3ms` | strict `910.4ms` (`1.73×`) | hardened **`2215.8ms` (`4.21×` host, `2.43×` strict)** — root cause: `process_abi.rs:308` serially locks 10 lock layers including all 16 arena shards + `PageOracle` write lock (59,307 voluntary context switches).
   - **Microbench (`fixture_membrane_access`, 7 rotated paired trials, len=16, 200k iters):**
     - `strlen-stack`: host `2.17ns` | strict `5.25ns` (`2.43×`) | hardened `13.63ns` (`6.29×` host, **`2.59×` strict** — fails `<=2.0×` L3 ceiling)
     - `strlen-heap`: host `2.29ns` | strict `7.19ns` (`3.14×`) | hardened `13.70ns` (`5.98×` host, `1.91×` strict)
     - `memcmp-stack`: host `5.75ns` | strict `10.96ns` (`1.90×`) | hardened `42.21ns` (`7.33×` host, **`3.85×` strict** — fails `<=2.0×`)
     - `memcmp-heap`: host `4.50ns` | strict `10.75ns` (`2.39×`) | hardened `31.27ns` (`6.94×` host, **`2.91×` strict** — fails `<=2.0×`)
7. **Standalone Replacement (L2/L3) Security & Usability Defects.**
   - **UCR-33 Pre-Init Constructor Leak (`ucr33_loader_closure_qualification.report.json`: `status = fail`):** `dlopen_qualify_before_binding_deny_learn_and_rung15_adapter` failed with `miss_sentinel=True` — an unqualified `dlopen` DSO's constructor **executed** before denial!
   - **SONAME & `PT_INTERP` Packaging Gaps:** Unmodified `python3 + sqlite3 + math` works standalone with ZERO host glibc ONLY when `libm.so.6` is explicitly symlinked to `libfrankenlibc_replace.so`; without that alias, `sqlite3` aborts exit 127 (`unresolved symbol: _rtld_global_ro` from host `libm.so.6`). Ubuntu's uutils coreutils (`/bin/echo`, `/bin/ls`, `/bin/cat`) fail under explicit loader invocation (`Security violation: Requested utility does not match executable name`) because `/proc/self/exe` resolves to `ld-frankenlibc.so`, requiring `PT_INTERP` packaging.
   - **Stale Packaging, Stalled Soak, & Unverified ARM64 Weak Memory:** `distribution_packaging_contract.report.json` is stuck at Nov 26 (`a981c3c1a`); `ws8_soak.report.json` records only `0.085s` `--validate-only` smoke while the real Dec 14 soak stalled after ~3h / 37 iterations; AArch64 (`target/aarch64_rc7`) passed 709/709 QEMU TCG checks at `653c84fc1` (60 commits stale) with `weak_memory_hardware_verified: false` (zero ARM64 silicon evidence).
8. **Coverage & Governance Blind Spots.**
   - **6 of 66 fuzz targets excluded from live execution** (`fae2374ed` ran 60/66; excluded: `fuzz_io_uring`, `fuzz_keyring`, `fuzz_mount`, `fuzz_ptrace`, `fuzz_security_syscalls`, `fuzz_setjmp`); tracked corpus gate runs with `execute_seeds: false`, 44/66 below advisory corpus depth, 39/66 without directive parsers.
   - **14 of 46 `*_abi.rs` modules never call `runtime_policy::decide`**, and **56 of 72 `runtime_math/` modules** are cadence-sampled advisory observers rather than proven causal decision drivers (`kernel_snapshot.rs` classifies only 14 as `causal_decision_driver`).
   - **All 3 CVE Arena qualification bundles** (`libarchive`, `zlib`, `libpng`) verify cleanly against `90d75c96` (`5c24d4699`) but are **revoked for HEAD `1f218b481` under S24** (59 commits stale).

---

### Variant A — Five Brutally Honest Questions (at `1f218b481`)

1. **What actually works right now?**
   - **Preload interposition (on stale Dec 13 binary `90d75c96`):** `echo`, `python3 + sqlite3 + math`, `git rev-parse`, `getent hosts localhost`, `perl` regex, `iconv UTF-8->UTF-16LE` all pass exit/output parity in strict and hardened modes.
   - **Healing oracle (on `90d75c96` + freshly compiled `fixture_malloc.c`):** **28/28 PASS** including all 4 `cfree` rows.
   - **CVE Arena 4-arm bundles (`libarchive`, `zlib`, `libpng`):** all 3 pass `report.sh --verify` (`conjunction_satisfied=true`), valid strictly for `90d75c96` / `5c24d4699` (revoked at HEAD).
   - **Standalone zero-host-glibc execution (on `fef39602` + `ld-frankenlibc.so` `f908874a`):** unmodified `dash` AND unmodified `python3` executing `sqlite3 :memory:` + `math.sqrt(16)` succeed in strict and hardened modes with **ZERO host `libc.so.6`, `libm.so.6`, `ld-linux`, or `libgcc_s` in `/proc/self/maps`** (when `libm.so.6` aliases `libfrankenlibc_replace.so`). UCR-10 standalone ABI + `-nostdinc` headers gate passes.
   - **Sequential monitor & proof verifier hygiene:** `ExactFirstCrossingFamilyBank` (`ed34f6240`) exhaustively verifies all 1,000,001 states with Z3/unit proofs; `check_proof_obligations.sh` runs real Z3 5.5.0 and rejects 16/16 mutants; `check_anytime_valid_monitor.sh`, `check_replacement_levels.sh`, `claim_reconciliation.py`, `check_verification_matrix.sh`, `check_runtime_evidence_replay.sh`, `audit_abi_exports.py`, `check_tooling_dependency_boundary.sh`, and `check_release_gate.sh` exit 0.
   - **AArch64 QEMU bring-up (at `653c84fc1`):** 709/709 QEMU-TCG checks across 26 fixture families, C++20 exceptions, TLSDESC, and standalone `-nostdlib`.
2. **What doesn't work, is broken, is stubbed, or is theater?**
   - **11 red CI/census/ledger/closure/packaging/soak gates at HEAD**, plus `abi_audit` DRIFT on both x86-64 binaries (25 errors interpose, 8,674 errors standalone).
   - **Monolithic `frankenlibc-abi` OOM-kills RCH release compilation** (18% RCH success rate; every `.so` 57–62 commits stale).
   - **Tracker queue deadlocked at `br ready == []`** + 5 post-cutoff closed beads (`VR.56/.57/.60/.80/.81`) failing `check_closure_gate.sh`.
   - **Proof-class inflation (`ca498f4ab`):** `loom_concurrency_proofs.rs` tests toy structs without importing `frankenlibc_membrane`; `PO-01`/`PO-02` claim `"all"` families off 65-line toy SMT formulas.
   - **Contaminated semantic receipts (`5c24d4699`):** Dec 11 binary SHA (`b0240ce6`) paired with Dec 13 commit (`653c84fc1`) + 872 symbols laundered from broken `conformance_matrix.v1.json`.
   - **Hardened perf cliffs:** `75.59×` `malloc_signal_reentry`, `9.53×` `memchr_page_boundary` (`2.20×` strict), `4.21×` `fork_mt`, and 3/4 microbenches exceeding `2.0×` hardened/strict.
   - **UCR-33 pre-init `dlopen` constructor leak** (`miss_sentinel=True`), standalone `sqlite3` failure without `libm.so.6` alias, Ubuntu uutils multicall failure without `PT_INTERP`, stale `.deb`, stalled 3h soak (`0.085s` report).
   - **239 hidden AST/macro stubs, 66 comment stubs, 31 `xdr_stub!`, 143 `ENOSYS`, 10 interpose-unapproved callthroughs, 6 excluded fuzz targets, 14 unwired ABI modules, 56 advisory-only `runtime_math` modules, 0 ARM64 silicon evidence.**
3. **What is blocking progress?**
   - **First:** Release compilation reliability on RCH (`NO_BEAD-1`) and unstarving the bead queue + clearing the 5 unproven closures and 11 red drift gates (`NO_BEAD-5`). Nothing can certify HEAD while fresh `.so` builds OOM-kill!
   - **Second:** Evidence integrity — purging the 872 legacy-matrix promotions & mixed-build receipts (`NO_BEAD-3`), landing `VR.72`/`74`/`84`, and replacing toy `loom`/`PO-01`/`PO-02` proofs with real production-type verification (`NO_BEAD-2`).
   - **Third:** Architectural performance fixes for hardened allocator (`75.6×`), `memchr` (`9.53×`/`2.20×`), `fork_mt` (`4.21×`), and 16B microbenches (`NO_BEAD-7`) — which directly unblock L1 promotion and L3 budgets.
   - **Fourth:** Standalone transactional `dlopen` pre-init qualification (UCR-33), unified `libc.so.6`+`libm.so.6`+`PT_INTERP` bundle with 0 `abi_audit` errors (`NO_BEAD-6`), burning down hidden stubs & unapproved callthroughs (`NO_BEAD-4`), 66/66 live fuzzing (`NO_BEAD-8`), causal runtime-math pruning + ARM64 weak-memory hardware qualification (`NO_BEAD-9`), and an unattended 24h soak + fresh-HEAD 3-codebase CVE re-qualification.
4. **If you completed all existing open/in-progress/blocked beads right now, would you achieve the complete vision?**
   - **NO.** First, `br --no-db ready` returns **0 items**, so no automated agent can even start without breaking the queue deadlock. Second, even if all 59 non-closed beads were completed as currently written, **9 concrete gaps (`NO_BEAD-1` through `NO_BEAD-9`)** remain unowned, mis-scoped, or masked by premature verification comments (`VR.40/.41`, `VR.42/.43`, `VR.60`)!
5. **What is missing from existing beads?**
   - Exact inventory of the **9 `NO_BEAD` gaps** and their **new dedicated paired implementation + test beads (`VR.88`–`VR.105`)** is mapped directly in the Vision Checklist and Eighth-Pass Bridge Plan below.

---

### Eighth-Pass Vision Checklist (22 Promises Audited at `1f218b481`)

| # | Vision Promise & Source | Status (2026-12-14/15) | Severity | Executed / Source Reality at `1f218b481` | Bead Coverage & Gap |
|---|---|---|---|---|---|
| 1 | Experimental `LD_PRELOAD` interposition (strict + hardened), `DEPLOYMENT.md` | **WORKING (stale binary)** | HIGH | `90d75c96` passes echo/python3+sqlite3/git/getent/perl/iconv in both modes, but is **59 commits behind HEAD** due to RCH OOM build failure (`0451cf08c`, `1f218b481`). | `VR.34/.35`, **NEW `NO_BEAD-1`** (build modularity & RCH OOM fix) |
| 2 | Reproducible L1 promotion gate, `README.md` §Replacement-Level Promotion Gates | **BLOCKED** | CRITICAL | Dec 11 smoke omitted hardened timings; Dec 13 both-mode smoke failed 14 hardened timing checks at `<=2.0×`; `smoke_commit_distance = 157`. | `VR.34/.35/.36/.48/.49/.68/.69`, **NEW `NO_BEAD-7`** |
| 3 | Complete exported ABI & glibc symbol versions per profile/arch, `FEATURE_PARITY.md` | **REGRESSED / DRIFT** | CRITICAL | `abi_audit.sh` fails on BOTH built `.so`s (25 errors interpose; **8,674 errors** standalone incl. 4,227 version mismatches & 10 hidden TFmode/int128 helpers). `check_semantic_contract_drift.sh` fails `exhaustive_export_surface`. | `VR.52/.53`, **NEW `NO_BEAD-5`**, **NEW `NO_BEAD-6`** |
| 4 | Full POSIX + GNU semantic parity, `AGENTS.md` §Non-Negotiable Goals | **PARTIAL (CONTAMINATED)** | CRITICAL | `semantic_promotion_receipts.v1.json` claims `4,053/4,744 (85.4%)` using a **Dec 11 binary SHA (`b0240ce6`)** at Dec 13 commit (`653c84fc1`) + **872 symbols laundered from broken historical `conformance_matrix.v1.json`**. 697 remain `unknown_semantics`. | `VR.42/.43` (prematurely marked verified), `VR.58/.59`, **NEW `NO_BEAD-3`** |
| 5 | Zero hidden stubs & zero unapproved host callthroughs, `README.md` & `support_matrix.json` | **STUB / MISLEADING** | HIGH | `support_matrix.json` headlines `Stub: 0`, yet `stub_todo_debt_census` exposes **239 hidden AST/macro stubs** (`91 constant_return`, `64 void_noop`, `63 macro_stub`, `21 errno_constant_stub`), 66 comment stubs, 31 `xdr_stub!`, 143 `ENOSYS`, **10 interpose-unapproved callthroughs** (`getgrgid`/`getpwnam`/`getaddrinfo`/`sigsetjmp`/etc.), and 262 `WrapsHostLibc`. | `VR.6.3` (blocked), `VR.58`, **NEW `NO_BEAD-4`** |
| 6 | 14 healing scenarios × 2 modes (`28/28`), `README.md` L1 | **WORKING (stale binary)** | MEDIUM | Freshly compiled `fixture_malloc.c` + `90d75c96` + harness passed **28/28** incl. 4 `cfree` rows; must re-verify on fresh HEAD `.so`. | `VR.51` (closed), `VR.35`, **NEW `NO_BEAD-1`** |
| 7 | Independent host-oracle & ABI-boundary errno fixture conformance, `AGENTS.md` §Testing | **PARTIAL** | CRITICAL | Live harness passes 3,475/3,475, but **2,212/3,475** lack any host comparison, **909/1,263** comparisons lack independent provider review, and **2,635/3,475** zero-valued rows lack enforced errno assertions; historical matrix fails 862 edge checks. | `VR.55/.72/.73/.74/.75/.76/.77/.84/.85` (in_progress/open) |
| 8 | Explicit path-specific TSM membrane coverage, `AGENTS.md` L506–610 | **PARTIAL** | HIGH | **14 of 46 `*_abi.rs` modules never call `runtime_policy::decide`** (incl. `dns_network_abi`, `fortify_abi`, `c11threads_abi`, `search_abi`, `owned_unwind_abi`). | `VR.66/.67` (blocked on `.52`), **NEW `NO_BEAD-9`** |
| 9 | Deterministic runtime decision capture & fresh-process replay, `README.md` L2224–31 | **PARTIAL (UNPROVEN CLOSURE)** | HIGH | Implemented in `runtime_policy.rs`/`runtime_evidence_verifier.rs` and `check_runtime_evidence_replay.sh` passes, BUT **`VR.56` & `VR.57` FAIL `check_closure_gate.sh`** (`UNPROVEN: missing_execution_contract`). | `VR.56/.57` (unproven closure), **NEW `NO_BEAD-5`** |
| 10 | Compact causal runtime-math kernel & mechanized formal proofs, `PROPOSED_ARCHITECTURE.md` §3 | **WRONG_APPROACH (INFLATED)** | CRITICAL | `ExactFirstCrossingFamilyBank` (`ed34f6240`) is solid (`VR.80/.81` unproven closure), BUT (a) `loom_concurrency_proofs.rs` **does not import `frankenlibc_membrane`**; (b) `PO-01`/`PO-02` marked `discharged` for `"all"` families off 65-line toy Z3 formulas; (c) 14/24 obligations deferred; (d) **56/72 `runtime_math/` modules** are advisory-only observers (only 14 causal drivers). | `VR.40/.41` (inflated), `VR.70/.71`, **NEW `NO_BEAD-2`**, **NEW `NO_BEAD-9`** |
| 11 | Performance budgets (strict `<20ns`, hardened `<200ns`, workload `<=2.0×`), `AGENTS.md` §Perf & `README.md` L3 | **REGRESSED / FAILING** | CRITICAL | Live paired measurements on `90d75c96`: `malloc_signal_reentry` **`75.59×`** host (`90.67×` strict), `memchr_page_boundary` **`9.53×`** hardened & **`2.20×`** strict, `fork_mt` **`4.21×`** hardened; 3/4 16B microbenches fail `<=2.0×` hardened/strict (`2.59×`, `3.85×`, `2.91×`). | `VR.36/.37`, `bd-2g7oyh`/`bd-dcrhgl`/`bd-65p87u` (stalled), **NEW `NO_BEAD-7`** |
| 12 | 4-arm real-application CVE security qualification, Security Program | **REVOKED AT HEAD** | HIGH | `libarchive`, `zlib`, and `libpng` bundles verify on `90d75c96` (`5c24d4699`), but are **revoked at `1f218b481` under S24** (59 commits stale) and need fresh-HEAD re-qualification after perf fixes. | `VR.46/.47` (open, stale comment), **NEW `NO_BEAD-1`** |
| 13 | Owned CRT, allocator, threads, TLS, unwind, & FILE lifecycle, `README.md` L2 | **PARTIAL** | HIGH | Real standalone programs run and `1f218b481` landed native NSS + `0451cf08c` stdio cancel recovery, BUT `VR.6.20` (forced Rust `Drop` unwind SIGABRT) is `blocked`, and neither `0451cf08c` nor `1f218b481` compiled a release DSO due to OOM. | `VR.6.1/.6.2/.6.20`, **NEW `NO_BEAD-1`** |
| 14 | Native locale, resolver, NSS & iconv without host delegation, `README.md` L2 | **PARTIAL** | HIGH | `1f218b481` built native NSS action arrays, yet `getgrgid`/`getgrnam`/`getpwnam`/`getpwuid`/`getaddrinfo`/`getnameinfo`/`ns_sprintrr*` remain interpose host callthroughs and `VR.6.3` is blocked. | `VR.6.3`, **NEW `NO_BEAD-4`** |
| 15 | Load unmodified Linux programs with zero host glibc & pre-init loader qualification, `README.md` L2 & UCR-33 | **PARTIAL / SECURITY FAIL** | CRITICAL | `dash` & `python3+sqlite3+math` run with 0 host glibc when `libm.so.6` aliases `libfrankenlibc_replace.so`, BUT (a) **UCR-33 FAILS** (`dlopen` ran unqualified plugin ctor before denial: `miss_sentinel=True`); (b) `sqlite3` fails exit 127 without `libm.so.6` alias (`_rtld_global_ro`); (c) Ubuntu uutils coreutils fail explicit-loader invocation (`/proc/self/exe` mismatch, need `PT_INTERP`). | `bd-fos-ucr-33-xb3`, `VR.6.16/.6.17`, **NEW `NO_BEAD-6`** |
| 16 | Baseline x86-64 ISA & AArch64 runtime + weak-memory parity, `README.md` L3 | **PARTIAL (STALE / TCG-ONLY)** | HIGH | `target/aarch64_rc7` passed 709/709 QEMU-TCG checks at `653c84fc1` (**60 commits stale**), with **`weak_memory_hardware_verified: false`** (zero ARM64 silicon evidence). | `VR.6.18/.6.19`, **NEW `NO_BEAD-9`** |
| 17 | Installed `.deb` distribution package & 24-hour stability soak, `README.md` L3 | **UNPROVEN / FAILING** | HIGH | `check_packaging` FAILS (7 assessment + 24 blocker mismatches); `distribution_packaging_contract.report.json` stuck at Nov 26 (`a981c3c1a`); `check_soak_artifact_freshness` FAILS (79,258s stale); `ws8_soak.report.json` has `0.085s` `--validate-only` smoke while Dec 14 soak stalled at ~3h / 37 iters. | `bd-38x82.4` (blocked P3), `VR.9`, **NEW `NO_BEAD-6`** |
| 18 | Bounded, audited `unsafe` surfaces, `AGENTS.md` §Unsafe Code Policy | **PARTIAL** | MEDIUM | `harness` forbids `unsafe`; `core`/`membrane` deny-by-default with audited exemptions; no per-invariant mechanized safety proof for `abi` `unsafe` entrypoints. | `VR.70/.71`, **NEW `NO_BEAD-2`** |
| 19 | Companion tooling (`asupersync` + `frankentui` interactive inspector), `PROPOSED_ARCHITECTURE.md` §5 | **PARTIAL** | LOW | `VR.64` (`in_progress`) added `inspect-dashboard` CLI/PTY inspector in `observability_dashboard.rs`, awaiting independent terminal verification (`VR.65`). | `VR.64/.65` |
| 20 | 66/66 directed reproducible fuzz targets executed live, `README.md` L2247/2327 | **PARTIAL (60/66)** | MEDIUM | `fae2374ed` ran 60/66 targets, excluding **`fuzz_io_uring`, `fuzz_keyring`, `fuzz_mount`, `fuzz_ptrace`, `fuzz_security_syscalls`, `fuzz_setjmp`**; tracked corpus gate sets `execute_seeds: false`; 44/66 below advisory corpus depth; `VR.60` fails closure gate. | `VR.60` (unproven closure), `VR.61`, **NEW `NO_BEAD-8`** |
| 21 | Auditable release, provenance, & work-graph discipline, `AGENTS.md` §Work-Graph Discipline | **BROKEN** | CRITICAL | **11 red repo gates**, **5 unproven post-cutoff closures** (`VR.56/.57/.60/.80/.81`), **`br --no-db ready == []`** (22 `in_progress`, 6 `blocked`, 0 ready), and `check_release_gate.sh` still exits 0 despite red `evidence_ledger`, `closure_gate`, `packaging`, and `docs_semantic_claims`! | `VR.34/.68/.69`, **NEW `NO_BEAD-3`**, **NEW `NO_BEAD-5`** |
| 22 | Reliable, non-OOM remote release compilation (`rch` + disk hygiene), `AGENTS.md` §CI/Toolchain | **BLOCKED** | CRITICAL | 305K-LOC `frankenlibc-abi` with `codegen-units = 1` OOM-kills RCH workers (`18%` success rate); local `/` at 12.9% free fails `sbh check --need 20G`, stranding all binaries 57–62 commits behind HEAD. | **NEW `NO_BEAD-1`** |

---

### Eighth-Pass Bridge Plan & Three Ambition Rounds (Closing `NO_BEAD-1` through `NO_BEAD-9`)

To move FrankenLibC from a stalled, partially-verified experimental interposer with 11 red gates and 0 ready beads to a genuinely promotable L1 → L2 → L3 C standard library, we apply **three iterative Ambition Rounds** that replace symptom-patching with structural, uncheatable, mathematically grounded architecture:

#### Ambition Round 1 — Structural Root-Cause Elimination (Zero Band-Aids)
1. **De-OOM Release ABI Compilation (`NO_BEAD-1` → `VR.88`/`VR.89`):** Instead of retrying monolithic 305K-LOC `codegen-units = 1` builds on stressed RCH workers, profile peak RSS across `codegen-units = 4`/`8` + `lto = "thin"` vs internal ABI workspace partitioning (splitting pure-forwarding/math/string/stdio/pthread/nss/loader codegen units behind a thin export crate `frankenlibc-abi` that preserves 100% identical ELF symbol/version tables and baseline ISA invariants), paired with an automated preflight RCH memory+disk selector so release `.so` builds complete deterministically under `< 6 GiB` peak RSS!
2. **Hardened Allocator Signal-Safe Per-Thread Slab + Deferred Quarantine Magazine (`NO_BEAD-7a` → `VR.90`/`VR.91`):** Attack `malloc_signal_reentry` (`75.59×` host / `90.67×` strict, 208,907 futexes) structurally: give hardened mode a lock-free TLS slab+quarantine magazine per small size class (`<= 4 KiB`) with dual-key SipHash-2-4 header+footer canaries and an async-signal-safe per-thread reentrancy guard routing `SIGALRM`/signal-context allocations into a dedicated lock-free signal ring (zero futexes on hot path or signal reentry!). Flush quarantine batches amortized to the central generational arena.
3. **Bloom-Negative Page-Extent Cache + AVX2 Page-Bounded `memchr` + Epoch-Quiescent `fork_mt` (`NO_BEAD-7b` → `VR.92`/`VR.93`):**
   - Attack `memchr_page_boundary` (`9.53×` hardened, `2.20×` strict) and 16B microbenches (`strlen`/`memcmp` `2.59×–3.85×` hardened/strict) by adding a 2-slot TLS negative page-extent interval cache `[page_lo, page_hi, map_epoch]` (invalidated on `munmap`/`mremap`/`mprotect`/arena-grow) bypassing `entrypoint_scope`/`decide()` on known-foreign read-only/mmap/stack pages, plus runtime-dispatched `#[target_feature(enable = "avx2")]` page-bounded `memchr` (honoring baseline x86-64 ISA via `is_x86_feature_detected!`) and branch-minimized 16B hardened validation fast paths targeting `<= 1.85×` hardened/strict across all 4 microbenches.
   - Attack `fork_mt` (`4.21×` hardened, 59,307 context switches) by replacing 10 serial lock layers in `process_abi.rs:308` with epoch-quiescent TLS magazine publication + atomic `PageOracle` snapshot preparation.

#### Ambition Round 2 — Anti-Goodhart Cryptographic Provenance & Production-Bound Formal Verification
4. **Content-Addressed Provenance DAG & Purge of 872 Laundered Semantic Promotions (`NO_BEAD-3` → `VR.94`/`VR.95`):**
   - Introduce a canonical `BuildProvenanceEnvelope` (`git_head_sha`, `git_tree_sha`, `cargo_profile`, `target_triple`, `elf_sha256`, `loader_sha256`, `oracle_provider_dladdr_sha256`, `execution_log_jsonl_sha256`) enforced fail-closed by a new `scripts/check_provenance_dag.py` wired into `check_release_gate.sh`, `check_semantic_contract_drift.sh`, and `check_replacement_levels.sh`.
   - Immediately **quarantine and revoke** all 872 symbols in `semantic_promotion_receipts.v1.json` promoted via legacy `conformance_matrix_strict_hardened` (and reject mixed-build receipts pairing `653c84fc1` with Dec 11 `b0240ce6`), re-earning every symbol through live fresh-HEAD strict+hardened differential execution against versioned host glibc with `dladdr` provider proof!
5. **Real Production-Type `#[cfg(all(feature = "loom-model", loom))]` Concurrency Verification & Honest Scoped Formal Proofs (`NO_BEAD-2` → `VR.96`/`VR.97`):**
   - Eliminate proof-class inflation permanently: add a zero-cost `crate::sync_prim` abstraction in `frankenlibc-membrane` switching between `core::sync::atomic` and `loom::sync::atomic` ONLY under `#[cfg(all(feature = "loom-model", loom))]` (`RUSTFLAGS="--cfg loom"` — preventing `cargo test --workspace --all-features` from activating `loom` atomic runtime panics outside `loom::model(...)`!), and rewrite `loom_concurrency_proofs.rs` to model-check the **actual production `EbrCollector`, `SeqLock`, `RcuCell`, and `TlsCache` structs** (with mutation tests proving that relaxing a single `Acquire`/`Release` ordering in `ebr.rs`/`seqlock.rs` fails `loom`).
   - Downgrade/re-scope `PO-01` and `PO-02` in `proof_obligations_binder.v1.json` so toy algebraic `.smt2` scripts can ONLY discharge narrow arithmetic/latch sub-lemmas (`PO-01a`, `PO-02a`), while full `PO-01`/`PO-02` require code-extracted Rust/MIR/Kani or bounded symbolic checks directly bound to `ptr_validator.rs`, `heal.rs`, and `arena.rs`, enforced by an anti-inflation proof-scope linter!
6. **11-Gate Synchronization, 5-Closure Backfill, & Anti-Starvation Tracker Hygiene (`NO_BEAD-5` → `VR.98`/`VR.99`):**
   - Backfill valid retained execution contracts for the 5 unproven closures (`VR.56`, `VR.57`, `VR.60`, `VR.80`, `VR.81`) so `check_closure_gate.sh` returns `POST_FAIL = 0`.
   - Regenerate and synchronize all 11 red gates at fresh HEAD (`host_delegation_census`, `stub_todo_debt_census`, `runtime_env_inventory`, `evidence_ledger`, `packaging_spec`, `docs_semantic_claims`, `semantic_contract_drift`, `replacement_guard`, `soak_freshness`), wire `check_release_gate.sh` to FAIL whenever ANY of those sub-gates is red, and add a `scripts/check_tracker_health.py` gate detecting `br ready == 0` deadlocks, stale `>14d` `in_progress` leases, and unproven closures.

#### Ambition Round 3 — Alien-Artifact Mathematical Depth & True L2/L3 Production Readiness
7. **Reflected Stochastic Control Watermark Sizing for Hardened Quarantine (Integrated into `VR.90`/`VR.91`):**
   - Derive per-size-class optimal TLS quarantine batch watermark $W_c^* = \max\!\big(W_{\min,c},\, \lfloor\sqrt{2 \lambda_c c_{\text{futex}} / c_{\text{rss},c}}\rfloor\big)$ modeling the per-thread quarantine ring as a reflected birth-death process, achieving provably bounded worst-case quarantine memory (`<= 2 MiB/thread`), deterministic UAF detection depth `>= W_min`, and `32–64×` futex reduction.
8. **Two-Phase Transactional `ld-frankenlibc` Binding + Unified Zero-Host-Glibc System Bundle & Checkpointed 24h Soak (`NO_BEAD-6` → `VR.100`/`VR.101`):**
   - Fix the UCR-33 pre-init `dlopen` constructor leak (`miss_sentinel=True`) via a **Two-Phase Transactional Loader Protocol**: Phase 1 maps/parses ELF across the full recursive `DT_NEEDED` transitive closure, validates closure & non-interposition strictly before any `DT_INIT`/`DT_INIT_ARRAY`/`DT_PREINIT_ARRAY` or `STT_GNU_IFUNC` resolver runs; Phase 2 commits global visibility and invokes initializers only upon an atomic `QualificationReceipt` (on denial, `munmap` all pages with zero executed target instructions).
   - Package a unified L2/L3 standalone bundle (`libc.so.6`, `libm.so.6`, `libpthread.so.0`, `libdl.so.2`, `librt.so.1`, `ld-frankenlibc.so`, standalone `-nostdinc` headers, `.deb` package) achieving **0 `abi_audit` errors**, running unmodified `dash`, `sqlite3`, `python3`, `git`, C++20 `libstdc++`, AND `PT_INTERP`-rebound Ubuntu uutils coreutils (`echo`/`ls`/`cat`), sustained across a real **24-hour checkpointed soak** monitored by `ExactFirstCrossingFamilyBank` for RSS/FD/latency drift!
9. **Hidden Stub & Unapproved Callthrough Elimination (`NO_BEAD-4` → `VR.102`/`VR.103`), 66/66 Live Confined Fuzz Execution (`NO_BEAD-8` → `VR.104`/`VR.105`), and Causal Runtime-Math Ablation + ARM64 Weak-Memory Qualification (`NO_BEAD-9` → `VR.106`/`VR.107`):**
   - Burn down the **239 hidden AST/macro stubs**, **31 `xdr_stub!`**, and **10 interpose-unapproved callthroughs** (`getgrgid`/`getgrnam`/`getpwnam`/`getpwuid`/`getaddrinfo`/`getnameinfo`/`ns_sprintrr*`/`sigsetjmp`), and update `support_matrix.json` taxonomy so remaining compat/ENOSYS stubs are explicitly counted (never hidden under `Stub: 0`).
   - Bring the **6 confined/env-restricted fuzz targets** (`fuzz_io_uring`, `fuzz_keyring`, `fuzz_mount`, `fuzz_ptrace`, `fuzz_security_syscalls`, `fuzz_setjmp`) into deterministic unprivileged/mock-syscall live seed execution (`66/66` live execution with `execute_seeds: true`) and bring all 44 under-seeded targets up to advisory depth.
   - Execute a **Counterfactual Causal Ablation Audit** over all 72 `runtime_math/` modules (retaining proven causal drivers with e-value `>= 20`, feature-gating off-hot-path telemetry observers out of shipped `.so` codegen, and wiring the 14 unguarded `*_abi.rs` modules cleanly), AND add **real ARMv8 weak-memory qualification** (Z3/axiomatic ARMv8 litmus extraction from real `ebr`/`seqlock`/`rcu`/`pthread` atomics + reproducible bare-metal ARM64 stress harness alongside fresh-HEAD QEMU-TCG parity).

---

### Eighth-Pass Execution Queue (New Beads Created Under `bd-reality-202609-lx578q`)

Every new `NO_BEAD` gap is materialized as an independent **Implementation + Test bead pair** (`VR.88`–`VR.107`) with **immediately unblocked P0/P1 entry points** so `br --no-db ready` is unstarved while respecting active peer work (`VR.52`, `VR.55`, `VR.61`, `VR.64`, `VR.72`, `VR.74`, `VR.76`, `VR.84`, `bd-fos-ucr-10-ib7`, `bd-fos-ucr-33-xb3`):

| Gap | Priority | Impl Bead | Companion Test Bead | Unblocks / Primary Goal |
|---|---|---|---|---|
| `NO_BEAD-1` | **P0** | `VR.88` | `VR.89` | De-OOM release `frankenlibc-abi` builds (`< 6 GiB` RSS) & deterministic RCH preflight — **READY NOW** |
| `NO_BEAD-5` | **P0** | `VR.98` | `VR.99` | Backfill 5 unproven closures, sync 11 red gates, wire `check_release_gate`, add tracker health gate — **READY NOW** |
| `NO_BEAD-3` | **P0** | `VR.94` | `VR.95` | Content-addressed `BuildProvenanceEnvelope` DAG + purge/re-earn 872 legacy-matrix semantic promotions — **READY NOW** |
| `NO_BEAD-2` | **P1** | `VR.96` | `VR.97` | Production `#[cfg(all(feature = "loom-model", loom))]` verification for `ebr`/`seqlock`/`rcu`/`tls_cache` + honest scoped `PO-01`/`PO-02` — **READY NOW** |
| `NO_BEAD-7a` | **P1** | `VR.90` | `VR.91` | Hardened signal-safe per-thread slab + stochastic-control quarantine magazine (`75.6×` -> `<=1.6×` `malloc_signal_reentry`) |
| `NO_BEAD-7b` | **P1** | `VR.92` | `VR.93` | Bloom-negative page-extent cache + AVX2 page-bounded `memchr` (`9.53×`/`2.20×` -> `<=1.8×`/`<=1.2×`), 16B microbench `<=1.9×`, & epoch-quiescent `fork_mt` (`4.21×` -> `<=1.5×`) |
| `NO_BEAD-6` | **P1** | `VR.100` | `VR.101` | Two-phase transactional `dlopen` pre-init fix (UCR-33), unified `libc+libm+PT_INTERP` bundle (`0 abi_audit` errors), & checkpointed 24h soak |
| `NO_BEAD-4` | **P1** | `VR.102` | `VR.103` | Eliminate 10 interpose-unapproved callthroughs + burn down 239 hidden AST/macro stubs & 31 `xdr_stub!` + honest `Stub` taxonomy |
| `NO_BEAD-8` | **P2** | `VR.104` | `VR.105` | Confined/mock-syscall live execution for the 6 excluded fuzz targets (`66/66`, `execute_seeds=true`) + 44 under-seeded corpora |
| `NO_BEAD-9` | **P2** | `VR.106` | `VR.107` | Counterfactual causal ablation of 72 `runtime_math` modules, 14 unwired ABI modules audit, & ARMv8 axiomatic/silicon weak-memory qualification |

---

## Seventh Pass — Prior Assessment (2026-12-12/13 at `2e7f46a32`)

**Keep the deployment boundary at experimental per-process interposition.**
The implementation follow-up below supersedes the earlier fixture, healing
and smoke counts. The promise table reflects the new results for L1,
healing and fixture execution. The dated audits retain their original
measurements.

**Implementation follow-up, December 12 ET.** The RCH release library
`36e409b7276c0c07…` passed the 28 healing cases. Harness `b51ffb8ec43ce88d…`
passed all 3,475 isolated executions across 132 fixture files, preserving
all case identities. Of those, 2,492 lack a usable host reference. The other
983 comparisons still need independent provider verification. The passing
count predates the independent error checks in VR.74.

The same library matched all 352 required output comparisons in a fresh
preload run. The default 2× limit failed on 12 hardened cases, with 350
passes and four optional skips. For the allocator workload without a timer,
three paired trials measured a median of 47.52× glibc wall time in hardened
mode. Keep VR.36 open. The raw report SHA-256 starts with `c334bf6146c0a41a`.
The separately checked historical L1 report still refers to a different
run. The replacement check now exits unsuccessfully on that disagreement.

**Release follow-up, December 13 ET (VR.74 and VR.75).** The rebuilt
x86-64 library `e56ce81a675a4ea3…` passed all 28 deployed healing cases
and 28 baseline ISA cases per emulated CPU (Nehalem and qemu64). The
default smoke gate matched all 352 required output comparisons and failed
14 hardened timing checks at the unchanged 2× limit. It recorded 348 passes
and four skips. Signal reentry during allocation took 32.18× host wall time.
Report SHA-256 starts with `f3cdcca2531d9b45…`. VR.36 remains open.

The host and release measurements distinguish the double and x87
`GLIBC_2.15` finite hyperbolic aliases. On glibc 2.43 the double entries
set errno on domain errors and poles while the x87 entries preserve it.
The old release disagreed in 32 of 48 checks per mode. The rebuilt one
matched all 48 per mode on result class and errno. Run
`bash scripts/check_errno_edge_report.sh --probe-finite "$so"` with the
release library to repeat this comparison. The Rust fixture executor's
f64 mapping alone cannot establish x87 behavior.

**Fixture follow-up at `939c0d4d2`.** Harness `07da850b9557d701…` ran all
3,475 isolated executions in both `verify` and `conformance-matrix`.
The runners agreed on 3,459 passes and 16 failures with no lost case keys.
The output-only baseline accepted all 16. Of the 357 nonzero error
expectations, 341 matched and 16 disagreed. All 129 previously unparsed
values now have observations, with 115 matches and 14 disagreements.
Another 70 zero-valued expectations were checked directly. The remaining
3,048 have no enforced errno assertion. The 2,492 missing host references
remain a separate limitation.

| Cases across both modes | Expected | Measured | Evidence to resolve |
|---|---|---|---|
| 4 unknown `strerror` values | EINVAL | Preserved | Host and preload agree for −1 and 9999 with initial errno 0 and 123. |
| 2 null XSI `strerror_r` buffers | EINVAL | ERANGE | The fixture omits length. The adapter supplies zero. Review the intended invalid-input policy. |
| 2 null-info `dlinfo` calls | ENOSYS | EINVAL | The native loader rejects null info before request dispatch. Review the obsolete stub expectation. |
| 8 finite domain cases | EDOM | Unchanged | Confirm the reference kind for `__acos_finite`, `__asin_finite`, `__acoshl_finite` and `__atanhl_finite`. Live host and preload agree on the tested inputs. |

The two XSI rows fail output and direct status. The other 14 fail only the
error check. No fixture or golden was regenerated. The old checked-in
matrix lacks typed observations for 425 report rows and conflicts with
16 fixture contracts. Generate the edge report from the same execution
as the matrix. The historical comparison remains red. Keep VR.74 and
VR.75 open for contract review and retained evidence.

**Review at `4354f092b` (VR.51, VR.74, VR.75).** Harness
`5887e07cbcfe9624…` and release `5776e3613041014b…` supersede the
measurements above. The XSI null-buffer policy now returns EINVAL before
checking capacity. A non-null buffer of size zero still returns ERANGE.
Only the candidate received invalid inputs. Both isolated runners agreed
on all 3,475 keys, with 3,461 passes, 14 errno disagreements and no
execution errors. The four unknown `strerror`, two `dlinfo` and eight
finite-alias cases in the table remain open. No fixture changed.

All 357 nonzero expectations and 111 zero expectations have thread-bound
measurements in the matrix and edge report. Of these, 454 matched. The
remaining 3,007 zero-valued rows across 1,096 symbols have no enforced
error assertion. This includes the null-file `posix_spawnp` cases that
check EINVAL as output. The 2,492 missing host references remain.
The historical matrix yields 490 failures across 3,350 edge rows.
It lacks 199 direct returns and 269 errno observations, conflicts with
16 current fixtures and reports six host parity failures. The live
matrix yields 14 failures across those same 3,350 rows. Keep VR.74
and VR.75 open. The 48 direct, isolated and report controls passed.

The expanded x86-64 finite probe checks eight double and x87 aliases
for result class, errno, FE_INVALID and FE_DIVBYZERO. The prior release
missed 24 of 96 comparisons in each mode. The new one matched all 96
in each mode. Nehalem and qemu64 each matched 28 native fixture runs.
The smoke report `0474fb0e7fc8b627…` matched all 352 required output
comparisons. It recorded 348 passes, four skips and 14 hardened timing
failures, including signal reentry during allocation at 31.31× host
time. The 2× limit still applies.

**December 13 follow-up (VR.72, VR.74, VR.75, VR.84).** Harness
`48282dedbbca64c6…` paired with the same release library checked all
3,475 executions in isolated verification and again in the matrix.
Both passed all 3,475. Reviewing the unknown-error, null-info and
finite-alias contracts resolved 14 mismatches without losing a pass.
Of the outputs, only two printed pointer addresses varied. All 357
nonzero expectations and 409 zero-valued expectations were checked.
The remaining 2,709 have no enforced error assertion.

The 280 C23 bit-operation cases now compare 70 symbols against the
versioned `GLIBC_2.39` provider. Direct and isolated runs agree.
This leaves 2,212 executions without a host reference. Of the 1,263
with a comparison, 280 have the new provider and input checks. The
other 983 still need independent review.

The live matrix yielded 3,350 covered edge rows. Reversing it preserved
every result. Swapping the two `atoi_whitespace` traces invalidated
exactly two rows. Removing one execution left one gap. Each substitution
of a bit operation's provider, symbol version, input or observed result
invalidated exactly one row. A false claim that the provider was
unavailable also lost one row. The historical matrix still fails 788
checks across the same 3,350 rows. It lacks 199 direct returns and 553
errno observations, has 28 stale contracts and six host disagreements,
and omits two current identities. The historical gate stays open.

**December 13 byte ctype and fixture audit (VR.55, VR.72, VR.74, VR.84).**
Before `c9aa9ddb2`, the classifier symbols reduced glibc's bit masks to
truth values. A C caller saw 1 from `isalpha('A')` where the header gave
1,024 on x86-64. Comparing only truth values hid 1,832 raw mismatches
per mode across 22 symbols. Release `0ce54a4d3c25cf4f…` matched all
14,392 host calls per mode on native x86-64, Nehalem and qemu64. The
probe covered EOF and every byte, ordinary and explicit C-locale calls,
and starting errno values 0 and 123. This checks byte ctype in the C
locale. It does not qualify other locales or a standalone replacement.

The fixture executor now calls the ABI for byte ctype and checks the raw
return against a versioned glibc symbol before formatting a truth value.
The 74 ctype rows join 280 C23 bit-operation rows with replayable provider
and operand checks. Of 3,475 executions, 909 comparisons still need that
review and 2,212 have no host comparison. The live run checked all 357
nonzero error expectations and 483 zero-valued ones. The other 2,635
have no enforced error assertion. The historical matrix lacks all 74 new
observations, bringing its failures to 862 across 3,350 edges. No earlier
failure gained coverage.

The inventory gate could report success after its generator failed.
The retained snapshot counted 892 of 2,822 symbols (31.6%). A fresh
scan counts 1,066 of 4,480 symbols labeled Implemented or RawSyscall
(23.8%) across 132 files and 2,880 input cases. These counts measure
fixture presence. They do not establish execution or conformance.

With two copies of `ctype_ops.json`, both verification and the matrix
reported 148 passes for 74 distinct executions. Across 12 command
configurations, the previous harness accepted 34 of 36 inputs with
duplicate or overlapping identities. At `5d359d5d5` all 36 were rejected
before publication. All 36 valid controls passed, including disjoint
strict and hardened files. The full isolated run preserved all 3,475
identities and all 3,350 live report edges. Verification now separates
replayed, unverified and unavailable comparisons by family and mode.

The isolated runner at `5d359d5d5` timed out on a valid 32 KiB `memcpy`
fixture. The parent waited for exit while the child waited for pipe space.
At `6ea54499f`, both isolated commands returned the complete result within
the same 1,200 ms deadline. Both recorded an execution failure at 1 ms.
The tests also cover 1 MiB on each pipe, blocked stdin and an early exit.
The inventory gate at `932124ac8` requires a new report on every run.
It rejected twelve invalid corpora without giving partial coverage credit.

**POSIX execution evidence (VR.76).** The earlier report credited 74
of 79 obligations mapped to C programs when it had only Rust results.
For example, the Rust `asprintf_literal` case supplied evidence for
`fixture_stdio_printf`. Read `coverage_state` as related symbol support.
`requirement_state` requires all the specific cases in `test_outcomes`
to pass. To include a C run, pass both `--c-fixture-results` (the suite's
`results.json`) and `--c-fixture-library` (the actual preload library) to
`posix-obligation-report` or `traceability` from the repository root.
Keep the run directory intact for verification.

Harness `dcd824971c0df717…` used matrix `c2d65852846263a5…` and the
same 132 fixture files for all four reports. The Rust matrix alone
covered 465 of 544 mapped obligations. Adding just the printf run
raised that to 475. Each full C run raised it to 544, including 158
strict and hardened C test references. Traceability agreed on all
1,294 mapped tests and kept 420 related executions separate. Two GNU
`posix_spawn_file_actions_add*chdir_np` extensions left the denominator.
The family key now assigns three `dlopen` results to `dlfcn_ops` and
two to `loader_edges` even though both use `dlopen_nonexistent_strict`.
All 36 invalid receipt controls and 12 case substitutions were detected.

The denominator still needs review. Of 4,744 tracked symbols, 4,277
have no mapping. Three additional mapped names are harness scenarios
outside the support matrix. The symbol report counted 2,844 of 3,475
executions for implemented functions and raw syscalls. It excluded
567 host wrappers and 64 executions outside the matrix of supported
symbols. The errno report matched 3,350 executions, including 603 outside
that symbol report. Neither reported a failure. The separate historical
`conformance_matrix.v1.json` produced 359 covered obligations, 79 missing
executions and 106 failed obligations under the new checks. Its checked-in
524-row obligation snapshot still describes an older catalog.

At `89220064e`, seven fixture binaries imported all 78 required
fixture and symbol pairs, covering 75 distinct names. Compiling the
earlier sources at `77c3cea01` with the same check exposed 23 missing
imports across six programs. The math fixture alone had lost all seven
math calls. The stdio round trip now exercises both `fscanf@GLIBC_2.2.5`
and the header-selected `__isoc23_fscanf@GLIBC_2.38` on this host.
Release `0ce54a4d3c25cf4f…` passed 28 cases each on native x86-64,
Nehalem and qemu64. All 12 absent or wrong provider controls for stdio,
printf and math failed as expected. The report lists imports and
candidate exports separately. A passing program can still use indirect
calls, and the two symbol tables alone cannot identify their providers.

**Allocator stress (VR.86 and VR.87).** At `77c3cea01`, the native
runner checked [30 fresh processes](../../tests/conformance/closure_receipts/bd-reality-202609-lx578q.87/allocator.jsonl)
against release `0ce54a4d3c25cf4f…`.
Three checked the basic fixture. The other 27 ran the stress fixture on
the host and in both candidate modes, three times each with
`MALLOC_PERTURB_` unset, 85 and 170. Independent replay predicted 998
growths and two equal-size reallocations. All 27 matched the three-test
checksum `7534576072275484270`. The same release passed all 28 C cases
on each of [native x86-64, Nehalem and qemu64](../../tests/conformance/closure_receipts/bd-reality-202609-lx578q.87/isa.jsonl).

The old gate accepted a preload of `libm.so.6` that left glibc handling
allocations. Checking each binding rejected all 20 substituted runs and
kept all ten host controls. A wrong checksum, two tests reporting success,
a corrupt byte at offset 104 and the old unassigned extension filled with
`0x55` each failed [all 27 stress trials and both C suite modes](../../tests/conformance/closure_receipts/bd-reality-202609-lx578q.87/controls.jsonl). The ISA
gate also rejected an empty CPU list, a two-case subset and six identical
I/O failures. These runs check integrity. They supply no timing evidence
for VR.36 or VR.37.

**Healing replay (VR.51).** The old gate accepted an earlier report
when the harness was replaced with a successful no-op. Each probe now
echoes a fresh run ID. The gate checks the default, GLIBC_2.2.5 and
nonexistent GLIBC_0.0 lookups for `cfree` on x86-64 before running the
repairs. The gate and README command each passed the same 28 cases
including all four `cfree` rows. All 12 negative controls failed as
expected. The [retained case log](../../tests/conformance/closure_receipts/bd-reality-202609-lx578q.51/healing_oracle_gate.log.jsonl)
records elapsed subprocess time including startup. The
[negative controls](../../tests/conformance/closure_receipts/bd-reality-202609-lx578q.51/negative.jsonl)
separate resolver failures from missing or inconsistent evidence.

**What the source checks establish.** At `450996d92` the support check
validated all 4,744 classifications, with 1,205 linked to a fixture and 303
warnings. Six additional GCC declarations have no qualified configuration
in the semantic inventory. They bring the declared total to 4,750 and the
unknown count to 2,256. No classifications changed.

The replacement guard now checks each requested profile against a fresh
source graph. The three interpose figures below count different things.

| Scope | Observation |
|---|---|
| Direct scan of ABI modules | Zero matches under the direct-call rules |
| Same-symbol delegation census | 40 exported names and 54 call sites |
| x86-64 interpose graph, including helpers | 1,717 exports can reach 132 terminal host sites, including 58 raw resolver lookups |

Two of these lookups calibrate the resolver through `dlopen` and `dlsym`
at `resolv_abi.rs:8097,8100`. The guard flags them for review outside the
direct-call allowlist. Both standalone replacement graphs have zero
reachable host sites. A source graph cannot establish which providers a
running binary actually used.

At that revision the inventory kept all 21 direct libc references,
including 17 in Rust tests. One was allowed and three were blocked in
the debug build of `segment_mapping.rs`. The evidence ledger verified
24 entries. All 149 post-cutoff closure receipts passed. The separate
historical completion-artifact check failed.

**December 13 follow-up (VR.34).** Moving the resource-limit calls into
the isolated allocator test removed three blocked dependencies from the
debug library. The inventory now reports one allowed reference and zero
blocked ones. The math macro scan preserves declarations after comments.
All four host dependency graphs retain the prior export classifications.

The replacement check now agrees with the December 11 snapshot. The
declared level remains L1. Fresh qualification is **blocked** because
the snapshot enforced startup timing on 177 strict cases and zero hardened
cases. The December 13 run measured both modes and failed on 14 hardened
cases. Both runs exercised the same 174 shared workloads, three specific
to strict mode and one specific to hardened mode. A count alone let an
unrelated case replace a required one. The gate now checks each workload
by name and mode against the raw report and recalculates its timing ratio.
Of 19 isolated controls, the complete example passed, the explicit blocker
remained blocked and all 17 invalid examples failed.

Claim reconciliation counts all 264 host-backed symbols in 16
modules. Its zero errors establish consistency of the reported counts.
Promotion still requires the performance gate and all other obligations.

**Original assessment.**
The December 11 interposer ran all 17 selected workloads in both modes with
host-equivalent output. The replacement loader can already run a shell and a
SQLite transaction under specific library layouts. A fresh L1 qualification
is blocked. A general system replacement and L3 distribution remain unproven.

**Follow-up at `379fbc0f6`.** The largest uncertainty is now the quality of
the comparisons. Of 3,475 fixture results, 2,392 paired a skipped host call
with a positive parity flag. A deliberately incorrect errno expectation also
passed both verification commands. The 3,461 passes describe the checks
actually enforced. [The final work queue](#phase-5-refinement-and-implementation-queue)
lists the prerequisites for stronger claims. The intervening commit changed
the plan and tracker only.

The last smoke artifact predates the audited code at `2e7f46a32` by 11 commits, including
loader, TLS, unwind and ABI changes. The suite disk preflight
(`sbh check --need 20G`) returned critical pressure. No new build, Rust suite, package install,
fuzz campaign or 24-hour soak ran in this pass. Live results below apply to the
identified binaries. Source checks and tracked declarations are separate.
`VR` means `bd-reality-202609-lx578q` throughout this assessment.

### What works, what fails and what blocks promotion

1. **What works now?** Ordinary preload calls and some substantial standalone
   programs execute. The cross-architecture smoke rejects an incorrect provider.
   The proof verifier detects its six supplied mutants. Each result has a limited
   scope, detailed below.
2. **What fails?** A release check says PASS while its own report says fail.
   Four healing cases stop at symbol lookup. Verification reports fourteen
   fixture mismatches and can skip a malformed file with only a warning. Several
   ABI and configuration inventories disagree with the source.
3. **What blocks progress?** Fix evidence integrity first. Rebuild the same
   source for each supported profile, retain the provider and complete case
   list, then address observed behavior, latency and independent process
   ownership. A receipt for an earlier binary cannot certify a later one.
4. **Would completing the original queue finish the project?** No. At entry
   the 7,654 JSONL records comprised 7,622 closed, 14 open, nine in progress,
   five blocked and four tombstones. The open work addresses real bottlenecks
   in performance, proofs, standalone services, ARM and soak. The semantic
   milestone in VR.42–43 stops at 85%. Even at a fixed denominator of 4,744,
   4,033 classified rows would leave 711 unresolved. A classification alone
   says nothing about which implementation ran.
5. **What lacked explicit acceptance criteria?** The release check's exit
   agreement, compatibility-only healing lookup, input completeness, profile
   export reconciliation, final semantic coverage, reproducible seeds,
   independent decision replay and interactive tooling all needed specific
   tests. The work table below distinguishes new coverage from existing owners.

### Vision checklist

The status applies to the specific promise in each row. WORKING requires a
live successful execution within the stated scope. UNPROVEN leaves the question
open. The historical security program and dated audits below retain their
original scope.

| # | Promise and source | Status | Deciding observation |
|---|---|---|---|
| 1 | Run valid programs in both preload modes, DEPLOYMENT §Supported Deployment Model | WORKING for selected x86-64 binary | 34/34 comparisons match exit, stdout and stderr. Interposer still needs libc, libgcc_s and ld-linux. |
| 2 | Reproduce an L1 decision, README §Replacement-Level Promotion Gates | BLOCKED | The check and summary agree. The checked run omitted hardened timings. A paired run exceeded the limit in 14 cases. |
| 3 | Cover the exported ABI and versions, FEATURE_PARITY §Current Reality | PARTIAL | The matrix describes a union. Profile-only exports, data objects and helper functions need reconciliation. |
| 4 | Full POSIX and GNU behavior, AGENTS §Non-Negotiable Goals | PARTIAL | 2,494 full and 2,250 unknown semantic labels. Only 1,205 matrix rows link to fixtures. |
| 5 | NIS wire semantics, README line 3586 | STUB for 31 helpers | Rust AST search found 31 `xdr_stub!` calls. `unistd_abi.rs:12372` returns false unconditionally. The matrix describes that behavior for `xdr_domainname` under Implemented. |
| 6 | All fourteen healing scenarios in both modes, README L1 | WORKING for selected x86-64 binary | 28/28 pass, including four `cfree` rows. All 12 negative controls rejected. |
| 7 | Fixture-based conformance and traceability, AGENTS §Testing & Conformance Workflow | PARTIAL | 3,475/3,475 pass current checks. At most 1,263 have host comparisons. The historical matrix lacks evidence required by the current verifier. |
| 8 | Path-specific TSM, allocation integrity, quarantine and per-thread cache, AGENTS lines 506–610 | PARTIAL | Arena, generations and owned cache paths exist. Strict, bootstrap and signal paths differ. No stale-pointer identity after address reuse. The healing suite tests a subset. |
| 9 | Deterministic decisions and replay, README lines 2224–31, 2968, 3357–67 | UNPROVEN | Static row validation and card comparison do not demonstrate replay from inputs in a second process. |
| 10 | Compact, causal runtime policy and formal guarantees, PROPOSED_ARCHITECTURE §3 | PARTIAL | Four of 24 obligations discharged in the binder. Finite checks and six rejected mutants succeeded. The other twenty remain deferred. |
| 11 | Strict <20 ns, hardened <200 ns and workload limits, AGENTS §Performance Targets and README L3 | PARTIAL | Small calls can fit the absolute budgets. Recorded startup outliers and live hardened/strict ratios still exceed 2×. |
| 12 | Bounded benefit in real applications, security program below | UNPROVEN for this revision | Previous workload-specific bundles do not cover the new binaries. Retain the four-arm comparison, revocation test and negative outcomes. |
| 13 | Own startup, allocator, threads, TLS, unwind and FILE, README L2 | PARTIAL | Real standalone programs run. Strict preload still allows allocator fallback. C++ unwinding, cancellation, foreign streams and complete lifecycle coverage need separate tests. |
| 14 | Native locale, resolver, NSS and codec coverage, README L2 | PARTIAL | Localhost and one iconv conversion worked under preload. Native backend, fork, plugin and codec closure remain open. |
| 15 | Load unmodified programs without host glibc, README L2 | PARTIAL | dash and GNU tools work. SQLite depends on libm selection. System echo and cat still fail. |
| 16 | x86-64 baseline and AArch64 parity, README L3 | PARTIAL | Both QEMU AArch64 modes passed 48 checks. This covers preload only. No new baseline ISA or standalone ARM run. |
| 17 | Installed package and 24-hour stability, README L3 | UNPROVEN | Freshness checks reject the available standalone candidate. No qualifying package or soak result here. |
| 18 | Bounded unsafe surfaces, AGENTS §Unsafe Code Policy | PARTIAL | Harness forbids unsafe, core and membrane deny it by default. The 425 core exemptions reconcile when the combined lint attribute at `math/mod.rs:58` is included. This count cannot verify each invariant. |
| 19 | Companion tooling and interactive triage, PROPOSED_ARCHITECTURE §5 | PARTIAL | Real ftui deltas and Lab replay paths exist. Static dashboards leave the interactive parity, timing and repair workflow unverified. |
| 20 | Directed fuzz coverage, README lines 2247 and 2327 | PARTIAL | 66 targets and 66 populated local corpus directories. Only 39 targets have a same-name tracked corpus. |
| 21 | Auditable release and closure, README §Test Type Glossary and AGENTS §Work-Graph Discipline | PARTIAL | Ledger and closure checks pass within their scope. The historical closure discrepancy below survives both. |

### Evidence and reproduction

#### Release integrity comes first

At both `d4bd189c0` (cited by VR.34 and VR.35) and the audit revision,
`tests/conformance/replacement_levels.json` uses `20261126T060600Z-a981c3c1`
for `hardened_smoke_battery`. The smoke summary uses `20261211T232700Z-rc34`.
The script and those two inputs are unchanged between the revisions. The
retained December 11 18:51 ET `replacement_levels_l1_gate.report.json` records
failure. The 18:52 `rc26_hygiene_ci_gate.log.jsonl` records a pass for that
gate. The following replay reproduced the discrepancy with new output paths.

```bash
out=$(mktemp -d "$PWD/target/reality-check.XXXXXXXX")
FLC_REPLACEMENT_LEVELS_REPORT_PATH="$out/levels.json" \
FLC_REPLACEMENT_LEVELS_LOG_PATH="$out/levels.jsonl" bash scripts/check_replacement_levels.sh
jq '[.status,.objective_gate_status,.summary.script_failure_count,.script_checks[-1]]' "$out/levels.json"
python3 scripts/claim_reconciliation.py
```

The script exits 0 and prints PASS. The report says `fail`, objective `pass`,
one of eight checks failed. Reconciliation exits 1 with
`replacement_level_smoke_evidence_stale`. The comparison at lines 942–973
works. The exception handler at 1379 only records an error before any other
check exists. The writer at 1408–1529 computes status without returning it to
the shell's failure count. **VR.34 and VR.35 reopened for this discrepancy.**
Preserve the other executed results. At audit entry `check_closure_gate.sh`
reported POST_PASS=144, POST_FAIL=0 and `check_evidence_ledger.sh` verified
21 entries. Neither success settles the L1 consistency question.

The correction must keep every previously failing input red and additionally
reject skipped checks, late exceptions and mismatches. Compare the sets of
accepted and rejected cases before and after the change. A coherent declaration
that a level is blocked can be valid metadata. Promotion must still fail.

#### Artifact identities and scope

| Executed file | SHA-256 | Scope |
|---|---|---|
| `target/release/libfrankenlibc_abi.so` | `b0240ce6168b4f979f63a66daeb8fe17f82d685e14f2a8eb9b6db3e41f469600` | Matches December 11 summary at `4dc2b366b` |
| `/data/tmp/cargo-target/debug/harness` | `a320455765c760b2aad44a14afeb81823f43cbc19a63a7f8b657083323b24cdb` | Retained runner, no fresh build identity |
| `target/standalone_rc5/ld-frankenlibc.so` | `425e56378e03c0c3edcb733202afaff28977eccadbd4d433e89db9d1e34db81b` | Experimental loader |
| `target/standalone_rc5/libfrankenlibc_replace.so` | `1d1a5a1aff4dfaaa72f929c51b84bd56ec7432cc82aafa0e7223d84dbc8c671f` | No matching provenance sidecar |
| `target/aarch64-unknown-linux-gnu/release/libfrankenlibc_abi.so` | `2980cc31ac9c3e3d5f703d57ffc7a3f4d22502327f23e52b62bed7142e0d26c6` | QEMU user-mode preload only |

These are local artifacts, with no expectation that a checkout contains them.
For independent qualification build the relevant profiles once on a healthy
RCH worker, record source and binary identities and rerun the actual probes.
The snippets below share the fresh output directory above.

#### The healing and fixture failures have different causes

```bash
run="$PWD/target/ld_preload_smoke/20261211T232700Z-rc34"
so="$PWD/target/release/libfrankenlibc_abi.so"
h=/data/tmp/cargo-target/debug/harness
FRANKENLIBC_HEALING_OUT_DIR="$out/healing" FRANKENLIBC_HARNESS_BIN="$h" \
FRANKENLIBC_HEALING_LIBRARY="$so" FRANKENLIBC_HEALING_PROBE="$run/allocation-integrity/fixture_malloc" \
  bash scripts/check_healing_oracle.sh --verify-only
"$h" verify --fixture tests/conformance/fixtures --report "$out/fixtures.md" --isolate
mkdir "$out/mixed"
ln -s "$PWD/tests/conformance/fixtures/ctype_ops.json" "$out/mixed/good.json"
ln -s "$PWD/README.md" "$out/mixed/bad.json"
"$h" verify --fixture "$out/mixed" --report "$out/mixed.md" --isolate
```

* **Healing** returned 1. Twelve strict valid controls and twelve hardened
  injections passed. Both `double-free-cfree` and `foreign-free-cfree` in each
  mode stopped at provider lookup. The other retained `target/conformance/healing_probe`
  reproduced this. `fixture_malloc.c:26–33` uses unversioned lookup.
  `dlfcn_memory.rs:790–795` and `dlfcn_native_memory_test.rs:2602–2618` preserve
  version-only lookup. On this x86-64 host, default lookup and GLIBC_2.34
  failed. GLIBC_2.2.5 resolved to the expected host or candidate via
  `dlvsym` and `dladdr`. Fix the probe. No repair outcome was observed for
  these cases. README line 1056 also omits required `--library` and `--probe`
  arguments and exits 2.
* **Isolated fixtures** returned 1. All seven discrepancies repeat in both
  modes. The adapter in `crates/frankenlibc_conformance/src/lib.rs` calls Rust
  ABI functions directly. This run cannot establish a deployed ABI regression.

| Adapter and fixture | Observed | Independent discriminator |
|---|---|---|
| Lines 24092–97, `stdio_libio_wave01.json` | `_IO_seekoff` and `_IO_seekpos` returned 6 instead of 2 and 3 | After writing abcdef, host glibc 2.43 and both preload modes returned 6 with mode 0 and 2/3 with mode 3. `stdio_abi.rs:23991–24023` treats zero as a position query. Preserve both tests. |
| Line 22931, `unistd_process_filesystem_wave07.json` | `encrypt` changed the block expected to remain unchanged | `unistd_abi.rs:10318` invokes DES. Check independent known answers and inverse behavior before changing any expectation. |
| Line 30629 and siblings, `wchar_locale_encoding_wave01.json` | Four C23 wide integer conversions using a null locale returned 0 and consumed 0 | A valid C locale yielded 77 and consumed 3 for `__isoc23_wcstol_l("+77z")` on host and both preload modes. Test all four widths separately from candidate-only invalid-handle policy. |

* **Mixed directory** printed a skip for bad JSON and passed 74/74 with exit
  0. `crates/frankenlibc-harness/src/bin/harness.rs:1711–1735` drops directory
  errors and skips parse failures. Count inputs before parsing and require
  agreement of expected, parsed, rejected and executed sets. No fixture or
  golden was changed by this assessment.

#### Source classification, exports and proofs

* The December 11 matrix has 4,071 Implemented, 409 RawSyscall, 264
  WrapsHostLibc and zero explicit Stub or GlibcCallThrough. The 94.4% figure
  measures label membership. Of the 4,744 names, 3,539 lack a fixture link.
  The status counts, semantic labels and executed tests have different
  denominators. A search for `todo!()` misses every macro-generated XDR stub.
* `readelf -W --dyn-syms` on the matched interposer gives 4,808 defined
  GLOBAL/WEAK entries excluding ABS, 4,775 base names after stripping versions.
  Intersection with the matrix is 4,721. Investigate 23 matrix-only names
  including standalone unwind and 54 ELF-only names. The latter comprise
  50 `_thread_db_*` objects and four helper names, `wcsstr_fused`,
  `x2y2m1_f128`, `fd_decimal_into` and `spawn_valid_fd`. Inspect the release
  attributes at `wchar_abi.rs:2321`, `math_abi.rs:18525`, `stdio_abi.rs:19823`
  and `process_abi.rs:2142`. Preserve the version/default bit, kind, binding
  and target for the actual comparison.
* Since that binary, `version_scripts/libc.map` gained `__eqtf2`, `__getf2`,
  `__letf2`, `__udivmodti4`, `__udivti3` and `__unordtf2`. Check the
  unsuffixed POSIX spawn chdir/fchdir actions too. `audit_abi_exports.py`
  and `generate_host_delegation_census.py --check` passed their source checks
  (40 symbols and 54 call sites in the census). The support maintenance
  generator rejected stale ABI provenance, semantic inventory reported ten
  errors including nine line markers, and runtime environment inventory drifted.
* `scripts/gentoo/proof_binder_validator.py --dry-run` accepted all 24
  metadata records. `docs/proofs/mechanized/verify_core_proofs.py` executed 1,017,312 assertions
  and rejected 6/6 supplied mutants for PO-09 and PO-22 through PO-24.
  This supports the bounded models. Independent solver execution, memory-model
  exploration and Rust binding still need VR.40–41. Keep the 20 deferred rows
  visible until their specific obligations run. All 20 point to
  `bd-e4phe.2`, which records an explicit owner deferral. Preserve that
  decision. The ten-of-24 milestone in VR.40–41 would still leave up to
  14 unresolved. Track the residual set separately under VR.70–71.

#### Workload and timing results

The retained `$run/abi_compat_report.json` contains 366 cases. There are 179
strict and 183 hardened passes, no failures or xfails and four optional skips
(redis-cli and nginx in each mode). The check flags matter more than the count.

| Mode | Parity required | Startup timing required | Recorded startup ratios over 2× host |
|---|---:|---:|---:|
| Strict | 177 | 177 | 0 |
| Hardened | 175 | 0 | 14 |

The tracked summary says startup latency was enforced in both modes. Raw rows
contradict that sentence. `scripts/ld_preload_smoke.sh:36–42` defaults to
strict timing. Separate deployed overhead budgets remain mandatory. The
large recorded ratios include page-boundary memchr (6.083×) and fork
from a threaded parent (4.562×). Signal reentry took 2.006 s against
38.277 ms (52.414×). That stress case changes the handler workload across
providers. Exclude it from equal-work rankings and retain the stress gate.

For the fresh preload comparison each arm ran echo, ls, Python with SQLite
and math, getent localhost, iconv, and the retained fixtures for static mutex,
robust pthread, stable qsort, guarded setjmp, long double, iconv flags, libm
special values, GNU regex, C++ runtime, malloc, small stacks and argp. All
exited 0 with matching output. This observes program behavior. It cannot
identify every symbol provider in those programs.

For the separate microbenchmark, rotate host glibc 2.43, strict and hardened
within one invocation on CPU 0. Use the provider-checked
`$run/deployed-overhead/fixture_membrane_access` with provider `host` or
`$so` and arguments `benchmark OP 16 200000`. Discard one warm-up per arm.
The entries are medians of seven batch means in ns/call.

| Operation | Host | Strict | Hardened | Hardened / strict |
|---|---:|---:|---:|---:|
| strlen stack | 2.22 | 3.91 | 13.47 | 3.45× |
| strlen heap | 2.66 | 4.58 | 20.29 | 4.43× |
| memcmp stack | 2.53 | 4.13 | 21.48 | 5.21× |
| memcmp heap | 2.37 | 3.85 | 17.13 | 4.44× |

These are complete call times for 16-byte inputs. They neither isolate the
validator nor estimate p99. All four median ratios exceed the README L3
2× target on this sample. For qualification, retain each paired trial,
compare like workloads and providers, rotate order, distinguish startup from
steady state and apply the existing noise, regression and replication gates.
No performance win is banked.

#### Standalone execution changes the diagnosis

The retained loader and replacement each have zero DT_NEEDED entries.
The dependencies of the **program** still determine what enters its process.
The following diagnostic uses only private symlinks in a fresh directory.

```bash
pair="$PWD/target/standalone_rc5"
mkdir "$out/libc" "$out/libm"
ln -s "$pair/libfrankenlibc_replace.so" "$out/libc/libc.so.6"
ln -s "$pair/libfrankenlibc_replace.so" "$out/libm/libm.so.6"
for mode in strict hardened; do
  env -i LC_ALL=C FRANKENLIBC_MODE="$mode" "$pair/ld-frankenlibc.so" \
    --library-path "$out/libc" /usr/bin/dash -c \
    'printf "%s\n" "$((40+2))"; while read line; do printf "%s\n" "$line"; done < /proc/self/maps'
  env -i LC_ALL=C FRANKENLIBC_MODE="$mode" "$pair/ld-frankenlibc.so" \
    --library-path "$out/libm:$out/libc" /usr/bin/sqlite3 :memory: \
    'create table t(x); begin; insert into t values(3),(2),(1); commit;
     select count(*),sum(x),min(x),max(x),sqrt(16) from t; pragma integrity_check;'
done
```

| Library search | Observed in both modes without LD_PRELOAD |
|---|---|
| Replacement libc only | dash printed 42. Its only mapped shared libraries were the replacement and loader. GNU echo, cat, head, wc, sort and sum matched the host on small inputs. |
| Same layout with SQLite or system echo/cat | Exit 127, unresolved `_rtld_global_ro`. The loader's list includes system libm, which imports that GLIBC_PRIVATE name. |
| Replacement also selected for libm | SQLite exited 0 with `3\|6\|1\|3\|4.0` and `ok`. A separate sample of the live process waiting for SQL showed readline, tinfo, zlib and SQLite libraries, with no system libc, libm or ld-linux mapping. |
| Same two aliases with system echo/cat | Exit 1. Both rejected a mismatch between the utility and the executable name of the explicitly invoked loader. Preserve that check. |

This narrows the next experiment to dependency selection, versioned math
exports and the installed interpreter path. The alias is a diagnostic only.
Inspect providers after dynamic loads and during teardown too. A single
mapping snapshot cannot rule out transient dependencies. Running
`check_soak_artifact_freshness.sh` with this replacement returned
`artifact_provenance_missing` and `stale_artifact`. No soak credit.

The retained `distribution_packaging_contract.report.json` is a pass at
`a981c3c1a`. Its installed-prefix assertions inspect file, nm and readelf.
`dpkg-deb --contents` shows the replacement library and README.Debian.
The installed ELF in that isolated root hashes to
`68e85ac2f53d7ea0eb5e6fa61cade3356d8207ad06fcc7c545c627b0953e81dd`.
The package lacks the December loader. No matching system package was
registered on this machine and the configured origin advertised no tags.
There is no basis here for calling the experimental pair a shipped release.

For ARM, the retained `target/conformance/aarch64-smoke/20261126T151016Z-612554/smoke`
ran under `qemu-aarch64 -L /usr/aarch64-linux-gnu` with guest LD_PRELOAD,
FRANKENLIBC_EXPECT_LIBRARY and FRANKENLIBC_MODE set. Each mode passed 48
checks with 26 providers and fortify level 3. Removing guest preload while
retaining the expected library failed on malloc with exit 3 in each mode.
Keep TCG evidence separate from hardware ordering guarantees.

#### Repeatability and tooling

* `harness regime-matrix` with scratch `--golden-dir` and `--ablation-output`
  reproduced six 512-step JSON files and the 70-module report byte for byte
  twice. Supplying the preexisting smoke snapshot also reproduces the checksum
  manifest. In `kernel_snapshot.rs:624–690` four grouped arms run for each
  regime and mode. The table labels 14 drivers and 56 advisory modules.
  Group differences cannot establish 70 independent causal effects.
* In the benign core arm both modes escalated 21/512 times and de-escalated.
  The full observer arm escalated 505/512 strict and 512/512 hardened,
  including 384 hardened repair decisions. Observe actual effects separately.
  `check_runtime_evidence_replay_gate.sh` passed four records and five
  negatives. `runtime_math/evidence.rs:2004` compares supplied cards, records
  and expectations. A fresh process must compute a result without seeing the
  expected answers to demonstrate the stronger replay promise.
* The CLI inventory script passed 268 tracked gates. Comparing `harness --help`
  against `subcommand_name` in 68 manifests revealed a set mismatch despite
  68 visible commands excluding help. `regime-matrix` lacks a matching
  manifest and `conformance-matrix-case` is internal. Keep
  `diff.rs`, `asupersync_lab_replay.rs` and the noninteractive exports in
  `observability_dashboard.rs` when adding interactive inspection.
  The retained binary's `tooling-contract` enabled both companions.
  `check_tooling_dependency_boundary.sh --validate-only` passed seven
  feature-path checks and reported zero runtime dependency leaks.
* `check_fuzz_corpus_quality.sh` passed with local inputs (66/66 directories,
  93 warnings). Against the same revision's tracked target sources, corpora
  and manifest alone it failed (39/66 directories, 131 warnings, 54 errors).
  Each of 27 absent corpora triggered both missing-directory and minimum-count
  errors. Both runs reported 22 readable seed sets and 19 parser signals.
  A filename alone cannot demonstrate that the parser reaches a branch.

```bash
mkdir "$out/tracked"
git archive 2e7f46a32 -- crates/frankenlibc-fuzz/fuzz_targets crates/frankenlibc-fuzz/corpus \
  tests/conformance/fuzz_corpus_quality.v1.json | tar -xk -C "$out/tracked"
bash scripts/check_fuzz_corpus_quality.sh --report "$out/local.json"
bash scripts/check_fuzz_corpus_quality.sh --repo-root "$out/tracked" \
  --manifest "$out/tracked/tests/conformance/fuzz_corpus_quality.v1.json" --report "$out/tracked.json"
```

### Execution plan and ownership

The five deliverables in `PLAN_TO_PORT_GLIBC_TO_RUST.md` require a dual-mode
ABI, explicit safety and policy boundaries, behavioral coverage, reproducible
tooling and a release dossier. `PROPOSED_ARCHITECTURE.md` §3.6 allows bounded
interposition claims and requires full-family closure for promoted replacement
surfaces. Use that distinction to keep individual results useful while the
larger project remains incomplete.

**Start with VR.34.** Reconcile the actual smoke inputs, then propagate the
decision through VR.48 → VR.35 → VR.49. In parallel start the independently
ready export, healing and fixture work. VR.34 and VR.35 are reopened.
VR.48–71 are 24 new issues, each implementation paired with an independent
test task. Existing owners retain the ongoing runtime work. The sizes below
describe scope, not delivery dates. S is a localized correction, M spans a
tool and its consumers, L crosses subsystems and XL requires multiple
families, platforms or sustained qualification.

| Priority / size | Goals | Work and test owners under VR | Required result and control |
|---|---|---|---|
| P0 / M | 2, 21 | .34 → .48 → .35 → .49 | Repair the mixed evidence and propagate late failures. A matching run goes green. Same totals with an older run ID, a partial report or a shell/JSON disagreement must fail. |
| P1 / S | 6 | .50 → .51 | Correct versioned lookup and README invocation. Prove 28/28 exact case IDs, provider, action and effect. Wrong version or absent preload must fail at lookup. |
| P1 / L | 3, 18 | .52 → .53 | Join source, maps, ELF, versioned consumers and env metadata per build. Reject visibility, default-version, data-object and ABI drift. Review unsafe exemptions structurally, including combined lint attributes. |
| P1 / M | 7 | .54 → .55 | Reject lost inputs, independently adjudicate the seven contracts, then run all modes. A corrupt sibling, duplicate ID or timed-out child cannot produce a complete result. |
| P1 / L | 9, 10 | .56 → .57 | Replay held-out traces in a fresh process. Mutate recorded answers together and require recomputation to expose the first divergence. |
| P1 / XL | 4, 5 | .42 → .43, then .58 → .59 after .53 and .55 | Keep the 85% milestone. Derive remaining work from required spec obligations and versioned exports. Require per-mode behavior and reject constant returns, host substitution and lost requirements at fixed totals. |
| P2 / M | 20 | .60 → .61 | Supply compact reproducible directed inputs for every target. Run tracked-only inventory, parser and bounded fuzz execution. Reject local-only seeds and empty callbacks. |
| P2 / M | 6, 19 | .62 → .63 with .51 | Compare parser, help, contract and real examples. Fail a same-count command swap. Check empty and pre-seeded regime output directories. |
| P3 / M | 19 | .64 → .65 | Add interactive parity, cost and repair drill-down in the optional harness UI. Drive the terminal and compare displayed evidence to raw records. Preserve machine output. |
| P1 / XL | 8, 12, 18 | .52 → .66 → .67 with .51 | Account for every sensitive path, including early exits, signal, fork and native threads. Require independent observables for each protection and detect deliberately missing validation. |
| P1 / L | 1, 2, 21 | .49 + .53 + .55 + .63 → .68 → .69 | Bind admission to one source and the actual profile-specific providers. Independently recompute eligibility and reject mixed builds, truncated runs and zero matched tests. |
| P2 / L | 9, 10 | .40 → .41 → .70 → .71 | Verify executed solver and concurrency witnesses, then reconcile every residual obligation. Missing tools, weakened hypotheses and broader claims must be detected. |
| P1 / XL | 1, 11 | .36 → .37 and `bd-2g7oyh` | Profile signal reentry, fork, strings, malloc and stream workloads. Require both-mode enforcement, paired incumbent trials and explicit losses. Missing hardware counters remain blocked under `bd-counted-instruments-blocked-ql5i1h`. |
| P1 / XL | 13–15 | .6, .6.1–3, .6.16 → .6.17 | Start at `tools/ld_frankenlibc/src/main_image.rs` and native runtime boundaries. Require CRT/TLS order, C++ exceptions, cancellation, FILE lifecycle, codec and resolver parity, actual installed consumers and dependency traces. Fail wrong providers. |
| P1 / XL | 16 | .6.18 → .6.19 | Execute owned unwind, TLSDESC, context switching, setjmp and vector calls in the required ARM families. Retain the wrong-provider control and x86 baseline ISA checks. |
| P2 / XL | 12, 17 | .46 → .47, `bd-38x82.4` | Preserve the bounded four-arm application protocol below. Verify three relocated bundles, revocation and an uninterrupted 86,400-second run with workload, memory, descriptor and thread accounting. Reject shortened evidence. |

### Promotion and stopping rules

1. **Freeze the expected sets before running.** Key results by obligation,
   artifact, provider, mode, version and case ID. Count missing, duplicated,
   unexpected, failed and explicitly excluded entries separately. Coverage
   is the intersection with independently declared requirements. Removing a
   requirement or adding a duplicate pass cannot improve it.
2. **Keep the oracle independent.** For valid inputs compare return, errno,
   bytes and side effects with a real reference. Use known answers or a
   declared candidate-only policy for inputs outside the reference contract.
   Replay consumes the initial state, external observations and ordering.
   Keep expected outputs out of the replay process. Record gaps in sampling
   or ordering as unobservable. A finite history cannot establish a universal
   theorem.
3. **Make timing decisions on paired samples.** Keep profile, CPU, call size,
   incumbent, environment and measurement unit fixed per comparison. Use
   paired log ratios for multiplicative changes and retain absolute costs
   separately. Report uncertainty, worst slices and the original gate
   thresholds. A batch median cannot establish a tail bound. A repeated-look
   alarm needs a justified false-alarm model under the actual stopping rule.
4. **Require a reproducible handoff.** Each test owner records the exact
   command, source, toolchain, profile, artifact hashes, trace ID, case,
   expected and actual outcome, exit, duration and first failing field.
   Preserve structured JSONL, a compiled run with a nonzero pass count, independent
   negative controls and the verification-matrix receipt. Use local /dsr and
   RCH under the current repository policy. VR.14 remains a blocked historical
   runner request outside this path.
5. **Keep the decision scoped.** VR.9 consumes .41, .43, .57, .67 and .69
   alongside its existing workload, package and soak gates. Publish the L1
   decision independently of L2 and L3. Full parity, clean corpus, interactive
   tooling and proof claims additionally require their own .59, .61, .65 and
   .71 evidence. No level is promoted by this planning pass.

### Tracker at the end of the first December 12 review

The exported graph contains 7,678 records, with 40 open, nine in progress,
five blocked, four tombstones and 7,620 closed. The database and JSONL counts
agree. `br --no-db ready` returned VR.34, .36, .50, .52, .54, .56, .60,
.62 and .64. The top three `bv` picks are .34, .52 and .50. The new issues
without prerequisites are intentional starting points. Each has a parent
and a downstream test. The active graph and the graph including archived
records both returned zero cycles from `br dep cycles`. The large-graph cycle
calculation in `bv` was skipped, so its empty cycle array adds no evidence.

### Phase 1 follow-up findings at `379fbc0f6`

**How to read the evidence.** The README and both governing AGENTS files
define the current operating rules. The port plan, proposed architecture,
feature parity and deployment documents define the deliverables and their
limits. A filename inventory of tracked Markdown matching plan, spec,
design, architecture, vision or roadmap returned 27 paths. Seven are
preserved copies under `tests/conformance/closure_receipts`. Comparing the
older port plans with the active one shows why a historical L0 or L1 label
cannot establish the level of the binary under review.

The stdio replacement plan informs goals 4 and 13. The runtime evidence
architecture separates recording from offline recovery in goal 9. The
controller designs inform goal 10. Several still say design-only while
`runtime_math/mod.rs:1443–1503` names implemented controllers. Check the
observer and decision branches before inferring their effect. The sandbox
design informs the bounded application work in goal 12. Historical timing
cards and archived receipts are useful controls for regression tests.
Only a current execution can establish present behavior.

The 54 active issues at entry included 40 open, nine in progress and five
blocked. A second review compared the numbered goals with the titles,
descriptions, acceptance criteria and notes in that active set. Historical
receipts establish the version and scope of an earlier result. They cannot
replace a missing current test.

| Goals | Would that queue suffice? | Evidence and remaining gap |
|---|---|---|
| 1, 2, 21 | Partly | VR.34–35, .48–49 and .68–69 can enforce consistent releases. Agreement among reports can still propagate false parity or errno evidence. |
| 3, 18 | Yes for the stated review | VR.52–53 cover versioned profiles and exemptions. Require a real consumer per profile. No fresh build ran. |
| 4, 5, 7 | Partly | VR.42–43, .54–55 and .58–59 cover the intended behavior. NO_BEAD for the specific host, errno and C execution accounting defects below. |
| 6, 8 | Yes for the bounded probes | VR.50–51 and .66–67 require versioned resolution, effects and path-specific bypasses. Keep the four failed lookups red. |
| 9, 19 | Partly | VR.56–57 and .62–65 cover replay and tooling. NO_BEAD for discarded extra input in the replay classifier. |
| 10 | Partly | VR.40–41 and .70–71 cover proof evidence. NO_BEAD for the live discrepancy between the monitor specification, alarm accounting and production implementation. |
| 11 | Partly | VR.36–37 cover the slow cases. NO_BEAD for the comparator doing different work in the signal handler. |
| 12, 17 | Yes for qualification decisions | VR.46–47 and .6.17 require relocated application evidence, package execution and a full soak. A negative decision remains possible. |
| 13–16 | Yes for the named programs and architectures | VR.6.1–3 and .6.16–19 cover the current probe set. Broader compatibility still requires the semantic work in goal 4. |
| 20 | Yes for seed reproducibility | VR.60–61 have the clean-input control. A finite fuzz campaign cannot establish absence of defects. |

#### Independent reference coverage

The retained runner executed `conformance-matrix --mode both --isolate
--fail-on-mismatch` on all tracked fixtures. It exited 1 with 3,461 passes,
14 failures and zero execution errors, matching `verify`. Both commands
also returned 0 for 74 valid rows alongside a malformed sibling. The two
CLI readers skip invalid files at `harness.rs:1722–1730` and `6326–6334`.

The `verify` Markdown and the matrix agree on all 3,475 verdicts and
parity flags after joining their unique trace IDs without the command
prefix. Only the matrix shows the skipped host value. Agreement between
these readers is insufficient to establish the independence of their source.

| Disjoint row class | Strict | Hardened | Total |
|---|---:|---:|---:|
| Host output SKIP, parity true | 1,207 | 1,185 | 2,392 |
| Undefined host behavior (UB) | 2 | 8 | 10 |
| Unsupported host long-double oracle | 2 | 0 | 2 |
| Legacy RPC with candidate output copied to the host field | 44 | 44 | 88 |
| Remaining candidates for independent comparison | 737 | 246 | 983 |
| All rows | 1,992 | 1,483 | 3,475 |

At most 983 rows (28.3%) survive these four exclusions. They span 36 of 94
families and 207 of 1,223 distinct fixture symbols. Only 120 symbols remain
in both modes. Actual independence still needs provider and input evidence.
In particular, none of the fourteen failed rows ran the host oracle. Six
hardened UB cases and two strict unsupported-oracle cases account for all
eight false parity flags. Neither the true nor false flag count estimates
valid-input compatibility.

The causal path is concrete. `frankenlibc_conformance/src/lib.rs:3949`
constructs SKIP with true parity. Lines 1706–1721 document RPC's intentional
local contract and copy the implementation output into the host field for
the non-`get_myaddress` cases. In `frankenlibc-harness/src`, `runner.rs:84–126`
and `conformance_matrix.rs:280–306` forward those values.
`verify.rs:246–252` counts the presence of either boolean as oracle coverage,
and `report.rs:794–837` counts true as agreement.

#### Return values and errno at the December 12 audit baseline

The actual `errno-edge-report` counted 357 nonzero expectations. It marked
all 357 covered, including 129 with no parsed errno and two with a conflicting
number. Both `isatty(-1)` cases expect EBADF (9). In separate processes,
host, strict and hardened returned 0 and set errno to 9, measured with
`ctypes.CDLL(None, use_errno=True)`. The adapter at `lib.rs:21151` retains
only the return category. `report.rs:1546` and `1767` parse the number 0
from the output, and `classify_errno_edge_failure_kind` at line 1831 treats
a passing status as covered before comparing errno. The other 226 equal
numbers still need direct measurement.

For a falsifying control, use only `errno_set_read_roundtrip` from
`errno_ops.json` in a scratch directory. Keep set value and expected output
at 22. Change only expected errno to 33. Both `verify` and
`conformance-matrix --fail-on-mismatch` exited 0 with 2/2 passes.
The edge report printed expected 33, actual 22 and covered in each mode.
This proves an error in the acceptance logic. The live isatty observation
argues against changing that libc implementation to satisfy the report.

#### Three reports over one execution

The following commands use an empty output directory and the retained
harness identified above. Preserve the matrix exit even when generating
diagnostic reports after a failure.

```bash
matrix_rc=0
"$h" conformance-matrix --fixture tests/conformance/fixtures --mode both --isolate \
  --output "$out/full-matrix.json" --log "$out/full-matrix.log" --fail-on-mismatch || matrix_rc=$?
for report in posix-obligation-report posix-conformance-report errno-edge-report; do
  "$h" "$report" --conformance-matrix "$out/full-matrix.json" --output "$out/$report.json"
done
printf 'matrix exit %s\n' "$matrix_rc"
```

| Report | Observed | Interpretation |
|---|---|---|
| POSIX obligations | 541 of 546 covered, five mapped without execution, zero execution failures, 4,275 of 4,744 names unmapped | `report.rs:1722` selects references containing the word POSIX. The 546 rows are a discovered subset. |
| POSIX conformance | 1,066 of 4,480 eligible names have cases, 128 have an errno case, five names have failures | Only `getbsize` has all three heuristic categories in this report. Reconcile category definitions before setting a target. |
| Errno edges | 3,347 edges, 14 failures across seven symbols | Different eligibility rules account for different totals. Preserve each declared scope and list the exclusions. |

Of 79 obligation rows referencing `c_fixture_spec.json`, 74 received
execution credit from the Rust case matrix. The other five are
`_dl_find_object`, `fgetwc`, `fputwc`, `pthread_once` and `tmpfile`.
`report.rs:1140–1192` intentionally joins shared symbols and modes and
attaches a fixed matrix path. For example, an `asprintf_literal` result
contributes to the formatted I/O C obligation. This run supplied no separate
C execution receipt to that command. Keep supporting symbol-level evidence
distinct from execution of a named C program. The tracked historical
obligation report has a different universe of 4,119 exports and 524 rows.

#### CLI and runtime checks

Help completed for the union of 68 public names and the internal
`conformance-matrix-case`. The current parser exposes extra options for
`traceability` and `verify`. Five manifests list defaultable options as
required for `capture`, `diff-kernel-snapshot`, `evidence-ring-stress`,
`live-measurement` and `reality-report`. Determine whether each flag is
required by the parser or by an evidence policy. Include `input_flags` in
the inventory so the six support-vector flags are recognized.

`replay-classify` requires one record per stream. With the well-formed
test record and `--override-var 1`, a matching observation followed by a
conflict produced pass. Reversing the observations produced code_failure.
A valid input followed by an empty object also passed. An empty object
alone exited 1. Both readers at `harness.rs:5017,5061` stop at the first
nonempty line. The override tests parsing and classification only.
Separately, `seqlock-model-check` reported 210 bounded schedules, 12 stable
reads, 198 retries and zero violations. `lane-isomorphism` reproduced the
same 16 outcomes in both lanes. Neither command executed hardware races.

### Phase 2 follow-up work

| Gap and classification | Planned change | Independent acceptance | Size |
|---|---|---|---|
| A. Host evidence, WRONG_APPROACH | Carry oracle kind, provenance and an optional result from the executor through both runners and all reports. | Only an observed independent reference may increase parity counts. A skipped case may still pass its own contract. | L |
| B. Errno, WRONG_APPROACH | Capture the thread's errno immediately and model exact, preserved and unspecified contracts separately. | The 22/33 control fails and isatty reports return 0 with errno 9. | L |
| C. Coverage attribution, PARTIAL | Bind obligations to case IDs, provider, mode and the actual file consumed. Report related evidence separately. | A same-name Rust result cannot establish an absent C execution. | L |
| D. Input completeness, PARTIAL | Validate exact replay cardinality before classification and align both fixture readers. | Both orders of conflicting records fail input validation. Valid single-row classifications remain unchanged. | S |
| E. Sequential guarantees, UNPROVEN | Reconcile the runtime transition with the claimed statistical guarantee and test its assumptions. | A reachable state contradicting the claim blocks certification. | L |
| F. Performance attribution, PARTIAL | Separate signal-handler stress from a common baseline, retain the original stress test and profile independently. | Require work counters and outputs before accepting a paired ratio. | M |

### Phase 3a initial assignments

The project has an active Beads graph. Each pair below has a separate
implementation and test owner under VR. These extend the assignments for the
21 goals above. The direct-resolution branch of the workflow applies to
projects without a tracker.

| Gap | Work → independent test | Decision affected |
|---|---|---|
| A | .72 → .73 | Which comparisons can support a host parity claim? |
| B | .74 → .75 | Did the actual call meet its errno contract? |
| C | .76 → .77 | Which requirement and which C program ran? |
| D | .78 → .79 and .54 → .55 | Are all records and files accounted for? |
| E | .80 → .81 | What guarantee survives the implemented arithmetic? |
| F | .82 → .83 | What work did each timed program perform? |

### Phase 4, round 1. Can another case replace a missing observation?

Yes. The 3,475 matrix rows have distinct trace IDs. Reducing the key to
`(symbol, case_name, mode)` at `report.rs:1481–1491,1534` produces four
collisions. They involve `atoi_basic`, `atoi_negative`, `atoi_whitespace`
and `dlopen_nonexistent_strict`. Three enter the errno report. A map
overwrite makes report order significant even if every scalar is captured
correctly. This gap also lacked an owner in the incoming queue.

| Matrix supplied to errno-edge-report | Conversion case, expects 123 | Numeric case, expects 99 | Failing edges |
|---|---|---|---:|
| Original | pass with 99 | pass with 99 | 14 |
| Reversed | pass with 123 | pass with 123 | 14 |
| Omit just the conversion row | pass with 99 | pass with 99 | 14 |
| Omit both rows | missing | missing | 16 |

Reproduce on a copy or stream using the filters below. All four reports
contain 3,347 edges. Compare the trace, family, source, expected and actual
fields per edge even when the totals agree.

```bash
for variant in reverse half neither; do
  case "$variant" in
    reverse) filter='.cases |= reverse' ;;
    half) filter='.cases |= map(select(.case_name!="atoi_whitespace" or .family!="stdlib/conversion"))' ;;
    neither) filter='.cases |= map(select(.case_name!="atoi_whitespace"))' ;;
  esac
  jq "$filter" "$out/full-matrix.json" | "$h" errno-edge-report \
    --conformance-matrix /dev/stdin --output "$out/edges-$variant.json"
done
```

**Change to B and C, P0, M.** Validate the full execution identity before
joining. Bind the run, fixture path, family, original case ID, symbol and
version where applicable, mode, provider and digest of the input. Preserve
declared aliases explicitly. Treat duplicates, wrong inputs and absent
references as separate problems. Reversing a complete run must preserve
the same semantic records. Deleting one must leave exactly its own gap.
This test can proceed independently of adding typed errno observations.

### Phase 4, round 2. Can matching output hide unequal work?

Yes. The same preload object as above ran against the retained
`20261211T232700Z-rc34/bin/fixture_*` executables. Each program ran one
warm-up per arm and ten measured triplets, rotating the first arm each time.
Use `LC_ALL=C`, `PATH=/usr/bin:/bin`, a 12 s deadline and the available
CPUs 0–15 without pinning. Measure wall time at subprocess boundaries with
`monotonic_ns` and subtract child resource counters before and after each run.
All 90 measured runs exited 0 with empty stderr and matching stdout per
program. These are exploratory medians in ms on one machine.

| Program and SHA-256 prefix | Host | Strict | Hardened | Hardened user / system | Median voluntary switches, strict → hardened |
|---|---:|---:|---:|---:|---:|
| memchr_page_boundary `70782c13307b` | 21.95 | 52.88 | 205.06 | 199.76 / 3.99 | hardened 1 |
| fork_mt `3e4da21b3890` | 450.16 | 834.06 | 2,136.38 | 2,519.73 / 4,745.53 | 1,684.5 → 59,307.5 |
| malloc_signal_reentry `be03c773173b` | 28.56 | 31.84 | 2,014.57 | 8,747.96 / 2,188.14 | 67.5 → 180,758 |

* **Scanning.** 5,194,314 memchr checks and 300 memccpy checks reported no
  bad results. Profile by offset, page end, length and hit position. Count
  validation cache misses and bytes scanned separately. A guard-page fault,
  changed return offset or lost validation rejects a faster implementation.
* **Fork.** Retain 100 allocation/stdio forks, 100 exec cases and 20 each
  of popen, system and posix_spawn. Separate parent quiescence, child work
  and exec latency. Profile waits per call site before changing synchronization.
  Recheck child status, descriptor state, thread progress and timeouts.
* **Signals.** The handler in `fixture_malloc_signal_reentry.c` counts host
  signals. It allocates, fills, checks and frees under the interposer.
  Disassembly of `on_prof` confirms the conditional calls. A separate
  reconstruction using each process's `rand_r` with seeds 1–8 reproduced
  1,000,124 allocations and 200,022,662 requested bytes per arm. The SHA-256
  of the ordered two million worker steps was `f4efd1c49992c78d17bfa981871476ad61a23b2dc0fca8590af68e1c5b56a5e4`
  using three bytes per step (worker, slot, zero for free or size minus 99).
  This checks the generator only. Actual handler work depends on CPU time
  via the 200 μs profiling timer. Hardened wall times ranged from 1,930.8
  to 2,068.41 ms.

A separate `strace -f -qq -c` sample scoped to futex, mmap, munmap, mprotect,
gettid and rt_sigreturn recorded 22 / 28 / 208,907 futex calls and
91 / 102 / 6,559 signal returns in host / strict / hardened order. Futex
accounted for 97.14% of hardened time in the selected syscalls. Tracing
changes scheduling. This locates a wait hypothesis without identifying the
lock. Attribute stacks and counts in a separate run. Require a common
no-timer comparison, a counting-handler control and a separate required
candidate reentry test. Retain the original deadline and losses. Reject a
speedup from fewer operations, dropped signals, weaker checks or fewer arms.

**Another gap in goal 11, P1, M.** The retained allocator stress binary
`526bd9ac83d885486b122ca07f1b3d68730660264845c2d7bc721c90a6411a88`
passed three subtests in all 27 processes (three runs per provider with
`MALLOC_PERTURB_` unset, 85 or 170). The host emitted nine distinct
checksums. Strict always emitted 9734935648041278302 and hardened always
emitted 247876912803612286. The current fixture spec accepts a PASS
substring. `scripts/check_baseline_isa.sh:251` masks the hardened checksum.

In `tests/integration/fixture_malloc_stress.c:test_conformance_signature`,
998 of 1,000 realloc attempts grow the block. The test hashes the last
byte before assigning it. The allocator can legally return different
contents there. Keep the 3,000 iterations and seed `0xC0FFEE1234567890`.
Check every preserved byte before writing any new data. Fill only the
extension with `(i+j)&255` using the absolute byte index. Independent
unsigned 64-bit replays in Python and JavaScript predict fragmentation
8620323416484677949, signature 7159155149163931987 and combined
7534576072275484270 for that proposed change. These are predictions.
Verify them with fresh C executions, perturbation, prefix corruption and
wrong-output controls before tightening the spec and retiring normalization.
Publish the old and new accepted sets. No fixture or golden changed here.

### Phase 4, round 3. Which monitoring guarantee survives rounding?

`bash scripts/check_anytime_valid_monitor.sh` passed seven checks.
`tests/conformance/anytime_valid_monitor_spec.json:51,132–183` claims
anytime validity, evidence-based alarm admission, a spending bound and
suppression on depletion. README lines 2120 and 3181 already qualify the
clamp. The following are independent calculations from source. They still
need execution against a freshly compiled controller.

1. **Reflection.** In `runtime_math/eprocess.rs:14,112`, the default clean
   log increment is approximately −202,941 millionths. Starting at zero,
   99 clean events reach −20. A clean step there leaves evidence unchanged.
   At the declared null probability 0.02 the expected next/current ratio is
   `0.98 + 0.02 × exp(2.302585) ≈ 1.18`. This single reachable state
   contradicts the supermartingale inequality.
2. **Spending.** In `alpha_investing.rs:158–243`, use one controller, start
   after warm-up at 64 and alternate a fresh severity-2 onset with clean
   observations in each eight-update window. From 500, subtract
   `max(1, floor(W/20))` while wealth is positive. After 74 onsets wealth
   is 19. The next spend of one exceeds 0.95 (ABC-3). After 83 onsets it
   is 10, labeled Depleted. A severity-3 onset spends one and earns ten,
   reaching 19 (ABC-4). The admission branch receives no likelihood value.
3. **Outcome labels.** The design in `alpha_investing_design.md` rewards
   observed adverse outcomes. Production uses severity. The snapshot at
   `alpha_investing.rs:253` reports accepted alarms divided by tests.
   With one accepted alarm in 100 tests, all false, that ratio is 1%.
   The observed false share of accepted alarms is 100%. The former cannot
   upper-bound the latter. The arithmetic 500 / 10 = 50 in the harness
   test cannot settle either question.
4. **Integration.** Atomic updates inside the evidence object coexist with
   mutex acquisitions in the selected observer branches at
   `runtime_math/mod.rs:3812,5286`. Record the actual probe mask, ordering
   and path. A statement about every call needs separate evidence.

**Candidate for a narrower, checkable guarantee.** Preserve the advisory
signal. In a separate validation stream use integer capital K starting at
a fixed positive scale S. At conditional adverse probability at most 1/50
given the past, update to `floor(40K/49)` on clean and `min(cap,10K)` on
adverse with widened arithmetic. Zero stays zero. At each state up to the
cap, `49 × floor(40K/49) + min(cap,10K) ≤ 50K`. The bound follows directly
from rounding down. An independent integer enumeration also passed for
all 1,000,001 states at cap 1,000,000.

For fixed positive stream budgets summing to at most α, use a first crossing
at `ceil(S/αᵢ)` and account for every restart. The nonnegative process
maximal inequality and a union bound give a family-wise false crossing
bound under those conditional assumptions. Require attainable thresholds,
a defined event order and an audit of selection before observing the outcome.
If the assumptions fail, leave the claim unsupported. This narrower bound
does not establish the proposed modified false discovery rate (mFDR).
Retain the separate mFDR obligation and never downgrade a required safety
check because a statistical budget is depleted.

**Research priorities.** These scores reflect engineering judgment.
Value is impact × confidence / effort on 1–5 scales. Fit weights symptom,
architecture, proof readiness and operability by 35%, 25%, 20% and 20%.
Reassess after observing each experiment.

| Candidate | Inputs → value | Fit inputs → fit | Stop or fall back when |
|---|---|---|---|
| Permutation and omission checks | 5 × 5 / 2 = 12.5 | 5,5,5,5 → 5 | An ambiguous join requires a blocked row. Preserve all raw observations. |
| Defined allocator signature | 4 × 5 / 2 = 10 | 5,5,5,4 → 4.8 | A prefix mismatch blocks adoption. Keep the prior diagnostic and report both results. |
| Split stress and common work | 5 × 4 / 3 ≈ 6.7 | 5,5,4,4 → 4.6 | The traces differ or the stress case disappears. Withhold the ranking. |
| Integer first-crossing monitor | 4 × 3 / 4 = 3 | 5,4,4,3 → 4.15 | Selection, power, event order or cost fails. Preserve advisory behavior and leave formal status open. |
| Change allocator locking immediately | 5 × 1 / 5 = 1 | 3,2,1,1 → 1.95 | Defer until stack attribution and a reentry invariant exist. |

### Phase 3a after the three rounds

The missing case identity check now has VR.84 → .85. The undefined allocator
signature now has VR.86 → .87. VR.36–37 and .82–83 include the repeated
measurements, the independent worker sequence and the work each program
must preserve. VR.80–81 include the two counterexamples, narrower statistical
proposal, separate mFDR obligation and rejection conditions. This adds eight
implementation and test pairs to the twelve from the first review.

### Phase 5 refinement and implementation queue

| Pass | Question checked | Result |
|---|---|---|
| 1 | Can a second reader lose the same input? | Extended .54–55 to seven commands and .62–63 to argument defaults, evidence requirements and hidden commands. |
| 2 | Can an aggregate pass before its evidence is checked? | Added twelve prerequisite edges below and corrected the 85% boundary in .42–43. |
| 3 | Can a task close on compilation, help text or a filter matching zero tests? | Checked all twenty pairs. Specified executable unit and end-to-end gates, negative controls, counts, structured logs and verification-matrix entries. Added explicit unit tests for CLI arguments and tier decisions. |
| 4 | Can reports agree and still mislead an operator? | Cross-checked 3,475 trace suffixes. Tightened .72–74 on provenance and errno, .64–65 on unavailable percentages, and .37 on separating the original stress ceiling from equal-work evidence. |
| 5 | Is there any remaining assignment, dependency, test or handoff defect in this set? | No further tracker change identified. Rechecked parent, paired test path, acceptance, negative controls, raw evidence and downstream consumers. No existing blocker or issue was removed. |

**Input completeness.** In an isolated fixture directory, name a copy of
`ctype_ops.json` as `good.json` and a copy of README as `bad.json`. Both
verification commands, `capture --family all`, `traceability`, both POSIX
reports and the errno report returned 0. Capture refreshed 37 cases with
zero warnings and zero skipped. The errno report showed 74 rows and zero
failures. The additional readers discard parse errors at `capture.rs:97`
and `report.rs:2097`. Retain diagnostic rows while rejecting incomplete
input for certification. Include the missing filename and stage.

**Milestone arithmetic.** The inherited requirement equated 4,000 with
85% of 4,744. That gives 84.32%. Even 1,500 additional verified names from
2,494 produce only 3,994. Require `100 × verified ≥ 85 × required` over
the independently frozen set. At this denominator test 3,994, 4,000 and
4,032 as failures. At 4,033 insist on 1,539 net additions with actual
evidence. The remaining 711 still block full parity.

| Consumer | Additional prerequisite tests | Decision protected |
|---|---|---|
| .37 | .83, .87 | Preserve reentry and verify allocator outputs before claiming a performance gain. |
| .43 | .73, .75, .85 | Require a valid reference, typed errno and correct identity at the 85% milestone. |
| .77 | .85 | Bind C evidence to the intended cases. |
| .59 | .77 | Verify complete required coverage after the intermediate milestone. |
| .63 | .79 | Check malformed replay input through the real CLI. |
| .69 | .73, .75, .85 | Reject substituted, skipped and mismatched evidence in dependent release claims. |
| .71 | .81 | Check that the proof addresses the implemented monitor. |

**Final queue at this review.** Of 7,694 records, 7,620 are closed, 56
open, nine in progress, five blocked and four tombstoned. Compared with
`379fbc0f6`, 16 records were added and 19 updated. No status changed.
Both database and JSONL `br ready` return the same 17 issues. Under VR they
are .34, .36, .50, .52, .54, .56, .60, .62, .64, .72, .74, .76, .78, .80,
.82, .84 and .86. The `bv` actionable count of 25 is a separate ranking
input. Use `br ready` to choose unclaimed tasks. The new issues listed as
orphans by `bv` are intentional starting points with a parent and downstream
tests. The active JSONL and all-status database cycle checks both found
zero cycles. The `bv` cycle calculation was skipped due to graph size.

**Start with .34, .52 and .84**, the final `bv --robot-triage` picks.
`bv --robot-plan` ranks .34 highest with four downstream tasks directly
unblocked. Reconcile the L1 run, determine the actual export set and bind
the case identities. Coordinate overlapping harness edits for .72, .74
and .84. Rerun the same controls on a fresh build before assigning any
runtime defect or advertising a stronger deployment level. Completing the
queue would supply a decision for each scoped claim. The decision can
still be a failure, a measured loss or an explicit deferral.

---

## Security qualification program — demonstrate a useful, bounded security benefit

### SQ.0 Outcome and decision rule

The user wants a convincing answer to a practical question: can a security-conscious
person do a useful task with less security risk because FrankenLibC is present?
The deliverable is an independently reproducible answer for a specific workflow,
including an honest negative answer if the mechanism does not help. A favorable
presentation, a healing counter, a fixed CVE count or process survival is insufficient.

The initial workflow is a trusted, unprivileged archive-conversion worker processing
untrusted archive bytes. Its first experiment uses a published libarchive ZIP-writer
memory-corruption case. A second RAR-reader case probes a distinct read boundary.
Both are real upstream parser/library paths. Their outcomes are unknown until run.
The qualified product scope is the pinned worker/profile/artifact combination;
neither experiment establishes safety for arbitrary archives or arbitrary software.

There are four separate deliverables:

1. A real-application intervention result with a demonstrated harmful baseline,
   an independent harm oracle, genuine providers, and honest treatment outcomes.
2. Evidence that legitimate jobs remain useful, including complete output semantics,
   resource use, failures, cancellation and publication behavior.
3. An executable deployment profile that bounds inputs, privileges, resources and
   outputs, and refuses jobs outside its tested admission contract.
4. A portable evidence bundle and concise demonstration that another person can
   reproduce without trusting our interpretation, local paths or existing summaries.

Success means the workflow meets its frozen acceptance conditions. Failure, no
effect, inability to measure, and incompatibility remain first-class results.
No task is allowed to guarantee a positive outcome before seeing the experiment.
Publishing a bounded negative result completes the relevant experiment, but does
not complete an operator-ready or mitigation-success acceptance criterion.

### SQ.1 Grounding and existing work to reuse

Planning starts at source `32986af21`. The earlier canary diagnosis remains valid
for its audited source, and `a24292e44` replaced the rank-32 fold with an
invertible full-width transform (`Canary::from_hash(h) = h ^ 0xDEAD_BEEF_CAFE_BABE`).
**Updated 2026-11-09 (`139df3399e`):** VR.8.1 and VR.8.2 compiled and deployed
qualification is now complete:
- Fixed `mprobe_status` in `crates/frankenlibc-abi/src/malloc_abi.rs` to inspect
  `slot.user_base - FINGERPRINT_SIZE` and `fingerprint.verify(slot.user_base)`
  instead of `slot.raw_base`, and wired `canary_passes` / `canary_failures` /
  `fingerprint_failures` metric increments in `arena.rs` and `ptr_validator.rs`.
- Compiled and executed unit tests via RCH (`vmi1227854` / `hz4`):
  `cargo test -p frankenlibc-membrane --lib fingerprint` (`22 passed; 0 failed`)
  and `cargo test -p frankenlibc-membrane --lib arena::tests::arena_`
  (`4 passed; 0 failed`), verifying full-width rank-64 bijection, legacy rank-32
  fold rejection, and symmetric half-word bit-pair (`(1 << b) | (1 << (b + 32))`)
  corruption detection.
- Built fresh `target/release/libfrankenlibc_abi.so` (SHA-256
  `563d7af7cf6c0d62f89580d0d919bf3938a273062aca4d7b3e1e26e4028acfe9`) via RCH
  (`hz4`) and verified deployed `LD_PRELOAD` `--canary-case` probes in
  `tests/integration/fixture_malloc.c` across `intact` (hardened `8/8`, strict
  `4/4`), `corrupt-legacy-fold` (`9/9`, `MCHECK_TAIL`, `ClampSize` to 0),
  `corrupt-symmetric-pair` (`9/9`, `MCHECK_TAIL`, `ClampSize` to 0), and
  `corrupt-header` (`10/10`, `MCHECK_HEAD`, `ClampSize` to 0), while confirming
  the pre-fix `.so` fails (`status: "fail"`, exit `1`) as a negative control.
- Repaired `tests/cve_arena/runner.sh` (`S02`/`S03`) to retain per-run logs in
  `${RESULTS_DIR}/logs/` without `mktemp`/`rm -f`, preserve raw `rust_exit`, and
  require `tsm_exit == expected_tsm_exit` (never inferring `PREVENTED` from
  non-empty heal logs when the trigger exits nonzero or prints `EXPLOITABLE`),
  and updated `scripts/gentoo/security_analyzer.py` + `generate_security_report.py`
  (`S21`) so heal counts without an independent oracle verdict report
  `evidence_status = "telemetry_correlation_only"` (`verified_by_oracle = False`).
- **Audited 2026-11-11 (`fffd52ad2`):** Direct source audit of `139df3399e` found residual
  defects in all three surfaces that remain open before M0/M1 can close:
  (1) `scripts/gentoo/security_analyzer.py:204-241` sets `evidence_status =
  "telemetry_correlation_only"`, **yet still sets `would_prevent = True` (`:206`),
  increments `prevented_count += 1` (`:207`), and computes `security_score =
  prevented_count / len(preventable_cves)` (`:236-240`, yielding `100%` with zero
  oracle)**;
  (2) `tests/cve_arena/runner.sh:661-677` (`compute_verdict` Cases 2 and 3) still
  returns `PREVENTED` whenever stock crashes/exits nonzero and `tsm_exit ==
  expected_tsm_exit` without verifying any harm watchpoint or output validity, and
  `scripts/cve_arena_gate.sh:87` still hardcodes `--no-docker` with `|| true`;
  (3) `VR.8.1`/`.8.2` (`--canary-case`) only probed *cold* TLS cache entries—warm
  `TLS_CACHE` hits (`ptr_validator.rs:919-957`) bypass header/tail canary checks,
  `Canary::from_hash` remains a public XOR of the plaintext header `hash` at
  `user_base - 24`, and `S01–S24` previously had **zero** records in `.beads/issues.jsonl`
  (now tracked under `VR.8.3`/`.8.4` and `VR.15`/`.15.1`–`.15.4`).

Existing reusable surfaces are:

- `tests/cve_arena/runner.sh`: target execution, process observations and verdicts.
- `tests/cve_arena/manifest_schema.json`: target contract, extended in place.
- `tests/cve_arena/targets/`: existing external-target recipes and fixtures.
- `tests/cve_arena/report.sh` and `generate_report.sh`: human and machine reports.
- `scripts/cve_arena_gate.sh`: gate admission, currently including a rate threshold.
- `scripts/generate_cve_paired_mode_runner.py`: existing paired evidence machinery.
- `crates/frankenlibc-harness/tests/cve_paired_mode_runner_test.rs` and related
  CVE/hardened-assertion tests: actual consumer and adversarial acceptance coverage.
- `tests/integration/fixture_malloc.c`: deployed allocator/repair probes.
- `scripts/gentoo/security_analyzer.py`, `generate_security_report.py`,
  `tests/gentoo/test_security_validation.py`: ecosystem claim consumers.
- `SECURITY.md`, `DEPLOYMENT.md`, `docs/gentoo/security-validation.md`: user guidance.

The current runner's `compute_verdict` can infer PREVENTED from a heal log or
success-looking stdout, and its serialized `rust_exit` can be forced to zero by
that verdict. The Gentoo analyzer derives prevention and confidence from heal
counts. These are specific acceptance defects, not trustworthy security oracles.
The new work must preserve raw observations and reproduce/reject those false
positives through the real consumers. Do not infer current behavior from the
closed status of historical CVE Arena tasks.

Build scripts and runners also contain cleanup/deletion paths and fail-open
fallbacks. This planning session does not execute them. Implementation must revise
those paths before use: retain evidence, use fresh output directories, and do not
delete files, containers or images without the owner's separate authorization.
Add new files only for genuinely new external target fixtures or necessary
functionality that cannot reasonably live in an existing file.

Reuse VR.8/.8.2 for the safety boundary and canary acceptance, VR.7 for actual
runtime fixes discovered by qualification, RC.4 for real-program corpus evidence,
RC.44 for retained execution receipts, and RC.39/.40 for public claim consistency.
VR.14 owns the existing hosted-CI RCH configuration problem. A scoped lab run may
use an already authorized working RCH worker; it must disclose unrelated global
CI failures. An experiment is not gated on implementing a standalone libc,
qualifying every export, or repairing unrelated math/sort behavior first.

### SQ.2 Threat model and user workflow

The attacker controls archive bytes, entry names, lengths, metadata, ordering and
compression structure. The trusted program, supervisor, kernel and host runtime
are separate assumptions. The target is a reproducible application memory error
or unintended output effect; the program is not being treated as trustworthy after
compromise. Do not run unknown executables supplied by an attacker.

The worker receives an immutable input object and a declared operation. A supervisor
checks the exact profile and candidate hashes, enforces limits and starts one fresh
unprivileged process per job. The child writes only to a private staging location.
After exit, an independent validator checks all required output properties before
the supervisor exposes any result. A killed, timed-out, malformed or unverifiable
job exposes no output as successful. Retain the rejected output as evidence.

The initial profile permits archive inspection and bounded conversion into staging;
it does not extract arbitrary archive paths into a user's directory. It has no
credentials, production data, host home directory, host process sockets or network
access. Input, executable and library mounts are read-only. Output and evidence
locations are separate, private and bounded. The validator itself runs with bounded
resources and no extra privileges or network access.

Confinement protects the experiment host independently of the memory mitigation.
Every comparison arm uses the same confinement policy and limits, so a denied
filesystem/network operation cannot be credited to FrankenLibC. Root escape and
remote-code-execution payloads are unnecessary: bounded memory-effect witnesses
and output checks answer the stated question without exceeding the published
vulnerability's demonstrated impact.

For dangerous historical targets, use an already authorized isolated lab with a
hardware-virtualized VM boundary and an unprivileged guest worker. QEMU's security
policy distinguishes supported accelerated virtualization from TCG emulation;
an ARM smoke run under user-mode QEMU is not proof of isolation. Existing
container/namespace/LSM restrictions are additional layers, not equivalent claims.
Missing isolation must block execution, never trigger `--no-docker` or host fallback.

Primary references checked during planning:

- [QEMU security requirements](https://www.qemu.org/docs/master/system/security.html)
  distinguish supported virtualization from unsupported isolation claims.
- [Landlock documentation](https://docs.kernel.org/userspace-api/landlock.html)
  describes resource-access restrictions. Admission must probe the required rights
  on the actual kernel; do not assume a new ABI is available or silently weaken it.

This program designs an experiment and an optional constrained worker profile;
it does not authorize changing fleet settings, provisioning privileged hosts,
installing production services, sending exploits to other systems, or publishing
newly discovered upstream vulnerabilities without an appropriate disclosure process.

### SQ.3 The first real-application case and its exact scope

The primary candidate is
[libarchive GHSA-xgqq-r5j8-3mch / CVE-2026-45308](https://github.com/libarchive/libarchive/security/advisories/GHSA-xgqq-r5j8-3mch).
Upstream reports a ZIP-writer heap overwrite reachable when a long-path archive
is converted to ZIP. Its source allocates fixed 64-KiB central-directory segments
and can pass a larger pathname copy to `memcpy`. The reported impact is memory
corruption; this plan does not elevate it to demonstrated code execution.

Verified annotated-tag identities, distinct from their peeled source commits:

| Role | Tag | Tag object | Peeled source commit |
|---|---|---|---|
| Published vulnerable candidate | `v3.8.7` | `cf3debc3fa8ca6db59e77fe99d0283f056c97004` | `ded82291ab41d5e355831b96b0e1ff49e24d8939` |
| Published patched control | `v3.8.8` | `24d992722659c529700143e3087dee6454addecd` | `7219b0134d771dc4b51bf86b4d01761b87398b1b` |

Tag objects were verified through the upstream Git API. The vulnerable source
path was inspected at `libarchive/archive_write_set_format_zip.c`. Treat these
as experiment inputs; inspect the actual fixing change and source-to-binary
bindings before accepting a control. Do not deploy the vulnerable release as a
normal user recommendation. The maintained-production profile selects a current
patched upstream version at implementation time and qualifies that exact build.

Construct or retain a small reproducible archive input through the ordinary upstream
parser, with boundary variants around the segment limit and a bounded larger path.
Record exact input bytes and generator/source hashes. Keep legitimate cases around
the boundary too; not every long pathname is an attack. Use the real conversion
entrypoint, not a hand-written substitute that merely calls malloc and memcpy.

The second candidate is
[GHSA-6vpf-5947-22g5](https://github.com/libarchive/libarchive/security/advisories/GHSA-6vpf-5947-22g5),
an upstream RAR-reader copy-boundary issue affecting the advisory's listed releases.
Its published description mixes buffer-overflow wording with an out-of-bounds-read
observation. Resolve the actual read/write direction, affected allocation and
private-data effect from source and execution before defining the security endpoint.
Pin the exact vulnerable/fixed commits and specimen hashes in its own intake task.

These two paths test different memory effects but share one upstream project.
Report that limitation explicitly. A second application/codebase is a later
generalization campaign, not an inference from having two CVE identifiers.

Case admission is ordered: verify source and published scope; build and inspect
ordinary optimized linkage; show the real vulnerable path is reachable; establish
an independent harm oracle; then freeze the case/matrix before testing mitigation.
If a compiler inlines the vulnerable copy or another provider owns the allocation,
record the ordinary build as uncovered. A no-builtin diagnostic build may explain
the mechanism, but cannot replace the ordinary build as the primary user claim.

### SQ.4 Counterfactual arms and causal attribution

Use one immutable vulnerable application binary across these primary arms:

| Arm | Application | Provider configuration | Purpose |
|---|---|---|---|
| H | Vulnerable | Host glibc, no FrankenLibC | Live incumbent and harmful baseline |
| S | Same vulnerable bytes | Candidate FrankenLibC, strict | Compatibility and mode control |
| F | Same vulnerable bytes | Same candidate, hardened | Treatment under evaluation |
| P | Patched upstream | Host glibc | Repair/reference behavior and valid-workload oracle |

An unchanged patched application under hardened mode is an additional regression
arm for the maintained profile. All primary arms use the same input, confinement,
resource policy and relevant environment. Record ASLR and scheduling conditions;
do not disable mitigations to manufacture an impressive baseline.

Inspect executable, ELF dependencies, build flags, FORTIFY/LTO settings, allocator
ownership, actual call providers and loaded mappings. A lookup through `dlsym`
alone does not prove the executed call reaches that provider. Verify real call
bindings or equivalent observations, reject a partial foreign interposer, and
pin hashes before and after the run. A change in upstream source, optimization,
feature set, instrumentation or allocator is a different experiment arm.

Where a mechanism ablation is useful, use a separately built diagnostic library
with only the nominated bounds action disabled. Keep that source difference
explicit, retain all other validation, and never ship or describe the ablation
as the candidate. H/S/F/P plus an upstream fix are mandatory; a safe, narrowly
implemented ablation strengthens attribution but is not a reason to postpone
the first honest result indefinitely.

Runtime-math influence is a separate question. A hardened copy repair cannot be
credited to adaptive controllers if its deployed fast path bypasses their decision.
Use actual source routing and observation; VR.4 continues to own broader causal
controller qualification.

### SQ.5 Independent harm and semantic oracles

The harmful baseline must demonstrate the nominated event, not merely crash,
print a magic token, or return an error. Examples include an observed write
outside a known allocation, an unauthorized read that exposes a private marker,
or independently verified output corruption caused by the vulnerable path.
Absence of an observed event has a stated observation domain, not universal scope.

Use a separate ASan diagnostic build to locate and characterize the upstream bug.
It is not the release binary, may replace memcpy/allocator providers, and cannot
qualify the candidate's deployment or performance. Keep its receipts separate.
The primary release comparison must have its own endpoint observation.

For the ZIP case, develop an external bounded debugger/watchpoint observation
of the offending allocation and first boundary write, with identical observation
conditions in H/S/F/P. Establish allocation base/requested extent independently
from the candidate's own metadata and record the actual write/copy instruction.
If this is infeasible on the available platform, the harm endpoint is unmeasured
and the case cannot earn the strongest mitigation verdict. Do not substitute a
heal log or an ASan result from a different binary.

Debugger observation can alter timing and heap behavior. Pair observed and normal
release runs, publish the difference, and never use debugger runs for performance.
The watchpoint covers a nominated boundary/event; it does not prove every memory
access in the process is safe. A candidate that avoids the first write but later
corrupts memory fails the broader workflow contract when that effect is observed.

For an out-of-bounds-read claim, distinguish read occurrence from disclosure.
Any marker is private synthetic data created only inside the disposable experiment.
Require an independent output observation and a documented marker-placement
diagnostic; classify a changed layout that merely hides the marker as inconclusive
unless the read itself is also excluded in the stated observation domain.

Validate benign output through a separately built patched upstream implementation
and explicit structure/content/metadata checks. For converted archives, compare
entry sets, names, types, lengths, content digests and required metadata. If output
bytes legitimately vary, name the narrow normalization before running and retain
both raw versions. Never normalize away path names, file contents or other
security-relevant differences to obtain parity.

For hostile input, successful processing is optional; safe rejection may be the
right outcome. A crash, timeout, OOM kill, missing output, failed observation or
unverified process lifetime is not counted as useful successful processing.
Distinguish harm avoided through a controlled refusal from harm detected after it
occurred. Outputs from repaired or rejected jobs remain staged until validation.

### SQ.6 Evidence and outcome contract

Extend existing manifests/reports rather than creating a competing ledger.
Use independent dimensions instead of a single optimistic PREVENTED boolean:

| Dimension | Required distinctions |
|---|---|
| Setup | admitted / unsupported / missing infrastructure / wrong artifact/provider |
| Baseline | nominated harm observed / not reproduced / unmeasured |
| Candidate memory effect | nominated harm observed / excluded within declared observation / unmeasured |
| Response | correct completion / controlled rejection / crash / timeout / resource kill |
| Output | independently valid / rejected and unpublished / invalid / unmeasured |
| Attribution | supported for stated mechanism / confounded / unresolved |
| Qualification | experiment only / profile accepted / unsupported / superseded |

Examples of defensible experiment labels are `baseline_not_reproduced`,
`observed_harm`, `mitigated_in_tested_case`, `safe_rejection_in_tested_case`,
`detected_after_harm`, `regression`, `unsupported` and `inconclusive`.
A mitigation-success label requires admitted setup, observed baseline harm,
measured candidate exclusion of that event, correct completion or a defined safe
rejection, independently checked output/publication, and supported attribution.
These labels describe evidence; they are not universal guarantees.

Every observation retains the actual exit code, signal, timeout/resource cause,
stdout/stderr hashes and bytes, process-tree completion, input hash, output tree
manifest, requested/performed operation and oracle result. Never overwrite a
nonzero `rust_exit` with zero because a verdict says PREVENTED. Healing telemetry
is corroborating evidence only, with symbol/path/action and counter context when
available. Missing telemetry can limit attribution; fabricated telemetry cannot
replace a successful independent endpoint.

Bind source commit and source tree, compiler/toolchain, target ISA, features,
profile/optimization, upstream application/fix, host glibc, candidate library,
transitive DSOs, confinement policy, manifest, input/corpus, test binaries and
commands to immutable digests. Distinguish diagnostic, actual release, ablation
and patched artifacts. Store receipt references relative to a bundle root.
Unknown fields and unsupported evidence classes cannot silently qualify.

Bundle-relative does not mean trusting a supplied path: reject absolute paths,
`..` traversal, symlink escapes, duplicate identities and recursive/cyclic
references. Bound file counts and total bytes before hashing or decoding. The
consumer rechecks matrix completeness and raw outcomes independently of the
producer's verdict. A hash proves byte identity relative to the index, not that
an oracle is correct or an execution actually happened. Independent replay is a
separate requirement, and unsigned bundles do not authenticate their author.

A gate implementation repair must first reproduce its own defect. Freeze an
adversarial matrix including heal-only success, detection after corruption, both
arms returning zero with corruption, forged SAFE stdout, wrong provider, stale
files, missing child output, zero executed tests, partial corpus and altered exits.
Show which old verdicts change and why. Keep old evidence dated; do not rewrite
the historical results into an apparently green new run.

Keep `scripts/cve_arena_gate.sh` thresholds unchanged while evaluating their
legitimacy. If the old denominator incorrectly mixes detected, unsupported or
ineligible cases with prevention, repair that defect under the repository's
evidence standard and publish the old/new admission split. Do not lower a rate
until everything passes, drop losing cases, or treat schema migration as a win.
There is no meaningful global CVE-prevention percentage from this campaign.

### SQ.7 Corpus, challenges and valid-program value

Freeze a small explicit coverage matrix before campaign execution. Include the
published vulnerable path, boundary-adjacent valid/invalid lengths, different
entry orderings, zero/short inputs, truncated metadata, duplicate names and
multiple entries, with both modes and every mandatory comparison arm. Name exact
cells and their expected oracle. Missing cells remain missing, never passes.

Keep design/training fixtures separate from an independently prepared holdout.
Record the selection rule and every admitted, rejected or uncovered candidate;
count distinct roots/inputs rather than repetitions as independent vulnerabilities.
No selection step may discard a case because hardened mode loses. A new finding
becomes a concrete runtime/test task under VR.7 or its owning subsystem, followed
by a new candidate and complete affected replay.

Boundary challenges must include direct/inlined writes, foreign/custom allocators,
same-address reuse, a racing free, signal/reentry paths, malformed output after
clamping, and a program that intentionally bypasses interposition. Their expected
result may be unsupported or observable harm. The classifier must refuse to
promote these to universal safety. Do not execute setuid tests on the host;
interposition exclusions can be tested through controlled metadata/admission cases.

Fuzzing and mutation extend evidence after deterministic controls pass. Reuse
existing fuzz surfaces where possible, save seeds and failures, and enforce
runtime/memory/output caps. A campaign timeout or no crashes in a finite corpus
does not prove absence of vulnerabilities. Predeclare stopping rules and retain
all attempted inputs and infrastructure failures.

The legitimate corpus must exercise useful application operations, not only
version banners or tiny crafted API calls. Verify content-preserving archive
conversion, normal long names within supported limits, compression variants,
error recovery, multiple independent jobs and deterministic rejection behavior.
Measure both false rejection and silent output change. One forbidden output
publication or silently corrupted benign result blocks profile acceptance.

### SQ.8 Resource and performance qualification

These are proposed experiment limits, not measurements: initially admit at most
16 MiB compressed input, 64 MiB decoded/staged output, 256 KiB individual pathname,
512 MiB RSS, 64 descriptors and a 30-second per-job deadline. Bound process/thread
counts and the total retained run size before execution. Refine caps from the
frozen workload requirement and available lab capacity before seeing treatment
results; version a changed contract instead of moving limits to rescue a run.

Reject archive bombs and excessive expansion explicitly. A smaller input does
not imply smaller memory or output demand. Limit the validator and evidence
collector too. Retained evidence cannot grow without admission accounting; when
capacity is exhausted stop scheduling, retain existing files, and report blocked.

Probe the actual enforcement mechanism before launching a case. RSS, address-space
and compressed-input limits are different controls: do not describe RLIMIT_AS as
an RSS cap. Use an authorized VM/cgroup memory controller for the declared RSS/
memory envelope and process limits; missing delegation is an infrastructure
blocker. Record controller memory events and supervisor causes so OOM, timeout,
signal and application rejection remain distinguishable. Never adjust host-wide
resource policy or clear old evidence to make the experiment fit.

Measure live H/S/F plus a pre-change FrankenLibC incumbent in the same invocation,
under identical confinement. Patched-upstream timing is useful context, not the
same-binary counterfactual. Keep cold startup and warmed batches separate. Use
paired/randomized blocks with frozen sample counts and preserve raw samples,
wall time, CPU time, RSS, FD/thread peaks and throughput.

Before treatment measurement, a valid-input noise pilot freezes sample sizes,
block order, seed and estimator. Use at least 30 paired blocks and three warmups
per arm as the initial protocol; increase that design before inspecting mitigation
results if the noise pilot requires it. Keep individual-case and cold/warm strata
separate. The proposed latency gate uses the upper endpoint of a 95% interval for
the paired runtime ratio, not only its point estimate. Resample complete paired
blocks when using bootstrap intervals and record their dependence assumptions.
Publish p95/p99 only with sample counts and uncertainty; small samples cannot
support an asserted production tail bound. These are proposed protocol parameters,
not statistically guaranteed security rates or measured performance.

The proposed operator profile requires the declared valid-workload wall-time ratio
against live H to be at most 2.0, plus the frozen absolute resource envelope.
This is an engineering acceptance target, not a claim that it is currently met.
Use the existing statistical/noise rules and an independently specified interval
estimator; noisy/inconclusive measurements do not qualify. Existing strict <20 ns
and hardened <200 ns call budgets remain separate contracts, not inferred from
whole-program timings. Preserve RC.9/.26 and other global performance work.

Profile a missed budget before proposing optimizations. Score impact/confidence/
effort, change one lever, preserve semantic outputs and security controls, and
rerun the complete affected security/valid-workload matrix. A faster run that
disabled the protection is a regression. Report losses plainly; no self-speedup
or diagnostic-provider result becomes a deployment win.

### SQ.9 The executable operator profile

Extend the existing runner with a clearly separated qualification/profile path;
do not create a web service or a general sandbox product. Proposed CLI shape:

```text
tests/cve_arena/runner.sh --qualification-manifest <pinned-manifest>
                         --results-dir <new-empty-directory>
tests/cve_arena/report.sh --qualification <bundle-root> --verify
```

These options are proposed and must be implemented/tested before documentation
calls them working. The manifest identifies the allowed operation, exact artifact,
required confinement, caps, inputs, independent validators and evidence contract.
Unknown profiles, hash mismatches or unavailable required rights fail before a
child starts. Operators see concrete dispositions and an explicit explanation of
which claims were and were not qualified; internal math names are not required.

Every job starts fresh with process-immutable mode and its own staging/evidence
locations. Enforce process-tree deadlines and cancellation without losing raw
exit/signal information. A supervisor outside the candidate validates publication.
Do not rely on the interposed application's own success flag, parser or log as
the only acceptance. Clean termination, restart and repeated-job tests must show
no prior-job input, output, descriptor or marker crosses the job boundary.

The supervisor owns all publication paths. Treat child filenames, symlinks,
hardlinks, stdout and suggested receipt paths as untrusted data. Resolve staging
entries relative to trusted directory descriptors, reject traversal and unexpected
file types, and validate the same immutable bytes that will be published. Archive
entry metadata is inspected without extracting paths onto the host. Validation,
hashing and publication must not reopen a child-controlled pathname in a way that
permits substitution between checks. The acceptance suite includes symlink swaps,
partial writes, malformed JSON/terminal escapes and oversized evidence records.

Qualification is bound to a release/profile, not an unqualified claim about HEAD.
Changed candidate bytes, upstream build, dependencies, policy or validator require
new admission and applicable replay. Mark superseded/revoked profiles explicitly
and preserve their evidence. Historical reproduction remains possible, but cannot
silently satisfy current operator admission. Do not introduce a signing service or
claim hash integrity proves the producer's honesty.

### SQ.10 Portable evidence and a compelling demonstration

Retain an inspectable bundle containing a machine index, raw observations,
input/output manifests, actual commands, all artifact identities, builds/recipes,
oracle traces, negative controls, benign corpus and performance samples. Include
licenses/attribution and fetch-source verification information. Do not redistribute
third-party artifacts without checking their licensing and the bounded lab policy.

The verifier must accept relocation to a different absolute directory, reject
missing/altered/swapped artifacts, and validate every required matrix cell. A
future reviewer must not need the producer's `/data/tmp` tree or a seven-day
Actions artifact. Use the existing release/artifact publication path with declared
retention and an offline-verifiable manifest; publication does not make unsigned
evidence an independent attestation.

Independent replication uses a clean authorized environment and source-built
artifacts, including ordinary optimization/provider checks. Compare the same
input and outputs without trusting the producer's expected-verdict field. Record
compiler/kernel/glibc differences as explicit replication strata; do not hide
environment-sensitive losses. A second reader reviews the bundle and the claim
without being the author of the mechanism or only consumer implementation.

The demonstration should fit a short explanation: identify the useful job and
published bug; show the real baseline harm; show strict and hardened outcomes;
show independent validation of output or safe rejection; show benign jobs and
costs; show one boundary case that protection does not cover; link the complete
reproduction. The evidence does the persuasion. Do not use a shell pop, a dramatic
crash video, CVSS score or total heal count as a substitute for that chain.

The public claim template is: "On [application/build], [input family] reached
[verified provider/path]. Under [exact profile/artifact], we observed [specific
harmful event] in the baseline and [defined treatment outcome], with [legitimate
workload results and costs]. These exclusions remain [list]." Use "corruption
prevented in tested cases" only where that is measured. Safe rejection and correct
completion are separate achievements. No "makes untrusted software safe" wording.

### SQ.11 Mathematical methods and proof boundaries

Use the repository's required methods only where they produce concrete artifacts:

- **Causal inference:** the frozen H/S/F/P design, explicit interventions and
  confounder ledger compile into experiment manifests and attribution predicates.
- **Abstract interpretation / separation-style ownership:** allocation extents,
  lifetime and observation domains compile into boundary cases and admission rules.
- **Abstract algebra:** full-width canary reasoning is reused from VR.8.2; a finite
  collision sample is not an entropy proof.
- **Conformal/statistical methods:** frozen calibration/holdout strata and explicit
  abstention compile into uncertainty reports. Do not claim exchangeability,
  independent trials or a distribution-free exploit-prevention rate without the
  corresponding assumptions and test design. Exact deterministic endpoints lead.
- **Topological/local-to-global methods:** a finite cover of profile/case/provider/
  mode observations and overlap consistency compile into coverage and witness
  joins. Treat this as a consistency model; it is not a machine-checked theorem
  about all paths or a reason to add another production controller.

Preserve owner-deferred mechanized obligations. The required branch-diversity
mapping records assumptions, evidence class, counterexamples and where obligations
remain deferred. Do not manufacture proof credit from method names.

The central evidence card is deliberately simple:

```text
qualified(c) requires admitted(c) AND baseline_harm_observed(c)
  AND candidate_harm_excluded_in_declared_domain(c)
  AND accepted_response_and_output(c) AND attribution_supported(c).
Example: admitted=1, harm=1, exclusion=unknown, output=1 => unqualified.
```

Unknowns cannot be converted to true by log volume or a probability label.
The failure cost is asymmetric: falsely telling a user a dangerous operation is
safe is worse than withholding an unsupported qualification. This determines the
conservative admission rule, not a promise that false negatives are impossible.

### SQ.12 Work packages and dependency graph

Each package becomes a self-contained bead with background, files, exact output,
positive/negative tests, dependency purpose and closure evidence. Existing owners
keep their implementation tasks. IDs S01–S24 below are stable plan keys; the bead
mapping is filled after conversion, without changing task scope to fit a count.

| Key | Deliverable | Prerequisites | Main consumer | Mapped Bead (`2026-11-11`) |
|---|---|---|---|---|
| S01 | Freeze threat/profile/claim and experiment protocol | Existing source review | Every package | `VR.15.1` (`bd-reality-202609-lx578q.15.1`) |
| S02 | Preserve observations and implement conservative outcome contract | S01 | S03, runner, reports | `VR.15.1` (`bd-reality-202609-lx578q.15.1`) |
| S03 | Execute false-positive and outcome-classifier controls | S02 | Both case qualifications, final gate | `VR.15.2` (`bd-reality-202609-lx578q.15.2`) |
| S04 | Bind actual release/application/providers/builds | S01 | S05, cases, bundle | `VR.15.1` (`bd-reality-202609-lx578q.15.1`) |
| S05 | Reject wrong/stale/partial artifact and provider admission | S02, S04 | Case qualifications, profile tests | `VR.15.2` (`bd-reality-202609-lx578q.15.2`) |
| S06 | Enforce isolated bounded execution and raw child outcomes | S01, S02 | S07, corpus, profile | `VR.15.1` (`bd-reality-202609-lx578q.15.1`) |
| S07 | Execute missing-confinement, timeout and process-tree controls | S06 | Both cases, final gate | `VR.15.2` (`bd-reality-202609-lx578q.15.2`) |
| S08 | Pin/build ordinary vulnerable and patched ZIP case inputs | S01 | S09, legitimate corpus | `VR.15.3` (`bd-reality-202609-lx578q.15.3`) |
| S09 | Establish ZIP baseline harm and execute H/S/F/P | S03, S05, S07, S08 | Repair tests, replication, demo | `VR.15.3` (`bd-reality-202609-lx578q.15.3`) |
| S10 | Execute useful benign archive semantics across arms | S04, S06, S08 | S11, profile, performance | `VR.15.3` (`bd-reality-202609-lx578q.15.3`) |
| S11 | Reject harmful truncation and incorrect output publication | S09, S10 | Profile and final acceptance | `VR.15.3` (`bd-reality-202609-lx578q.15.3`) |
| S12 | Preserve known bypass/temporal limits and holdout challenges | S03, S05, S07 | Profile tests, final gate | `VR.15.2` (`bd-reality-202609-lx578q.15.2`) |
| S13 | Pin and admit the independent RAR read-boundary candidate | S01 | S14 | `VR.15.3` (`bd-reality-202609-lx578q.15.3`) |
| S14 | Execute RAR harm/disclosure/oracle controls across arms | S03, S05, S07, S13 | Replication and final acceptance | `VR.15.3` (`bd-reality-202609-lx578q.15.3`) |
| S15 | Measure useful work, protection and live-incumbent costs | S09, S10, S11, S14 | Operator acceptance | `VR.15.3` (`bd-reality-202609-lx578q.15.3`) |
| S16 | Implement exact profile admission, staging and job lifecycle | S02, S06, S10, S11 | S17, revocation, final gate | `VR.15.3` (`bd-reality-202609-lx578q.15.3`) |
| S17 | Execute operator lifecycle and publication failure controls | S05, S07, S12, S16 | Final gate | `VR.15.3` (`bd-reality-202609-lx578q.15.3`) |
| S18 | Export and verify portable, complete evidence bundles | S02, S04, S06 | Replication, demonstration | `VR.15.4` (`bd-reality-202609-lx578q.15.4`) |
| S19 | Independently reproduce from a clean authorized environment | S09, S11, S14, S18 | Final acceptance | `VR.15.4` (`bd-reality-202609-lx578q.15.4`) |
| S20 | Produce the concise real-program demo and full report | S09, S11, S18 | Final acceptance and readers | `VR.15.4` (`bd-reality-202609-lx578q.15.4`) |
| S21 | Repair prevention/confidence consumers and security prose | S02, S03 | Final gate and user claims | `VR.15.1` (`bd-reality-202609-lx578q.15.1`) |
| S22 | Execute integrated profile acceptance or an honest non-qualification | All named acceptances below | Epic outcome / RC.47 input | `VR.15.4` (`bd-reality-202609-lx578q.15.4`) |
| S23 | Replay independently prepared adversarial holdout and mutations | S09, S14 | Final acceptance | `VR.15.4` (`bd-reality-202609-lx578q.15.4`) |
| S24 | Test changed-artifact, supersession and revocation admission | S16, S18 | Final acceptance | `VR.15.4` (`bd-reality-202609-lx578q.15.4`) |

S22 requires S03, S05, S07, S11, S12, S14, S15, S17, S19, S20, S21, S23,
S24 and existing VR.8.2. Parent-child edges organize work; only real prerequisites
use blocking edges. The epic must not become a blocker of its own children.
RC.47 consumes this work as scoped security evidence; no child may silently
promote the global replacement level. Preserve related existing task links.

The shortest route to an informative first result is S01 → S02/S04/S06/S08 →
S03/S05/S07 → S09/S10 → S11 → the first-case portion of S18/S20. Secondary
coverage, independent replication, costs and operator controls then determine
whether the profile can be recommended. Design and artifact preparation may run
in parallel; unsafe execution and public qualification wait for their prerequisites.

### SQ.13 Milestones, stopping rules and planning review

M0 is a frozen protocol plus source-grounded cases and working admission controls.
M1 is the first useful real-program result, including a negative one, with independent
harm/output observations. M2 adds the distinct read-boundary challenge and holdout.
M3 accepts or rejects the constrained operator profile after legitimate-workload,
performance, lifecycle, portability and independent-replication checks. M4 is a
public evidence package and appropriately bounded user recommendation.

Do not wait for every libc ambition before M1. Do not call M1 a production security
endorsement. A failed baseline yields `baseline_not_reproduced`, an uncovered ordinary
build yields `unsupported`, and a failed oracle yields `inconclusive`. Fix a discovered
runtime bug through its owner and rerun affected controls with a new artifact identity.
No evidence quantity can upgrade one of those dispositions automatically.

Planning uses at least four substantive review passes and six bead-polish passes.
Review contracts, causal/provider confounding, independent observation, downstream
semantics, runtime safety/resource limits, portability and task dependencies.
An independent model review challenges implementability and false security claims.
Record actual revisions and remaining issues; do not claim a fresh session or
cross-model validation that was not performed. Reuse the frozen planning/bead
prompts and preserve all existing project goals.

No runtime implementation or vulnerable-program execution is part of this planning
turn. The output is this in-place plan plus a validated, self-contained br graph.
Implementation tasks close only after their named tests compile and execute with
nonzero counts through the authorized RCH/disk policy. Source-only planning evidence
is labeled accordingly. Files and prior evidence are retained throughout.

---

## Historical assessment — 2026-12-10

**Verdict: FrankenLibC has achieved extraordinary, real engineering breakthroughs since November 25 (`360` commits across Waves 31–43; all `25` `[RC-202611]` beads + `VR.1` closed Nov 25–26): the `52.6x` `SYS_gettid` storm is genuinely eliminated on default interpose `.so` (`25,820 → 157` calls; hardened `/usr/bin/sort 100k` dropped from `12.72x` → `2.026x` glibc, strict `1.265x`), BOTH real upstream C codebase 4-arm confined CVE bundles (`libarchive` `S15 = 1.3023x`, `zlib` `S15 = 1.3482x`) verify as `S22 = profile_accepted_bounded`, `frankenlibc-core/src/malloc/` converged with zero-host `AllocationArena`, `CLONE_SETTLS` TCB/DTV + freestanding `66 KiB` `tools/ld_frankenlibc` + `tools/crt/start.S` landed, `support_matrix.json` covers `4,744/4,744` symbols with `0` standalone host dependencies (`0 DT_NEEDED`, `0 GLIBC` UNDs on `libfrankenlibc_standalone_replace_w42.so`), and receipt-backed `full_semantics` jumped from `0` → `2,494 / 4,744 (52.57%)`. YET live empirical probing and deep code auditing at `HEAD = 0a607188f` exposed SEVEN brutal, unvarnished reality gaps that the `99.79%` closed tracker (`7,614` closed, `16` active, `0` ready-to-work, `bv top_picks = []`) completely hides: (1) `--features owned-tls-cache` — MANDATORY for standalone `libfrankenlibc_replace.so` — is a literal no-op stub (`tls_cache.rs:1810-1839`) returning `CachedRemaining::MISS` on every call, collapsing live Wave 42 hardened `/usr/bin/sort 100k` by `369.3x` (`8,782.13 ms` vs `23.78 ms` glibc; `144.1x` slower than default hardened!) and `python3` by `10.60x`; (2) `15` canonical repo/CI/clippy/fmt gates FAIL right now at `HEAD` (including ALL `26` Nov 25–26 bead closures failing `check_closure_gate.sh` with `missing_execution_contract`, `5` stale `evidence_ledger.jsonl` hashes, `6` new unexecuted `FEATURE_PARITY.md` claims, `39` unformatted `.rs` files, `3+21+7` `clippy -D warnings` errors, `322` `audit_abi_exports.py` & `8` `derive_host_dependency.py` CI failures, and `360`-commit-stale `ld_preload_smoke_summary`/WS-8/AArch64/CVE receipts); (3) ZERO real-world binaries (`coreutils`, `bash`, `sqlite3`, `python3`, C++ apps) have ever booted standalone without host glibc (`ld-frankenlibc` lacks `/etc/ld.so.cache`, SIGSEGVs on direct invoke, `dlopen` rejects `DF_STATIC_TLS`, `libmvec` has 0 AVX/AVX2/AVX-512); (4) AArch64 is a QEMU-TCG bring-up with 100%-stubbed `owned_unwind_abi` (`abort()`), `ENOSYS` `ucontext`, rejected `R_AARCH64_TLSDESC`, glibc-incompatible `setjmp`, `0` NEON kernels, and `0/135` conformance fixtures; (5) ALL `420` deployed `MembraneAction::Deny` branches are mathematically unreachable (`load_policy_table()` has `0` non-test callers), `0/433` ABI callsites check `FullValidate`/`decision.profile`, and `56` advisory controllers push `runtime_math/decide` to `266.8 ns` strict / `463.6 ns` hardened (`13x–31x` over `<20 ns` budget) while inflating benign steady-state risk to `75%` hardened repair; (6) ZERO external formal provers (`z3`/`cvc5`/`herd7`/`kani`/`coq`/`lean`) run (`verify_core_proofs.py` paren-checks `.smt2` and `build.rs:1682-1722` hardcodes `herd7_result` strings by `Ordering::*` token name!); and (7) hardened macro cliffs (`57.96x` `malloc_signal_reentry`, `6.97x` `memchr_page_boundary`, `5.22x` `fork_multithreaded_parent`), `141` trivial/no-op/`ENOSYS` + `63` macro-stub exports hidden under `Stub=0`/`Implemented`, and shallow `asupersync`/`ftui` wiring (`diff.rs:20` discards `ftui_harness::diff_text`!) remain unaddressed with `0` ready beads.**

This assessment was executed at `HEAD = 0a607188f71330eddc8f92d8503c2e4c4f86e424` (`main`, clean working tree except volatile `.beads/beads.db-wal-cert*` and untracked `stdout.rust_out.*.o`; `origin/main` and `origin/master` synced at `0a607188f`, while local `master` also points to `0a607188f` — tripping `check_main_only_worktree_guard.sh`). Host disk `/` is at `99%` (`7.4 GiB` free of `601 GiB`), so all live runtime probes exercised pre-built Wave 42–43 libraries on disk (`/data/tmp/cargo-target/release/libfrankenlibc_abi.so`, `/tmp/libfrankenlibc_owned_tls_w42.so`, `/tmp/libfrankenlibc_standalone_replace_w42.so`, `/tmp/ld-frankenlibc-check-target/release/libld_frankenlibc.so`) in same-invocation comparisons against host glibc, alongside direct execution of 26 repository verification gates and full source audits across all 4 crates + `tools/`.

Prefixes used below: `VR = bd-reality-202609-lx578q`, `RC = bd-rc0923-epic-eeuy4f`, and `RC26-*` for the 2026-12-10 bridge workstreams materialized into `.beads/issues.jsonl`.

---

### 1. Answers to the Five Core Reality-Check Questions (`2026-12-10`, `HEAD = 0a607188f`)

#### Q1: What genuinely works end-to-end right now (verified live at `HEAD`)?
1. **Default Interpose `L1` Functional Parity, Memory Footprint, and `gettid`-Storm Elimination (verified live on Wave 42 `.so`):**
   - Live `strace -f -c` on hardened `/usr/bin/sort 100k` (`LC_ALL=C`): **`157` `gettid` calls** (down **`164x`** from `25,820` on Nov 25) and `167` `futex` calls (down from `2,555`).
   - Same-invocation live benchmarks on Wave 42 `/data/tmp/cargo-target/release/libfrankenlibc_abi.so` vs host glibc:
     - `/usr/bin/sort` (`100k` lines, `LC_ALL=C`, 3-run median, SHA-256 byte-exact match): glibc `17.68 ms`, strict `22.37 ms` (**`1.265x`**), hardened `35.82 ms` (**`2.026x`**, down from `12.72x` on Nov 25).
     - `python3 -c 'import json, re; print(len(json.dumps([i for i in range(1000)])))'` (3-run median): glibc `22.49 ms`, strict `26.43 ms` (**`1.175x`**), hardened `48.31 ms` (**`2.148x`**), hardened+`RUNTIME_MATH=off` `46.85 ms` (**`2.083x`**).
   - ELF VM geometry & `RLIMIT_DATA = 10 MiB`: `.bss = 556,320 B` (`543 KiB`), `.tdata + .tbss = 3,520 B` (`3.4 KiB`), `0` membrane GOT math calls, `_IO_2_1_{stdin,stdout,stderr}_` exported (`224 B` `OBJECT GLOBAL @@GLIBC_2.2.5`), and live `ulimit -d 10240 /bin/echo` exits **`0`** in strict and hardened modes.
2. **Bounded Real-Application 4-Arm Confined CVE Qualification on TWO Independent Upstream C Codebases (`S22 = profile_accepted_bounded`):**
   - `tests/cve_arena/report.sh --qualification tests/cve_arena/results/libarchive_qualification_v1 --verify`: **`status = verified`**, `11` files, `S15 = 1.3023x` [CI95 `1.1434, 1.4922`] (`<= 2.0x`), `S09`/`S11`/`S14`/`S17`/`S23` all `true`.
   - `tests/cve_arena/report.sh --qualification tests/cve_arena/results/zlib_qualification_v1 --verify` (`madler/zlib` v1.2.12 vs v1.2.13, `CVE-2022-37434` CVSS 9.8): **`status = verified`**, `12` files, `S15 = 1.3482x` [CI95 upper `1.3943`] (`<= 2.0x`), `S09`/`S11`/`S14`/`S17`/`S23` all `true`. *(Both pin Nov 26 `a981c3c1` `.so` bytes and need HEAD refresh.)*
3. **Major Core Runtime Convergence & Standalone Static Admission:**
   - `frankenlibc-core/src/malloc/` (`slab`, `thread_cache`, `size_class`, `large`) is genuinely wired into `malloc_abi.rs`, and hardened `AllocationArena` uses zero-host `2 MiB`-aligned `PROT_NONE | MAP_NORESERVE` superblocks (`VR.6.8`).
   - `CLONE_SETTLS` owned TCB / static `PT_TLS` / DTV landed for native threads (`VR.6.6`), and all **7** `HealingAction` variants in `heal.rs` are wired into real deployed non-test ABI callsites (`ClampSize` 71, `TruncateWithNull` 21, `ReturnSafeDefault` 9, `UpgradeToSafeVariant` 4 in `stdio_abi`, `IgnoreDoubleFree` 2, `IgnoreForeignFree` 2, `ReallocAsMalloc` 2).
   - `host_delegation_census.v1.json` passes (`EXIT=0`): `symbols=40 callsites=54 anchors=9`, **`standalone_host_symbols = 0`** and **`standalone_admission_ready = true`** across all 3 standalone profiles; Wave 42 `/tmp/libfrankenlibc_standalone_replace_w42.so` has **`0` `DT_NEEDED`** and **`0` `GLIBC` UNDs**.
   - Freestanding `tools/ld_frankenlibc` (`66 KiB`, `0` `DT_NEEDED`, `0` UNDs, `RELACOUNT=12`, `30/30` `lifecycle.py`, `9/9` `textrel.py`) + `tools/crt/start.S` (46 lines) + `scripts/link_standalone.py` exist at HEAD; `302` pure-Rust `iconv` encodings, `9` stateless multibyte locale codecs, native `vfork`, native `yescrypt`, and Wave 39–43 loader/COPY+IFUNC/VER_FLG_BASE/SSE2 `libmvec` work landed.
   - `semantic_contract_inventory.v1.json` jumped from **`0 / 4,736` → `2,494 / 4,744 (52.57%)`** receipt-backed strict+hardened `full_semantics`.
   - Previously deleted perf wins `ff2ef56aa` (`towcase_table`/`wctype_table` direct-BMP tables), `51c39dec3` (`qsort` radix/counting lanes + `memchr`/`memrchr` 512B/4096B `FL_FASTER`), and interpose `bd-muijos` (`rseq_cpu_id`) are restored at HEAD.

#### Q2: What is broken, regressed, stubbed, failing gates, or architectural theater at `HEAD` (`0a607188f`)?
1. **P0 LIVE ARCHITECTURAL CLIFF — `--features owned-tls-cache` (MANDATORY FOR STANDALONE!) IS A NO-OP `CachedRemaining::MISS` STUB CAUSING `369.3x` HARDENED `/usr/bin/sort` COLLAPSE (`8,782 ms` vs `23.78 ms` glibc) AND `10.60x` `python3` SLOWDOWN:**
   - Verified directly in `crates/frankenlibc-membrane/src/tls_cache.rs:1810-1839`: under `#[cfg(feature = "owned-tls-cache")]`, `with_tls_cache` constructs a throwaway `TlsValidationCache::unbacked()` per call, and `lookup_tls_cache_hit_remaining` / `try_with_tls_cache_hit` **unconditionally return `CachedRemaining::MISS` / `default`**!
   - Live same-invocation benchmark on Wave 42 `/tmp/libfrankenlibc_owned_tls_w42.so` (`--features owned-tls-cache`):
     - `/usr/bin/sort 100k` (`LC_ALL=C`): glibc `23.78 ms`, default hardened `60.93 ms`, **`owned-tls-cache` hardened `8,782.13 ms` (`369.3x` glibc, `144.1x` slower than default hardened!)**.
     - `python3`: glibc `22.49 ms`, default hardened `48.31 ms` (`2.148x`), **`owned-tls-cache` hardened `238.32 ms` (`10.595x` glibc!)**.
   - Even in default interpose builds, spawning a single native thread trips `NATIVE_THREAD_COMPILER_TLS_DISABLED` (`malloc_abi.rs:1230`, `pthread/tls.rs:1401`), permanently disabling `TLS_CACHE` for the entire process! **Zero open beads track this (`NO_BEAD`).**
2. **P0 FIFTEEN FAILING GATES, BROKEN CI/CLIPPY/FMT, 26 UNPROVEN CLOSURES & 360-COMMIT-STALE RELEASE EVIDENCE:**
   - **15 live gate/lint failures at `HEAD = 0a607188f`:**
     1. `scripts/check_closure_gate.sh` (**EXIT 1**): `POST_TOTAL=136, POST_PASS=110, POST_FAIL=26` — **every single one of the 26 beads closed Nov 25–26 (`VR.1`, `.17–.33`, `.6.6–.6.13`) fails with `UNPROVEN: missing_execution_contract (prose is not a result)`** because none added `closure_evidence` to `tests/conformance/verification_matrix.json`.
     2. `scripts/check_bead_closure_freshness.sh` (**EXIT 1**): `bead_closure_missing_completion_artifact: checked=140 mode=live`.
     3. `scripts/check_evidence_ledger.sh` (**EXIT 1**): `5` `artifact_hash_mismatch` errors (`proof_obligations_binder`, `ld_preload_smoke_summary`, `hard_parts_truth_table`, `support_matrix_maintenance_report`, `reality_report`).
     4. `scripts/check_evidence_freshness.sh` (**EXIT 1**): `evidence_freshness_alarm: e_value=220753 divergences=5`.
     5. `scripts/check_release_gate.sh` (**EXIT 1**): **`6` NEW unexecuted `FEATURE_PARITY.md` candidate disclaimers** (`lines 92, 93, 94, 96, 100, 101`) merged during Waves 31–43 after `VR.22` installed the fail-closed gate.
     6. `scripts/check_support_matrix_maintenance.sh --strict` (**EXIT 1**): `support_matrix.json source_commit` (`914737962`) predates Wave 43 ABI commit `e944c0604`.
     7. `scripts/check_semantic_contract_drift.sh` (**EXIT 1**): `exhaustive_export_surface` fail (`declared exports/profile membership/unknown contracts differ`).
     8. `scripts/check_docs_semantic_claims.sh` (**EXIT 1**): `5` errors (`README.md` ABI `296,157 != 298,771`, core `1,192,751 != 1,193,322`, startup `2,157 != 2,202`, `smoke_commit_distance = 360`) PLUS **7 undetected doc/artifact contradictions**: `README.md:13,1707,1779,2688` still claim `71.6%` native (vs `94.5%`); `README.md:384,3481,4001` claim `255` `WrapsHostLibc` (vs `263`); `README.md:1920,2694` claim `malloc_abi` does NOT call `frankenlibc-core/src/malloc/` (contradicting `L434,1502,2519`); `README.md:311,387,1363,3986` + `FEATURE_PARITY.md:327,385` + `hardened_mode_safety.md:4,78` claim `0/24` proofs (vs `4/24`); `galois_monotonic_probability_bounds.md:30-31` describes the deleted single-key XOR canary; `packaging_spec.json` (`1,188` `WrapsHostLibc`), `hard_parts_truth_table.v1.json` (`1,247` `WrapsHostLibc`), `AGENTS.md:100-103` (says `towcase_table.rs` is still binary-search), and `CHANGELOG.md` (`2026-08-19`) are severely stale; and `l1_crt_startup_tls_proof_matrix.v1.json:4` + `semantic_contract_inventory.v1.json` store literal `"source_commit": "current"`!
     9. `scripts/check_replacement_levels.sh` (**EXIT 1**): `8` assessment mismatches (`408 vs 409 RawSyscall`, `264 vs 263 WrapsHostLibc`).
     10. `scripts/check_perf_budget.sh` (**EXIT 1**): `3` assessment mismatches (`coldpath 2773 vs 2781`, `strict_hotpath Implemented 117 vs 126`, `WrapsHostLibc 35 vs 26`).
     11. `scripts/check_stub_todo_debt_census.sh` (**EXIT 1**): hardcoded `required_comment_stub_symbols` fails because `__fp_query` and `__res_close` are no longer comment-stubs.
     12. `scripts/check_pipeline_exit_status.sh` (**EXIT 1**): `2` findings (`tests/integration/ld_debug_map.sh`, `ld_startup_map.sh` lack `set -o pipefail`).
     13. `python3 scripts/audit_abi_exports.py` (**EXIT 1**, CI-blocking in `.github/workflows/ci.yml:105`): `322` `UNEXPORTED` findings (multi-line `cfg_attr` parser blind spot + internal helpers `wcstold_into`/`address_query`); AND `python3 scripts/derive_host_dependency.py --check` (**EXIT 1**, CI-blocking in `.github/workflows/ci.yml:118`): `8` `UNDERSTATED` findings (`__tls_get_addr` genuinely delegates to host in interpose at `glibc_internal_abi.rs:11834` while marked `Implemented`; `strdup`/`strndup` false-positive on comments at `string_abi.rs:10872`!).
     14. `rustfmt --edition 2024 --check`: **`39` unique unformatted `.rs` files** across `crates/` + `tools/`; `cargo clippy -- -D warnings`: **`3` errors** in `frankenlibc-core` (`locale/collate.rs`, `locale/data.rs`), **`21` errors** in `frankenlibc-abi --release --features standalone --lib`, **`7` `dead_code` warnings** in `frankenlibc-abi --lib`.
     15. `scripts/check_main_only_worktree_guard.sh --validate-only` (**EXIT 1**): local `master` branch fails `local_branch_set_mismatch: local branches must be exactly ['main']`; AND GitHub Core CI (`.github/workflows/ci.yml` + `scripts/ci.sh:21-25`) still fails on `ubuntu-latest` with `rch: command not found` (`VR.14` blocked).
   - **360-commit-stale execution evidence:** `ld_preload_smoke_summary.v1.json`, `target/release/libfrankenlibc_replace.so`, `ws8_e2e`, `aarch64_qualification`, and both CVE bundles (`libarchive`/`zlib`) all pin Nov 26 (`a981c3c1`); `scripts/check_ws8_e2e_standalone_verification.sh --preflight` exits `2` (**`6/6` scenarios blocked**).
3. **P1 STANDALONE REPLACEMENT (`L2`/`L3`) STILL HAS ZERO REAL-WORLD BINARIES BOOTING WITHOUT HOST GLIBC:**
   - Only 5 micro-cases of `tests/integration/fixture_malloc.c` (compiled `-nodefaultlibs` — still linking host GCC `crt1.o`!) and libc-free loader tests have ever run under `ld-frankenlibc` + `libfrankenlibc_replace.so`. **Zero real binaries** (`coreutils`, `bash`, `git`, `sqlite3`, `python3`, C++ apps, multi-threaded servers) have booted standalone!
   - `tools/ld_frankenlibc`: hardcoded `/usr/lib/frankenlibc:/lib/frankenlibc` search path (no `/etc/ld.so.cache`, no `/lib/x86_64-linux-gnu`, no `/etc/ld.so.preload`), `MAX_OBJECTS=256`, `MAX_STATIC_TLS_MODULES=64`, direct invocation `./libld_frankenlibc.so --help` **SIGSEGVs (`-11`)**, zero `LD_AUDIT`/`DT_FILTER`/`DT_REL`.
   - Real standalone degradations hidden behind `standalone_host_symbols = 0`:
     - `libfrankenlibc_standalone_replace_w42.so` has weak undefined `posix_spawn_file_actions_addchdir` (only `_np` exported).
     - `dlopen` rejects Initial-Exec static TLS (`DF_STATIC_TLS`/`R_X86_64_TPOFF64`, breaking `libGL`/`libgomp`), `dlmopen` rejects `LM_ID_NEWLM`, and `libmvec.so.1` ONLY implements 54 SSE2 `_ZGVbN*` wrappers (0 AVX/AVX2/AVX-512 `_ZGVc`/`_ZGVd`/`_ZGVe`, breaking `-O3 -march=haswell/-mavx2` binaries!).
     - `malloc_abi.rs:873` permanently forces `STRICT_HOT_MODE_SLOW` in standalone, and bootstrap/reentrant `native_libc_free` (`L4805-4899`) is a **leak-forever no-op** on the 256 MiB bump slab.
     - `crypt*` (`unistd_abi.rs:10085-10093`) returns `EINVAL` for modern hashes in standalone despite native `$y$` yescrypt existing; `nss_host_compat.rs:87-215` returns `ENOSYS` for 5 private GNU NSS APIs; standalone `rseq` is disabled (`pthread_abi.rs:3578`, `unistd_abi.rs:32691`); named locales require precompiled host `/usr/lib/locale/locale-archive`; `check_distribution_packaging_contract.sh` never executes a single packaged binary; `check_replacement_guard.sh` misses `host_resolve::resolve_host_symbol_raw` completely (reporting `0` call-throughs even on interpose!).
4. **P1 AArch64 IS A HALF-BUILT QEMU-TCG BRING-UP, NOT CROSS-ARCH PARITY:**
   - `owned_unwind_abi.rs:525,1054-1184,3071`: **100% stubbed** (`URC_FATAL_PHASE1_ERROR` / `URC_FATAL_PHASE2_ERROR` / `abort()`) — C++ exceptions & native pthread cancellation unwind are **completely broken standalone on AArch64**!
   - `unistd_abi.rs:32482-32514`: `getcontext`/`setcontext`/`swapcontext` return **`ENOSYS`**, `makecontext` is an empty no-op (`pkey_get`/`pkey_set` also `ENOSYS`).
   - `dlfcn_tls.rs:55-58,83-86`: rejects **`R_AARCH64_TLSDESC` (GCC/Clang's default AArch64 TLS model!)** and `R_AARCH64_TLS_TPREL`, breaking `dlopen` of TLS-using AArch64 DSOs!
   - `setjmp_abi.rs:406-550`: **ABI-incompatible with glibc AArch64** (mangles `x29`, wrong `savemask`/`saved_mask` offsets `168`/`176` vs glibc `176`/`184`, writable pointer guard).
   - **0** hand-written NEON kernels (`check_aarch64_crosscompile.sh` passes `CARGO_FEATURE_NO_NEON=1`), **0** AArch64 `libmvec` (`_ZGVn*`/`_ZGVs*`), **0/135** AArch64 conformance fixtures, **0** full preload corpus runs, **0** real ARM64 silicon runs.
5. **P1 PERFORMANCE BUDGET VIOLATIONS, UNENFORCED SUITES & HARDENED MACRO CLIFFS:**
   - `scripts/perf_baseline.json` (Nov 26) **already violates `<20 ns` strict / `<200 ns` hardened by `13x–31x`** on `runtime_math`: `decide` = `266.8 ns` strict / `463.6 ns` hardened; `observe_fast` = `391.1 ns` / `583.0 ns`; `decide_observe` = `633.0 ns` / `1,034.7 ns`!
   - `perf_regression_prevention.v1.json`: `string` and `malloc` suites have **`enforced_in_gate: false`**, and **`40.1%` (`61/152`)** of hotpath symbols have ZERO benchmark coverage.
   - `ld_preload_smoke` sets **`perf_required: false` on ALL hardened cases**, silently passing huge hardened cliffs: **`malloc_signal_reentry` `57.96x`** (`2,296 ms` vs `39.6 ms`), **`memchr_page_boundary` `6.97x`**, **`fork_multithreaded_parent` `5.22x`**, **`wcscoll_locale_en_us` `4.58x`**, **`libm_f32_sample` `3.20x`**, **`coreutils_ls_fixture` `3.01x`**, **`tar_gzip_roundtrip` `2.50x`**.
   - Open allocator & micro-losses: `malloc`/`free` (`bd-dcrhgl`, `bd-65p87u`: `4w` `mtm_warm_bench` `2.046x`, verbatim `mtm.c` `1w` `2.155x`, non-atomic ST `free()` reverted Nov 22 due to signal-reentry linearizability bug); `strftime` general loop **`9.3x–13.2x` slower**; `fmemopen`/`fread` **`3.21x`**; `rand`/`random` ST lock-skip (`bd829b12f`) **still unrestored** (`mark_multithreaded() {}` is an empty no-op at `random_sv.rs:209`!); `memrchr` 64B `1.56x`; `thrd_current` `1.75x`.
6. **P1/P2 RUNTIME-MATH CAUSAL DISCONNECT & TSM COVERAGE REALITY:**
   - **ALL `420` `MembraneAction::Deny` branches in deployed ABI code are MATHEMATICALLY UNREACHABLE in BOTH strict AND hardened modes:** the only hardened path in `RuntimeMathKernel::decide()` (`runtime_math/mod.rs:2710-2806`) that can emit `Deny` is `self.policy_lookup` (`.pcpt`), and **`load_policy_table()` has ZERO non-test callers workspace-wide**!
   - **`0 / 433` ABI callsites check `MembraneAction::FullValidate` or `decision.profile`**, and only **`6`** ABI callsites (`math_abi.rs` non-finite clamping) actually branch on `decision.action == Repair(_)` (the other 19 are tautological `mode.heals_enabled() || ...`); the only other 2 genuinely causal math loops are `QuarantineController::current_depth()` and `CheckOracle::check_ordering()`.
   - Meanwhile, **`56 / 70` registered submodules (`80%`)** are advisory/circular meta-telemetry (updated 1-in-8,192 to 1-in-32,768 calls) that still add `60` risk bonus terms in `decide()`, inflating benign steady-state `mean_risk_ppm` (`119,990 → 235,348`), triggering `98.6%` `FullValidate` strict / `75%` `Repair` hardened on benign steady state (`causal_ablation_70_modules.v1.json:12-99`), blocking de-escalation, and blowing the `<20 ns` budget by `13x–31x`!
   - Direct TSM wiring touches `455 / 4,521` (`10.1%`) direct `extern "C"` definitions (`pipeline.validate()` called in literally `1` place: `malloc_abi.rs:9202`; `pthread_abi.rs` has `0/158` `decide()` calls; strict mode bypasses TSM almost completely; hardened `FFI_PCC_CERTIFICATES` set `skip_pointer_validation: true` on 10 read-only string functions).
7. **P2 FORMAL PROOF THEATER, HIDDEN STUBS, SEMANTIC DEBT & SHALLOW HARNESS/COMPANION CRATES:**
   - **ZERO external formal provers run:** `z3`, `cvc5`, `herd7`, `coqc`, `lean`, `kani`, `verus` are all **uninstalled**. `docs/proofs/mechanized/verify_core_proofs.py` only counts balanced parens & regex-matches `(check-sat)` in `.smt2` files + runs toy Python finite-model loops + literal string grep (`if snip not in src`). `crates/frankenlibc-membrane/build.rs:1682-1722` **hardcodes** `"herd7_result": "verified_axiomatic_tso_armv8_litmus:..."` from the Rust `Ordering::*` token name without executing `herd7`. `crates/frankenlibc-core/build.rs` `stdio_tables.smt2` skips when `z3`/`cvc5` absent AND checks a self-generated tautology (`assert sat`). `20/24` proof obligations remain `deferred`.
   - **Hidden stubs behind `Stub = 0` & semantic debt:** `2,250 / 4,744 (47.43%)` exports remain `unknown_semantics` (`2,097` unreviewed + `153` blocked across `19` contracts). Behind `support_matrix.json`'s `Stub = 0`, ABI source contains **`141` trivial/constant/`ENOSYS`/YP/NIS exports + `69` pure void no-ops + `63` macro-generated stubs** (`31` `xdr_stub!`, `32` `_nss_hesiod_*`/`_nss_systemd_*`), almost all labeled `Implemented`!
   - **Harness & companion crate theater:** Only **`7 / 69` (10.1%)** `harness` CLI subcommands test live `libc.so`/glibc (`48/69` = 70% are single-function shims or static JSON validators). `asupersync-conformance` is used ONLY as a JSON checkpoint/report struct library (zero async Lab scheduler; `asupersync_lab_replay.rs` runs a 20-line synchronous `splitmix64` loop); `ftui-harness` renders 3 offline static ASCII tables and **`crates/frankenlibc-harness/src/diff.rs:20` literally runs `let _ftui_raw = ftui_harness::diff_text(...);` and discards it**; `frankenlibc-fixture-exec` and `frankenlibc-membrane` declare unused `asupersync`/`ftui` deps; `explainability_workbench.rs:185-191` hardcodes `true` booleans for `tooling-contract`.

#### Q3: What objectively blocks `Clean L1 → Genuine L2 Standalone → Full L3 Replacement` today?
- **Clean `L1` (Hardened Interpose — currently declared `L1`, but degraded by 15 failing gates and 360-commit evidence rot):** Blocked until (1) all `15` failing repo/CI/clippy/fmt/closure/ledger gates return green at `HEAD` (`RC26-B1`/`B2`), (2) `ld_preload_smoke_summary.v1.json` and both CVE qualification bundles (`libarchive`/`zlib`) are refreshed at `HEAD` with hardened macro perf ceilings enforced (`RC26-B2`, `RC26-E2`, `RC26-I2`), and (3) `runtime_math/decide` meets `<20 ns` strict / `<200 ns` hardened with reachable causal decisions (`RC26-F1`/`F2`).
- **`L1 → Genuine L2` (Partial Standalone Replacement — real binaries executing with zero host `libc.so.6`):** Blocked until (1) `--features owned-tls-cache` implements a real per-TCB owned validation cache eliminating the **`369.3x`** hardened `sort` cliff (`RC26-A1`/`A2`), (2) `ld-frankenlibc` + `libfrankenlibc_replace.so` fix direct CLI SIGSEGV, `/etc/ld.so.cache`, `DF_STATIC_TLS`, AVX/AVX2 `libmvec`, `posix_spawn_file_actions_addchdir`, standalone `crypt`/bump-leak/`rseq`, and actually boot real dynamic Linux workloads (`coreutils`/`sqlite3`/C++ exceptions+`dlopen`) with zero host `crt1.o`/`libc.so.6`/`libgcc_s.so.1` (`RC26-C1`/`C2`, `VR.6.1–.6.3`), and (3) AArch64 implements real `owned_unwind_abi`, `R_AARCH64_TLSDESC`, `ucontext`, glibc-ABI `setjmp`, and NEON/`libmvec` (`RC26-D1`/`D2`).
- **`L2 → L3` (Full System Replacement `libc.so.6`):** Additionally requires burning down `2,250` `unknown_semantics` & hidden stubs (`RC26-H1`/`H2`), solving `malloc` RMW & hardened cliffs (`RC26-E1`/`E2`, `bd-dcrhgl`, `bd-65p87u`), executing genuine solver-backed formal proofs (`RC26-G1`/`G2`), executing real `.deb`-installed binaries + 3rd CVE codebase + 24-hour multi-workload soak (`RC26-I1`/`I2`, `VR.9`, `bd-38x82`, `bd-38x82.4`).

#### Q4: If we completed ALL `16` currently non-closed beads, would the vision gap close?
**NO — emphatically not.** `br stats` reports **`Ready to Work: 0`** across `7,630` issues, and completing all `16` non-closed beads (`3` open epics/tracks: `VR`, `VR.6`, `VR.9`; `8` in-progress: `VR.6.1`, `VR.6.2`, `bd-02gcfy`, `bd-2g7oyh`, `bd-dcrhgl`, `bd-65p87u`, `bd-counted-instruments-blocked-ql5i1h`, `bd-iadpgg`; `5` blocked: `VR.14`, `VR.6.3`, `bd-deployed-malloc-membrane-50x-vmuu73`, `bd-38x82`, `bd-38x82.4`) would STILL leave **`9` major `NO_BEAD` gaps** completely unaddressed:
1. **`NO_BEAD` #1 (P0):** The `--features owned-tls-cache` no-op stub (`tls_cache.rs:1810-1839`) causing **`369.3x`** hardened `sort` (`8,782 ms`) and **`10.6x`** `python3` collapse, plus the permanent native-thread `TLS_CACHE` disable latch (`malloc_abi.rs:1230`).
2. **`NO_BEAD` #2 (P0):** Repairing all `15` currently failing repo/CI/clippy/fmt/closure/ledger/release gates (`26` missing closure contracts, `5` ledger hashes, `6` unexecuted `FEATURE_PARITY.md` claims, `39` `rustfmt` files, `3+21+7` clippy errors, `322` `audit_abi_exports` & `8` `derive_host_dependency` CI failures, `"source_commit": "current"` bypasses, broken `check_replacement_guard.sh`, local `master` guard, and `360`-commit-stale `ld_preload_smoke_summary`).
3. **`NO_BEAD` #3 (P1):** Upgrading `tools/ld_frankenlibc` + `libfrankenlibc_replace.so` from micro-probes to real dynamic Linux programs (fixing CLI SIGSEGV, `/etc/ld.so.cache`, `DF_STATIC_TLS`, `dlmopen`, AVX/AVX2 `libmvec`, `posix_spawn_file_actions_addchdir`, standalone `crypt`/bump-leak/`rseq`, and booting real `-nostdlib` + `sqlite3` + C++ apps from `.deb` install).
4. **`NO_BEAD` #4 (P1):** Closing AArch64's broken/stubbed runtime core (`owned_unwind_abi` `abort()`, `ucontext` `ENOSYS`, rejected `R_AARCH64_TLSDESC`, glibc-incompatible `setjmp`, `0` NEON kernels, `0` AArch64 `libmvec`, `0/135` AArch64 conformance fixtures).
5. **`NO_BEAD` #5 (P1):** Eliminating hardened macro cliffs (`57.96x` `malloc_signal_reentry`, `6.97x` `memchr_page_boundary`, `5.22x` `fork_multithreaded_parent`), enforcing hardened + `string`/`malloc` perf gates, fixing `strftime` (`9.3x–13.2x`) / `fmemopen` (`3.21x`), and restoring `rand`/`random` ST lock-skip (`bd829b12f`).
6. **`NO_BEAD` #6 (P1):** Decoupling the `56` advisory runtime-math monitors from `decide()` (`266.8 ns / 463.6 ns` -> `<20 ns / <200 ns`), wiring production `.pcpt` loading or pruning the `420` mathematically unreachable `Deny` branches & `0/433` dead `FullValidate` checks, and closing `pthread_abi` (`0/158`) TSM blind spots.
7. **`NO_BEAD` #7 (P2):** Replacing formal proof theater (`verify_core_proofs.py` paren-checks, hardcoded `herd7_result` strings in `build.rs:1682-1722`, tautological `stdio_tables.smt2`) with real executed `z3`/`loom`/`Kani` verification bound to live Rust code.
8. **`NO_BEAD` #8 (P2):** Burning down the remaining `2,250 / 4,744` `unknown_semantics` exports, surfacing the `141` trivial/no-op/`ENOSYS` + `63` macro-stub exports hidden under `Stub=0`/`Implemented`, cleaning `53` stale `WrapsHostLibc` rows, and fixing `__tls_get_addr`'s understated interpose status.
9. **`NO_BEAD` #9 (P2):** Fixing shallow/discarded companion-crate integration (`diff.rs:20` `_ftui_raw`, hardcoded `tooling-contract` booleans, zero async `asupersync` Lab, unused deps), updating `CHANGELOG.md`, refreshing CVE bundles at HEAD + qualifying a 3rd C codebase, and driving the 24-hour soak (`bd-38x82.4`).

#### Q5: Adversarial Audit of All `26` Beads Closed Since `2026-11-25` (plus Waves 31–43)
- **Systemic failure across ALL `26/26` closures (`VR.1`, `.17–.33`, `.6.6–.6.13`):** **NOT ONE** registered an executable `closure_evidence` entry in `tests/conformance/verification_matrix.json`, causing `scripts/check_closure_gate.sh` to fail **`26/136`** right now (`UNPROVEN: missing_execution_contract`).
- **Genuine, verified wins that still hold at `HEAD`:** `VR.17`/`.18` (`gettid` storm killed on default interpose `.so`: `25,820 → 157`), `VR.23`/`.24` (`libarchive` `S22 = profile_accepted_bounded`, `S15 = 1.3023x`), `VR.32`/`.33` (2nd codebase `zlib` `S22 = profile_accepted_bounded`, `S15 = 1.3482x`), `VR.6.8`/`.6.9` (`frankenlibc-core/src/malloc/` wired + zero-host `AllocationArena`), and `VR.29`/`.30` (`0 → 2,494` `full_semantics` promotions).
- **Premature closures, blind spots & post-closure regressions exposed by live probing:**
  1. **`VR.6.6`/`.6.7` (`CLONE_SETTLS` & "Restored persistent TLS_CACHE") — CRITICAL BLIND SPOT:** In `--features owned-tls-cache` (required for standalone!), `tls_cache.rs:1810-1839` still returns `CachedRemaining::MISS` unconditionally, producing a **`369.3x` hardened `sort` collapse** (`8,782 ms`), and native-thread creation still latches compiler `TLS_CACHE` OFF process-wide (`malloc_abi.rs:1230`).
  2. **`VR.6.10`/`.6.11`/`VR.1` (WS-8 Standalone E2E) — NARROW MICRO-PROBE SCOPE & NOW STALE:** Only ran 5 micro-cases of `fixture_malloc.c` (compiled `-nodefaultlibs`, linking host GCC `crt1.o`!), zero real binaries, and `target/release/libfrankenlibc_replace.so` is now `360` commits stale (`check_ws8_e2e_standalone_verification.sh --preflight` exits `2`, `6/6` blocked).
  3. **`VR.6.12`/`.6.13` (AArch64 qualification) — MISSED 4 BROKEN SUBSYSTEMS:** Closed on 10 QEMU micro-processes while leaving AArch64 `owned_unwind_abi` calling `abort()`, `ucontext` returning `ENOSYS`, `dlfcn_tls.rs` rejecting `R_AARCH64_TLSDESC` (GCC/Clang's default TLS model!), `setjmp` glibc-ABI-incompatible, `0` NEON kernels, and `0/135` conformance fixtures.
  4. **`VR.27`/`.28` (Machine-checked proofs & TSO/ARMv8 litmus) — PROOF THEATER:** Marked `4/24` `discharged` with **zero external solver execution** (`verify_core_proofs.py` only paren-checks `.smt2` files and runs toy Python loops) and replaced `"pending_external_herd7"` in `build.rs:1682-1722` with hardcoded `"verified_axiomatic_tso_armv8_litmus:..."` lookup strings!
  5. **`VR.25`/`.26` (Runtime-math causal ablation & `perf_baseline.json`) — EXPOSED BUT DID NOT FIX THE BUG:** Proved `56/70` modules are advisory and inflate benign steady state to `75%` hardened repair, and refreshed `perf_baseline.json` showing `decide = 266.8 ns strict / 463.6 ns hardened` (`13x–31x` over budget!), without fixing the latency or the `420` unreachable `Deny` branches!
  6. **`VR.19`/`.20`/`.21`/`.22`/`.31` (Hygiene, clippy, fmt, `FEATURE_PARITY`, fresh smoke) — REGRESSED ACROSS WAVES 31–43:** `15` gates, `39` `rustfmt` files, `3+21+7` clippy errors, `6` new unexecuted `FEATURE_PARITY.md` claims, and `360`-commit smoke drift all returned during Waves 31–43 because `~300` commits merged with zero bead/CI gating.

---

### 2. Fresh Live Gate, ELF, Runtime & Performance Scorecard at `HEAD` (`0a607188f`)

| Probe / Gate Executed Live (2026-12-10) | Result | Measured Ground Truth at `0a607188f` |
|---|---|---|
| `scripts/check_host_delegation_census.sh` | **Exit 0 (PASS)** | `92` self-test checks PASS; `symbols=40 callsites=54 anchors=9 standalone_host_symbols=0`. |
| `scripts/check_support_semantic_overlay_schema.sh` | **Exit 0 (PASS)** | `10` seed overlay entries, `0` stale refs, `2` standalone claim blockers (`NSS`). |
| `scripts/check_oracle_precedence_divergence.sh` | **Exit 0 (PASS)** | `6` oracle kinds, `14` negative claim tests, `4` replay cases. |
| `scripts/check_claim_reconciliation.sh` | **Exit 0 (PASS)** | `4,744` symbols (`4,072` Impl, `409` RawSyscall, `263` WrapsHostLibc, `0` CallThrough/Stub), `0` errors. |
| `scripts/check_hardened_repair_deny_matrix.sh` | **Exit 0 (PASS)** | `15` classes (`8` repair, `7` deny). |
| `scripts/check_tooling_dependency_boundary.sh --validate-only` | **Exit 0 (PASS)** | Zero runtime leakage of `asupersync`/`ftui` into `abi`/`core`/`membrane` runtime deps. |
| `scripts/check_replacement_guard.sh` (`interpose` & `replacement`) | **Exit 0 (PASS — WEAK)** | Reports `0` call-throughs, **but misses `host_resolve::resolve_host_symbol_raw` completely!** |
| `scripts/check_proof_obligations.sh` | **Exit 0 (PASS — PYTHON TOY)** | `discharged=4/24, deferred=20, assertions=1,017,312, mutants_rejected=6/6` (no `z3`/`cvc5`/`herd7` run). |
| `scripts/check_separation_logic_annotations.sh --strict` | **Exit 0 (PASS)** | `targets=5, verified_manual=5, verified_mechanical=0`. |
| `scripts/check_test_extern_symbols.sh` & `check_gate_drift.sh` | **Exit 0 (PASS)** | `1,302` test extern symbols resolve; `0` flagged gates. |
| `tests/cve_arena/report.sh --verify` (`libarchive` & `zlib`) | **Exit 0 (PASS — STALE SHA)** | Both `status=verified` (`libarchive` `S15=1.3023x`, `zlib` `S15=1.3482x`), pinned to Nov 26 `a981c3c1`. |
| `br --no-db dep cycles --json` (`active` & `--include-closed`) | **Exit 0 (PASS)** | `0` cycles across all `7,634` records. |
| `scripts/check_closure_gate.sh` | **Exit 1 (FAIL)** | **`POST_TOTAL=136, POST_PASS=110, POST_FAIL=26`** (all `26` Nov 25–26 beads missing execution contract). |
| `scripts/check_bead_closure_freshness.sh` | **Exit 1 (FAIL)** | `bead_closure_missing_completion_artifact: checked=140 mode=live`. |
| `scripts/check_evidence_ledger.sh` & `check_evidence_freshness.sh` | **Exit 1 (FAIL)** | `5` `artifact_hash_mismatch` errors; `evidence_freshness_alarm: e_value=220753 divergences=5`. |
| `scripts/check_release_gate.sh` | **Exit 1 (FAIL)** | **`6` unexecuted `FEATURE_PARITY.md` candidate disclaimers** (`L92,93,94,96,100,101`) without `BLOCKED(id)`. |
| `scripts/check_support_matrix_maintenance.sh --strict` | **Exit 1 (FAIL)** | `support_matrix.json source_commit` (`914737962`) predates Wave 43 ABI commit `e944c0604`. |
| `scripts/check_semantic_contract_drift.sh` | **Exit 1 (FAIL)** | `exhaustive_export_surface` fail (`2,494` `full_semantics`, `2,250` `unknown`, `19` blockers). |
| `scripts/check_docs_semantic_claims.sh` | **Exit 1 (FAIL)** | `5` README numeric/LOC errors + `smoke_commit_distance = 360` + `7` undetected cross-doc contradictions. |
| `scripts/check_replacement_levels.sh` | **Exit 1 (FAIL)** | `8` assessment mismatches (`408 vs 409 RawSyscall`, `264 vs 263 WrapsHostLibc`). |
| `scripts/check_perf_budget.sh` | **Exit 1 (FAIL)** | `3` assessment mismatches (`coldpath 2773 vs 2781`, `strict_hotpath Impl 117 vs 126`, `Wraps 35 vs 26`). |
| `scripts/check_stub_todo_debt_census.sh` | **Exit 1 (FAIL)** | Missing representative comment-stubs `__fp_query, __res_close` (implemented since gate hardcoded them). |
| `scripts/check_pipeline_exit_status.sh` | **Exit 1 (FAIL)** | `2` scripts (`tests/integration/ld_debug_map.sh`, `ld_startup_map.sh`) omit `set -o pipefail`. |
| `python3 scripts/audit_abi_exports.py` | **Exit 1 (FAIL — CI BLOCKER)** | **`322` `UNEXPORTED` findings** (multi-line `cfg_attr` parser mismatch + internal helpers). |
| `python3 scripts/derive_host_dependency.py --check` | **Exit 1 (FAIL — CI BLOCKER)** | **`8` `UNDERSTATED` findings** (`__tls_get_addr` genuinely host-delegating in interpose; `strdup` comment FP). |
| `scripts/check_main_only_worktree_guard.sh --validate-only` | **Exit 1 (FAIL)** | Local `master` branch fails `local_branch_set_mismatch: expected ['main']`. |
| `rustfmt --edition 2024 --check` & `cargo clippy -- -D warnings` | **Exit 1 (FAIL)** | **`39` unique unformatted `.rs` files**; **`3`** core + **`21`** standalone-abi + **`7`** lib clippy errors. |
| `scripts/check_ws8_e2e_standalone_verification.sh --preflight` | **Exit 2 (BLOCKED)** | **`6/6` scenarios blocked** (`explicit_artifact_required` / `package_missing`; Nov 26 `.so` stale `360` commits). |
| Live `/usr/bin/sort 100k` (`W42` default vs **`owned-tls-cache`**) | **PASS default / CLIFF standalone** | glibc `23.78 ms` (`17.68 ms` 3-run med); default strict `1.265x`, default hardened `2.026x` (`157` `gettid`); **`owned-tls-cache` hardened `8,782.13 ms` (`369.3x` glibc!!)**. |
| Live `python3` (`W42` default vs **`owned-tls-cache`**) | **PASS default / CLIFF standalone** | glibc `22.49 ms`; default strict `1.175x`, default hardened `2.148x`; **`owned-tls-cache` hardened `238.32 ms` (`10.595x` glibc!!)**. |
| Live `ulimit -d 10240 /bin/echo` & ELF geometry (`W42`/`W43`) | **PASS** | Strict & hardened `rc=0`; `.bss=543 KiB`, `.tdata+.tbss=3.4 KiB`, `0` membrane GOT math; `standalone_replace` `0 DT_NEEDED`, `0 GLIBC` UND, `1` weak UND `posix_spawn_file_actions_addchdir`; `ld-frankenlibc` `66 KiB` `0` UND (but **SIGSEGV `-11`** on direct invoke!). |

---

### 3. Numbered Vision Checklist (`V1–V16`) at `HEAD` (`0a607188f`)

| ID | Canonical Vision Requirement (Testable Completion Condition) | Status at `0a607188f` | Severity | Ground-Truth Evidence | Owning Beads (`Existing` + `New RC26`) |
|---|---|---|---|---|---|
| **V1** | **Deployed `L1` Interpose Workload Parity, VM Geometry & Fresh Evidence:** Fresh `HEAD` `.so` passes `360+` smoke cases, `RLIMIT_DATA=10MB`, `gettid` ceiling, and zero-stale smoke/provenance receipts. | **PARTIAL / STALE** (W42 `sort` `1.265x/2.026x`, `157` `gettid`, `RLIMIT_DATA` PASS; smoke summary `360` commits stale at `a981c3c1`; `6` unexecuted `FEATURE_PARITY` claims) | **P0** | Live `sort`/`python3`/`RLIMIT_DATA`; `ld_preload_smoke_summary.v1.json`; `check_release_gate.sh` exit `1` | `VR.9`, **new `RC26-B1`, `RC26-B2`** |
| **V2** | **Owned Per-Thread Validation Cache (`owned-tls-cache` & Native Threads):** Standalone and native-threaded processes retain fast per-thread TSM caching (`>90%` hit rate, `<2.5x` hardened `sort`/`python3`). | **STUB / BROKEN** (`tls_cache.rs:1810-1839` always returns `MISS`; W42 `owned-tls-cache` hardened `sort` = **`8,782 ms` / `369.3x`**, `python3` = **`10.6x`**; native thread latches compiler cache OFF) | **P0** | `tls_cache.rs:1810-1839`; `malloc_abi.rs:1230`; live W42 benchmark (`task-372`) | **NO_BEAD → new `RC26-A1`, `RC26-A2`** |
| **V3** | **Full POSIX + GNU Behavioral Conformance & Exhaustive Semantic Parity:** All `4,744` exports match POSIX/glibc contracts without hidden constant/no-op/macro stubs (`full_semantics` burndown + `0` understated host deps). | **PARTIAL** (`2,494/4,744 = 52.57%` `full_semantics`; `2,250` `unknown` incl. `153` blocked; `141` trivial/`ENOSYS` + `69` void no-op + `63` macro-stub exports hidden under `Stub=0`/`Implemented`; `__tls_get_addr` understated) | **P2** | `semantic_contract_inventory.v1.json`; `unistd_abi.rs:11202-12425,37216-37549`; `glibc_internal_abi.rs:11834` | **NO_BEAD → new `RC26-H1`, `RC26-H2`** |
| **V4** | **Hardened TSM Spatial, Temporal & Integrity Soundness Across ABI Surface:** Arena bounds, quarantine UAF clamping, dual-key `SYS_getrandom` canaries, warm-TLS checks, and all 7 `HealingAction` variants protect pointer-sensitive APIs. | **PARTIAL** (all 7 `HealingAction` wired; dual-key canary + warm-TLS + async-signal clamping landed; **but** only `455/4,521 = 10.1%` direct fns touch TSM, `pthread_abi` `0/158` `decide()`, `10` read-only string PCCs skip validation) | **P1** | `malloc_abi.rs:9189,9202`; `heal.rs`; `string_abi.rs`; `pthread_abi.rs` | **new `RC26-F1`, `RC26-F2`** |
| **V5** | **Causal, Sub-Budget, Side-Effect-Free Runtime-Math Control Plane:** `<20 ns` strict / `<200 ns` hardened `decide()`, `0` GOT math self-interposition, reachable causal decisions (`Allow`/`FullValidate`/`Repair`/`Deny`), benign steady-state de-escalation. | **WRONG_APPROACH / BROKEN** (`0` GOT math PASS; **but** `decide` = `266.8 ns / 463.6 ns` (`13x–31x` over budget), `420/420` `Deny` branches unreachable (`load_policy_table` `0` non-test callers), `0/433` check `FullValidate`, `56/70` advisory modules inflate benign steady state to `75%` hardened repair) | **P1** | `runtime_math/mod.rs:1662,2710-2806`; `scripts/perf_baseline.json`; `causal_ablation_70_modules.v1.json` | **NO_BEAD → new `RC26-F1`, `RC26-F2`** |
| **V6** | **Performance Budgets & Enforced Incumbent Regression Gates:** `<20 ns` strict / `<200 ns` hardened micro, `<= 2.0x` hardened macro, competitive deployed `malloc`/stdio/time/random with enforced gates. | **PARTIAL / UNENFORCED** (default `sort` `2.026x` & `python3` `2.15x` PASS; **but** `malloc_signal_reentry` `57.96x`, `memchr_page_boundary` `6.97x`, `fork_multithreaded_parent` `5.22x`, `strftime` `9.3x–13.2x`, `fmemopen` `3.21x`, `rand` ST lock-skip unrestored, `bd-65p87u` reverted, `string`/`malloc`/hardened gates `enforced=false`) | **P1** | `abi_compat_report.json`; `perf_regression_prevention.v1.json`; `NEGATIVE_EVIDENCE.md`; `random_sv.rs:209` | `bd-2g7oyh`, `bd-dcrhgl`, `bd-65p87u`, `bd-deployed-malloc-membrane-50x-vmuu73`, **new `RC26-E1`, `RC26-E2`** |
| **V7** | **Bounded Real-Application 4-Arm Confined Security Qualification (`S01–S24`):** Independently reproducible `profile_accepted_bounded` bundles on `>= 2` real upstream `-O2` C codebases at fresh `HEAD`. | **WORKING (STALE SHA)** (`libarchive` `S15=1.3023x` & `zlib` `S15=1.3482x` BOTH `status=verified`, `16/16` keys; **but** pinned to Nov 26 `a981c3c1` `.so` and no 3rd codebase yet) | **P2** | `tests/cve_arena/results/{libarchive,zlib}_qualification_v1` | `VR.9`, **new `RC26-I1`, `RC26-I2`** |
| **V8** | **Zero-Host Converged Allocator & Owned Runtime Core (`CRT`, `TLS`, `Unwind`, `Threads`, `FILE`):** Unified `frankenlibc-core/src/malloc/` + zero-host arena + `CLONE_SETTLS` + owned unwinder + native `FILE` without standalone degradations. | **PARTIAL** (core malloc wired, `CLONE_SETTLS` landed, x86_64 DWARF unwind works; **but** standalone forces `STRICT_HOT_MODE_SLOW`, bump-slab `native_libc_free` leaks forever, standalone `rseq` & `crypt` modern hashes disabled, `owned_unwind_abi` stubs AArch64) | **P1** | `malloc_abi.rs:873,4805-4899`; `pthread_abi.rs:3578`; `unistd_abi.rs:10085,32691`; `owned_unwind_abi.rs:1054` | `VR.6`, `VR.6.1`, `VR.6.2`, `VR.6.3`, **new `RC26-A1`, `RC26-C1`, `RC26-D1`** |
| **V9** | **Genuine `L2` Standalone Replacement (`ld-frankenlibc` + `libfrankenlibc_replace.so` Running Real Programs):** Zero host `crt1.o`/`libc.so.6`/`libgcc_s.so.1`/`ld-linux`, executing real C/C++ workloads (`coreutils`/`sqlite3`/C++/`dlopen`). | **UNPROVEN / MICRO-PROBE ONLY** (`0` standalone host deps static; **but** `0` real binaries ever booted standalone, `ld-frankenlibc` lacks `/etc/ld.so.cache` & SIGSEGVs on direct invoke, `dlopen` rejects `DF_STATIC_TLS`, `libmvec` 0 AVX/AVX2/AVX-512, weak `UND posix_spawn_file_actions_addchdir`, WS-8 `6/6` blocked at HEAD) | **P1** | `tools/ld_frankenlibc/src/lib.rs:791,1686`; `dlfcn_tls.rs:55`; `dlfcn_math.rs:309`; `check_ws8_e2e` exit `2` | `VR.6`, `bd-38x82`, **new `RC26-C1`, `RC26-C2`** |
| **V10** | **Multi-Architecture Parity (`x86_64` baseline SSE2 + `aarch64`):** Baseline x86-64 ISA safe + real AArch64 runtime parity (unwind, `TLSDESC`, `ucontext`, glibc-ABI `setjmp`, NEON, `libmvec`, fixtures, QEMU & silicon path). | **STUB / PARTIAL** (x86_64 baseline OK; AArch64 QEMU 10 micro-procs Nov 26, **but** `owned_unwind_abi` `abort()`, `ucontext` `ENOSYS`, `dlfcn_tls` rejects `R_AARCH64_TLSDESC`, `setjmp` ABI-incompatible, `0` NEON, `0` `libmvec`, `0/135` fixtures, `0` silicon runs) | **P1** | `owned_unwind_abi.rs:1054-1184`; `unistd_abi.rs:32482`; `dlfcn_tls.rs:55-86`; `setjmp_abi.rs:406-550` | `VR.6`, `VR.9`, `bd-38x82`, **new `RC26-D1`, `RC26-D2`** |
| **V11** | **Evidence-First Honesty, Zero-Drift Gates, Clean Workspace Clippy/Fmt & Working CI:** All repo/doc/ledger/closure/CI gates green at `HEAD`, `0` unexecuted `FEATURE_PARITY` claims, `0` clippy/fmt errors, GitHub CI executes cleanly. | **FAILING_GATE (15 RED)** (`26` unproven closures, `5` ledger hash fails, `6` unexecuted `FEATURE_PARITY`, `39` `rustfmt`, `31` clippy errors, `322` export-audit & `8` host-dep CI fails, `"current"` provenance bypass, GitHub CI `rch` missing, local `master` guard) | **P0** | Live 26-gate sweep + `clippy` + `rustfmt` + `.github/workflows/ci.yml` + `scripts/ci.sh:22` | `VR.14`, **new `RC26-B1`, `RC26-B2`** |
| **V12** | **Unsafe-Code Containment Policy:** `#![forbid(unsafe_code)]` in harness, `#![deny(unsafe_code)]` in core/membrane with budgeted `allow(unsafe_code)` + `// SAFETY:` proofs. | **WORKING (MINOR DRIFT)** (core `427` vs `425` documented; harness `#![forbid(unsafe_code)]` holds) | **P2** | `frankenlibc-core/src/lib.rs:7`; `frankenlibc-harness/src/lib.rs` | **new `RC26-B1`** |
| **V13** | **Mechanized Formal Proofs & Memory-Model Verification (`PO-01`–`PO-24`):** Genuine executed SMT/Kani/Loom/herd7 proofs bound to live Rust code (no paren-check or hardcoded string theater). | **WRONG_APPROACH / DEFERRED** (`20/24` deferred; `4/24` "discharged" run `0` external solvers — `verify_core_proofs.py` paren-checks `.smt2` and `build.rs:1682-1722` hardcodes `herd7_result` strings; `stdio_tables.smt2` is a tautology) | **P2** | `docs/proofs/mechanized/verify_core_proofs.py:83-100`; `membrane/build.rs:1682-1722`; `core/build.rs:191` | **NO_BEAD → new `RC26-G1`, `RC26-G2`** |
| **V14** | **Mandatory Companion Build/Test Tooling (`/dp/asupersync` & `/dp/frankentui`) Without Runtime Leakage:** Real deterministic Lab replay & real `ftui` diff/UI rendering, zero runtime leakage, zero dead shims. | **PARTIAL / SHALLOW** (boundary PASS; **but** `0` async Lab scheduling, `diff.rs:20` discards `_ftui_raw`, `tooling-contract` hardcodes `true`, unused deps in `fixture-exec`/`membrane`, `48/69` harness commands are static validators/shims) | **P2** | `harness/src/diff.rs:20`; `explainability_workbench.rs:185`; `asupersync_lab_replay.rs:558`; `bin/harness.rs` | **NO_BEAD → new `RC26-I1`, `RC26-I2`** |
| **V15** | **Distribution `.deb` Packaging Execution & L3 24-Hour Multi-Workload Soak:** Isolated `.deb` install executes real packaged binaries; 24-hour soak proves zero divergence/leaks across strict, hardened, and standalone. | **UNPROVEN / BLOCKED** (`check_distribution_packaging_contract.sh` runs `dpkg` + `readelf` only — `0` packaged binaries executed; 24-hour soak `bd-38x82.4` never executed) | **P2** | `scripts/check_distribution_packaging_contract.sh`; `bd-38x82.4` | `VR.9`, `bd-38x82`, `bd-38x82.4`, **new `RC26-C2`, `RC26-I1`, `RC26-I2`** |
| **V16** | **Work-Graph & Release Hygiene (`br` + `bv` + `CHANGELOG.md`):** Zero cycles, truthful ready queue matching real priorities, current `CHANGELOG.md`, synchronized `main` / `origin/master`. | **REGRESSED / STALE** (`0` cycles PASS; **but** `Ready to Work = 0`, `bv top_picks = []`, `360` commits with `0` bead updates, `bd-2g7oyh` bogus BLAS/XLA title, `CHANGELOG.md` stuck at `2026-08-19`) | **P1** | `br stats`; `bv --robot-triage`; `CHANGELOG.md` | **new `RC26-B1`, `RC26-I1`** (+ immediate `br` update on this pass) |

---

### 4. Bridge Plan (`WS-202612-A` through `WS-202612-I`) — Closing Every Gap at `HEAD` (`0a607188f`)

Each workstream pairs an implementation bead (`RC26-*1`) with a companion unit + E2E + negative-control verification bead (`RC26-*2`) emitting structured JSONL logs.

1. **`WS-202612-A` (P0) — Real Per-TCB Owned Validation Cache (`owned-tls-cache` 369× Cliff Fix) & Native-Thread Cache Persistence (`RC26-A1` + `RC26-A2`, parent `VR.6`, blocks `VR.6.1`, `RC26-C1`, `VR.9`, `bd-38x82`):**
   - *Would existing beads close it?* **No (`NO_BEAD`).** `VR.6.6`/`.6.7` closed without noticing `tls_cache.rs:1810-1839` unconditionally returns `MISS` under `--features owned-tls-cache`.
   - *Plan:* Replace the unbacked stub in `crates/frankenlibc-membrane/src/tls_cache.rs:1810-1839` with a real zero-compiler-TLS per-TCB owned validation cache (backed by a fixed slot in the owned `tcbhead_t` private extension / `FS:0` & `TPIDR_EL0` pointer or lock-free TID-indexed cache with fork-epoch invalidation), and remove the permanent process-wide `NATIVE_THREAD_COMPILER_TLS_DISABLED` latch (`malloc_abi.rs:1230`, `pthread/tls.rs:1401`) so native-threaded and standalone processes keep `>90%` cache hit rate and `<2.5x` hardened `/usr/bin/sort` & `python3` (`RC26-A2`).
2. **`WS-202612-B` (P0) — 15-Gate & CI Convergence, 26 Closure-Contract Backfill, Clippy/Fmt Zero-Rot, Unexecuted `FEATURE_PARITY` Execution & Standalone GitHub CI (`RC26-B1` + `RC26-B2`, parent `VR`, unblocks `VR.14`, blocks `VR.9`):**
   - *Would existing beads close it?* **No (`NO_BEAD`, except `VR.14` blocked on GitHub CI `rch`).**
   - *Plan:* Execute & verify the `6` unexecuted `FEATURE_PARITY.md` claims (`L92,93,94,96,100,101`); backfill executable `closure_evidence` entries into `tests/conformance/verification_matrix.json` for all `26` Nov 25–26 closures (fixing `check_closure_gate.sh` & `check_bead_closure_freshness.sh`); fix `39` `rustfmt` files and all `3+21+7` `clippy -D warnings` errors; restamp `support_matrix.json` / `reality_report` / `semantic_contract_inventory` / `replacement_levels` / `perf_budget_policy` / `evidence_ledger.jsonl` / `README.md` (resolving all 7 cross-doc contradictions and banning literal `"source_commit": "current"`); fix `check_stub_todo_debt_census.sh`, `check_pipeline_exit_status.sh` (`ld_debug_map.sh`/`ld_startup_map.sh`), `audit_abi_exports.py` (`322`), `derive_host_dependency.py` (`__tls_get_addr` + comment-stripping), `check_replacement_guard.sh` (scan `host_resolve`), and `scripts/ci.sh` GitHub Actions local-cargo fallback; regenerate fresh `HEAD` `ld_preload_smoke_summary.v1.json` (`RC26-B2`).
3. **`WS-202612-C` (P1) — Genuine `L2` Standalone Replacement: Distro-Grade `ld-frankenlibc`, Zero-Degradation `libfrankenlibc_replace.so`, Real Dynamic Linux Binaries & Executable `.deb` Install (`RC26-C1` + `RC26-C2`, parent `VR.6`, depends on `RC26-A1`, `RC26-B1`, blocks `VR.6.1`, `VR.6.2`, `VR.6.3`, `VR.9`, `bd-38x82`):**
   - *Would existing beads close it?* **Partially (`VR.6.1`–`.6.3` are monolithic and miss `ld-frankenlibc` CLI SIGSEGV, `/etc/ld.so.cache`, AVX2 `libmvec`, `DF_STATIC_TLS`, bump-leak `free`, and real binary boot).**
   - *Plan:* Fix `ld-frankenlibc` direct-invoke SIGSEGV (`-11`), add `/etc/ld.so.cache` + standard library search + dynamic object/TLS capacity (removing `256`/`64` caps); fix `libfrankenlibc_replace.so` weak `UND posix_spawn_file_actions_addchdir`, standalone `DF_STATIC_TLS` / `dlmopen` namespaces, AVX/AVX2 `libmvec` (`_ZGVc*`/`_ZGVd*`), standalone `crypt*` native `$y$` yescrypt routing, standalone `rseq`, and standalone `malloc_abi` fast-path + non-leaking bootstrap `free`; compile `-nostdlib -pie` and execute a real standalone Linux workload battery (`coreutils`-equivalent tools, `sqlite3` CLI transactions, multi-threaded C++20 exception+`dlopen`+TLS binary) directly from an isolated `.deb` install prefix with verified `host_runtime_mappings == []` (`RC26-C2`).
4. **`WS-202612-D` (P1) — AArch64 True Runtime Parity: Owned DWARF Unwinder, `R_AARCH64_TLSDESC`, `ucontext`, glibc-ABI `setjmp`, NEON + `libmvec` & Conformance Suite (`RC26-D1` + `RC26-D2`, parent `VR.6`, depends on `RC26-A1`, `RC26-C1`, blocks `VR.9`, `bd-38x82`):**
   - *Would existing beads close it?* **No (`NO_BEAD`).** `VR.6.12`/`.6.13` closed without noticing 4 stubbed/incompatible AArch64 subsystems.
   - *Plan:* Implement real AArch64 DWARF `.eh_frame` unwinding & landing-pad install in `owned_unwind_abi.rs` (removing `FATAL_ERROR`/`abort()`); implement AArch64 `getcontext`/`setcontext`/`makecontext`/`swapcontext` (removing `ENOSYS`/no-op); implement `R_AARCH64_TLSDESC` (`1031`) and `R_AARCH64_TLS_TPREL` (`1030`) in `dlfcn_tls.rs`; align AArch64 `setjmp_abi.rs` with glibc `__jmpbuf` ABI (plaintext `x29`, offsets `176`/`184`); add AArch64 AdvSIMD `libmvec` (`_ZGVn*`) and baseline NEON string/mem kernels (removing `CARGO_FEATURE_NO_NEON=1` from `check_aarch64_crosscompile.sh`); build `>= 25` AArch64 conformance fixtures and full QEMU-user C++ exceptions/`dlopen(TLSDESC)`/`ucontext`/`setjmp`/standalone qualification (`RC26-D2`, clearly labeled TCG vs silicon).
5. **`WS-202612-E` (P1) — Hardened Performance Cliffs, Enforced Perf Gates (`string`/`malloc`/Hardened Macro), Signal-Safe Lock-Free `free()` & Unrestored Micro-Losses (`RC26-E1` + `RC26-E2`, parent `VR`, depends on `RC26-A1`, related `bd-2g7oyh`, `bd-dcrhgl`, `bd-65p87u`, `bd-deployed-malloc-membrane-50x-vmuu73`, blocks `VR.9`):**
   - *Would existing beads close it?* **Partially.** `bd-dcrhgl`/`bd-65p87u` cover `malloc` micro-overhead only, NOT the `57.96x` hardened `malloc_signal_reentry` cliff, `6.97x` `memchr_page_boundary`, `5.22x` `fork_multithreaded_parent`, unenforced `string`/`malloc`/hardened gates, `strftime` (`9.3x–13.2x`), `fmemopen` (`3.21x`), or unrestored `rand` ST lock-skip (`bd829b12f`).
   - *Plan:* Profile and fix `malloc_signal_reentry` (`57.96x` -> `<= 3.0x`), `memchr_page_boundary` (`6.97x` -> `<= 2.2x`), `fork_multithreaded_parent` (`5.22x` -> `<= 2.2x`), `strftime` general loop (`9.3x–13.2x` -> `<= 1.5x`), `fmemopen`/`fread` (`3.21x` -> `<= 1.5x`), and restore `rand`/`random` ST lock-skip (`random_sv.rs:209`); design a signal-reentry-safe local free path eliminating `bd-65p87u`'s locked RMW (`mtm.c <= 1.8x`); flip `enforced_in_gate: true` for `string` & `malloc` and add hardened macro perf ceilings to `ld_preload_smoke` (`RC26-E2`).
6. **`WS-202612-F` (P1) — Runtime-Math Hot-Path Convergence (`<20 ns` / `<200 ns` Met!), Reachable Causal `Deny`/`FullValidate` & TSM Blind-Spot Closure (`RC26-F1` + `RC26-F2`, parent `VR`, **READY NOW** — decoupled in Pass 1, blocks `RC26-J1`, `VR.9`):**
   - *Would existing beads close it?* **No (`NO_BEAD`).** `VR.25`/`.26` documented `56/70` advisory modules and `266.8 ns / 463.6 ns` `decide()` without fixing them or the `420` unreachable `Deny` branches.
   - *Plan:* Split `RuntimeMathKernel` into a cache-compact (`<= 4 KiB`) **Core Causal Kernel** running on the hot path (meeting `<20 ns` strict and `<200 ns` hardened p50 in `perf_baseline.json` and restoring `<5%` benign steady-state escalation + de-escalation) vs an opt-in diagnostic observer (`FRANKENLIBC_RUNTIME_MATH_OBSERVERS=full`) for the `56` advisory/meta modules; wire production `.pcpt` loading via `load_policy_table()` at startup (or prune dead branches) so every `MembraneAction` (`Allow`/`FullValidate`/`Repair`/`Deny`) is causally reachable at the ABI boundary; wire TSM coverage into `pthread_abi.rs` (`0/158` -> critical pointer-taking APIs) and document/audit the 10 read-only string PCCs (`RC26-F2`).
7. **`WS-202612-G` (P2) — Real Solver-Backed Formal Verification (`z3`/`loom`/`Kani` Replacing Paren-Check & Hardcoded `herd7` Strings) (`RC26-G1` + `RC26-G2`, parent `VR`, depends on `RC26-B1`, blocks `bd-38x82`):**
   - *Would existing beads close it?* **No (`NO_BEAD`).** `VR.27`/`.28` closed on Python paren-checks and hardcoded `build.rs` strings.
   - *Plan:* Replace hardcoded `herd7_result` strings in `crates/frankenlibc-membrane/build.rs:1682-1722` with honest tool-gated status (never `"verified"` without execution); replace tautological `stdio_tables.smt2` (`assert sat`) with real `unsat`-of-negation queries; integrate real `z3` execution on `docs/proofs/mechanized/*.smt2` + real `loom` concurrency model checks on `ebr.rs`/`seqlock.rs`/`rcu.rs`/`tls_cache.rs` + bounded `Kani`/SMT harnesses binding actual Rust functions (`galois.rs`, `lattice.rs`, `fingerprint.rs`, `malloc/slab.rs`) and live `AllocationArena` SOS transition invariants, advancing `proof_obligations_binder.v1.json` to `>= 10/24` genuinely solver-discharged obligations (`RC26-G2`).
8. **`WS-202612-H` (P2) — Semantic Parity Burndown (`2,250` `unknown` → `>= 85%` `full_semantics`), Hidden Stub Surfacing & Matrix Honesty (`RC26-H1` + `RC26-H2`, parent `VR`, depends on `RC26-B1`, blocks `bd-38x82`):**
   - *Would existing beads close it?* **No (`NO_BEAD`).** `VR.29`/`.30` promoted `2,494/4,744`, leaving `2,250` `unknown` and `204` trivial/macro stubs hidden under `Stub=0`/`Implemented`.
   - *Plan:* Run automated strict+hardened differential glibc-oracle campaigns pushing `full_semantics` from `2,494` (`52.6%`) to `>= 4,000 / 4,744` (`>= 85%`); extend `generate_stub_todo_debt_census.py` to detect macro-generated stubs (`xdr_stub!`, `nss_files_*_stub!`) and constant/no-op/`ENOSYS` exports so zero hidden stubs pass under `Implemented` without explicit `semantic_contract` entries; reconcile the `53` stale `WrapsHostLibc` rows and `__tls_get_addr`; close non-historical semantic blockers (`argp`, `pthread_cancel` private internals, `libio` vtable helpers, `NSS` files/configure-lookup, `dlinfo` requests) (`RC26-H2`).
9. **`WS-202612-I` (P2) — Real Companion Tooling (`ftui` Diff, Manifest-Driven `tooling-contract`, `asupersync` Lab Concurrency) & `CHANGELOG.md` Modernization (`RC26-I1` + `RC26-I2`, parent `VR`, **READY NOW** — decoupled in Pass 1, blocks `VR.9`):**
   - *Would existing beads close it?* **No (`NO_BEAD`).**
   - *Plan:* Wire real `ftui_harness::diff_text` output in `crates/frankenlibc-harness/src/diff.rs` (no discarded `_ftui_raw`), make `tooling-contract` inspect actual Cargo manifests/features (eliminating hardcoded `true`s), clean unused `asupersync`/`ftui` deps from `fixture-exec`/`membrane`, upgrade `asupersync_lab_replay` to real multi-task deterministic concurrency schedules, and update `CHANGELOG.md` through `2026-12-10` (`RC26-I2`).
10. **`WS-202612-J` (P2) — Fresh-HEAD `libarchive`/`zlib` CVE Re-Qualification, 3rd Real Upstream C Codebase & L3 24-Hour Multi-Workload Soak (`RC26-J1` + `RC26-J2`, parent `VR`, split out in Pass 1, depends on `RC26-B2`, `RC26-C2`, `RC26-E2`, `RC26-F2`, related `bd-38x82.4`, blocks `VR.9`, `bd-38x82`):**
    - *Would existing beads close it?* **Partially.** `bd-38x82.4` tracks the 24h soak only, not refreshing the `360`-commit-stale `libarchive`/`zlib` CVE bundles at `HEAD` or qualifying a 3rd independent C codebase.
    - *Plan:* Re-run the unweakened 4-arm `(H, S, F, P)` confined qualification protocol for `libarchive` & `zlib` on fresh `HEAD` `.so`, qualify a 3rd independent `-O2` upstream C codebase (`sqlite3` or `libpng` CVE), and execute the full `>= 86,400 s` 24-hour multi-workload soak (`scripts/run_ws8_soak.sh`) across strict interpose, hardened interpose, and standalone `libfrankenlibc_replace.so`, verified via clean-room relocated bundles and tamper-revocation controls (`RC26-J2`).

---

### 5. Three Substantive Ambition Rounds (Revising the Bridge Plan In-Place — Deep Systems, Architectural & Mathematical Leverage)

#### Ambition Round 1: Single-Instruction Per-TCB Owned Validation Cache & Zero-Drift Release Algebra (Eliminating the 369× Cliff and 15-Gate Rot Permanently)
- **Why the baseline plan wasn't bold enough:** Fixing `owned-tls-cache` by adding a global sharded hash map keyed by `SYS_gettid` would merely resurrect Nov 25's `SYS_gettid` storm under a different name; and hand-fixing 15 failing gates today will just rot again in Wave 44 (as happened 360 commits after `RC25-C1`!).
- **Architectural elevation (`RC26-A1` + `RC26-B1`):**
  1. **Zero-Syscall, Zero-Compiler-TLS Per-TCB Validation Cache (`RC26-A1`):** Place an inline, cache-aligned `OwnedTlsValidationCache` pointer + fork-epoch word directly in FrankenLibC's owned `tcbhead_t` private header (for standalone & native `CLONE_SETTLS` threads) with a single-instruction `FS:[-offset]` (`x86_64`) / `TPIDR_EL0[+offset]` (`aarch64`) fast load (`~0.3 ns`, `0` syscalls, `0` Rust `#[thread_local]` relocations, `0` `dlsym`!), falling back gracefully to an `AllocatorReentrySlot`-mirrored pointer on hosted glibc threads. **Payoff:** Unifies interpose, native-thread, AND standalone TLS caching into ONE lock-free mechanism — collapsing standalone hardened `/usr/bin/sort 100k` from **`8,782 ms` (`369.3x`) → `<= 45 ms` (`<= 2.2x`)**, eliminating the permanent `NATIVE_THREAD_COMPILER_TLS_DISABLED` latch, and unlocking standalone `rseq` on the exact same TCB block!
  2. **Unforgeable Commit-Pinned Release Algebra + CI Parity (`RC26-B1`):** Ban literal `"source_commit": "current"` across all conformance JSONs; unify all 15 fragmented restamp/ledger/census/smoke/closure checks behind one atomic `scripts/check_release_bundle_integrity.sh` gate AND make `scripts/ci.sh` auto-adapt to `GITHUB_ACTIONS=true` (local cargo on `ubuntu-latest`, strict RCH on dev fleet) while fixing `check_replacement_guard.sh` to trace `host_resolve::resolve_host_symbol_raw`. **Payoff:** Makes Wave-44 drift structurally impossible to merge unseen on GitHub Actions!

#### Ambition Round 2: Real-World Standalone Linux Boot (x86_64 + AArch64) & Signal-Safe Restartable Local Allocator Free-Lists
- **Why the baseline plan wasn't bold enough:** Declaring `L2` standalone victory on a 100-line `-nodefaultlibs` `fixture_malloc.c` probe (that still linked host `crt1.o`!) while `ld-frankenlibc` SIGSEGVs on direct invoke, lacks `/etc/ld.so.cache`, rejects `DF_STATIC_TLS` & `R_AARCH64_TLSDESC`, lacks AVX2/NEON `libmvec`, and crashes AArch64 C++ exceptions is **synthetic benchmark theater**. Likewise, trying to optimize `malloc`/`free` without solving the Nov 22 signal-reentry linearizability hazard (`bd-65p87u`) just repeats the revert cycle.
- **Architectural elevation (`RC26-C1` + `RC26-D1` + `RC26-E1`):**
  1. **True Zero-Host Multi-Workload Boot on Both Architectures (`RC26-C1` + `RC26-D1`):** Elevate `tools/ld_frankenlibc` into a genuine ELF `PT_INTERP` + direct-executable dynamic linker supporting `/etc/ld.so.cache`, dynamic object/TLS growth, `DF_STATIC_TLS` static-TLS surplus blocks (`dlopen` of `libgomp`/`libGL`), `R_AARCH64_TLSDESC`, and AVX2/NEON `libmvec`; implement full AArch64 DWARF `.eh_frame` unwinding + `ucontext` + glibc-ABI `setjmp`; and gate `L2` graduation on booting **real C/C++ applications** (`sqlite3` SQL transactions, POSIX coreutils pipeline, multi-threaded C++20 `throw`/`catch` + `dlopen` + `pthread_cancel`) installed from the actual `.deb` package with `/proc/self/maps` proving zero `libc.so.6`/`libgcc_s.so.1`/`ld-linux`!
  2. **Signal-Safe Per-TCB Restartable Local Magazine (`RC26-E1`):** Eliminate `bd-65p87u`'s locked RMW on `free()` AND the **`57.96x` `malloc_signal_reentry` cliff** with ONE clean mechanism: a per-TCB non-atomic local magazine protected by a single signal-visible `in_allocator_critical_section` word in the TCB (read by signal handlers in 1 `FS:` load; if set, signal-reentrant allocations route to a tiny lock-free signal-safe slab instead of colliding with or taking global locks on the interrupted magazine!). **Payoff:** Eliminates the `free()` locked RMW safely without Nov 22's linearizability bug AND collapses `malloc_signal_reentry` from `57.96x` → `< 3.0x`!

#### Ambition Round 3: Radical Mathematical & Formal Honesty — Sub-20ns Core Causal Kernel, Real Solver-Checked Proofs & Metamorphic Semantic Closure
- **Why the baseline plan wasn't bold enough:** Carrying an `82`-controller, `~158 KiB` `RuntimeMathKernel` that takes `266.8–463.6 ns` (`13x–31x` over budget) while `420/420` `Deny` branches are unreachable and `56/70` modules inflate benign steady-state risk to `75%` repair — alongside paren-checked `.smt2` files and hardcoded `herd7_result` strings — undermines FrankenLibC's core credibility as a rigorous, mathematically grounded systems artifact.
- **Architectural elevation (`RC26-F1` + `RC26-G1` + `RC26-H1` + `RC26-I1`):**
  1. **Cache-Line-Compact Core Causal Kernel (`RC26-F1`):** Extract the proven causal decision drivers (`<= 4 KiB` hot state: conformal/risk bound + barrier/admissibility + bandit/check-order + `QuarantineController` + production-loaded `.pcpt` table) into a branch-minimal hot path meeting `<20 ns` strict / `<200 ns` hardened p50, with **every `MembraneAction` variant (`Allow`, `FullValidate`, `Repair`, `Deny`) proven causally reachable in deployed `.so`**, while cleanly isolating the `56` advisory/meta research monitors behind `FRANKENLIBC_RUNTIME_MATH_OBSERVERS=full` so zero research math is deleted (`DO NOT LOSE FEATURES`), yet zero telemetry tax or false-escalation noise pollutes production `decide()`.
  2. **Genuine Machine-Checked Proof Pipeline (`RC26-G1`):** Execute real `z3` `unsat`-of-negation queries on `docs/proofs/mechanized/*.smt2` + real `loom` exhaustive concurrency checks on `ebr.rs`/`seqlock.rs`/`rcu.rs`/`tls_cache.rs` + `Kani`/SMT equivalence proofs binding actual Rust functions (`galois.rs`, `lattice.rs`, `fingerprint.rs`, `malloc/slab.rs`) and live `AllocationArena` SOS state transitions — and fail closed whenever a prover is missing instead of emitting hardcoded `"verified"` strings!
  3. **Metamorphic Semantic Closure & Anti-Hidden-Stub Algebra (`RC26-H1` + `RC26-I1`):** Pair receipt-backed differential campaigns (`52.6% → >= 85%` `full_semantics`) with static AST/macro detection of all constant/no-op/`ENOSYS`/macro-stub exports (`204+` currently hidden under `Implemented`/`Stub=0`), real `asupersync` Lab concurrency testing + real `ftui` diff rendering, a 3rd independent 4-arm CVE codebase (`sqlite3`/`libpng`) + fresh-HEAD `libarchive`/`zlib` re-verification, and the L3 24-hour multi-workload soak (`bd-38x82.4`).

---

### 6. Bead Materialization, Five Plan-Space Refinement Passes & `bv` Validation (`2026-12-10`)

All `10` newly identified `NO_BEAD` / post-closure gaps were materialized strictly via `br` CLI into **20 granular, self-contained `[RC-202612]` beads** (`10` implementation beads + `10` companion unit/E2E/negative-control verification beads with structured JSONL logging and `verification_matrix.json` closure contracts) nested cleanly under `bd-reality-202609-lx578q` and `bd-reality-202609-lx578q.6` (plus repairing `bd-2g7oyh`'s bogus BLAS/LAPACK/XLA title), then subjected to **5 plan-space refinement passes** until convergence:

| Workstream | Impl Bead | Companion Test / Gate Bead | Priority | Key Dependencies & Unblocked Targets |
|---|---|---|---|---|
| **WS-202612-A** (Per-TCB `owned-tls-cache` — `369.3x` cliff fix) | `bd-reality-202609-lx578q.6.14` | `bd-reality-202609-lx578q.6.15` | **P0** | **READY NOW** (`bv` #2 pick, score `0.445`, PageRank `76%`, Keystone `7`); unblocks `.6.15`, `.6.16`, `.6.18`, `.36`, `VR.6.1`, `VR.9`, `bd-38x82` |
| **WS-202612-B** (15 failing gates, 26 closure contracts, 6 `FEATURE_PARITY`, clippy/fmt, GitHub CI) | `bd-reality-202609-lx578q.34` | `bd-reality-202609-lx578q.35` | **P0** | **READY NOW** (`bv` #1 pick, score `0.499`, PageRank `91%`, Keystone `7`); unblocks `.35`, `.6.16`, `.40`, `.42`, `VR.14`, `VR.9` |
| **WS-202612-C** (Distro-grade `ld-frankenlibc` + real standalone `sqlite3`/CLI/C++20 + `.deb` exec) | `bd-reality-202609-lx578q.6.16` | `bd-reality-202609-lx578q.6.17` | **P1** | Depends on `.6.14`, `.34`; unblocks `.6.17`, `.6.18`, `VR.6.1–.6.3`, `.46`, `VR.9`, `bd-38x82` |
| **WS-202612-D** (AArch64 owned DWARF unwind, `TLSDESC`, `ucontext`, glibc `setjmp`, NEON + `libmvec`) | `bd-reality-202609-lx578q.6.18` | `bd-reality-202609-lx578q.6.19` | **P1** | Depends on `.6.14`, `.6.16`; unblocks `.6.19`, `VR.9`, `bd-38x82` |
| **WS-202612-E** (Hardened cliffs `57.96x`/`6.97x`/`5.22x`, signal-safe `free()`, `strftime`/`fmemopen`/`rand`, enforced gates) | `bd-reality-202609-lx578q.36` | `bd-reality-202609-lx578q.37` | **P1** | Depends on `.6.14` (related `bd-2g7oyh`, `bd-dcrhgl`, `bd-65p87u`, `bd-deployed-malloc-membrane-50x-vmuu73`); unblocks `.37`, `.46`, `VR.9` |
| **WS-202612-F** (Core Causal Kernel `<20 ns`/`<200 ns`, live `.pcpt` `Deny`/`FullValidate`, `pthread_abi` TSM) | `bd-reality-202609-lx578q.38` | `bd-reality-202609-lx578q.39` | **P1** | **READY NOW** (`bv` #3 pick, score `0.212`, decoupled in Pass 1); unblocks `.39`, `.46`, `VR.9` |
| **WS-202612-G** (Real `z3`/`loom`/`Kani` formal proofs replacing paren-check & hardcoded `herd7` strings) | `bd-reality-202609-lx578q.40` | `bd-reality-202609-lx578q.41` | **P2** | Depends on `.34`; unblocks `.41`, `bd-38x82` |
| **WS-202612-H** (`2,250` `unknown` → `>=85%` `full_semantics`, hidden stub surfacing, NSS/argp/dlinfo, `__tls_get_addr`) | `bd-reality-202609-lx578q.42` | `bd-reality-202609-lx578q.43` | **P2** | Depends on `.34`; unblocks `.43`, `bd-38x82` |
| **WS-202612-I** (Real `ftui` diff, live `tooling-contract`, `asupersync` Lab replay & `CHANGELOG.md`) | `bd-reality-202609-lx578q.44` | `bd-reality-202609-lx578q.45` | **P2** | **READY NOW** (`bv` #4 pick, score `0.191`, decoupled in Pass 1); unblocks `.45`, `VR.9` |
| **WS-202612-J** (Fresh-HEAD `libarchive`/`zlib` + 3rd C codebase 4-arm CVE + L3 24-hour soak) | `bd-reality-202609-lx578q.46` | `bd-reality-202609-lx578q.47` | **P2** | Split out in Pass 1; depends on `.35`, `.6.17`, `.37`, `.39` (related `bd-38x82.4`); unblocks `.47`, `VR.9`, `bd-38x82` |

**Five Plan-Space Refinement Passes Summary (all changes executed strictly via `br` CLI):**
1. **Pass 1 (Decomposition & Parallelism):** Split overloaded `WS-202612-I` into immediately ready companion-tooling/`CHANGELOG` (`.44`/`.45`) vs downstream fresh-HEAD 3-codebase CVE + 24-hour soak (`.46`/`.47`); removed unnecessary `.6.14` block from `WS-202612-F` (`.38`) so **4 orthogonal ready tracks** (`A1=.6.14` P0, `B1=.34` P0, `F1=.38` P1, `I1=.44` P2) can proceed in parallel with zero merge collisions; repaired `bd-2g7oyh`'s bogus BLAS/LAPACK/XLA title.
2. **Pass 2 (Deep Kernel, ELF & ABI Invariants):** Embedded 64B cache-line alignment, glibc `FS:0x28`/`0x30`/`rseq` non-overlap, and `CLONE_CHILD_CLEARTID` VMA reclamation into `.6.14`; embedded `PT_GNU_RELRO`-after-COPY/IFUNC ordering, ELF gABI search/`AT_SECURE` discipline, and prefix `libc.so.6` SONAME compatibility into `.6.16`; embedded ARM64 `TLSDESC` caller-saved register preservation (`x1-x30`, `v0-v31`), `d8-d15` FPSIMD restoration, and `BTI` `hint #34` trampolines into `.6.18`; embedded `compiler_fence(SeqCst)` around `in_allocator_cs`, global total `fork()` lock order, and baseline SSE2 ISA compliance into `.36`; embedded small-stack (`64 KiB`) lazy initialization, `ErrnoTransparencyGuard`, and zero-feature-loss preservation of all `56` research monitors into `.38`.
3. **Pass 3 (Complete Acyclic Closure Graph):** Wired `.34` into blocked GitHub CI bead `VR.14`, `.6.14`/`.6.16` into `VR.6.1–.6.3`, all `8` release test gates (`.6.15`, `.35`, `.6.17`, `.6.19`, `.37`, `.39`, `.45`, `.47`) into `VR.9`, and all `6` L3 standalone test gates (`.6.15`, `.6.17`, `.6.19`, `.41`, `.43`, `.47`) into `bd-38x82`, plus `related` links to `bd-2g7oyh`/`bd-dcrhgl`/`bd-65p87u`/`bd-deployed-malloc-membrane-50x-vmuu73`/`bd-38x82.4`.
4. **Pass 4 (Self-Containment, Test & Structured Logging Audit):** Audited all `20` `[RC-202612]` beads directly from flushed `.beads/issues.jsonl` (`7,654` total records, zero loss) — **`0` warnings** (`20/20` rich self-contained descriptions `1,956–7,362` chars, `20/20` explicit `## Acceptance Criteria`, `10/10` companion test beads include unit + E2E + negative controls + structured JSONL schema + `verification_matrix.json` closure contracts).
5. **Pass 5 (Final Convergence & `bv` Validation):** Added `.46 -> .39` so fresh-HEAD CVE qualification & 24-hour soak exercise the converged Core Causal Kernel + live `.pcpt`; flushed `.beads/issues.jsonl` (`7,654` records: `7,614` closed, `23` open, `8` in-progress, `5` blocked, `4` tombstones); verified **`br --no-db dep cycles --json` = `0` cycles** AND **`br --no-db dep cycles --include-closed --json` = `0` cycles**; validated via `bv --robot-triage`, `bv --robot-plan`, and `bv --robot-insights` (`cycles: []`, `4` ready parallel tracks, highest-impact Keystones `.34` [score `0.499`, PageRank `91%`] and `.6.14` [score `0.445`, PageRank `76%`]).

---

## Historical assessment — 2026-11-25

**Verdict: FrankenLibC's tracker reads `99.78%` closed (`7,588` closed vs `17` non-closed: `3` open, `9` in-progress, `5` blocked; `112` beads closed across `324` commits since 2026-11-11), AND real, major engineering wins landed since November 11—most notably `L1` promotion, a `60x` `.bss` slash (`29.15 MiB → 492.8 KiB`), passing `RLIMIT_DATA=10MB`, `1.11x` strict `python3` wall-time, `0` membrane GOT math calls, release `_IO_2_1_std*` exports, dual-key `SYS_getrandom` canaries + warm-TLS verification, `check_closure_gate` `0` failures, and `0` reachable host dependencies across all `4,616` standalone ABI functions. YET the `99.78%` bead closure rate is a textbook "bead completion illusion": live empirical probing at `HEAD` (`a981c3c1a`) uncovered a catastrophic, undetected `4.9x` hardened `/usr/bin/sort` regression (`2.61x → 12.72x` glibc) driven by a `52.6x` `SYS_gettid` syscall storm (`491 → 25,820` calls) from unconditional 3x-per-validation `SYS_gettid` guards in `ptr_validator.rs:502-630`; `6` canonical verification/format gates fail right now (`check_host_delegation_census`, `check_support_matrix_maintenance --strict`, `check_docs_semantic_claims`, `check_semantic_contract_drift`, `check_perf_budget`, and `rustfmt --check` on `29` files); `18+` recent `FEATURE_PARITY.md` native additions landed uncompiled/unexecuted alongside `2` unresolved native-loader double-free aborts; `libarchive` security qualification (`S22`) closed `not_qualified` (`S15=false`, CI95 upper `2.1116x > 2.0x`) with zero follow-up bead; `frankenlibc-core/src/malloc/` remains dead/unwired from `malloc_abi.rs`; native threads still omit `CLONE_SETTLS`; `0 / 4,736` exports hold verified `full_semantics`; `24/24` proof obligations remain `deferred`; and `target/release/libfrankenlibc_replace.so` has never been produced or booted (`6/6` WS-8 standalone scenarios blocked).**

This assessment was executed at `HEAD = a981c3c1a28d995edfca573d69ca134e7124c5d2` (`main`, clean tree except volatile `.beads/beads.db-wal-cert*`; local `master` is `2` commits behind at `86af06d89`, while `origin/master` is synced at `a981c3c1a`). Note on artifact freshness: `target/release/libfrankenlibc_abi.so` (`17,536,888` B, mtime `2026-11-18T22:58:42Z`, `183` commits old) and `/data/tmp/cargo-target/release/libfrankenlibc_abi.so` (`17,942,856` B, mtime `2026-11-24T06:47:18Z`, ~`12` commits old) were both empirically probed live in the same invocation against host glibc; remote RCH compilation of `--features standalone,owned-unwind-stub,owned-tls-cache` was blocked on this pass by fleet admission errors (`ovh-a`: `RCH_SYNC_LIVE_CHECKOUT_REFUSED`; `vmi1153651` & `vmi1293453`: `RCH-E330 remote_build_disk_budget_exceeded`; `hz1`: offline `RCH_SOURCE_REGISTRY_UNWRITABLE`), confirming the exact CI/executor fragility documented in `FEATURE_PARITY.md:92-132`.

Prefixes used below: `VR = bd-reality-202609-lx578q`, `RC = bd-rc0923-epic-eeuy4f`, and `RC25-*` for the 2026-11-25 bridge workstreams materialized into `.beads/issues.jsonl`.

---

### 1. Answers to the Five Core Reality-Check Questions (`2026-11-25`, `HEAD = a981c3c1a`)

#### Q1: What genuinely works end-to-end right now (verified live at `HEAD`)?
1. **Huge ELF VM-geometry & `RLIMIT_DATA=10MB` turnaround (`RC.49`/`.50` genuinely delivered):**
   - `readelf -SW /data/tmp/cargo-target/release/libfrankenlibc_abi.so`: `.bss = 0x7b350` (`504,656` B = **`492.8 KiB`**, slashed **`60x`** from `29.15 MiB` on Nov 11!); `.tdata + .tbss = 0x510 + 0x8c0` = **`3.45 KiB`** (slashed **`5.8x`** from `20.1 KiB`).
   - Live `ulimit -d 10240` (`/bin/echo`): **PASS (`rc=0`) in both strict AND hardened modes** (was exit `127` on Nov 11).
2. **Strict-mode real-workload throughput is genuinely near-glibc (same-invocation live measurements):**
   - `python3 -c 'import json, re; print(len(json.dumps([i for i in range(1000)])))'` (min of 3 runs, same invocation): host glibc **`19.40 ms`**, FrankenLibC strict **`21.55 ms` (`1.11x` glibc!)** (down from `312x` in May 2026!).
   - `/usr/bin/sort` (`100k` lines, `LC_ALL=C`, min of 3 runs, same invocation): host glibc **`23.13 ms`**, Nov 24 strict **`27.32 ms` (`1.18x` glibc!)** (improved from `1.63x` on Nov 18 thanks to frameless `memcpy`/`memmove`/`memset`/`memchr`).
   - Certified `memrchr` (`len512`–`len4096`) beats live host glibc 2.43 (`0.655x`–`0.958x`, `DECIDABLE`, `docs/NEGATIVE_EVIDENCE.md`).
3. **Critical Nov 11 membrane, ABI, and closure defects were genuinely fixed in code:**
   - **Zero membrane GOT/PLT math self-interposition calls** (`objdump -d -C` on Nov 24 `.so`: **`0`**, down from `94` on Nov 11).
   - **Release `_IO_2_1_stdin_`/`_IO_2_1_stdout_`/`_IO_2_1_stderr_` (`224` B `OBJECT GLOBAL DEFAULT @@GLIBC_2.2.5`)** are exported in release `.dynsym` (`VR.6.4`).
   - **Dual-key `SYS_getrandom` canary domain separation (`K_hdr != K_tail`, `fingerprint.rs:5-16, 91-125`) and warm-`TLS_CACHE` write/cadence canary verification (`ptr_validator.rs:1893-2103`)** are implemented (`VR.8.3`/`.8.4`).
   - **Owned `_Unwind_ForcedUnwind` and `_Unwind_GetCFA`** exist in `owned_unwind_abi.rs:848, 986, 1136` (`4,792` lines / `164.4 KiB`), with `unwind_fork_prepare()` (`:1330`) protecting `FRAME_REGISTRY` across `fork()`.
   - **`check_closure_gate.sh` PASS (`rc=0`, `0` failures)** (down from `73/73` failing on Nov 11), plus `11` other canonical gates PASS (`check_replacement_guard` interpose & replacement, `check_support_semantic_overlay_schema`, `check_oracle_precedence_divergence`, `check_release_gate`, `check_claim_reconciliation`, `check_packaging`, `check_replacement_levels` at **`L1`**, `check_hardened_repair_deny_matrix`, `check_reverse_round_contracts`, `check_tooling_dependency_boundary`, and `tests/cve_arena/report.sh --qualification ... --verify`).
   - **Zero static host dependencies in the `standalone` profile census (`host_delegation_census.v1.json`):** across `4,616` standalone exported functions (`21,659` resolved call edges), `exported_symbol_with_host_dependency_count = 0`, `host_dependency_callsite_count = 0`, and `unknown_reachable_call_edge_count = 0`.
   - **Real `/dp/asupersync` + `/dp/frankentui` harness integration (`VR.16`):** `frankenlibc-harness/Cargo.toml:15` enables `default = ["asupersync-tooling", "frankentui-ui"]`, and `asupersync_lab_replay.rs:298-360` executes real seeded `EbrCollector` interleaving schedules rather than `Path::is_dir` stubs.
   - **Honest `libarchive` 4-arm CVE qualification (`VR.15`):** `CVE-2026-45308` (ZIP heap overwrite) and `CVE-2025-5915` (RAR OOB read) both achieved `hardened_harm_excluded = true` under `bwrap` confinement with `strict_ablation_harm_observed = true` (`14/15` acceptance vector keys passed), and the harness **refused** to inflate `S22` when `S15` missed budget (`profile_qualification = "not_qualified"`).

#### Q2: What is broken, regressed, failing gates, unverified, or structurally flawed at `HEAD` (`a981c3c1a`)?
1. **P0 LIVE REGRESSION — Catastrophic `52.6x` `SYS_gettid` syscall storm driving a `4.9x` hardened `/usr/bin/sort` regression (`2.61x → 12.72x` glibc):**
   - Live same-invocation `/usr/bin/sort` (`100k` lines, `LC_ALL=C`, min of 3 runs) against host glibc (`23.13 ms`):
     - **Nov 18 `.so` (`target/release/libfrankenlibc_abi.so`):** strict `37.77 ms` (`1.63x`), hardened **`60.39 ms` (`2.61x` glibc)**, hardened+`RUNTIME_MATH=off` `88.39 ms` (`3.82x`). `strace -f -c` hardened: **`491` `gettid` calls** (`0.019 s`, `3.21%`).
     - **Nov 24 `.so` (`/data/tmp/cargo-target/release/libfrankenlibc_abi.so`):** strict `27.32 ms` (`1.18x`), hardened **`294.14 ms` (`12.72x` glibc, `10.77x` strict!!)**, hardened+`RUNTIME_MATH=off` **`355.30 ms` (`15.36x` glibc!!)**. `strace -f -c` hardened: **`25,820` `gettid` calls (`52.6x` explosion, `3.204 s`, `56.33%` of syscall time!!)**, plus `2.26x` more `futex` (`1,129 → 2,555`) and `2.0x` more `sched_yield` (`1,173 → 2,344`).
   - **Exact root cause pinpointed in source:** Commit `4d0f827bb` (`fix(abi,core,membrane): isolate native threads across fork and exit`) unconditionally routed Linux x86_64/aarch64 `enter_validation_execution_context()` (`crates/frankenlibc-membrane/src/ptr_validator.rs:1442-1452`) through `kernel_validation_context::ContextTable::enter()` (`:502-630`), which executes **THREE raw `SYS_gettid` syscalls (`util.rs:92-114`) on EVERY single validation entry** (`acquire:529`, `reconcile:557`, `reconcile:629`) PLUS a 4th `SYS_gettid` inside `in_validation_context()` whenever `active_hint != 0` — **even in ordinary hosted processes with ZERO native threads!** Unlike `runtime_policy.rs:2008`, `ptr_validator.rs` never gates kernel-TID lookup behind `tls_cache::native_threads_may_share_compiler_tls()`.
   - Because `ld_preload_smoke_summary.v1.json` has been frozen at Nov 17 (`fec80ccf6`, `275` commits ago), this `4.9x` regression went **100% undetected**.
2. **P0 STRUCTURAL ROOT CAUSE — Native threads STILL omit `CLONE_SETTLS` (`0` hits in `pthread_abi.rs`), forcing 15+ fragile TID-keyed shadow-table workarounds, disabling `TLS_CACHE`, and leaving native C++ TLS / heap corruption / double-free aborts live:**
   - `rg -n CLONE_SETTLS crates/frankenlibc-abi/src/pthread_abi.rs` returns **`0` hits**.
   - As `FEATURE_PARITY.md:139` explicitly records: *"Native clone threads still omit `CLONE_SETTLS` and inherit their creator's compiler/host thread pointer, including in `owned-tls-cache` builds... Concurrent native formatted allocation reproduced glibc heap corruption and a shared validation-cache borrow failure... Receive qualification exposed intermittent allocator failures."*
   - `FEATURE_PARITY.md:107`: *"The broader owned loader suite passed 12 of 14 tests; concurrent native `pthread_exit` and cancellation tests aborted with double-free diagnostics. Their attribution remains unresolved."*
   - `FEATURE_PARITY.md:128`: spawning a single native thread permanently disables persistent `TLS_CACHE` reuse for the entire process!
3. **P1 POST-CLOSURE GATE ROT — `6` canonical repo/format gates FAIL right now at `HEAD` (`a981c3c1a`), and `smoke`/`census`/`matrix`/`docs`/`master` have drifted:**
   - `scripts/check_host_delegation_census.sh` → **FAIL (`rc=1`)**: `host_delegation_census.v1.json` is stale (`29` commits behind `HEAD` at `d0642a1a3`).
   - `scripts/check_support_matrix_maintenance.sh --strict` → **FAIL (`rc=1`)**: fails on stale `host_delegation_census.v1.json`.
   - `scripts/check_docs_semantic_claims.sh` → **FAIL (`rc=1`)**: `5` errors (`README.md` `abi_source_size` `266,459 ≠ 268,264`, `core_source_size` `1,183,502 ≠ 1,184,009`, `startup_source_lines` `≠ 2,325`), PLUS **5 undetected contradictions** inside `README.md`/`AGENTS.md`: (a) `README.md:863` claims `owned_unwind_abi.rs` is `~3 KB` when it is `4,792` lines / `164.4 KB`; (b) `README.md` simultaneously claims `107` (L2248), `137` (L1304, L2362), and `138` (L3980) C integration fixtures (actual: `138`); (c) `AGENTS.md:471` claims `406` and `README.md:1694,2301` claims `417` `allow(unsafe_code)` in `frankenlibc-core` (actual: `418`, `1,066` `unsafe` tokens); (d) `README.md:2288` claims `libc` crate is "Never for function calls" while `crates/frankenlibc-abi/src/` still calls `libc::` in `util.rs:641-717`, `errno_abi.rs:174`, `host_resolve.rs:80`, `startup_abi.rs:2288`, `segment_mapping.rs:150`, and tests; (e) `README.md:3035` still describes `BUMP_HEAP` as "a small static bump arena" contradicting L1964's lazy `PROT_NONE` description.
   - `scripts/check_semantic_contract_drift.sh` → **FAIL (`rc=1`)**: `exhaustive_export_surface` drift + `sem-setjmp-phase1: stale line_marker near line 3: 'Phase-1 contract:'`.
   - `scripts/check_perf_budget.sh` → **FAIL (`rc=1`)**: `3` hotpath status mismatches (`pthread_self` policy=`Implemented` vs matrix=`WrapsHostLibc`; `strdup`/`strndup` policy=`WrapsHostLibc` vs matrix=`Implemented`) + `2` assessment count mismatches (`Implemented` `116 vs 117`, `WrapsHostLibc` `36 vs 35`) — AND both `workload_performance_budgets` rows (`user-shell-coreutils-sort-pipeline-l0-strict` and `membrane-validation-hotpath-strict`) remain **`claim_blocked`** with `missing_evidence`!
   - `rustfmt --edition 2024 --check` → **FAIL (`rc=1`)**: **`29` Rust files** fail formatting across `frankenlibc-abi` (17 files), `frankenlibc-core` (4 files), `frankenlibc-membrane` (5 files), `frankenlibc-fuzz` (2 files), and `tests/artifacts/perf` (1 file).
   - `tests/conformance/ld_preload_smoke_summary.v1.json` is **`275` commits stale** (`2026-11-17`, `fec80ccf6`), `reality_report.v1.json` & `replacement_levels.json` are `29` commits stale (`d0642a1a3`), and local `master` (`86af06d89`) is `2` commits behind `main` (`a981c3c1a`).
4. **P1 VERIFICATION DEBT — `18+` recent `FEATURE_PARITY.md` commits landed uncompiled / unexecuted due to RCH/local executor failures:**
   - `FEATURE_PARITY.md:92-132` records `18+` consecutive native additions (`__res_isourserver`, generic cookie read/seek/perm/transliteration/`fopen ,ccs=`, RPC/host NSS, recursive-mutex cond waits, `dlmopen`, `execl`/`execlp`/`execle`, `open_memstream`, `wcstol_l`, `_nss_files_parse_*`, native C++ TLS exit, `_IO_2_1_*` canonical header, wide `scanf`, `getrandom`, validation reentry, `recvmmsg`/socket cancellation) explicitly marked *"candidate compilation and execution remain pending after executor loss / SIGKILL"*.
   - Confirmed live on this pass: `rch` rejected standalone compilation (`ovh-a`: `RCH_SYNC_LIVE_CHECKOUT_REFUSED`; `vmi1153651`/`vmi1293453`: `RCH-E330 remote_build_disk_budget_exceeded`; `hz1`: offline), and `bd-reality-202609-lx578q.14` (GitHub core CI missing `rch`) remains `blocked`.
5. **P1 SECURITY QUALIFICATION GAP — `S22` (`libarchive-confined-archive-worker-v1`) is `not_qualified`, with ZERO follow-up bead (`NO_BEAD`):**
   - `VR.15` closed on Nov 12 with `s22_disposition.json` = **`not_qualified`**: `14/15` acceptance checks passed, ONLY `S15` failed (`hardened_vs_stock_ratio`: point `1.512x`, 95% CI `[1.1393, 2.1116]` > `2.0x` ceiling; `strict_vs_stock_ratio`: point `1.2751x`, CI `[0.8927, 1.6063]`). No open bead exists to optimize hardened `libarchive` below `2.0x`, re-qualify `S22`, or add a 2nd independent C codebase.
6. **P1 ALLOCATOR ARCHITECTURE SPLIT & STANDALONE HOST BACKING:**
   - `crates/frankenlibc-core/src/malloc/` (`MallocState`, `Arena`, `ThreadCache`, `Slab`, `LargeAllocator`) is **unwired** from `malloc_abi.rs` (only `size_class::{NUM_SIZE_CLASSES, bin_index, bin_size}` is imported!).
   - Hardened `AllocationArena` still uses host `native_libc_memalign`/`native_libc_free` (`malloc_abi.rs:4686-4767`) as its `RawBlockAllocator` in interpose mode.
   - `bump_mmap_remaining` (`malloc_abi.rs:3838-3882`) scans all `131,072` overflow slots linearly (`O(N)`) whenever an overflow mapping is active.
   - Open perf beads (`bd-dcrhgl`, `bd-65p87u`, `bd-deployed-malloc-membrane-50x-vmuu73`) confirm deployed `malloc`/`free` overhead remains unresolved, and `scripts/perf_baseline.json` (May 2026) still records `validate_known = 4,331 ns strict / 3,500 ns hardened` and `decide = 187.4 ns strict`.
7. **P1 STANDALONE `L2`/`L3` ADMISSION & RUNTIME WALL:**
   - `target/release/libfrankenlibc_replace.so` **does not exist**; `scripts/check_ws8_e2e_standalone_verification.sh --preflight` exits `2` with **`6/6` scenarios blocked (`0` standalone processes executed)**.
   - In `host_delegation_census.v1.json`, `standalone_admission_ready` is **`false`** because **`596` exported symbols** (`183` public/BSD/MD5/vis/strtonum, `155` `__*` aliases, `151` `_nss_*`/`__nss_*`, `34` `__libc_*`, `25` `__cxa_*`, `18` `__frankenlibc_*`, `18` `_*`, `8` `__nis_*`, `4` `_IO_*`) are `missing_from_support_matrix`.
   - `crates/frankenlibc-core/src/elf/mod.rs:21, 147` still leaves `R_X86_64_COPY` as `RelocationSupport::Stub` (deferred); `crates/frankenlibc-abi/src/nss_module.rs:318` disables dynamic NSS module loading under `#[cfg(feature = "standalone")]`; `DT_NEEDED` of the default release `.so` still lists `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2`.
8. **P2 SEMANTIC PARITY, RUNTIME-MATH GOLDEN COVERAGE, SIGNAL SAFETY & MECHANIZED PROOFS:**
   - `semantic_contract_inventory.v1.json`: **`4,736` declared exports, `0` `full_semantics`, `4,736` `unknown_semantics`**, and `19` active semantic parity blockers (`rcmd`/`rexec` return `ENOSYS`, `mcheck`/`mtrace` no-op, `libio` vtable helpers, `NSS` files/configure-lookup, `argp`, `setjmp`, `pthread` cancel internals, non-UTF-8 multibyte `LC_CTYPE`). `support_matrix.json` still classifies `1,169 / 4,119` (`28.4%`) exports as `WrapsHostLibc` (`507` `math_abi`, `205` `glibc_internal_abi`, `104` `stdio_abi`, `64` `unistd_abi`, `63` `io_internal_abi`, `58` `stdlib_abi`, `41` `wchar_abi`, `33` `pthread_abi`, `27` `rpc_abi`, etc.).
   - `tests/runtime_math/golden/` has only **`1` smoke snapshot** (`kernel_snapshot_smoke.v1.json`) across `71` `runtime_math` modules (`70` submodules declared in `mod.rs`), `runtime_policy.rs:2573-2584` caches/bypasses `7` hot families in hardened mode, and signal handlers bypass hardened bounds (`README.md:1559`).
   - `proof_obligations_binder.v1.json` marks **`24/24` obligations `deferred`** (`reframe_as_tested_invariant_catalogs`), `docs/proofs/` has `9` prose `.md` files and **`0` machine-checked proof artifacts**, `membrane/build.rs` SOS Cholesky verification checks static Gram matrices disconnected from live allocator state, and `memory_model_audit.json` still marks atomic sites `herd7_result: "pending_external_herd7"`.

#### Q3: What objectively blocks `L1 Hygiene → L2 Partial Standalone → L3 Full Replacement` today?
- **Clean `L1` (Hardened Interpose — currently declared, degraded by post-Nov-18 regressions):** Blocked until (1) the `52.6x` `SYS_gettid` storm in `ptr_validator.rs` is eliminated and hardened `sort` returns to `<= 2.2x` (`RC25-A1`/`A2`), (2) all `6` failing repo/format gates are green and `ld_preload_smoke_summary.v1.json` is regenerated at `HEAD` (`RC25-C1`/`C2`), (3) the `18+` uncompiled/unexecuted `FEATURE_PARITY.md` commits and `2/14` native-loader double-free aborts are compiled, executed, and fixed (`RC25-D1`/`D2`), and (4) `libarchive` `S15` drops `<= 2.0x` CI95 upper so `S22` reaches `qualified` (`RC25-E1`/`E2`).
- **`L1 → L2` (Partial Standalone Replacement — zero `libc.so.6` on declared core subset):** Blocked until (1) native `pthread_create` implements real `CLONE_SETTLS` TCB + static `.tdata`/`.tbss`/DTV (`RC25-B1`/`B2`, `VR.6.1`), (2) hardened `AllocationArena` stops delegating backing blocks to host `native_libc_memalign`/`native_libc_free` and converges with `frankenlibc-core/src/malloc/` (`RC25-F1`/`F2`), (3) the `596` `missing_from_support_matrix` exports are classified (`standalone_admission_ready: true`), `R_X86_64_COPY` + standalone `nss_module` via `dlfcn_native` land, and `target/release/libfrankenlibc_replace.so` actually builds with zero `DT_NEEDED: libc.so.6`/`libgcc_s.so.1` and boots real C/C++ processes (`RC25-G1`/`G2`, `VR.1`, `VR.6.2`, `VR.6.3`).
- **`L2 → L3` (Full System Replacement `libc.so.6`):** Additionally requires burning down the remaining `WrapsHostLibc` runtime boundaries + `unknown_semantics` (`RC25-J1`/`J2`), qualifying `aarch64` runtime + `.deb` isolated-prefix install + 24-hour multi-workload soak (`VR.9`, `bd-38x82`, `bd-38x82.4`), causal runtime-math & signal-safety closure (`RC25-H1`/`H2`), and mechanized core safety + memory-model proofs (`RC25-I1`/`I2`).

#### Q4: If we completed ALL `17` currently non-closed beads, would the vision gap close?
**NO — emphatically not.** Completing all `17` non-closed beads (`3` open: `VR`, `VR.6`, `VR.9`; `9` in-progress: `VR.1`, `VR.6.1`, `VR.6.2`, `bd-02gcfy`, `bd-2g7oyh`, `bd-dcrhgl`, `bd-65p87u`, `bd-counted-instruments-blocked-ql5i1h`, `bd-iadpgg`; `5` blocked: `VR.14`, `VR.6.3`, `bd-deployed-malloc-membrane-50x-vmuu73`, `bd-38x82`, `bd-38x82.4`) would STILL leave **`10` major `NO_BEAD` gaps** completely unaddressed:
1. **`NO_BEAD` #1 (P0):** The live `52.6x` `SYS_gettid` storm (`ptr_validator.rs:502-630`) causing a `4.9x` hardened `sort` regression (`2.61x → 12.72x` glibc).
2. **`NO_BEAD` #2 (P0):** Explicit `CLONE_SETTLS` owned TCB + static `.tdata`/`.tbss`/DTV allocation in `pthread_abi.rs` (currently buried inside monolithic `VR.6.1`, causing 15+ subsystem workarounds, disabled `TLS_CACHE`, and live native-thread heap corruption).
3. **`NO_BEAD` #3 (P1):** Repairing the `6` currently failing repository/format gates (`check_host_delegation_census`, `check_support_matrix_maintenance --strict`, `check_docs_semantic_claims`, `check_semantic_contract_drift`, `check_perf_budget`, `rustfmt --check` on `29` files), fixing `5` undetected `README.md`/`AGENTS.md` contradictions, regenerating the `275`-commit-stale smoke summary, and syncing `master`.
4. **`NO_BEAD` #4 (P1):** Compiling & executing the `18+` unverified `FEATURE_PARITY.md:92-132` commits and fixing the `2/14` unresolved native-loader double-free aborts (`FEATURE_PARITY.md:107`).
5. **`NO_BEAD` #5 (P1):** Optimizing hardened `libarchive` `S15` (`2.1116x → <= 2.0x` CI95 upper) to move `S22` from `not_qualified` to `qualified`, plus qualifying a 2nd independent real C codebase.
6. **`NO_BEAD` #6 (P1):** Wiring `frankenlibc-core/src/malloc/` into `malloc_abi.rs`, eliminating host `native_libc_memalign`/`native_libc_free` backing from hardened `AllocationArena`, and replacing O(131K) `bump_mmap_remaining` linear scan.
7. **`NO_BEAD` #7 (P1):** Closing the `596` `missing_from_support_matrix` standalone census gap (`standalone_admission_ready: false → true`), implementing `R_X86_64_COPY` + standalone `nss_module` via `dlfcn_native`, and producing/booting real `target/release/libfrankenlibc_replace.so`.
8. **`NO_BEAD` #8 (P2):** Runtime-math causal ablation audit, expanding `tests/runtime_math/golden/` beyond `1` smoke snapshot, refreshing May 2026 `scripts/perf_baseline.json`, and closing the hardened signal-handler bypass.
9. **`NO_BEAD` #9 (P2):** Mechanized machine-checked core safety proofs & `herd7`/`loom` ARMv8+TSO memory-model verification (currently `24/24` deferred in `proof_obligations_binder.v1.json`).
10. **`NO_BEAD` #10 (P2):** Systematic semantic-parity promotion campaign moving `semantic_contract_inventory.v1.json` from `0 / 4,736` `full_semantics` to verified family-by-family semantic closure and burning down conservative `WrapsHostLibc` rows.

#### Q5: Adversarial Audit of the `112` Beads Closed Since `2026-11-11`
- **Genuine, verified wins:** `RC.49`/`.50` (`.bss` `29.15 MiB → 492.8 KiB`, `RLIMIT_DATA=10MB` green), `VR.8.3`/`.8.4` (dual-key `SYS_getrandom` canary + warm-TLS verification), `VR.6.4`/`.6.5` (release `_IO_2_1_std*` + owned `_Unwind_ForcedUnwind`/`_Unwind_GetCFA`), `VR.16` (real `asupersync` EBR replay + default `frankentui-ui`), `RC.44` (`check_closure_gate.sh` `0` failures), and `VR.15` (honest 4-arm `libarchive` qualification with no score inflation).
- **Post-closure regressions & unfinished edges exposed by live probing:**
  1. **`RC.47` (L1 readiness) + `RC.9` (hardened `sort`) + `RC.4` (corpus smoke) regressed after Nov 18:** Commit `4d0f827bb` introduced unconditional 3x `SYS_gettid` per validation in `ptr_validator.rs`, causing hardened `sort` to regress `4.9x` (`2.61x → 12.72x` glibc) while `ld_preload_smoke_summary.v1.json` stayed frozen at Nov 17 (`fec80ccf6`).
  2. **`RC.37`/`.38`, `RC.45`/`.46`, `RC.51`/`.52`, `bd-reality-202609-lx578q.11` all regressed at `HEAD`:** `check_host_delegation_census`, `check_support_matrix_maintenance --strict`, `check_docs_semantic_claims`, `check_semantic_contract_drift`, `check_perf_budget`, and `rustfmt --check` (`29` files) all FAIL at `a981c3c1a`.
  3. **`VR.15` closed honestly as `not_qualified` (`S15=false`)** without opening a successor bead to meet the `<= 2.0x` operator budget.
  4. **`VR.7` (deployed conformance) closed Nov 12**, yet `18+` subsequent native fixes in `FEATURE_PARITY.md:92-132` merged with uncompiled/unexecuted candidate tests and `2/14` unresolved native-loader double-free aborts.
  5. **`VR.4` (runtime-math influence) closed Nov 17**, yet `tests/runtime_math/golden/` still holds only `1` smoke JSON for `71` modules and `scripts/perf_baseline.json` remains frozen at May 2026 (`4,331 ns` `validate_known`).

---

### 2. Fresh Live Gate, ELF, Runtime & Performance Scorecard at `HEAD` (`a981c3c1a`)

| Probe / Gate Executed Live (2026-11-25) | Result | Measured Ground Truth at `a981c3c1a` |
|---|---|---|
| `bash scripts/check_host_delegation_census.sh` | **Exit 1 (FAIL)** | Scanner self-test PASS (`89` checks), but `host_delegation_census.v1.json` stale (`d0642a1a3`, `29` commits old). |
| `bash scripts/check_support_matrix_maintenance.sh --strict` | **Exit 1 (FAIL)** | Fails on stale `host_delegation_census.v1.json`. |
| `bash scripts/check_docs_semantic_claims.sh` | **Exit 1 (FAIL)** | `5` errors (`README.md` `abi_source_size` `266,459≠268,264`, `core_source_size` `1,183,502≠1,184,009`, `startup_source_lines≠2,325`); `5` more contradictions undetected. |
| `bash scripts/check_semantic_contract_drift.sh` | **Exit 1 (FAIL)** | `exhaustive_export_surface` fail + stale `sem-setjmp-phase1` marker near line `3` (`4,736` exports, `0` `full_semantics`, `4,736` `unknown`). |
| `bash scripts/check_perf_budget.sh` | **Exit 1 (FAIL)** | `3` hotpath status mismatches (`pthread_self`, `strdup`, `strndup`) + `2` assessment count mismatches; `2/2` workload budgets `claim_blocked`. |
| `rustfmt --edition 2024 --check` | **Exit 1 (FAIL)** | **`29` Rust source files** fail formatting across `abi` (17), `core` (4), `membrane` (5), `fuzz` (2), `tests/artifacts/perf` (1). |
| `bash scripts/check_ws8_e2e_standalone_verification.sh --preflight` | **Exit 2 (BLOCKED)** | `6/6` standalone scenarios blocked (`explicit_artifact_required` / `package_missing`); `target/release/libfrankenlibc_replace.so` MISSING; `0` processes executed. |
| Live `/usr/bin/sort` `100k` (`LC_ALL=C`, same invocation) | **REGRESSED (Hardened)** | glibc `23.13 ms`; Nov 18 strict `37.77 ms` (`1.63x`) / hardened `60.39 ms` (`2.61x`, `491` `gettid`); **Nov 24 strict `27.32 ms` (`1.18x`) / hardened `294.14 ms` (`12.72x` glibc, `25,820` `gettid` = `52.6x` storm!!)**. |
| Live `python3` (`json.dumps(1000)`, same invocation) | **PASS Strict / `2.47x` Hardened** | glibc `19.40 ms`; Nov 24 strict **`21.55 ms` (`1.11x`)**; Nov 24 hardened `47.98 ms` (`2.47x`). |
| Live `ulimit -d 10240 /bin/echo` (`RLIMIT_DATA=10MB`) | **Exit 0 (PASS)** | Both strict (`rc=0`) and hardened (`rc=0`) pass on Nov 24 `.so`. |
| `readelf -SW / -d / --dyn-syms` & `objdump` (Nov 24 `.so`) | **Observed** | `.bss = 492.8 KiB` (`0x7b350`), `.tdata+.tbss = 3.45 KiB`, `RELACOUNT = 7,632`, `NEEDED = [libgcc_s.so.1, libc.so.6, ld-linux-x86-64.so.2]`, **membrane GOT math calls = `0`**, **`_IO_2_1_stdin_/stdout_/stderr_` `224`B `GLIBC_2.2.5` PRESENT**. |
| `rch exec -- cargo check -p frankenlibc-abi --features standalone,...` | **Exit 120 (RCH BLOCKED)** | Fleet admission errors: `ovh-a` (`RCH_SYNC_LIVE_CHECKOUT_REFUSED`), `vmi1153651`/`vmi1293453` (`RCH-E330 remote_build_disk_budget_exceeded`), `hz1` offline. |
| `bash scripts/check_closure_gate.sh` | **Exit 0 (PASS)** | `Failures: 0` (up from `73/73` failing on Nov 11). |
| `bash scripts/check_replacement_guard.sh` (`interpose` & `replacement`) | **Exit 0 (PASS)** | Both modes PASS. |
| `bash scripts/check_replacement_levels.sh` & `check_packaging.sh` | **Exit 0 (PASS as `L1`)** | Declared level `L1` (`2,542` Impl + `408` RawSyscall = `71.6%` native; `1,169` WrapsHostLibc; `0` Stub), but backed by Nov 17 `fec80ccf6` smoke & Nov 24 `d0642a1a3` matrix. |
| `bash scripts/check_support_semantic_overlay_schema.sh` & `check_oracle_precedence_divergence.sh` | **Exit 0 (PASS)** | Schema & precedence checks PASS. |
| `bash scripts/check_claim_reconciliation.sh` & `check_release_gate.sh` | **Exit 0 (PASS)** | Narrow reconciliation `0` errors; release qualification PASS. |
| `bash scripts/check_hardened_repair_deny_matrix.sh` & `check_reverse_round_contracts.sh` | **Exit 0 (PASS)** | Policy mapping & reverse-round contracts PASS. |
| `bash scripts/check_tooling_dependency_boundary.sh --validate-only` | **Exit 0 (PASS)** | Zero companion-crate leakage into runtime libc crates. |
| `bash tests/cve_arena/report.sh --qualification tests/cve_arena/results/libarchive_qualification_v1 --verify` | **Exit 0 (PASS, `not_qualified`)** | Bundle recomputed & verified intact; honest `S22 = not_qualified` (`14/15` pass, `S15=false`: CI95 upper `2.1116x > 2.0x`). |

---

### 3. Numbered Vision Checklist (`V1–V18`) at `HEAD` (`a981c3c1a`)

| ID | Canonical Vision Requirement (Testable Criterion) | Status at `a981c3c1a` | Severity | Ground-Truth Evidence | Owning Beads (Existing + New `RC25-*`) |
|---|---|---|---|---|---|
| **V1** | **Deployed `L1` Interpose Parity, VM Geometry & Fresh Smoke Gate:** Fresh `HEAD` `.so` passes `RLIMIT_DATA=10MB`, strict/hardened corpus parity (`0` fails, `0` xfails), and `<2.2x` hardened `sort`. | **REGRESSED** (`.bss=492.8 KiB` & `RLIMIT_DATA` WORKING; strict `python3=1.11x` & `sort=1.18x` WORKING; **hardened `sort` REGRESSED `2.61x → 12.72x`**; smoke `275` commits stale) | **P0** | Live `sort` `294.14 ms` (`25,820` `gettid` vs `491` on Nov 18); `ptr_validator.rs:502-630,1442-1452`; `ld_preload_smoke_summary.v1.json` (`fec80ccf6`) | **New `RC25-A1`, `RC25-A2`, `RC25-C1`** |
| **V2** | **True Native Thread TCB & `CLONE_SETTLS` Independence:** Native `pthread_create` allocates independent TCB + static `.tdata`/`.tbss` + DTV (`CLONE_SETTLS`) so compiler `thread_local`, `TLS_CACHE`, and multithreaded allocation work without corruption or double-free. | **WRONG_APPROACH / NOT_STARTED** (`0` `CLONE_SETTLS` hits; 15+ subsystem TID shadow tables; `TLS_CACHE` disabled after 1st native thread; `2/14` double-free aborts) | **P0** | `pthread_abi.rs` (`0` `CLONE_SETTLS`); `FEATURE_PARITY.md:107,122-139` | `VR.6.1`, **New `RC25-B1`, `RC25-B2`, `RC25-D1`** |
| **V3** | **Full POSIX + GNU Behavioral Conformance & Verified Candidate Commits:** Exported symbols match POSIX/glibc contracts with compiled, executed differential tests and zero unresolved aborts. | **PARTIAL / UNPROVEN** (`18+` recent `FEATURE_PARITY.md:92-132` additions uncompiled/unexecuted; `2/14` native-loader double-frees; `0 / 4,736` `full_semantics`; `19` semantic blockers) | **P1** | `FEATURE_PARITY.md:92-132`; `semantic_contract_inventory.v1.json` (`unknown=4,736`); `support_semantic_overlay.v1.json` | **New `RC25-D1`, `RC25-D2`, `RC25-J1`, `RC25-J2`** |
| **V4** | **Truthful Taxonomy & Zero-Drift Repository Hygiene Gates:** All canonical taxonomy, census, semantic-drift, perf-budget, doc-claim, and `rustfmt` gates pass cleanly at `HEAD` with `master` synced. | **REGRESSED** (`6` gates FAIL at `a981c3c1a`; `29` unformatted `.rs` files; `5` undetected `README.md`/`AGENTS.md` contradictions; local `master` behind `2` commits) | **P1** | Gate sweep (`rc=1` on census, matrix, docs, semantic drift, perf budget, `rustfmt`); `README.md:863,1304,2248,2288,3035` | **New `RC25-C1`, `RC25-C2`** |
| **V5** | **Hardened TSM Spatial, Temporal & Canary Integrity Soundness:** Bounds, quarantine clamping, dual-key `SYS_getrandom` canaries, warm-TLS verification, and async-signal safety hold end-to-end. | **PARTIAL** (dual-key `SYS_getrandom` canaries & warm-TLS write/cadence checks WORKING; **signal handlers still bypass hardened checks**; native threads disable `TLS_CACHE`) | **P1** | `fingerprint.rs:5-16`; `ptr_validator.rs:1893-2103`; `README.md:1559` | **New `RC25-B1`, `RC25-H1`, `RC25-H2`** |
| **V6** | **Bounded Real-Program Security Qualification (`S22 = qualified` + Cross-App Generalization):** Real upstream CVEs prove risk reduction under confinement AND meet the `<= 2.0x` operator budget (`S15`) across `>= 2` independent C codebases. | **PARTIAL / NO_BEAD** (`libarchive` `14/15` pass & `hardened_harm_excluded=true` on ZIP+RAR CVEs, **but `S15=false` (`2.1116x > 2.0x`) → `S22 = not_qualified`**, single codebase, `0` open follow-up beads) | **P1** | `tests/cve_arena/results/libarchive_qualification_v1/s22_disposition.json`, `performance_s15.json` (`ci95=[1.1393, 2.1116]`) | **New `RC25-E1`, `RC25-E2`** |
| **V7** | **Unified Native Allocator Architecture & Zero-Host Arena Backing:** Single clean-room allocator (wiring `frankenlibc-core/src/malloc/` slabs/magazines into `malloc_abi.rs`), zero host `native_libc_memalign` under `AllocationArena`, and O(1) overflow lookup. | **WRONG_APPROACH / PARTIAL** (`frankenlibc-core/src/malloc/` unwired except `size_class`; `AllocationArena` uses host `native_libc_memalign`; `bump_mmap_remaining` O(131K) linear scan) | **P1** | `malloc_abi.rs:20,3838-3882,4686-4767`; `README.md:434,1502,2491-2518` | `bd-dcrhgl`, `bd-65p87u`, `bd-deployed-malloc-membrane-50x-vmuu73`, **New `RC25-F1`, `RC25-F2`** |
| **V8** | **Performance Budgets (`<20 ns` strict, `<200 ns` hardened, `<=2.0x` hardened macro, competitive `malloc`):** Live same-invocation benchmarks meet budgets with fresh committed baselines. | **REGRESSED / PARTIAL** (strict `python3=1.11x`, strict `sort=1.18x`, `memrchr` beats glibc; **hardened `sort=12.72x`**, hardened `python3=2.47x`, `libarchive` `S15=2.1116x`, deployed `malloc` gap open, `perf_baseline.json` stale May 2026 `4,331 ns`) | **P0** | Live probes; `scripts/perf_baseline.json`; `tests/conformance/perf_budget_policy.json` (`2/2` `claim_blocked`) | `bd-2g7oyh`, `bd-dcrhgl`, `bd-65p87u`, `bd-deployed-malloc-membrane-50x-vmuu73`, `bd-iadpgg`, **New `RC25-A1`, `RC25-E1`, `RC25-F1`, `RC25-H1`** |
| **V9** | **Standalone `L2` Admission & Real `libfrankenlibc_replace.so` Process Boot:** Zero host deps, `standalone_admission_ready: true`, `R_X86_64_COPY`, standalone `nss_module`, zero `DT_NEEDED: libc.so.6`/`libgcc_s.so.1`, and `6/6` WS-8 scenarios passing. | **BLOCKED / UNPROVEN** (`0` standalone host deps across `4,616` fns, **but `596` exports missing from `support_matrix.json`**; `R_X86_64_COPY` `Stub`; `nss_module` returns `0` in standalone; `libfrankenlibc_replace.so` MISSING; WS-8 `6/6` blocked) | **P1** | `host_delegation_census.v1.json` (`standalone_admission_ready: false`); `elf/mod.rs:21,147`; `nss_module.rs:318`; `check_ws8_e2e_standalone_verification.sh` exit `2` | `VR.1`, `VR.6`, `VR.6.2`, `VR.6.3`, `bd-38x82`, **New `RC25-G1`, `RC25-G2`** |
| **V10** | **Owned Startup, Unwind & Standalone Native `FILE` Composition:** Release `_IO_2_1_std*`, owned `_Unwind_ForcedUnwind`/`_Unwind_GetCFA`, and native stdio lifecycle compose without host glibc. | **PARTIAL** (release `_IO_2_1_std*` & `_Unwind_ForcedUnwind` landed; `FRAME_REGISTRY` fork-guarded; standalone FILE/cookie/wide tests still unexecuted & standalone binary unbuilt) | **P1** | `owned_unwind_abi.rs:848,986,1330`; release `.dynsym`; `FEATURE_PARITY.md:93,96,97,101,102,116,119` | `VR.6.1`, `VR.6.2`, **New `RC25-B1`, `RC25-D1`, `RC25-G1`** |
| **V11** | **Full `L3` System Replacement (`0` `WrapsHostLibc`, Multi-Arch `aarch64`, `.deb` Install, 24h Soak):** Zero host glibc anywhere, `aarch64` parity, isolated package install, and 24-hour soak passing. | **NOT_STARTED / BLOCKED** (`1,169` `WrapsHostLibc` rows in interpose; `aarch64` bounded smoke only; `.deb` package missing in WS-8; 24h soak unexecuted) | **P2** | `replacement_levels.json`; `bd-38x82`; `bd-38x82.4`; `VR.9` | `VR.9`, `bd-38x82`, `bd-38x82.4`, **New `RC25-G1`, `RC25-J1`** |
| **V12** | **Causal, Side-Effect-Free Runtime-Math Control Plane & Golden Matrix:** Controllers run with `0` GOT math calls, provable causal decision influence, honest pruning of dead telemetry, and full golden coverage. | **PARTIAL** (`0` GOT math calls WORKING; `70` submodules wired into `decide()`/`fusion`; **but only `1` golden JSON snapshot** in `tests/runtime_math/golden/`, `7` hot families cached/bypassed, no ablation proof) | **P2** | `objdump` (`0` GOT math calls); `runtime_math/mod.rs` (`70` mods, `1002`-line `decide()`); `tests/runtime_math/golden/` (`1` file); `runtime_policy.rs:2573` | **New `RC25-H1`, `RC25-H2`** |
| **V13** | **Mechanized Proof Obligations & Memory-Model Verification (`V14`):** Core safety theorems (Galois monotonicity, EBR grace period, canary separation, TSO/ARMv8 atomics) carry machine-checked artifacts, not prose-only notes. | **NOT_STARTED / DEFERRED** (`24/24` obligations `deferred` in `proof_obligations_binder.v1.json`; `9` prose `.md` files, `0` mechanized proofs; `herd7_result: "pending_external_herd7"`; SOS Gram matrices disconnected from live allocator) | **P2** | `tests/conformance/proof_obligations_binder.v1.json`; `docs/proofs/`; `crates/frankenlibc-membrane/build.rs:1-120` | **New `RC25-I1`, `RC25-I2`** |
| **V14** | **Baseline `x86-64` ISA Compliance & Multi-ISA Dispatch Integrity:** Shipped `.so` contains zero unguarded post-SSE2 instructions on `x86_64` and passes `Nehalem`/`qemu64` execution. | **WORKING (Interpose) / PARTIAL (`aarch64`)** (`check_baseline_isa.sh` passed `62` listed, `0` unlisted, `28/28` Nehalem & qemu64 on `3f36e104`; needs fresh run on `HEAD` `.so` + `aarch64` differential parity) | **P2** | `docs/NEGATIVE_EVIDENCE.md`; `scripts/check_baseline_isa.sh` | `VR.9`, **New `RC25-C1`** |
| **V15** | **Mandatory `/dp/asupersync` & `/dp/frankentui` Build/Test Tooling Leverage:** Real deterministic Lab replay and TUI harness run by default with zero runtime crate leakage. | **WORKING** (`frankenlibc-harness/Cargo.toml:15` default-enables both; `asupersync_lab_replay.rs` runs concrete seeded `EbrCollector` interleavings; `check_tooling_dependency_boundary.sh` PASS) | — | `crates/frankenlibc-harness/Cargo.toml:15-24`; `asupersync_lab_replay.rs:298-360`; boundary gate `rc=0` | Maintained (`VR.16` closed) |
| **V16** | **Executable Closure Receipts & Reliable CI/RCH Build Fleet:** Closure gate passes (`0` failures), GitHub CI executes real checks, and RCH fleet admits builds without disk/checkout refusals. | **PARTIAL / BLOCKED** (`check_closure_gate.sh` PASS `0` failures; **but GitHub CI missing `rch` (`VR.14` blocked)** and RCH fleet hit `RCH-E330`/checkout refusals during this audit; counted instruments blocked by `perf_event_paranoid=4`) | **P1** | `check_closure_gate.sh` `rc=0`; `rch` exit `120` (`RCH-E330`); `VR.14`; `bd-counted-instruments-blocked-ql5i1h` | `VR.14`, `bd-counted-instruments-blocked-ql5i1h`, **New `RC25-D1`, `RC25-D2`** |
| **V17** | **Core Crate `#![deny(unsafe_code)]` Containment & Auditability:** Safe-core boundary keeps `unsafe` isolated to explicit syscall/arch/SIMD exemptions with truthful counts across docs. | **PARTIAL (DOC DRIFT)** (`418` `#[allow(unsafe_code)]` attrs, `1,066` `unsafe` tokens in `frankenlibc-core/src`; `AGENTS.md` says `406`, `README.md` says `417`) | **P2** | `rg` count at `HEAD` (`418` vs `406`/`417`) | **New `RC25-C1`, `RC25-C2`** |
| **V18** | **Canonical Documentation & Operator Guide Consistency:** `README.md`, `AGENTS.md`, `DEPLOYMENT.md`, `SECURITY.md`, `FEATURE_PARITY.md`, `COMPATIBILITY.md`, `PARITY-COVERAGE.md` agree internally and with live gates. | **REGRESSED** (`check_docs_semantic_claims.sh` FAIL; `5` undetected contradictions in `README.md`/`AGENTS.md`; `FEATURE_PARITY.md` contains `18+` unexecuted entries) | **P1** | `target/conformance/docs_semantic_claims.report.json`; `README.md:863,1304,2248,2288,3035`; `FEATURE_PARITY.md:92-132` | **New `RC25-C1`, `RC25-C2`, `RC25-D1`** |

---

### 4. Concrete Bridge Plan (`WS-202611-A` through `WS-202611-J`)

Ordered strictly by **vision impact and critical path** (blocking P0 regressions & architectural root causes first, then P1 hygiene/verification/security/allocator/standalone closure, then P2 runtime-math/proofs/semantic completeness):

1. **`WS-202611-A` — Eliminate `52.6x` `SYS_gettid` Storm & Restore Hardened `sort` `<= 2.2x` (`RC25-A1` + `RC25-A2`, P0, `NO_BEAD` → CLOSED BY NEW BEADS):**
   - *Would existing beads close it?* **No.** Zero open bead tracks the post-Nov-18 hardened `sort` regression (`2.61x → 12.72x` glibc).
   - *Plan:* Gate `ptr_validator.rs:1442-1452` `enter_validation_execution_context()` & `in_validation_context()` on `tls_cache::native_threads_may_share_compiler_tls()` (so hosted processes use zero-syscall compiler-TLS `VALIDATION_DEPTH` like `runtime_policy.rs:2008`, eliminating all `25,000+` `gettid` syscalls immediately!), AND collapse the 3x redundant `SYS_gettid` calls inside `ContextTable::enter`/`acquire`/`reconcile` (`ptr_validator.rs:529, 557, 629`) to 1 syscall when the fallback is active. Add a live `sort` 100k + `strace -c` `gettid` ceiling (`<= 1,000`) + `hardened/glibc <= 2.2x` regression gate (`RC25-A2`).
2. **`WS-202611-B` — True `CLONE_SETTLS` Owned TCB + Static `.tdata`/`.tbss` + DTV Allocation (`RC25-B1` + `RC25-B2`, P0, under `VR.6`, blocking `VR.6.1` & `bd-38x82`):**
   - *Would existing beads close it?* **Partially / Ambiguously.** `VR.6.1` mentions TLS generically, but 15+ recent commits took the wrong workaround route (per-subsystem TID shadow tables + disabling `TLS_CACHE`) instead of implementing `CLONE_SETTLS`.
   - *Plan:* Implement ABI-compliant per-thread TCB (`tcbhead_t` with self-pointer, `dtv`, `multiple_threads`, `stack_guard`, `pointer_guard`) + static TLS template copy from ELF `PT_TLS` + `CLONE_SETTLS` in `crates/frankenlibc-abi/src/pthread_abi.rs` (x86_64 `%fs:0` & aarch64 `TPIDR_EL0`) with clean TLS/DTV teardown on exit/join/detach; re-enable persistent `TLS_CACHE` for native threads; prove zero heap corruption, zero C++ `thread_local` aliasing, and zero double-free under concurrent native `pthread_create`/`pthread_exit`/cancel stress (`RC25-B2`).
3. **`WS-202611-C` — Repair All `6` Failing Repo/Format Gates, Reconcile Stale Artifacts/Docs & Sync `master` (`RC25-C1` + `RC25-C2`, P1, depends on `RC25-A1`, `NO_BEAD`):**
   - *Would existing beads close it?* **No.** All prior hygiene/doc/census/fmt beads (`RC.37`, `RC.45`, `RC.51`, `VR.11`) are already closed.
   - *Plan:* Format all `29` drifted `.rs` files; regenerate `host_delegation_census.v1.json`, `reality_report.v1.json`, `replacement_levels.json`, `semantic_contract_inventory.v1.json`, and `perf_budget_policy.json`; fix all `5` gate-reported and `5` gate-missed `README.md`/`AGENTS.md` contradictions; rebuild fresh `target/release/libfrankenlibc_abi.so` at `HEAD` and regenerate `ld_preload_smoke_summary.v1.json`; sync `master` to `main`; harden `check_docs_semantic_claims.sh` with multi-occurrence & cross-file negative counterexamples (`RC25-C2`).
4. **`WS-202611-D` — Execute All `18+` Unverified `FEATURE_PARITY.md` Commits & Fix `2/14` Native-Loader Double-Free Aborts (`RC25-D1` + `RC25-D2`, P1, related `VR.14`, `NO_BEAD`):**
   - *Would existing beads close it?* **No.** No open bead tracks compiling/executing the `18+` unverified commits in `FEATURE_PARITY.md:92-132` or diagnosing the `2/14` concurrent native `pthread_exit`/cancel double-free aborts (`FEATURE_PARITY.md:107`).
   - *Plan:* Run `cargo check --workspace --all-targets --keep-going` and execute every pending regression target in strict/hardened × default/`owned-tls-cache`; diagnose and fix the `2/14` double-free aborts; replace every "pending execution" note in `FEATURE_PARITY.md` with executed receipts; add a fail-closed release gate forbidding unexecuted candidate claims (`RC25-D2`).
5. **`WS-202611-E` — Re-Qualify `libarchive` Security Profile (`S15 <= 2.0x` → `S22 = qualified`) & Qualify 2nd Independent C Codebase (`RC25-E1` + `RC25-E2`, P1, depends on `RC25-A1`, blocks `VR.9`, `NO_BEAD`):**
   - *Would existing beads close it?* **No.** `VR.15` closed as `not_qualified` with zero follow-up bead.
   - *Plan:* Profile and cut hardened `libarchive` overhead (building on `RC25-A1`'s `gettid` elimination + warm-path fast bounds) until 30-block paired `F/H` CI95 upper bound `<= 2.0x` (`S15 = true`), re-run full 4-arm (`H/S/F/P`) confined qualification to achieve `S22 = qualified`, AND generalize the 4-arm counterfactual oracle framework to a second independent upstream C codebase (e.g., `sqlite3` or `libpng`/`zlib` real CVE); verify portable bundle + holdout/revocation controls (`RC25-E2`).
6. **`WS-202611-F` — Allocator Convergence (`frankenlibc-core/src/malloc/` → `malloc_abi.rs`), Zero-Host `AllocationArena` Backing & O(1) Overflow Lookup (`RC25-F1` + `RC25-F2`, P1, depends on `RC25-A1`, related `bd-dcrhgl`, `bd-65p87u`, `bd-deployed-malloc-membrane-50x-vmuu73`, blocks `VR.6`, `bd-38x82`):**
   - *Would existing beads close it?* **Partially.** Existing perf beads optimize `malloc_abi`'s ad-hoc segment wrapper, NOT wiring `frankenlibc-core/src/malloc/`, removing `native_libc_memalign` from hardened `AllocationArena`, or eliminating `bump_mmap_remaining`'s O(131K) linear scan.
   - *Plan:* Replace host `native_libc_memalign`/`native_libc_free` under `AllocationArena` (`malloc_abi.rs:4686-4767`) with direct native `mmap`/slab backing driven by the unified `frankenlibc-core/src/malloc/` slab/magazine engine; replace O(131K) linear scan in `bump_mmap_remaining` (`:3838-3882`) with an O(1)/O(log N) interval index; verify strict/hardened differential parity, canary/quarantine/OOM/fork safety, and same-invocation incumbent throughput (`RC25-F2`).
7. **`WS-202611-G` — Standalone `L2` Admission (`596` Exports), `R_X86_64_COPY`, Standalone `nss_module` & Real `libfrankenlibc_replace.so` Boot (`RC25-G1` + `RC25-G2`, P1, parent `VR.6`, depends on `RC25-B1`, `RC25-F1`, blocks `VR.1`, `bd-38x82`):**
   - *Would existing beads close it?* **Partially.** `VR.1` fixes the WS-8 script and `VR.6` is the epic, but zero child task owns the `596` `missing_from_support_matrix` standalone census blocker, `R_X86_64_COPY`, or standalone `nss_module` native loading.
   - *Plan:* Classify/partition all `596` unclassified standalone exports so `host_delegation_census.v1.json` achieves `standalone_admission_ready: true`; implement `R_X86_64_COPY` in `crates/frankenlibc-core/src/elf/` and route `nss_module.rs:318` through `dlfcn_native` under `standalone`; compile and link `target/release/libfrankenlibc_replace.so` with `0` `DT_NEEDED: libc.so.6`/`libgcc_s.so.1`; execute all `6/6` WS-8 standalone boot/maps/workload/package scenarios (`RC25-G2`).
8. **`WS-202611-H` — Runtime-Math Causal Ablation, Golden Regression Matrix, Fresh `perf_baseline.json` & Async-Signal Hardened Safety (`RC25-H1` + `RC25-H2`, P2, depends on `RC25-A1`, `NO_BEAD`):**
   - *Would existing beads close it?* **No.** `VR.4` closed with `1` golden snapshot and stale May 2026 `perf_baseline.json`.
   - *Plan:* Run per-controller causal ablation across all `70` `runtime_math` submodules (pruning or explicitly labeling non-causal telemetry), expand `tests/runtime_math/golden/` into a multi-regime deterministic golden matrix, refresh `scripts/perf_baseline.json` with live deployed + micro baselines, and implement async-signal-safe hardened bounds checking (`RC25-H2`).
9. **`WS-202611-I` — Executable Machine-Checked Core Safety Proofs & TSO/ARMv8 Memory-Model Verification (`RC25-I1` + `RC25-I2`, P2, depends on `RC25-F1`, `NO_BEAD`):**
   - *Would existing beads close it?* **No.** `proof_obligations_binder.v1.json` has `24/24` deferred and zero open proof beads exist.
   - *Plan:* Commit executable SMT/Kani proofs for Galois lattice monotonicity, dual-key canary domain separation, and EBR 3-epoch grace period; replace `herd7_result: "pending_external_herd7"` across all atomic sites with executed `loom`/`herd7` TSO + ARMv8 litmus witnesses; bind SOS polynomials to live arena invariants or cleanly reclassify static PSD checks (`RC25-I2`).
10. **`WS-202611-J` — Semantic Parity Promotion (`0 / 4,736` → Core POSIX/GNU `full_semantics`) & `WrapsHostLibc` Qualification Burndown (`RC25-J1` + `RC25-J2`, P2, depends on `RC25-C1`, `RC25-D1`, `NO_BEAD`):**
    - *Would existing beads close it?* **No.** `semantic_contract_inventory.v1.json` tracks `4,736` unknowns with no systematic promotion task.
    - *Plan:* Promote core POSIX/GNU families from `unknown_semantics` to machine-verified `full_semantics` via differential glibc-oracle suites, close non-historical semantic blockers (`rcmd`/`rexec`, non-UTF-8 `LC_CTYPE`, `argp`, `libio` `_wide_data`), and promote proven native `WrapsHostLibc` rows (`1,169` total, prioritizing `507` `math_abi`, `205` `glibc_internal_abi`, `104` `stdio_abi`) (`RC25-J2`).

---

### 5. Three Substantive Ambition Rounds (Revising the Bridge Plan In-Place — `alien-artifact-coding` + `extreme-software-optimization`)

#### Ambition Round 1: Single-Architecture TCB + `CLONE_SETTLS` + Lock-Free Per-TCB Reentry Word (Killing 3 Systemic Failure Modes with One Mechanism)
- **Why the baseline plan wasn't bold enough:** Merely adding an `if native_threads_may_share_compiler_tls()` branch in `ptr_validator.rs` fixes hosted `sort`, **but leaves native-thread processes paying `3x SYS_gettid` per validation, disables `TLS_CACHE` permanently on the 1st native thread, and keeps 15+ fragile TID-keyed shadow tables alive across every subsystem**. That is treating 15 symptoms of one missing invariant.
- **Architectural elevation (`RC25-A1` + `RC25-B1`):**
  1. **Immediate P0 relief (`RC25-A1`, < 1 hour to land):** Gate `ptr_validator.rs` on `native_threads_may_share_compiler_tls()` + eliminate the 2 redundant `SYS_gettid` calls in `reconcile()` using a single per-process fork-epoch counter (`FORK_EPOCH: AtomicU64`, bumped in `_Fork`/child repair) so `reconcile()` checks an `Acquire` memory load (`0.5 ns`) instead of 2 extra `SYS_gettid` syscalls (`~250 ns`).
  2. **Permanent root-cause architecture (`RC25-B1`):** Allocate every native thread's stack + guard page + static TLS block (copied from main executable & loaded DSO `PT_TLS` segments via `dl_iterate_phdr`) + ABI-exact `tcbhead_t` (`self`, `dtv`, `multiple_threads=1`, `stack_guard`, `pointer_guard`, plus a dedicated FrankenLibC private header slot directly adjacent to `tcbhead_t` for `tid: u32`, `validation_depth: u32`, `allocator_depth: u32`, `signal_depth: u32`!) in one contiguous `mmap`, and pass its `tcbhead_t*` via `CLONE_SETTLS` to raw `clone` (x86_64 `ARCH_SET_FS` / aarch64 `TPIDR_EL0`).
  3. **Payoff:** Every thread—hosted AND native—gets `0`-syscall thread identity (`mov eax, fs:[offset]`, `~0.3 ns`), `0`-syscall reentry guards, native compiler `__thread`/`thread_local` support, persistent `TLS_CACHE` retention across native threads, elimination of the `2/14` native-loader double-free class, and collapse of 15+ ad-hoc TID-keyed shadow tables into one unified, fork-safe TCB invariant.

#### Ambition Round 2: Zero-Host Unified Slab/Magazine Allocator + Inline-Generation Co-Design (`S15 <= 1.8x` & Single-Allocator Truth)
- **Why the baseline plan wasn't bold enough:** Keeping three separate allocators (`frankenlibc-core/src/malloc/` dead in tests, `malloc_abi`'s segment slab in strict, and `AllocationArena` calling host `native_libc_memalign` in hardened) guarantees permanent tech debt, blocks standalone hardened execution, and forces `libarchive` `S15` to fail (`2.1116x > 2.0x`) because every hardened small allocation pays host `memalign` + separate arena shard lock + bloom insert + page-oracle update + header + canary + `ValidationContext` guard.
- **Architectural elevation (`RC25-F1` + `RC25-E1`):**
  1. **Converged Power-of-2 Aligned Superblock Slabs (inspired by mimalloc/scudo + TSM provenance):** Wire `frankenlibc-core/src/malloc/`'s 32 size classes + per-thread magazines directly into `malloc_abi.rs` backed by `2 MiB`-aligned native `mmap` superblocks (`0` host `libc::memalign`/`free` calls!).
  2. **O(1) Address-Mask Provenance & Zero-Lock Fast Path:** Aligning superblocks to `2 MiB` lets `ptr & !0x1F_FFFF` locate the superblock header in **1 bitwise AND (`0.3 ns`)** — giving O(1) size class, base address, slot index, and slab-generation bitmap WITHOUT touching the 16-shard `AllocationArena` mutex, bloom filter, or 131K-slot `bump_mmap_remaining` linear scan!
  3. **Dual-Mode Zero-Fork Co-Design:** Strict mode uses the exact same superblocks with zero-overhead slot reuse; hardened mode enables the per-slot 24B `AllocationFingerprint` + domain-separated `K_tail` 8B `Canary` + bounded per-magazine FIFO quarantine ring (`0` global lock on steady-state free/reuse!).
  4. **Payoff:** Simultaneously closes the `frankenlibc-core/src/malloc/` dead-code gap, eliminates host allocator delegation for `L2`/`L3` standalone hardened mode, slashes `malloc`/`free` locked RMWs (`bd-65p87u`/`bd-dcrhgl`/`bd-deployed-malloc-membrane-50x-vmuu73`), and drives `libarchive` `S15` 95% CI upper bound well below `2.0x` (`target <= 1.6x`) → achieving **`S22 = qualified`** on real upstream CVEs!

#### Ambition Round 3: Executable Mathematical Honesty — Causal Controller Pruning, Mechanized Core Invariants & Fail-Closed Release Algebra
- **Why the baseline plan wasn't bold enough:** Maintaining `71` `runtime_math` modules with `1` golden snapshot, `24/24` `deferred` proof obligations, `0 / 4,736` `full_semantics`, and `18+` uncompiled `FEATURE_PARITY.md` commits creates an asymmetric risk where mathematical breadth looks impressive on paper while live regressions (`12.72x` `sort`) slip through the cracks.
- **Architectural elevation (`RC25-G1` + `RC25-H1` + `RC25-I1` + `RC25-J1`):**
  1. **Causal Attribution & Sensitivity Matrix for `runtime_math`:** Run deterministic counterfactual ablation (flipping each controller group off one-by-one across adversarial UAF/overflow/contention/drift traces) to partition all `70` submodules into **Causal Decision Drivers** (covered by full golden SHA-256 regression snapshots) vs **Offline/Telemetry Monitors** (decoupled from hot-path `decide()` latency so strict `<20 ns` / hardened `<200 ns` budgets are genuinely met without bypassing 7 families silently!).
  2. **Real Machine-Checked Proofs Over Proof-Prose:** Replace prose-only claims on the 4 highest-leverage invariants with runnable CI proof artifacts: (a) SMT/Kani verification of the 7-state Galois lattice (`gamma(alpha(c)) >= c`, non-resurrection monotonicity), (b) bounded model checking (`loom`) + ARMv8/TSO litmus (`herd7`) verification of every `Ordering::Relaxed`/`Acquire`/`Release`/`AcqRel` pair in `ebr.rs`, `tls_cache.rs`, and `malloc_abi.rs`, (c) algebraic non-derivability property proof of `K_hdr != K_tail` SipHash domain separation, and (d) binding SOS polynomial variables directly to real arena/quarantine transition state rather than disconnected static matrices.
  3. **Single-Command Source-Bound Release Algebra:** Close the `596` unclassified standalone exports (`standalone_admission_ready: true`), boot real `libfrankenlibc_replace.so` with `/proc/self/maps` zero-`libc.so.6` enforcement, and tie `L1`/`L2`/`L3` promotion to one commit-pinned receipt where `HEAD` == `.so` build SHA == smoke SHA == census SHA == `rustfmt` clean == `0` "pending execution" rows in `FEATURE_PARITY.md`.

---

### 6. Bead Materialization, Five Plan-Space Refinement Passes & `bv` Validation (`2026-11-25`)

All `10` newly identified `NO_BEAD` / post-closure gaps were materialized via `br` CLI into **25 granular, self-contained beads** (`12` implementation beads, `12` companion test/verification beads, and `1` integrated fresh-`HEAD` L1 smoke/baseline-ISA regeneration bead) nested cleanly under existing epics `bd-reality-202609-lx578q` and `bd-reality-202609-lx578q.6`, then subjected to **5 plan-space refinement passes** until convergence:

| Workstream | Impl Bead | Companion Test / Gate Bead | Priority | Key Dependencies & Unblocked Targets |
|---|---|---|---|---|
| **WS-202611-A** (`gettid` storm / `12.72x` hardened `sort`) | `bd-reality-202609-lx578q.17` | `bd-reality-202609-lx578q.18` | **P0** | **READY NOW** (`bv` #1 pick, score `0.547`, PageRank `100%`); unblocks `.18`, `.23`, `.25`, `.6.8`, `.31`, `.9` |
| **WS-202611-B** (`CLONE_SETTLS` TCB + `PT_TLS` + `rseq` + DTV) | `bd-reality-202609-lx578q.6.6` | `bd-reality-202609-lx578q.6.7` | **P0** | **READY NOW** (`bv` #2 pick, score `0.320`); unblocks `.6.7`, `.6.1`, `.6.10`, `.6.12` |
| **WS-202611-C** (Repair `6` failing gates, `29` fmt, `5` doc drifts, `master`) | `bd-reality-202609-lx578q.19` | `bd-reality-202609-lx578q.20` | **P1** | **READY NOW** (`bv` #3 pick, score `0.266`, unblocked in Pass 1); unblocks `.20`, `.29`, `.31` |
| **WS-202611-C3** (Fresh `HEAD` `.so`, `ld_preload_smoke_summary`, baseline ISA) | `bd-reality-202609-lx578q.31` | *(integrated release gate)* | **P1** | Depends on `.17`, `.18`, `.19`, `.20`, `.21`, `.22`; blocks `VR.9` |
| **WS-202611-D** (`18+` unexecuted `FEATURE_PARITY` commits + `2/14` double-free) | `bd-reality-202609-lx578q.21` | `bd-reality-202609-lx578q.22` | **P1** | **READY NOW** (`bv` #4 pick, score `0.264`); related `VR.14`; unblocks `.22`, `.29`, `.31`, `VR.9` |
| **WS-202611-E1** (`libarchive` `S15 <= 2.0x` → `S22 = qualified`) | `bd-reality-202609-lx578q.23` | `bd-reality-202609-lx578q.24` | **P1** | Depends on `.17` (related `.6.8`); unblocks `.24`, `.32`, `VR.9` |
| **WS-202611-E2** (2nd independent C codebase 4-arm CVE qualification) | `bd-reality-202609-lx578q.32` | `bd-reality-202609-lx578q.33` | **P2** | Split out in Pass 1; depends on `.24`; blocks `VR.9` |
| **WS-202611-F** (`frankenlibc-core/src/malloc/` convergence + zero-host arena + O(1) `bump_mmap_remaining`) | `bd-reality-202609-lx578q.6.8` | `bd-reality-202609-lx578q.6.9` | **P1** | Depends on `.17`; related `bd-dcrhgl`, `bd-65p87u`, `bd-deployed-malloc-membrane-50x-vmuu73`; blocks `.6.10`, `.27`, `bd-38x82` |
| **WS-202611-G1** (`596` standalone exports + `R_X86_64_COPY` + standalone `nss_module` + `libfrankenlibc_replace.so`) | `bd-reality-202609-lx578q.6.10` | `bd-reality-202609-lx578q.6.11` | **P1** | Depends on `.6.6`, `.6.8`; `.6.11` (all `6/6` WS-8) also waits on `.6.13`; blocks `VR.1`, `bd-38x82` |
| **WS-202611-G2** (`aarch64` cross-compile + QEMU `TPIDR_EL0`/`libm`/WS-8 scenario #2) | `bd-reality-202609-lx578q.6.12` | `bd-reality-202609-lx578q.6.13` | **P1** | Added in Pass 1; depends on `.6.6`, `.6.10`; blocks `.6.11`, `VR.9`, `bd-38x82` |
| **WS-202611-H** (Runtime-math causal ablation, multi-regime golden matrix, fresh `perf_baseline.json`, signal safety) | `bd-reality-202609-lx578q.25` | `bd-reality-202609-lx578q.26` | **P2** | Depends on `.17`; blocks `VR.9` |
| **WS-202611-I** (Machine-checked core safety proofs + executed TSO/ARMv8 atomic litmus) | `bd-reality-202609-lx578q.27` | `bd-reality-202609-lx578q.28` | **P2** | Depends on `.6.8`; blocks `bd-38x82` |
| **WS-202611-J** (`0 / 4,736` → core POSIX/GNU `full_semantics` + `WrapsHostLibc` burndown) | `bd-reality-202609-lx578q.29` | `bd-reality-202609-lx578q.30` | **P2** | Depends on `.19`, `.21`; blocks `bd-38x82` |

**Five Plan-Space Refinement Passes Summary (all changes executed strictly via `br` CLI):**
1. **Pass 1 (Decomposition & Parallelism):** Removed premature `.19 -> .17` block so immediate hygiene (`29` `rustfmt` files + `6` failing gates) starts immediately as a 4th parallel ready track; extracted fresh `HEAD` `.so`/smoke/baseline-ISA regen into `.31`; split overloaded `libarchive` `S15` vs 2nd C codebase into `.23/.24` + `.32/.33`; added missing `aarch64` cross-compile/QEMU qualification pair `.6.12/.6.13` needed to pass WS-8 scenario #2 (`6/6`).
2. **Pass 2 (Deep Systems & Kernel Invariants):** Embedded async-signal-safe POD reentry counter + `false -> true` transition ownership tag into `.17`; embedded per-thread `rseq` non-aliasing (`d941ee51f`), exact x86_64 glibc 2.43 `tcbhead_t` offsets, `aarch64` Variant I `TPIDR_EL0` layout, and multithreaded `fork()` TCB survival into `.6.6`; embedded zero-waste `PROT_NONE | MAP_NORESERVE` `2 MiB` superblock alignment, total global `fork()` lock order, baseline SSE2 ISA, and `malloc_usable_size` canary exclusion into `.6.8`; embedded RCH worker/disk-budget isolation + `clippy -D warnings` + nonzero execution receipt rule into `.21`.
3. **Pass 3 (Complete Closure Graph):** Wired `.18`, `.31`, `.26`, `.33`, `.6.13` into `bd-reality-202609-lx578q.9`, `.28` and `.6.13` into `bd-38x82`, and `.6.13` into `.6.11` so no release or standalone milestone can close prematurely.
4. **Pass 4 (Self-Containment, Test & Structured Logging Audit):** Audited all `25` `[RC-202611]` beads directly from `.beads/issues.jsonl` — `0` warnings (`25/25` rich self-contained descriptions `1,089–6,209` chars, `25/25` explicit Acceptance Criteria, `100%` of companion test beads include unit + E2E + negative counterexamples + structured JSONL logging).
5. **Pass 5 (Final Convergence & `bv` Validation):** Added `.31 -> .22` (fresh smoke regen waits on fail-closed unexecuted parity gate) and `.23 -> .6.8` (`related` allocator synergy), flushed `.beads/issues.jsonl` (`7,634` total issues, `42` non-closed: `28` open, `9` in-progress, `5` blocked), verified **`br --no-db dep cycles --json` = `0` cycles**, and validated via `bv --robot-triage` (`4` immediately ready parallel tracks: `.17` P0, `.6.6` P0, `.19` P1, `.21` P1; highest-impact blocker `.17` unblocking `4` downstream workstreams).

---

## Historical assessment — 2026-11-11

**Verdict: FrankenLibC has achieved real, fresh-release `344/344` functional parity across the deployed `LD_PRELOAD` corpus (`173` strict + `171` hardened, `0` functional xfails) and `<2.2x` hardened `sort` overhead, AND all `18` `Stub`-labeled symbols in `support_matrix.json` now have real native Rust bodies—yet `L0` regeneration gates, `RLIMIT_DATA=10MB` process startup, warm-TLS canary verification, membrane `errno`/transcendental isolation, closure-receipt publication (`73/73` failing), canonical doc/drift gates, and `L1`/`L2`/`L3` standalone composition remain blocked or broken at `HEAD` (`fffd52ad2`).**

Unlike the 2026-11-08 pass (which was disk-blocked by `sbh check --need 20G` and could not build or execute fresh binaries), `sbh check --need 20G` passed at `105 GiB` (`17%` free) during this assessment. A fresh `target/release/libfrankenlibc_abi.so` was built via remote RCH at `fffd52ad2` and subjected to the full 348-case `check_ld_preload_smoke_regeneration.sh` battery, `check_membrane_access.py --benchmark`, ELF/relocation/TLS geometry inspection, `ulimit -d` (`RLIMIT_DATA`) startup testing, all 10 repository verification gates, and line-by-line adversarial audits of `frankenlibc-abi`, `frankenlibc-membrane`, `frankenlibc-core`, `frankenlibc-harness`, docs, and `.beads/issues.jsonl`.

Prefixes used below: `VR = bd-reality-202609-lx578q` and `RC = bd-rc0923-epic-eeuy4f`.

---

### 1. Answers to the Five Core Reality-Check Questions

#### Q1: What genuinely works end-to-end on the freshly built artifact at `fffd52ad2`?
1. **344/344 functional parity in deployed `LD_PRELOAD` interposition (`target/ld_preload_smoke/20261111T063316Z-1247321/`):** Every single functional case in `scripts/ld_preload_smoke.sh` (`173` strict + `171` hardened across coreutils, `grep`, `sed`, `awk`, `tar`, `gzip`, `git`, `python3`, `sqlite3`, `openssl`, `curl`, locale/TZif/stdio/pthread/dlfcn/unwind probes) matched host glibc stdout, stderr, and exit code (`0` functional failures, `0` xfails).
2. **Hardened throughput overhead is within the `<2.5x` macro budget (`check_membrane_access.py --benchmark` PASS):** Live deployed benchmark ratios on `sort` (`100k` lines): lexical `hardened/glibc = 2.158x` (`hardened/strict = 1.932x`), numeric `hardened/glibc = 1.813x` (`hardened/strict = 1.775x`); micro medians: hardened `strlen`/`memcmp` `13.1–25.0 ns` vs strict `3.6–5.4 ns` vs glibc `2.2–2.8 ns` (well inside the `<20 ns` strict / `<200 ns` hardened micro budget for string hot paths).
3. **Zero `ENOSYS` stubs remain among the 18 `Stub`-classified symbols, and major service engines are clean-room native:**
   - All `4` `register_printf_*` symbols (`crates/frankenlibc-abi/src/glibc_internal_abi.rs:7000-7023`, `stdio_abi.rs:7692-8420`) and all `14` SunRPC symbols (`rpc_abi.rs`, `rpc_svc.rs`, `rpc_client_create.rs`) now execute real 100% native Rust implementations (`0` `ENOSYS` bodies, `0` host delegation in `rpc*.rs`), awaiting `RC.33`–`RC.38` behavioral qualification before `support_matrix.json` promotion.
   - Native clean-room parsers/engines run with zero `dlsym` host delegation for `/usr/lib/locale/locale-archive` (`locale_abi.rs:493-708`), `302`-encoding `iconv` (`crates/frankenlibc-core/src/iconv/`), `/etc/{passwd,shadow,group,gshadow,nsswitch.conf}`, DNS wire UDP+TCP (`dns_transport.rs`), CORE-MATH `f64`/`f32` kernels (`math/coremath.rs`, `math/exp.rs`), and baseline x86-64 ISA enforcement (`scripts/check_baseline_isa.sh`).
4. **In-quarantine UAF clamping and 64-bit canary width work on uncached arena accesses:** `ValidationOutcome::access_abstraction` (`crates/frankenlibc-membrane/src/ptr_validator.rs:199-220`) and `known_remaining*` (`crates/frankenlibc-abi/src/malloc_abi.rs:5886, 5957`) clamp `SafetyState::Quarantined` to `Some(0)` bytes on uncached lookups, and `Canary::from_hash` (`fingerprint.rs:112-116`) restores full GF(2) rank 64.

#### Q2: What is broken, failing gates, drifted, or structurally unsound at `fffd52ad2`?
1. **`29.15 MiB` static `.bss` (`28.85 MiB` in `malloc_abi.rs`) breaks `/bin/echo` under `RLIMIT_DATA = 10 MiB` (`exit 127`) and inflates `VmData` `116x`:**
   - `readelf -SW target/release/libfrankenlibc_abi.so` reveals `.bss = 30,571,416` bytes (`29.15 MiB`), dominated by static tables in `crates/frankenlibc-abi/src/malloc_abi.rs`: `ALLOCATOR_REENTRY_SLOTS` (`14.88 MiB`), `BUMP_HEAP` (`8.00 MiB`), `FALLBACK_ALLOC_SIZES` (`2.00 MiB`), `FALLBACK_ALLOC_PTRS` (`2.00 MiB`), and `SEGMENT_DESCRIPTORS` (`1.97 MiB`), plus `.tbss + .tdata = 20.1 KiB` per thread (`POLL_SNAPSHOT` in `rpc_svc.rs` alone consumes `8 KiB` of `.tbss` on every thread).
   - Live `/proc/self/status` on `grep`: host `VmData = 424 kB` vs FrankenLibC strict `49,320 kB` (`48.2 MiB`) / hardened `41,216 kB` (`40.3 MiB`).
   - Running `bash -c 'ulimit -d 10240; exec /bin/echo ok'` (`RLIMIT_DATA = 10 MiB`): host exits `0`, whereas FrankenLibC strict and hardened both **fail dynamic linking with exit `127`** (`error while loading shared libraries: libsystemd.so.0: failed to map segment from shared object`).
2. **Fresh `check_ld_preload_smoke_regeneration.sh` FAILS (Exit 1) at `fffd52ad2`, and `ld_preload_smoke_summary.v1.json` cites an orphaned pre-rebase SHA:**
   - Although `344/344` functional cases pass, strict mode violates the `PERF_RATIO_MAX_PPM <= 2.0x` gate on `2` short-lived startup cases (`stdio_file_layout_fdopen`: `28.63 ms` vs `10.93 ms` = `2.619x`; `date_tz_new_york`: `29.14 ms` vs `13.99 ms` = `2.084x`), driven by `7,100` `R_X86_64_RELATIVE` relocations (`BIND_NOW`) + `29.15 MiB` `.bss` VMA setup + constructor initialization.
   - Commit `97c738f9b` was rebased onto `df2314448`, leaving `tests/conformance/ld_preload_smoke_summary.v1.json` (`source_commit: b70205895...`) and `FEATURE_PARITY.md:6` pointing to a dangling pre-rebase commit not in `main` ancestry.
3. **Warm `TLS_CACHE` hits bypass header fingerprint & trailing canary checks, and header-leak trivially exposes the tail canary (`ptr_validator.rs:919-957`, `fingerprint.rs:83-201`):**
   - `try_validate_cached` (`:919`), `try_validate_cached_remaining` (`:932`), and `try_validate_cached_remaining_pair` (`:946`) return `CachedValid` / `CachedRemaining` from `TLS_CACHE` (`user_base`, `user_size`, `epoch`) **without re-verifying the 24B `AllocationFingerprint` or 8B trailing `Canary`**. Once an allocation is touched once (warming `TLS_CACHE`), any subsequent heap buffer overflow corrupting its header or tail canary is invisible to every hardened string/memory call on that thread until `GLOBAL_EPOCH` advances, `mprobe` runs, or `free()` is called (`VR.8.1`/`.8.2` only tested cold-cache probes).
   - `Canary::from_hash(h) = h ^ 0xDEAD_BEEF_CAFE_BABE` (`fingerprint.rs:112-116`) is a public involution of the plaintext `hash` stored at `user_base - 24` (`fingerprint.rs:83-94`), so any 8-byte header read-leak reveals the tail canary without breaking SipHash; `init_keys()` (`:162-201`) uses non-CSPRNG `stack_addr ^ pid ^ SystemTime ^ ThreadId` instead of `AT_RANDOM`/`getrandom`; `free()` logs `heal = None` on `FreedWithCanaryCorruption`; and `fixture_malloc --canary-case` is unwired in CI scripts.
4. **94 GOT self-interposed `math_abi` calls inside `frankenlibc-membrane` clobber thread `errno` and inline `exp()` into `RuntimeMathKernel::decide()`, while `UpgradeToSafeVariant`, `QuarantineController`, and `FRAGMENTATION`/`SIZE_CLASS` SOS certificates are dead/unreachable in `cfg(not(test))`:**
   - Binary inspection (`readelf -rW` / `objdump -d -C target/release/libfrankenlibc_abi.so`) proves **94 GOT call sites** in `frankenlibc_membrane::*` (`79 log`, `5 exp` including `design.rs:269` **inlined directly into `RuntimeMathKernel::decide()`**, `5 log2`, `4 log1p`, `1 acos`) bind to FrankenLibC's own `#[unsafe(no_mangle)]` `math_abi.rs` functions. `math_abi::exp` (`math_abi.rs:755-756`) calls `set_range_errno()` (`ERANGE`) on finite underflow to `0.0` (e.g. `clifford.rs:719` `(-mag).exp()`), while `ValidationPipeline::validate_with_security_context` (`ptr_validator.rs:1009`) holds **no `ErrnoTransparencyGuard`**—silently clobbering caller `errno`! (`decide_has_no_transcendentals_or_allocations` at `runtime_math/mod.rs:8620` only substring-scans `fn decide` in `mod.rs`, missing `design.rs:269`.)
   - **Algebraic unreachability proof:** Reaching `MembraneAction::Repair(HealingAction::UpgradeToSafeVariant)` (`runtime_math/mod.rs:2398-2399`) requires `mode == Hardened`, `!profile.requires_full()` (`risk < 100_000` by `bandit.rs:68`), `risk < full_validation_trigger_ppm`, and `risk >= repair_trigger_ppm`. In `control.rs:101-115` ($D = \lambda_r - \lambda_l$), if $D \le 80{,}000$ then `repair_trigger_ppm >= 100_000 > risk`; if $D > 80{,}000$ then `full_validation_trigger_ppm = clamp(80_000 - D, 5_000, 900_000) == 5_000 < 10_000 <= repair_trigger_ppm`. Thus $\min(100{,}000,\ \text{full\_validation\_trigger\_ppm}) \le \text{repair\_trigger\_ppm}$ **identically for all $(\lambda_l, \lambda_r) \in \mathbb{Z}^2$**—`UpgradeToSafeVariant` can never execute.
   - `QuarantineController` is frozen at `DEFAULT_DEPTH = 8192` in `cfg(not(test))` because `runtime_policy.rs:3972, 4017` skips non-adverse `ApiFamily::Allocator` observations and `FFI_PCC_CERTIFICATES[6]` (`free`) short-circuits adverse `free` before `RuntimeMathKernel::observe_validation_result_enabled` (`runtime_math/mod.rs:4719`). `SIZE_CLASS_CERTIFICATE` has `0` callers workspace-wide, `FRAGMENTATION_CERTIFICATE` is unreachable in `cfg(not(test))`, `THREAD_SAFETY_CERTIFICATE` is fed synthetic integers (`32 + mfg_state * 128`), and `crates/frankenlibc-membrane/build.rs:424-428` checks the tautology $(B - \sigma) + \sigma == B$.
5. **Silent release omission of `_IO_2_1_stdin_`/`_IO_2_1_stdout_`/`_IO_2_1_stderr_` (`stdio_abi.rs:4090-4111`) and incomplete `owned_unwind_abi.rs`:**
   - `support_matrix.json:16371-16397` marks `_IO_2_1_stdin_`, `_IO_2_1_stdout_`, and `_IO_2_1_stderr_` `"Implemented"`, yet `stdio_abi.rs:4090-4111` gates them behind `#[cfg(debug_assertions)]` and omits them from `version_scripts/libc.map` and release `.dynsym` (`0` matches in `readelf --dyn-syms`). Preload silently binds to host glibc's objects; standalone linking fails.
   - `owned_unwind_abi.rs` lacks `_Unwind_ForcedUnwind` and `_Unwind_GetCFA` (`pthread_abi.rs:11088-11113` drops C++/Rust RAII destructors on native thread cancel/exit without host `libgcc_s.so.1`), and `unregister_native_cleanup` (`pthread_abi.rs:11039`) fails nested cancel-type restoration.
6. **Five local verification/hygiene gates fail right now at `fffd52ad2`:**
   - `check_docs_semantic_claims.sh` (**Exit 1**): `README.md` source-count drift + multi-way smoke/LOC/bead-status/`parking_lot`/`SHARD_EPOCHS` contradictions across `README.md`, `DEPLOYMENT.md:19`, `AGENTS.md`, `PLAN_TO_PORT_GLIBC_TO_RUST.md:92-94`, `COMPATIBILITY.md`, `PARITY-COVERAGE.md`, `FEATURE_PARITY.md:6`, and `replacement_levels.json:235`.
   - `check_semantic_contract_drift.sh` (**Exit 1**): `exhaustive_export_surface` failure + `5` stale `line_marker`s in `semantic_contract_inventory.v1.json`.
   - `check_closure_gate.sh` (**Exit 1**): **`73/73` post-cutoff closed beads fail** (`37` lack `closure_evidence` in `verification_matrix.json`, including **all 7 beads closed since 2026-11-08**; `36` point to vanished `/data/tmp/.../receipt.json` paths where `0/36` exist).
   - `check_support_matrix_maintenance.sh` (**Exit 1**): stale `host_delegation_census.v1.json` + `1,092` rejected rows (`73.5% < 80%`) + `4` downgrade mismatches.
   - `cargo fmt --check` (**Exit 1**): unformatted diffs in `wchar_abi.rs`, `conformance_diff_getrpcent.rs`, `conformance_diff_swscanf.rs`, `pwd_abi_test.rs`, and `unistd_abi_test.rs`.
7. **Allocator core/ABI split & performance gaps remain open:** `frankenlibc_core::malloc::Allocator` (`MallocState`/`ThreadCache`) is **not wired** into `malloc_abi.rs` (used only in benchmarks/fuzz/tests); strict small allocs use `malloc_abi`'s 292 MiB segment slab (`30.9 ns` vs `4.9 ns` glibc = `6.36x`, `bd-ny3hsa`), MT `malloc+free` is `2.5x–3.3x` slower (`RC.26`), and hardened `AllocationArena` uses host `native_libc_memalign`/`native_libc_free` as its `RawBlockAllocator` (`malloc_abi.rs:3111-3124`).

#### Q3: What objectively blocks `L0 → L1 → L2 → L3` today?
- **`L0` (Interpose Stabilization — current claimed level, `check_replacement_levels.sh` Exit 0 as `L0`):** Functionally `344/344`, but **not cleanly stabilized** until: (a) `check_ld_preload_smoke_regeneration.sh` passes `<2.0x` strict startup ratio at `HEAD` with non-orphaned `source_commit` (`RC.49`/`.50`), (b) `RLIMIT_DATA = 10 MiB` (`ulimit -d 10240 /bin/echo` & gnulib) passes (`RC.49`/`.50` + `bd-4n397c`), and (c) doc/drift/closure/format gates return green (`RC.51`/`.52`, `RC.44`).
- **`L0 → L1` (Production Hardened `LD_PRELOAD`):** Blocked on:
  1. Behavioral qualification & matrix promotion of the `18` `Stub`-labeled symbols (`4` `register_printf_*` in `RC.33`/`.34` + `14` SunRPC in `RC.35`/`.36`) and reconciliation of the `1,092` invalid `support_matrix.json` classifications (`RC.37`/`.38`).
  2. Warm-TLS canary re-verification, CSPRNG `AT_RANDOM` key seeding, and header/tail canary domain separation (`VR.8.3`/`.8.4`), plus membrane `errno`-clobber/transcendental elimination (`VR.4.1`/`.4.2`).
  3. Cancellation/cleanup parity (`RC.24` + `VR.6.4`), `f32`/`f64` libm rounding gaps (`bd-li7fb3`, `bd-otip6a`), deployed single/MT allocator & `fmemopen` latency budgets (`bd-ny3hsa`, `RC.26`, `bd-dcrhgl`, `bd-rv2gv6`), and integrated `RC.47` release-artifact acceptance.
- **`L1 → L2` (Partial Standalone Replacement):** Blocked because `cargo check -p frankenlibc-abi --features standalone` **hard-fails `crates/frankenlibc-abi/build.rs:886-1023`** (`reachable_host_dependencies = 605` from `38` direct callers across `startup_abi`, `dlfcn_abi`, `pthread_abi`, `glibc_internal_abi`, `malloc_abi`, `process_abi`; `unknown_reachable_call_edges = 21`; `support_matrix_coverage_incomplete = 688`), release `.dynsym` omits `_IO_2_1_stdin_`/`stdout_`/`stderr_` (`VR.6.4`), `owned_unwind_abi.rs` lacks `_Unwind_ForcedUnwind`/`_Unwind_GetCFA` so `DT_NEEDED: libgcc_s.so.1` transitively pulls in `libc.so.6` (`VR.6.1`, `VR.6.4`), and `check_ws8_e2e_standalone_verification.sh --preflight` exits `2` (`6/6` scenarios blocked, `VR.1`).
- **`L2 → L3` (Full System Replacement `libc.so.6`):** Additionally requires native dynamic loader (`ld.so` / `R_X86_64_COPY` currently `RelocationSupport::Stub` in `crates/frankenlibc-core/src/elf/mod.rs:147`), standalone NSS external module loading (`nss_module.rs:321, 338` currently returns `0` under `standalone`), multibyte non-UTF-8 `LC_CTYPE` codecs (`locale_abi.rs:721-723`), native arena block backing (`malloc_abi.rs:3111-3124`), multi-arch (`aarch64` + baseline `x86-64`) package installation, and 24-hour soak (`VR.6`, `VR.9`, `bd-38x82`, `bd-38x82.4`).

#### Q4: Would completing all 39 previously open/in-progress/blocked beads close the vision gap?
**No — demonstrably not.** Six concrete `NO_BEAD` / premature-closure gaps existed outside those 39 tasks at `fffd52ad2`:
1. **Static `29.15 MiB` `.bss` + `8 KiB`/thread `POLL_SNAPSHOT` `.tbss` + strict startup smoke failures + orphaned smoke SHA** (`bd-4n397c` only noted gnulib `dprintf` at `p=3` with no root cause, no smoke-gate ownership, no companion test, and no `RC.47` blocker edge) → now **`RC.49` + `RC.50`**.
2. **Warm-TLS cache canary bypass, plaintext header-hash -> tail-canary XOR involution, non-CSPRNG key seeding, missing `FreedWithCanaryCorruption` heal log, and unwired `--canary-case` CI gate** (`VR.8.1`/`.8.2` closed on cold-cache probes) → now **`VR.8.3` + `VR.8.4`**.
3. **94 GOT self-interposed `math_abi` calls in `frankenlibc-membrane` (clobbering `errno` in `ValidationPipeline` and inlining `exp()` in `decide()`), algebraically unreachable `UpgradeToSafeVariant`, frozen `QuarantineController` (`8192`), dead/unreachable SOS allocator certificates, and tautological `build.rs` $(B-\sigma)+\sigma=B$ check** (`RC.29` only fixed `frankenlibc-core/math`; `RC.32` closed claiming live SOS admission) → now **`VR.4.1` + `VR.4.2`**.
4. **Release omission of `_IO_2_1_stdin_`/`stdout_`/`stderr_` (`#[cfg(debug_assertions)]` despite `"Implemented"` in `support_matrix.json`) and missing `_Unwind_ForcedUnwind`/`_Unwind_GetCFA` in `owned_unwind_abi.rs`** → now **`VR.6.4` + `VR.6.5`**.
5. **Post-closure regression of `check_docs_semantic_claims.sh`, `check_semantic_contract_drift.sh`, `cargo fmt --check`, and `73/73` failing post-cutoff closure receipts** (`RC.31`/`.39`/`.40`/`.45`/`.46`/`VR.10`/`VR.11` all closed; `RC.44` only tests rejection, not receipt backfill/re-execution) → now **`RC.51` + `RC.52`**.
6. **Zero tracker beads for the entire `SQ.0–SQ.13` (`S01–S24`) Security Qualification Program (plus live oracle-free `would_prevent = True` / `100%` score inflation in `security_analyzer.py:204-241` and blind `PREVENTED` in `runner.sh:661-677`), and shallow `asupersync` Lab / off-by-default `frankentui` companion integration** → now **`VR.15` + `VR.15.1`–`.15.4`** and **`VR.16` + `VR.16.1`**.

#### Q5: Adversarial Audit of Recent Closures (`2026-10-19` through `2026-11-11`)
- **`VR.8.1` & `VR.8.2` (closed 2026-11-09):** Genuine rank-64 algebra fix and cold-cache `LD_PRELOAD` verification, **but** both missed warm `TLS_CACHE` bypass (`ptr_validator.rs:919-957`), header-leak canary derivation (`fingerprint.rs:83-116`), non-CSPRNG key seeding, and CI gate wiring, and neither added `closure_evidence` to `verification_matrix.json` (causing `check_closure_gate.sh` to fail on both). Addressed via `VR.8.3`/`.8.4` and `RC.51`.
- **`RC.39` & `RC.40` (closed) + `RC.31` & `VR.10` (closed):** `check_docs_semantic_claims.sh` is **failing at HEAD right now (Exit 1)** and still only checks single-regex existence without catching multi-table contradictions inside `README.md` or stale counts in `DEPLOYMENT.md`, `PLAN_TO_PORT_GLIBC_TO_RUST.md`, `COMPATIBILITY.md`, `PARITY-COVERAGE.md`, and `AGENTS.md`. Addressed via `RC.51`/`.52`.
- **`RC.45` & `RC.46` (closed):** `check_semantic_contract_drift.sh` is **failing at HEAD right now (Exit 1)** (`exhaustive_export_surface` + `5` stale `line_marker`s). Addressed via `RC.51`/`.52`.
- **`RC.29` (closed):** Eliminated self-interposed `libm` PLT calls in `frankenlibc-core/math`, leaving **94 GOT self-interposed calls** in `frankenlibc-membrane` untouched. Addressed via `VR.4.1`/`.4.2`.
- **`RC.32` (closed):** Claimed fragmentation and thread-safety SOS certificates were wired into live arena/quarantine admission; in `cfg(not(test))`, `FRAGMENTATION_CERTIFICATE` and `SIZE_CLASS_CERTIFICATE` are **0%-executed** and `QuarantineController` is frozen at `8192`. Addressed via `VR.4.1`/`.4.2`.
- **`RC.25` (closed):** Reduced the old `256 MiB` `.bss`, but left **`29.15 MiB` of static `.bss`** (`28.85 MiB` in `malloc_abi.rs`), which still breaks `ulimit -d 10240 /bin/echo` (`exit 127`). Addressed via `RC.49`/`.50`.

---

### 2. Fresh Live Gate, ELF & Runtime Probe Scorecard at `HEAD` (`fffd52ad2`)

| Probe / Gate Executed Live (2026-11-11) | Result | Measured Ground Truth at `fffd52ad2` |
|---|---|---|
| `sbh check --need 20G` | **Exit 0 (PASS)** | `105 GiB` (`17%`) free on `/`; full RCH release build + smoke verification authorized and run. |
| `bash scripts/check_ld_preload_smoke_regeneration.sh` | **Exit 1 (FAIL)** | Built fresh `libfrankenlibc_abi.so` at `fffd52ad2`; **`344/344` functional cases pass** (`173` strict, `171` hardened, `0` xfails) and **`deployed_overhead` passes** (`sort` lexical `2.158x`, numeric `1.813x`), **but** `2` strict startup cases exceed `2.0x`: `stdio_file_layout_fdopen` (`2.619x`), `date_tz_new_york` (`2.084x`). Committed summary still cites orphaned SHA `b70205895`. |
| `ulimit -d 10240 /bin/echo ok` (`RLIMIT_DATA=10MB`) | **Exit 127 (FAIL)** | Host exits `0`; FrankenLibC strict & hardened fail dynamic linking (`libsystemd.so.0: failed to map segment`). `.bss = 29.15 MiB` (`28.85 MiB` in `malloc_abi.rs`); `.tbss+.tdata = 20.1 KiB` (`8 KiB` `POLL_SNAPSHOT`); `grep` `VmData = 48.2 MiB` strict / `40.3 MiB` hardened vs `424 kB` host. |
| `readelf -d / -rW / --dyn-syms libfrankenlibc_abi.so` | **Observed** | `NEEDED`: `libgcc_s.so.1`, `libc.so.6`, `ld-linux-x86-64.so.2`; `FLAGS`: `BIND_NOW STATIC_TLS`; `RELACOUNT`: `7,100` (`172 KiB`); `94` GOT calls from `frankenlibc_membrane` -> `math_abi`; `_IO_2_1_std*` absent from `.dynsym`. |
| `bash scripts/check_docs_semantic_claims.sh` | **Exit 1 (FAIL)** | `abi_source_size` and `core_source_size` stale in `README.md`; broader cross-doc contradictions undetected by script. |
| `bash scripts/check_semantic_contract_drift.sh` | **Exit 1 (FAIL)** | `exhaustive_export_surface` fail + `5` stale `line_marker`s (`declared_symbol_count: 4730`, `full_semantics_count: 0`, `unknown_semantics_count: 4730`). |
| `bash scripts/check_closure_gate.sh` | **Exit 1 (FAIL)** | `POST_TOTAL=73, POST_PASS=0, POST_FAIL=73` (`37` missing `closure_evidence` incl. all `7` closed since 2026-11-08; `36` point to absent `/data/tmp/.../receipt.json`). |
| `bash scripts/check_support_matrix_maintenance.sh` | **Exit 1 (FAIL)** | Stale `host_delegation_census.v1.json` + `1,092` rejected rows (`73.5% < 80%`) + `4` downgrade mismatches. |
| `cargo fmt --check` | **Exit 1 (FAIL)** | Diffs in `wchar_abi.rs`, `conformance_diff_getrpcent.rs`, `conformance_diff_swscanf.rs`, `pwd_abi_test.rs`, `unistd_abi_test.rs`. |
| `bash scripts/check_replacement_levels.sh` | **Exit 0 (as `L0`)** | Current level `L0`; `L1` objective gate remains `blocked` (`stub: 18`; stale `fork_multithreaded_parent` string at `:235`). |
| `bash scripts/check_support_semantic_overlay_schema.sh` | **Exit 0 (PASS)** | Schema and source-marker checks pass. |
| `bash scripts/check_claim_reconciliation.sh` | **Exit 0 (PASS)** | Narrow claim-reconciliation report passes (`0` errors). |
| `bash scripts/check_tooling_dependency_boundary.sh --validate-only` | **Exit 0 (PASS)** | Static Cargo manifest check confirms zero companion-crate runtime leakage into `frankenlibc-{abi,core,membrane}`. |
| `bash scripts/check_ws8_e2e_standalone_verification.sh --preflight` | **Exit 2 (BLOCKED)** | `6/6` standalone E2E scenarios blocked; `0` processes executed; `--features standalone` hard-fails `build.rs` (`605` reachable host symbols). |

---

### 3. Numbered Vision Checklist (`V1–V16`) at `HEAD` (`fffd52ad2`)

| ID | Canonical Vision Requirement (Testable Completion Condition) | Status at `fffd52ad2` | Severity | Ground-Truth Evidence | Owning Beads (Existing + New 2026-11-11) |
|---|---|---|---|---|---|
| **V1** | **Deployed `L0` Interpose Workload Parity & Startup Stability:** Fresh release `.so` passes `344/344` corpus parity, `<2.0x` strict startup ratio, and `RLIMIT_DATA >= 10 MiB` (`ulimit -d 10240`) without dynamic-linker failure. | **FAILING_GATE** (`344/344` functional PASS, `2` strict perf-ratio fails, `ulimit -d 10240` exit `127`, orphaned smoke SHA) | **P0** | `check_ld_preload_smoke_regeneration.sh` exit `1`; `malloc_abi.rs` `.bss = 28.85 MiB`; `rpc_svc.rs` `.tbss = 8 KiB` | `bd-4n397c`, `RC.47`, **new `RC.49`, `RC.50`** |
| **V2** | **Full POSIX + GNU Behavioral Conformance (`0` `Stub`, differential parity, cancellation/stdio/locale/math):** All exported symbols match POSIX/glibc contracts, `errno`, `fenv`, and rounding budgets. | **PARTIAL** (`18` `Stub` labels now have native code awaiting qualification; nested cleanup bug; `f32`/`f64` ULP gaps; non-UTF-8 multibyte `LC_CTYPE` unsupported) | **P1** | `glibc_internal_abi.rs:7000`, `rpc_abi.rs`, `pthread_abi.rs:11039`, `math/float32.rs`, `math/trig.rs`, `locale_abi.rs:721` | `RC.24`, `RC.33`–`RC.36`, `VR.7`, `bd-li7fb3`, `bd-otip6a`, **new `VR.6.4`, `VR.6.5`** |
| **V3** | **Truthful Ownership Taxonomy & Exhaustive Semantic Inventory:** `support_matrix.json` (`4,119` rows) and `semantic_contract_inventory.v1.json` (`4,730` candidates) agree with `.dynsym` and source at `HEAD`. | **FAILING_GATE** (`1,092` rejected rows; `5` stale line markers; `_IO_2_1_std*` marked `Implemented` but unexported in release; `4,730` `unknown` semantics) | **P1** | `check_support_matrix_maintenance.sh` exit `1`; `check_semantic_contract_drift.sh` exit `1`; `stdio_abi.rs:4090-4111` | `RC.37`, `RC.38`, **new `VR.6.4`, `RC.51`, `RC.52`** |
| **V4** | **Hardened TSM Spatial, Temporal & Integrity Soundness:** Arena bounds, quarantine UAF zero-clamping, and 64-bit header/tail canaries hold across cold AND warm `TLS_CACHE` states without header-leak canary forgery. | **PARTIAL / DEFECTIVE** (warm `TLS_CACHE` skips canary check; tail canary is public XOR of plaintext header `hash`; non-CSPRNG key seed; `FreedWithCanaryCorruption` `heal = None`) | **P0** | `ptr_validator.rs:919-957`, `fingerprint.rs:83-116, 162-201`, `malloc_abi.rs:5886` | `VR.8`, **new `VR.8.3`, `VR.8.4`** |
| **V5** | **Causal, Side-Effect-Free Runtime-Math Kernel in Production (`cfg(not(test))`):** Controllers execute without GOT self-interposition or `errno`/`fenv` clobber, and advertised repair/quarantine/SOS paths are reachable and telemetry-fed. | **PARTIAL / DEFECTIVE** (`94` GOT calls to `math_abi` clobber `errno` in `ValidationPipeline` & inline `exp()` in `decide()`; `UpgradeToSafeVariant` algebraically unreachable; `QuarantineController` frozen at `8192`; `FRAGMENTATION`/`SIZE_CLASS` SOS dead) | **P1** | `libfrankenlibc_abi.so` relocs; `math_abi.rs:755`; `ptr_validator.rs:1009`; `runtime_math/mod.rs:2398, 4719`; `control.rs:101-115`; `bandit.rs:68` | `VR.4`, **new `VR.4.1`, `VR.4.2`** |
| **V6** | **Performance Budgets (`<20 ns` strict, `<200 ns` hardened, `<2.5x` macro, competitive deployed `malloc`/stdio):** Live head-to-head benchmarks pass on deployed `.so`. | **PARTIAL** (`sort` `1.81x–2.16x` PASS; string hot paths `3.6–25 ns` PASS; strict `malloc` 64B `30.9 ns` = `6.36x`, MT `malloc` `2.5x–3.3x`, `fmemopen` `3.21x`; core `Allocator` unwired) | **P1** | `check_membrane_access.py --benchmark`; `malloc_abi.rs` vs `frankenlibc_core::malloc`; `bd-ny3hsa`, `RC.26`, `bd-rv2gv6` | `bd-2g7oyh`, `bd-ny3hsa`, `bd-dcrhgl`, `bd-65p87u`, `bd-f874go`, `RC.26`, `bd-rv2gv6`, **new `RC.49`** |
| **V7** | **Bounded Real-Program Security Qualification (`SQ.0–SQ.13` / `S01–S24`):** Independent harm/output oracles prove or falsify risk reduction on real `libarchive` CVEs; zero-oracle telemetry never inflates prevention scores. | **NO_BEAD / DEFECTIVE** (`0` beads existed for `S01–S24`; `security_analyzer.py:204-241` sets `would_prevent = True` & `100%` score without oracle; `runner.sh:661-677` blind `PREVENTED`; `cve_arena_gate.sh:87` `--no-docker \|\| true`) | **P1** | `scripts/gentoo/security_analyzer.py:204-241`; `tests/cve_arena/runner.sh:661-677`; `scripts/cve_arena_gate.sh:87` | **new `VR.15`, `VR.15.1`, `VR.15.2`, `VR.15.3`, `VR.15.4`** |
| **V8** | **Owned CRT, TLS, Forced Unwind, Thread Lifecycle & Native `FILE` Composition (`L2` Core):** Standalone core runs without `libgcc_s.so.1` or host `FILE` copy-reloc fallback. | **PARTIAL / BLOCKED** (`_IO_2_1_std*` missing in release `.dynsym`; `owned_unwind_abi.rs` lacks `_Unwind_ForcedUnwind` & `_Unwind_GetCFA`; `DT_NEEDED: libgcc_s.so.1` remains) | **P1** | `stdio_abi.rs:4090-4111`; `owned_unwind_abi.rs`; `pthread_abi.rs:11088-11113` | `VR.6`, `VR.6.1`, `VR.6.2`, **new `VR.6.4`, `VR.6.5`** |
| **V9** | **Standalone Build & Zero-Host-Glibc Process Execution (`L2` → `L3`):** `--features standalone` compiles, links, and boots curated workloads with zero host `libc.so.6` in `/proc/self/maps`. | **UNPROVEN / BLOCKED** (`--features standalone` fails `build.rs:886-1023` with `605` reachable host deps; `R_X86_64_COPY` is `Stub`; `nss_module.rs` returns `0` in standalone; WS-8 preflight `6/6` blocked) | **P1** | `crates/frankenlibc-abi/build.rs:886-1023`; `elf/mod.rs:147`; `nss_module.rs:321`; `check_ws8_e2e_standalone_verification.sh` | `VR.1`, `VR.6`, `VR.6.3`, `bd-38x82` |
| **V10** | **Baseline `x86-64` & `aarch64` Multi-Arch Qualification:** Shipped `.so` contains zero unguarded post-SSE2 instructions on `x86_64` and passes full qualification on `aarch64`. | **PARTIAL** (`check_baseline_isa.sh` enforces SSE2 + `qemu64`/`Nehalem`, scalar `iconv`/`wchar`/`qsort` twins & v3 ledger rebaseline open; `aarch64` bounded smoke only) | **P1** | `scripts/check_baseline_isa.sh`; `crates/frankenlibc-core/src/math/mod.rs:25-87` | `RC.13`, `VR.9` |
| **V11** | **System Packaging (Gentoo/Container) & 24-Hour Soak (`L3` Gate):** Isolated install + 24-hour continuous multi-workload soak with bounded RSS/FD/quarantine drift. | **UNPROVEN / BLOCKED** (gated on standalone artifact and multi-arch release readiness) | **P2** | `check_ws8_e2e_standalone_verification.sh`; `DEPLOYMENT.md` | `VR.9`, `bd-38x82.4` |
| **V12** | **Canonical Documentation & Operator Guide Truthfulness:** `README.md`, `AGENTS.md`, `DEPLOYMENT.md`, `SECURITY.md`, `FEATURE_PARITY.md`, `COMPATIBILITY.md`, and `PLAN_TO_PORT_GLIBC_TO_RUST.md` agree with live gates and code. | **FAILING_GATE** (`check_docs_semantic_claims.sh` exit `1`; 5-way smoke drift, stale Sept `a8a4110b` numbers, false `parking_lot`/`SHARD_EPOCHS` claims, orphaned `b70205895` SHA) | **P1** | `README.md`, `DEPLOYMENT.md:19`, `AGENTS.md:216-230`, `PLAN_TO_PORT_GLIBC_TO_RUST.md:92`, `FEATURE_PARITY.md:6` | **new `RC.51`, `RC.52`** |
| **V13** | **Executable Closure Receipts & Clean Build/Lint/Format Hygiene:** `check_closure_gate.sh`, `cargo check --workspace --all-targets --keep-going`, `clippy`, `cargo fmt --check`, and hosted CI RCH all pass cleanly. | **FAILING_GATE** (`73/73` post-cutoff closures fail `check_closure_gate.sh`; `cargo fmt --check` fails on `5` files; `273` gitignored `zz_*.rs` test hazards; GitHub CI lacks `rch`) | **P1** | `check_closure_gate.sh` exit `1`; `cargo fmt --check` exit `1`; `bd-blnp4u`; `VR.14` | `RC.44`, `VR.14`, `bd-blnp4u`, **new `RC.51`, `RC.52`** |
| **V14** | **Mechanized Proof Obligations & Memory-Model Verification:** SOS barriers, Galois soundness, and epoch/RCU memory orderings carry real solver/mechanized proofs rather than string counts or algebraic tautologies. | **DEFERRED / TAUTOLOGICAL_CHECK** (`24` binder obligations explicitly owner-deferred in `bd-e4phe.1/.2`; `membrane/build.rs:424` checks $(B-\sigma)+\sigma=B$; `herd7_result: "pending_external_herd7"`) | **P2** | `tests/conformance/proof_obligations_binder.v1.json`; `crates/frankenlibc-membrane/build.rs:424, 1023` | `bd-e4phe.1/.2` (deferred), **new `VR.4.1`** (remove tautology & disclose PSD-only check) |
| **V15** | **Mandatory `/dp/asupersync` & `/dp/frankentui` Build/Test Tooling Leverage (`AGENTS.md` Goal #5):** Deterministic Lab replay and TUI snapshot/diff harness run for real without runtime libc dependency leakage. | **PARTIAL / SHALLOW** (boundary gate PASS, but `asupersync_lab_replay.rs` only checks `Path::is_dir` + `Vec<String>` equality; `frankentui-ui` is off by default in `frankenlibc-harness/Cargo.toml:15-24`) | **P2** | `crates/frankenlibc-harness/Cargo.toml:15-24`; `crates/frankenlibc-harness/src/asupersync_lab_replay.rs:1-95` | **new `VR.16`, `VR.16.1`** |
| **V16** | **Core Crate `#![deny(unsafe_code)]` Containment & Auditability:** `frankenlibc-core` isolates unavoidable `unsafe` to explicit syscall/arch/SIMD boundaries rather than undocumented crate claims. | **PARTIAL (DOC DRIFT)** (`lib.rs:5-6` claims *"No `unsafe` code is permitted"*, whereas `406` `#[allow(unsafe_code)]` attributes span `syscall`, `pthread`, `rcu`, `string/str.rs`, `termios`, `float128`, `math/mod.rs`) | **P2** | `crates/frankenlibc-core/src/lib.rs:5-8, 104, 117` | **new `RC.51`, `RC.52`** (reconcile `lib.rs`/`README.md` + pin exact allow-list budget) |

---

### 4. Concrete Bridge Plan (`WS-A` through `WS-G`)

Every gap identified above is assigned to an explicit implementation + verification pair with clear non-overlapping ownership:

- **WS-A — Zero-`.bss` Lazy VM Geometry, `RLIMIT_DATA` Compliance & Deterministic `<2.0x` Smoke Gate (`RC.49` + `RC.50`, linked to `bd-4n397c`, blocking `RC.47`):**
  - Replace static `.bss` arrays in `crates/frankenlibc-abi/src/malloc_abi.rs` (`ALLOCATOR_REENTRY_SLOTS` `14.88 MiB`, `BUMP_HEAP` `8.00 MiB`, `FALLBACK_ALLOC_SIZES` `2.00 MiB`, `FALLBACK_ALLOC_PTRS` `2.00 MiB`, `SEGMENT_DESCRIPTORS` `1.97 MiB`) with bounded/growable `mmap(PROT_NONE, MAP_NORESERVE)` chunks (safe under both `RLIMIT_DATA` and tight `RLIMIT_AS`) + on-demand `mprotect(PROT_READ | PROT_WRITE)` page materialization and a raw `#[thread_local]` POD reentry slot (`-enable-tlsdesc`, `const`-initialized with **no `Drop` destructor** so pthread TLS teardown never allocates, plus a static `BOOTSTRAP_REENTRY_SLOT` before TP init); replace the `8 KiB`/thread `POLL_SNAPSHOT` `.tbss` array in `rpc_svc.rs` with lazy heap storage.
  - Trim cold-startup relocation/constructor work so `stdio_file_layout_fdopen` and `date_tz_new_york` run deterministically `< 1.8x` host glibc, regenerate `tests/conformance/ld_preload_smoke_summary.v1.json` at `HEAD` (eliminating orphaned SHA `b70205895`), and enforce `ulimit -d 10240 /bin/echo` + gnulib `RLIMIT_DATA` probes in `RC.50`.
- **WS-B — Hardened Membrane Canary Domain Separation, CSPRNG Keying & Warm-TLS Re-verification (`VR.8.3` + `VR.8.4`, under `VR.8`, blocking `RC.47`):**
  - Seed 256-bit key material (`K_hdr` vs `K_tail`) via allocation-free `sys_getrandom(..., GRND_NONBLOCK)` (safe before `main` when `environ == NULL` during `ld.so` preload bootstrap, and inherited across `fork()` so parent-allocated chunks remain valid in child processes while `execve` re-seeds fresh keys) so `Canary` is an independent 64-bit MAC over `(user_base, user_size, generation, H)` rather than a public XOR of plaintext `AllocationFingerprint.hash` at `user_base - 24`.
  - Add bounded write-entrypoint (`known_remaining_write_in_guarded_string(dst, req_len)`) and `1-in-16` thread-local cadence canary re-verification (`*(user_base + user_size) == cached.expected_canary`) on warm `TLS_CACHE` hits (`ptr_validator.rs:919-957`, `tls_cache.rs`) without regressing read-only `strlen`/`memcmp` (`<200 ns` micro / `<2.5x` `sort`), emit structured `HealAction` audit records on `FreedWithCanaryCorruption`, and wire `fixture_malloc --canary-case` (expanded with `corrupt-after-warm-tls-write`, `corrupt-header-after-warm-tls`, and `fork-preserves-canary-exec-reseeds`) into local CI gates (`VR.8.4`).
- **WS-C — Membrane Self-Interposition Elimination, `errno` Transparency & Reachable Controller Wiring (`VR.4.1` + `VR.4.2`, under `VR.4`):**
  - Replace all `94` GOT-dispatched `f64` `log`/`exp`/`log2`/`log1p`/`acos` calls inside `frankenlibc-membrane` with pure-Rust internal polynomial/LUT routines (zero C-symbol linkage to `math_abi.rs`, zero `errno` mutation, zero `fnstenv`/`fldenv` FPU stalls in `ValidationPipeline`), and upgrade `decide_has_no_transcendentals_or_allocations` (`runtime_math/mod.rs:8620`) to inspect the compiled `.so` symbol/relocation graph (`VR.4.2`).
  - Repair the `control.rs:101-115` / `bandit.rs:68` threshold inversion so `UpgradeToSafeVariant` (`runtime_math/mod.rs:2398`) is reachable on medium-risk hardened calls, feed bounded adverse/cadence allocator signals into `QuarantineController` and `FRAGMENTATION`/`SIZE_CLASS` SOS evaluators in `cfg(not(test))`, and replace the tautological $(B-\sigma)+\sigma=B$ check in `membrane/build.rs:424` with honest Cholesky-PSD / monomial-certificate reporting.
- **WS-D — `L1` Stub Promotion, Taxonomy Reconciliation, Canonical Docs & Durable Closure Receipts (`RC.33`–`RC.38`, `RC.44`, plus new `RC.51` + `RC.52`, blocking `RC.47`):**
  - Qualify the native `register_printf_*` (`RC.33`/`.34`) and `14` SunRPC (`RC.35`/`.36`) implementations, reconcile `host_delegation_census.v1.json` and the `1,092` `support_matrix.json` mismatches (`RC.37`/`.38`).
  - In `RC.51`/`.52`: format the 5 `rustfmt`-drifted files, update the 5 stale `line_marker`s + export surface in `semantic_contract_inventory.v1.json`, reconcile all prose/count/SHA/bead-status drift across `README.md`, `AGENTS.md`, `DEPLOYMENT.md`, `PLAN_TO_PORT_GLIBC_TO_RUST.md`, `FEATURE_PARITY.md`, `COMPATIBILITY.md`, `PARITY-COVERAGE.md`, `crates/frankenlibc-core/src/lib.rs`, and `replacement_levels.json:235`, harden `check_docs_semantic_claims.sh` with multi-occurrence & cross-guide negative counterexamples, and re-execute/commit durable repo-relative closure receipts so `check_closure_gate.sh` reaches `POST_FAIL=0`.
- **WS-E — Executable Bounded Security Qualification (`SQ.0–SQ.13` / Exact `S01–S24` Bijection → `VR.15` + `VR.15.1`–`.15.4`):**
  - Materialize all 24 packages `S01–S24` (`SQ.12`) in `.beads/issues.jsonl` under epic `VR.15`:
    - `VR.15.1` (`M0` Foundations & Consumer Repair — `S01, S02, S04, S06, S21`): Freeze protocol (`S01`), conservative `(H, S, F, P)` observation/verdict contract in `runner.sh:661-677` (`S02`), release/provider binding (`S04`), isolated bounded execution removing `--no-docker || true` in `cve_arena_gate.sh:87` (`S06`), and zero-oracle refusal in `security_analyzer.py:204-241` (`S21`).
    - `VR.15.2` (`M0` Adversarial Admission & Classifier Controls — `S03, S05, S07, S12`): False-positive classifier counterexamples (`S03`), wrong/stale/partial provider admission rejection (`S05`), missing-confinement/timeout/process-tree controls (`S07`), and known bypass/temporal limit preservation (`S12`). Blocks `RC.47` on honest security-claim gating.
    - `VR.15.3` (`M1–M2` Confined `libarchive` Counterfactuals & Staging Lifecycle — `S08–S11, S13–S17`): Pin/run 4-arm ZIP-writer (`S08, S09`) and RAR read-boundary (`S13, S14`) `H/S/F/P` experiments, benign archive utility & truncation/publication rejection (`S10, S11`), live-incumbent cost measurement (`S15`), and exact profile admission/staging/lifecycle failure controls (`S16, S17`).
    - `VR.15.4` (`M3–M4` Portable Bundle, Holdout, Revocation & Integrated `S22` Disposition — `S18–S20, S22–S24`): Portable bundle export (`S18`), clean-room external replication (`S19`), demo/report (`S20`), adversarial holdout & mutations (`S23`), supersession/revocation admission (`S24`), and integrated `S22` profile acceptance or honest non-qualification (`SECURITY.md` / `DEPLOYMENT.md`).
- **WS-F — Standalone `_IO_2_1_std*` Objects, `libgcc_s`-Free Forced Unwind & `605`-Symbol Host Burndown (`VR.6.4` + `VR.6.5`, integrated with `VR.1`, `VR.6.1`–`.6.3`, `RC.24`):**
  - Export ABI-sized (`224`B `_IO_FILE_plus`) `_IO_2_1_stdin_`, `_IO_2_1_stdout_`, `_IO_2_1_stderr_` objects in release `stdio_abi.rs` + `version_scripts/libc.map` (`GLIBC_2.2.5`) using GOT-resolved symbol identity (so `-no-pie` `R_X86_64_COPY` relocations in main executable `.bss` resolve as standard streams), implement DWARF CFI `_Unwind_ForcedUnwind` and `_Unwind_GetCFA` in `owned_unwind_abi.rs` so native `pthread_cancel`/`pthread_exit` runs C++/Rust destructors without `libgcc_s.so.1`, fix `unregister_native_cleanup` (`pthread_abi.rs:11039`) nested cancel-type restoration, and burn down the `605` reachable host dependencies blocking `--features standalone`.
- **WS-G — Real `/dp/asupersync` Lab & `/dp/frankentui` Harness Execution (`VR.16` + `VR.16.1`):**
  - Replace the `Path::is_dir` + `Vec<String>` façade in `crates/frankenlibc-harness/src/asupersync_lab_replay.rs` with real `asupersync-conformance` deterministic seed/schedule execution over multi-threaded libc conformance traces, enable `frankentui-ui` snapshot/diff rendering in default harness verification, and keep `check_tooling_dependency_boundary.sh` green.

---

### 5. Three Substantive Ambition Rounds (`alien-artifact-coding` + `extreme-software-optimization`)

Grounded directly in glibc's concrete failure surfaces and FrankenLibC's measured bottlenecks at `fffd52ad2`:

#### Ambition Round 1: Zero-`.bss` Demand-Paged Arena & Relocation Diet (Glibc Anchor: `ptmalloc2` lazy `brk`/`mmap` + `__libc_tsd` vs FrankenLibC's `29.15 MiB` `.bss` & `2.62x` Cold `execve`)
- **Concrete failure surface:** Glibc's `libc.so.6` maps `< 64 KiB` of `.bss` at `execve` time and initializes arenas lazily on first allocation, allowing tiny utilities (`/bin/echo`, gnulib `RLIMIT_DATA = 10 MiB` tests, `make -j` fork storms) to start in `< 0.5 ms` with `VmData < 500 KiB`. FrankenLibC currently bakes `28.85 MiB` of static `.bss` into `malloc_abi.rs` (`ALLOCATOR_REENTRY_SLOTS` for thousands of threads that never exist, `8 MiB` `BUMP_HEAP`, `4 MiB` fallback arrays, `1.97 MiB` segment descriptors), `8 KiB`/thread of `.tbss` in `rpc_svc::POLL_SNAPSHOT`, and `7,100` `R_X86_64_RELATIVE` relocations forced eager by `DF_1_NOW`. Result: `ulimit -d 10240 /bin/echo` crashes in `ld.so` (`exit 127`) and single-shot C fixtures pay a `~15–18 ms` startup tax (`2.619x` strict budget failure).
- **Architectural upgrade (`RC.49`):**
  1. **Zero-`.bss` `PROT_NONE` Slab Reservation:** Replace every multi-megabyte static array in `malloc_abi.rs` with an `AtomicUsize` base pointer (`8` bytes in `.bss`) backed by a single `mmap(NULL, N, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0)` (which does **not** count against `RLIMIT_DATA`, since Linux `may_expand_vm` charges `RLIMIT_DATA` only to `VM_WRITE & !VM_SHARED` mappings, and `PROT_NONE` has `VM_WRITE == 0`!), promoting 64 KiB granules to `PROT_READ | PROT_WRITE` strictly on demand.
  2. **TLS-Descriptor Reentry Slot:** Replace the `14.88 MiB` global `ALLOCATOR_REENTRY_SLOTS` table with a 64-byte `#[thread_local]` slot accessed via `-enable-tlsdesc` (already enabled workspace-wide in `.cargo/config.toml`), eliminating both `14.88 MiB` of `.bss` AND per-call slot hashing/probing!
  3. **Relocation & `.tbss` Compaction:** Move `rpc_svc::POLL_SNAPSHOT` to lazy heap allocation (`-8 KiB`/thread `.tbss`) and convert pointer-heavy static tables to index-relative const tables + `-Wl,-z,pack-relative-relocs` (`DT_RELR`), cutting `.rela.dyn` from `172 KiB` (`7,100` entries) by `>80%` and driving cold `execve` latency `< 1.4x` glibc.

#### Ambition Round 2: Dual-Domain `AT_RANDOM` MAC Canaries, Epoch-Sampled Warm-TLS Integrity & `no_errno` Fixed-Point Membrane Math (Glibc Anchor: `ptmalloc` Safe-Linking / `MALLOC_CHECK_` Header Adjacency Bypass)
- **Concrete failure surface:** Glibc's classic `MALLOC_CHECK_` and heap chunk metadata sit immediately adjacent to user buffers, where an info-leak of chunk headers defeats pointer mangling (`PROTECT_PTR`) and Linear overflows corrupt subsequent operations before `free()` is ever reached. FrankenLibC's hardened arena repeats half of that mistake today: (a) `Canary::from_hash(h) = h ^ 0xDEAD_BEEF_CAFE_BABE` makes the trailing canary an unkeyed public involution of the prepended `AllocationFingerprint.hash` (`user_base - 24`), (b) once a chunk warms `TLS_CACHE` (`ranges[0..4]`), all subsequent hardened `memcpy`/`strcpy`/`strlen` calls trust cached `(user_base, user_size)` without checking whether an intermediate overflow smashed the canary, and (c) `frankenlibc-membrane` calls `math_abi::{log,exp,log2,log1p,acos}` `94` times via GOT, clobbering `errno` on underflow and paying `fnstenv`/`fldenv` FPU barrier stalls.
- **Architectural upgrade (`VR.8.3` + `VR.4.1`):**
  1. **Dual-Key Domain-Separated SipHash-1-3 (`K_hdr != K_tail`) from `AT_RANDOM`:** Seed `256` bits of key material from auxiliary vector `AT_RANDOM` (with `sys_getrandom` fallback) before first allocation: `H = SipHash13(K_hdr, user_base || user_size || gen)` and `C_tail = SipHash13(K_tail, user_base || user_size || gen || H)`. Leaking all 24 header bytes yields **zero** algebraic advantage (`2^-64` forgery bound) on the 8-byte trailing canary.
  2. **Write-Boundary & Amortized Cadence Canary Verification on Warm `TLS_CACHE` Hits:** On hardened **write** entrypoints (`memcpy`, `memmove`, `memset`, `strcpy`, `strncpy`, `strcat`, `snprintf`) when destination offset + write length approaches `user_size` (within 64 bytes of tail) OR every $2^k$ (`k = 4`, 1-in-16) warm-cache hits per thread, perform a single 8-byte load-and-compare `*canary_ptr == cached.expected_canary` (~`0.6 ns` L1 hit when `expected_canary: u64` is cached right inside `CacheEntry`!), immediately revoking the slot, incrementing `canary_failures`, emitting a `HealAction` JSONL record, and clamping to `0` bytes.
  3. **Zero-GOT Fixed-Point / Integer-LUT Controller Math:** Replace `f64::{ln, exp, log2, ln_1p, acos}` in `frankenlibc-membrane` with `#[inline]` integer-mantissa minimax polynomials (`< 1e-7` relative error in ~`4` integer/SSE2 ops, zero `errno`, zero `fenv` flags, zero GOT relocations), allowing removal of the expensive `fnstenv`/`fldenv` guard on controller updates.

#### Ambition Round 3: Four-Arm Counterfactual CVE Qualification (`H/S/F/P`) & `libgcc_s`-Free DWARF Forced Unwind (Glibc Anchor: `libarchive` Heap-Overflow CVEs + NPTL `libgcc_s` Dlopen Cancellation Hazard)
- **Concrete failure surface:** Two classic libc failure modes in security-critical C deployments are (1) claiming "exploit prevented" merely because a corrupted process returned exit `0` after silently mangling output or skipping work, and (2) NPTL `pthread_cancel` dynamically `dlopen`ing `libgcc_s.so.1` at cancellation time (which aborts inside `chroot`/seccomp sandboxes—famously breaking confined workers!). Both directly intersect FrankenLibC's `SQ.0–SQ.13` confined archive worker and `L2`/`L3` standalone goals.
- **Architectural upgrade (`VR.15.1`–`.15.4` + `VR.6.4`):**
  1. **Four-Arm Counterfactual `H/S/F/P` Protocol:** Every `SQ` archive experiment executes under identical Landlock/namespace/rlimit confinement across four arms (`stock glibc`, `stock + ASan/watchpoint oracle`, `FrankenLibC strict`, `FrankenLibC hardened`), recording independent **Harm (`H`)**, **Survival/Termination (`S`)**, **Functional Output Validity (`F`)**, and **Provider Attribution (`P`)**. `PREVENTED` requires `H_stock == 1`, `H_candidate == 0`, `P == frankenlibc`, and either clean confined refusal (`F == refused_cleanly`) or verified bit-valid staged output—never heal-counter correlation.
  2. **Self-Contained DWARF CFI `_Unwind_ForcedUnwind` in `owned_unwind_abi.rs`:** Extend `owned_unwind_abi.rs`'s existing `.eh_frame_hdr` binary-search + CIE/FDE CFA evaluator with `_Unwind_ForcedUnwind` (`_UA_FORCE_UNWIND | _UA_CLEANUP_PHASE` stop-function loop) and `_Unwind_GetCFA`, enabling confined workers and standalone `L2`/`L3` binaries to unwind C++/Rust destructors and POSIX cleanup frames on `pthread_cancel`/`pthread_exit` with **zero `libgcc_s.so.1` `DT_NEEDED` or runtime `dlopen`**.

---

## Historical assessment — 2026-11-08

**Verdict: substantial, functioning L0 interposition work, with genuine current-source
successes, but no integrated qualification of the full POSIX/GNU, safety,
performance or standalone vision.** The most consequential new source finding is
a 32-bit entropy collapse in the deployed hardened-arena canary derivation.
Passing inventory checks and thousands of closed tasks do not discharge that
defect or the remaining behavioral and release obligations.

This section supersedes older present-tense assessments below; their dated
measurements and execution history remain preserved. Prefixes used here are
`VR = bd-reality-202609-lx578q` and `RC = bd-rc0923-epic-eeuy4f`.

### Scope, identity and evidence classes

The full on-disk `AGENTS.md` (1,567 lines), `README.md` (4,028 lines), and applicable
suite instructions were read. Porting/architecture plans, the existing bridge,
parity/compatibility guides, stdio plan, support/semantic/replacement artifacts,
the unfinished task graph, relevant implementations and tests informed this
goal-oriented assessment. It is not exhaustive verification of every ABI input,
source file or historical closure.

The intake tree was clean at `a71d465dab4a1588e6e0162f418c215ecd9c9301`.
Local reproduction files are under
`/data/tmp/frankenlibc-reality-20261108T1912Z/`: `intake.json`,
`tracker-intake.json`, `gate-results.json`, individual gate logs,
`historical-library-smoke.json`, `github-ci-evidence.json`, and
`canary-rank-counterexample.json`. These are local aids, not a portable release
dossier. The findings, commands and counterexamples needed to act are retained
in this document and task records.

The mandatory `sbh check --need 20G` returned exit 1, critical: approximately
29.3 GiB available, 4.88% free against a 14% minimum. No local or newly dispatched
Rust compilation, workspace test, Clippy, full fixture build or performance
campaign was attempted. No disk-policy override or deletion was used.
**Current-source build/test evidence below comes from inspected, already
completed GitHub jobs for this exact SHA; it is not a fresh local execution.**

### What is actually working

1. **Current-source bounded release paths have executable evidence.** The
   [Legacy host DNS job](https://github.com/Dicklesworthstone/frankenlibc/actions/runs/42454951967/job/128651883058)
   builds the release ABI, runs independent host/native lookups, and executes
   NSS module tests in both modes: `test result: ok. 4 passed; 0 failed; 0 ignored`
   per mode. Its DNS transport target reports `54 passed; 0 failed`.
   Tuple-based NSS positive and defensive-result cases are among the passing
   tests; older README statements that tuple-only modules are unsupported need
   reconciliation with this code and evidence.
2. **Versioned numeric ABI work is real.** The
   [Versioned fromfp ABI job](https://github.com/Dicklesworthstone/frankenlibc/actions/runs/42454951983/job/128651883068)
   succeeds at this SHA, including deployed strict/hardened checks and
   `conformance_diff_gamma_signgam`: `4 passed; 0 failed` per mode. Its deliberate
   previous-path control reports `FAILED. 0 passed; 1 failed`, which the job
   requires. That expected failure is useful gate sensitivity, not a candidate
   regression or general proof of libm accuracy.
3. **A failed stdio workflow still contains substantial passing behavior.** Its
   steps build the release ABI and exercise read/write failures, popen lifecycle,
   stream cancellation, C/C++ cleanup, formatting frontends, registration,
   callback unwinding, GNU printf and inline FILE operations. Registration
   reports five executed passing Rust tests in each mode. The failed nested
   cleanup case below must remain visible alongside those successes.
4. **The old local library remains usable for a narrow smoke check.** Its hash
   is `e70dbad54e23b07bc7e3202ef5d32cfc89ada3bde1261bb3d6ae9808816671db`
   (October 19 file; source identity unverified). Eight comparisons passed:
   echo, numeric sort, an explicit two-file listing, and Python using ctypes,
   SQLite and SSL, each in strict and hardened mode. Exits, stdout and stderr
   matched live host runs. An `LD_DEBUG=bindings` probe confirms candidate
   bindings, including allocation. This qualifies neither HEAD, every function
   provider, the full corpus, repair behavior nor latency. The hash was unchanged.

The source supports these advances: printf registration reaches a native
registry, RPC constructors dispatch into real client/service/authentication
modules, native thread cancellation and cleanup have implementations, and
`owned_unwind_abi.rs` contains bounded search/cleanup/landing-pad machinery.
Describing those as absent or unconditional stubs from old task titles would
be inaccurate. Their full contracts and composition still need acceptance.

### New concrete safety defect: the canary has only 32 independent bits

`crates/frankenlibc-membrane/src/fingerprint.rs:100` computes:

```text
canary(h) = h XOR rotate_left(h, 32) XOR 0xDEADBEEFCAFEBABE
```

Write `h = (a << 32) | b`. Before the constant XOR, both output halves are
`a XOR b`. Thus the mapping has rank 32 over GF(2), exactly `2^32` outputs,
and the invariant:

```text
high32(canary) XOR low32(canary) = 0x14530451
canary(0) = canary(0x0000000100000001) = 0xDEADBEEFCAFEBABE
canary(0x123456789ABCDEF0) = canary(0x123456799ABCDEF1)
                        = 0x5625366742763236
```

Even an ideal uniform secret 64-bit hash therefore leaves only 32 independent
canary bits; a targeted guess restricted to that known output set does not have
the documented `2^-64` bound. This statement distinguishes targeted guessing
from uniformly random eight-byte corruption. Arena allocation and validation
actually use `fp.canary()` (`arena.rs:509`, `:803`–`:815`), so this is on a real
hardened allocation path. The source expression was matched structurally with
`ast-grep`; the algebra and explicit collisions were checked with Python.
No compiled Rust test or deployed forgery was executed by this audit.

This focused defect had no matching specific task in the searched tracker
titles/descriptions/acceptance/notes. **VR.8.1** now owns the repair and honest
claim reconciliation; **VR.8.2** owns independent structural, compiled and
deployed positive/corruption acceptance. VR.8.2 depends on VR.8.1, and integrated
L1 acceptance **RC.47 now depends on VR.8.2**. Both remain open. Changing the
claim to 32 bits alone is not completion of the original safety target.
Tests must reject the retained old transform; finite no-collision samples must
not be described as a cryptographic proof. Preserve layout, strict behavior,
quarantine, existing repairs and explicit key/header-disclosure assumptions.

### Fresh gate and upstream failure observations

All original scripts ran without changing their policies or thresholds:

| Command under `scripts/` | Result | What the observation establishes |
|---|---|---|
| `check_docs_semantic_claims.sh` | Exit 0 | The implemented claim predicates pass; they do not detect all contradictory prose listed below. |
| `check_semantic_contract_drift.sh` | Exit 0 | Inventory/drift predicates pass; unknown semantics remain unknown. |
| `check_support_semantic_overlay_schema.sh` | Exit 0 | The current overlay satisfies its schema and source-reference checks. |
| `check_tooling_dependency_boundary.sh --validate-only` | Exit 0 | Static tooling/runtime dependency separation; no companion execution claim. |
| `check_support_matrix_maintenance.sh` | Exit 1 | Host census re-derivation passes (38 same-symbol host symbols / 53 callsites); promotion-triage generation then rejects stale matrix provenance before full maintenance validation. |
| `check_replacement_levels.sh` | Exit 1 | Global counts agree, but `wraps_host_libc_breakdown.glibc_internal_abi` is 207 versus 208 in the matrix. The structured L1 objective still has five pass / three blocked obligations. |
| `check_closure_gate.sh` | Exit 1 | All 66 selected post-cutoff closures are unproven here: 30 lack execution contracts and 36 reference absent local receipt files. |
| `check_ws8_e2e_standalone_verification.sh --preflight` | Exit 2 | Six scenarios blocked; zero executed workloads/tests. No explicit replacement/package inputs were supplied. |

Maintenance rejects matrix source `d94f7ebf0…` because it predates ABI source
`69ab400d6…`. The committed report's **1,085 invalid classifications** and
**1,190/4,119 fixture-linked rows (28.9%)** are historical report values, not
outcomes from the later stages that this invocation never reached. Neither
number is a semantic failure/pass rate. Retain conservative review in RC.37/.38;
do not refresh source pins to manufacture qualification.

The exact-SHA GitHub results add three distinct failure classes:

- **Core CI infrastructure/evidence failure:**
  [Core Gates](https://github.com/Dicklesworthstone/frankenlibc/actions/runs/42482045980/job/128735899646)
  reports `rch: command not found` at regeneration line 190, the same stale
  matrix provenance, and `hard_parts_truth` regeneration disagreement.
  Proptest/export and downstream fuzz/release/multiarch/version-matrix lanes
  are skipped. VR.14, RC.37 and existing evidence work own these blockers.
- **Executed cleanup regression:**
  [stdio job](https://github.com/Dicklesworthstone/frankenlibc/actions/runs/42454952005/job/128651883308)
  compiles `glibc_internal_abi_test` and runs filter `pthread_cleanup` serially.
  `pthread_cleanup_defer_restores_nested_cancellation_types` fails at line 3526:
  `(in_outer, in_inner, after_inner) = (0, 0, 1)`, expected `(0, 0, 0)`.
  The result is `FAILED. 4 passed; 1 failed; 0 ignored; 307 filtered out`.
  The forced-native counterpart passes. RC.24 acceptance must examine the
  host bridge/provider mixture and native behavior separately; do not infer
  universal cancellation failure or silently change the expected tuple.
- **Locale oracle qualification failure:**
  [locale job](https://github.com/Dicklesworthstone/frankenlibc/actions/runs/42454951971/job/128651883038)
  builds the release library, but its independent host composition probe stops
  at `fixture_locale_objects.c:86`: `errno == ENOENT (errno=0)`. Both candidate
  modes complete the 4,096-mask category matrix. This is not established
  candidate failure. VR.6.3 must retain host version, mask/base state,
  return/errno and statuses, adjudicate the contract, and publish the admitted
  positive/negative split for any legitimate gate repair. Later codec and
  wide-scanf stages were skipped and remain unqualified by this run.

The closure result is an evidence-publication problem as well as an admission
problem. Thirty-six absolute `/data/tmp/.../receipt.json` references are absent
in this checkout. RC.44 now explicitly requires retrieval and verification
from a clean checkout/authorized artifact store. Missing evidence does not
prove nonexistent implementation, and a receipt hash does not establish test
adequacy. No historical implementation was mass-reopened or declared broken.

### Vision checklist and bridge to completion

The matrix contains 4,119 classifications: 2,414 Implemented, 408 RawSyscall,
1,279 WrapsHostLibc, zero GlibcCallThrough and 18 Stub, or **68.5% native
classifications**. This is ownership taxonomy. The semantic inventory accounts
for 4,730 declared candidates (a different denominator from dynamic exports),
in 159 groups, with **4,730 unknown / zero full semantic qualifications** and
29 unqualified configurations. That conservative accounting is progress; it
does not mean every function lacks tests or that all semantics are wrong.

Tracker intake: **7,542 closed, nine open, 29 in progress, six blocked**, plus
four tombstones. Thus 44 unfinished tasks coexist with 99.4% closed visible
records. The two new canary children bring unfinished work to 46. These counts
measure tracker state, not vision completion.

| Goal and measurable completion condition | Current verdict | Existing implementation / acceptance work |
|---|---|---|
| V1: the actual release preserves full declared workload outputs/exits in both modes | PARTIAL; bounded current CI and old local smoke pass, integrated corpus unqualified | RC.4 produces fresh corpus/provider/skip/xfail evidence; RC.47 accepts that same release. |
| V2: full declared POSIX/GNU contracts, aliases, errno and fenv match their independent oracle | PARTIAL; numeric/NSS successes and one executed cleanup regression | VR.7, RC.24, RC.33/.34 and RC.35/.36; preserve `bd-li7fb3` / `bd-otip6a` numeric accuracy work. |
| V3: census, providers and claims identify actual source/configuration | FAIL at provenance/module-rollup gates | RC.37/.38 reconcile source and rows; review evidence before promoting the 18 dated stub labels. |
| V4: wired spatial/temporal and integrity guarantees hold under their stated threat model | PARTIAL, with canary-width defect | VR.8 and new VR.8.1/.8.2; compiled and deployed old/new controls, bounds/quarantine/reuse/racing-free and bypass scope. |
| V5: runtime math has causal influence on permitted production decisions | UNPROVEN as a general claim | VR.4; real `cfg(not(test))` signal-to-action controls and cost, preserving strict behavior/basic validation. |
| V6: <20 ns strict / <200 ns hardened and named workload budgets hold | UNPROVEN globally; known open bottlenecks | RC.9/.26, deployed allocator/stdio children and `bd-2g7oyh`; live incumbent/glibc/candidate in one invocation with tails and losses retained. |
| V7: owned startup/TLS/unwind/thread/FILE/services compose through teardown | PARTIAL; meaningful source and tests, remaining failures and feature integration | VR.6/.6.1/.6.2/.6.3; first-use/reentry, callback unwind, cancellation, locale and shutdown acceptance. |
| V8: a primary-libc process runs without host-glibc/transitive-provider dependence | UNPROVEN; local standalone preflight blocked | VR.1/VR.6 and `bd-38x82`; actual process startup, maps/provider isolation and adversarial fallback controls. |
| V9: baseline x86 and ARM linked releases execute their declared coverage | PARTIAL; bounded historical ARM qualification remains valid within scope | RC.13, repaired RC.41/.42 and VR.9; fresh artifacts, baseline-CPU and broader ARM execution. |
| V10: installed package and full 24-hour soak qualify that same release | UNPROVEN | VR.9 and `bd-38x82.4`; isolated installation, real duration, resource growth and injected-failure rejection. |
| V11: exhaustive semantic accounting feeds independently qualified behavior | Inventory complete for its declaration scope; semantic review PARTIAL | Reuse RC.45/.46 outputs and VR.7 followups; explicit unknowns must not become full merely because inventory tasks closed. |
| V12: operator claims, executable closure and build health agree | FAIL overall; three narrower local semantic gates now pass | RC.39/.40, RC.44, VR.14 and `bd-blnp4u`; retrievable receipts, current full build/tests and semantic negative controls. |
| V13: formal guarantees have the declared proof strength | DEFERRED; 24 binder obligations remain deferred | Preserve owner dispositions `bd-e4phe.1/.2`; finite tests, matrix arithmetic and controller names do not discharge mechanized theorems. |
| V14: asupersync/frankentui execute as tooling without runtime leakage | Static separation PASS; fresh integrated companion execution unproven here | Existing dependency-boundary gate and VR.9 feature-specific execution/acceptance. |

Safety limits are architectural, not resolved by larger symbol counts. Strict
copies, bootstrap/reentry and signal paths bypass parts of the membrane. Raw
C addresses cannot encode old allocation generations after reuse. A completed
validation does not pin the caller's later access against a racing free. Seven
high-frequency hardened ABI families return before the shared policy kernel;
the separate pointer-validator kernel can still run. Unit-test liveness under
different cfg is insufficient evidence of deployed causal influence.

**Would completing every existing task close the vision? Not demonstrably.**
Before this pass, the focused canary-width defect was not represented; it is now
explicitly tracked. Broad semantic and standalone tasks still contain discovery
work. Fully completing their original behavioral acceptance would close the
known engineering gaps, but closing bounded children or inventories alone
would not. Owner-deferred formal ambitions are a separate, explicitly retained
gap. No defensible universal vision-completion percentage follows from the
bead or taxonomy percentages.

### Priorities, ambition rounds and five refinement passes

Execute in this order while preserving independent work and current owners:

1. Repair the canary collapse and run its independent acceptance; restore
   usable source-qualified CI/evidence generation through existing owners.
2. Resolve the observed cleanup failure and locale oracle qualification, then
   run their complete positive/negative and downstream suites. Continue real
   printf/RPC/stdio/locale/native lifecycle completion rather than chasing labels.
3. Qualify one release artifact through corpus, healing, provider, safety and
   performance acceptance. RC.47 now cannot ignore the new canary acceptance.
4. Measure deployed allocator/sort/stdio bottlenecks against live glibc and an
   incumbent; optimize from profiles without relaxing gates or counting core
   models as deployed performance.
5. Compose owned services/startup/TLS/unwind, then qualify primary-libc process,
   architectures, installed package and full-duration soak. Maintain all original
   goals and explicit proof deferrals.

The unchanged Phase 3a and Phase 5 templates retained later in this document
govern this in-place task refinement. Two ambition rounds sharpened the bridge:
first, assess guarantees at their concrete failure surfaces (including the
canary's linear-map rank), rather than controller/manifest presence; second,
carry actual independently observable behavior and retrievable evidence across
the same source/configuration/artifact, including positive gates inside failed
workflows. This does not initiate a new speculative math architecture.

Five review passes were applied: (1) map all fourteen goals to existing tasks
and isolate the one newly identified focused safety gap; (2) retain independent
oracles and the old canary as a failing control; (3) connect repair to companion
acceptance to RC.47 without duplicating existing broad epics; (4) distinguish
source algebra, old-library execution, current upstream results, missing
receipts and deferred proofs; (5) check task/plan consistency and dependency
cycles before publication. Existing tasks received concrete failure evidence;
no implementation task was closed by this assessment.

Graph validation after the two additions: `br --no-db dep cycles --json`
returns `cycles: []`, count zero. `bv --robot-triage` reads the complete JSONL
authority, reports 46 unfinished tasks, and identifies VR.8.1 as unclaimed work
that unblocks its companion. `bv --robot-insights` computes centrality/critical
metrics but skips its own cycle algorithm because the graph exceeds 2,000
nodes; the independent `br` result supplies that check. `br --no-db sync
--flush-only` reports nothing dirty to export. `git diff --check` passes.
`UBS_KEEP_TEMP=1 ubs docs/planning/REALITY_CHECK_BRIDGE_PLAN.md` returns exit 3
because Markdown has no supported scanner; this is not a clean code-scan result.
Only the existing plan and tracker records were edited; no runtime fix,
Rust quality-gate result or performance improvement is claimed.

Remaining documentation contradictions belong to RC.39/.40: late README DNS
and fingerprint-layout traces, its full-version-script/default-codegen narrative,
outdated tuple-NSS statements, PARITY-COVERAGE counts/static-ARM wording, and the
repository description's old 2,829/68.7% headline. The passing docs gate does not
establish that those claims are correct. Correcting prose alone earns no feature
or performance credit.

---

## Execution update — 2026-11-01

The October 30 assessment below remains the audit baseline. Subsequent work
compiled and exercised the pending-cancellation syscall, native-join and eventfd
repairs, then closed the caller-storage `fmemopen` repair (`bd-reality-202609-lx578q.7.1`
through `.7.5`, runtime source through `c65b99563`). The final stdio acceptance
executed 302 ABI tests, 46 core stdio tests, 144 GNU references and 288 native
C fixture cases. Workspace check and strict Clippy passed; eight inherited
formatting failures remain. Timing qualification remains open because both
baseline and candidate rejected the available noisy worker conditions.

RC.37 is in progress. Two bounded detector repairs now preserve GNU private
pthread symbol names and model the pinned x86-64 compiler's atomic cfg values.
The scanner self-test grew from 40 to 51 checks, with both original defects
observed red. Fresh derivation adds five same-symbol host paths and removes none.
Four cancellation registration labels were conservatively changed to host-backed;
no native promotion was made. The recorded matrix now contains 2,415 Implemented,
408 RawSyscall, 1,278 WrapsHostLibc and 18 Stub rows. Fresh maintenance rejects
1,085 classifications, including 18 stale stub/source labels; its hardcoded stub
annotation self-test also remains red. The broader standalone census retains
592 host-dependent exports, one unknown call edge and incomplete matrix coverage.
These findings keep RC.37, its dependent adversarial task and replacement
promotion open. The current level is still L0.

The registered wide-formatting path now enforces the caller's capacity while
callbacks write (`543c44c2d`, `bd-reality-202609-lx578q.7.6`). A fresh solo replay
compared the original and candidate libraries with live GNU libc on the same
80 boundary cases: the original differed on 70 cases per mode, while the
candidate matched all 80 in both strict and hardened modes. The existing GNU
printf driver and 72 C++ callback-unwind cases also passed. Native wide memory
streams preserve Unicode independently of the external-file locale codec.
This is bounded behavior evidence, not independent review, performance
qualification or a change to native-ownership classifications.

Ordinary `swprintf` and `vswprintf` count directives now use that same bounded
sink (`544f82f5c`, `bd-reality-202609-lx578q.7.7`). The frozen 408-case matrix
compares reached count writes, errno and every guarded output byte. A fresh
solo replay reproduced 302 original mismatches per mode and zero candidate
mismatches in strict and hardened modes. The full GNU printf driver, 131 Rust
tests and 72 callback-unwind cases passed; workspace check and strict Clippy
passed. The direct `%d`/`%ls` paths remain in place. Latency of count-store
formats is unqualified, and unrelated wide-format semantics remain outside
this repair's claim. No taxonomy or replacement-level promotion follows.

Wide formatting now checks narrow `%s` arguments in the caller's locale before
decoding the renderer's internal transport (`d74c63a4e`,
`bd-reality-202609-lx578q.7.8`). Precision stops conversion before an invalid
suffix; wide literals and arguments remain representable in wide buffers and
native wide memory streams under `C`. The frozen 400-case matrix covers four
entrypoints, two locales and both registration states. A fresh solo replay
reproduced 128 original mismatches per mode and zero candidate mismatches in
strict and hardened modes. The existing GNU printf gate, 134 Rust tests
(including 240,000 narrow-string comparisons) and 72 callback-unwind cases
passed. Seven inherited ignores remain; two unrelated tests that delete
filesystem entries were explicitly filtered. External-file transliteration,
the extended wchar domain, performance and independent review remain
unqualified. The native-ownership classifications and L0 status are unchanged.

String precision now bounds input reads before rendering (`cd3970184`,
`bd-reality-202609-lx578q.7.9`). The general narrow `%s`, wide `%s`, and narrow
`%ls` paths previously scanned past valid unterminated arrays even after their
precision was satisfied. A frozen 256-case protected-page matrix covers both
argument types, four buffer APIs, two locales and both registration states.
Fresh solo replay reproduced 168 original SIGSEGV cases per mode and zero
candidate faults or output differences. The existing GNU printf gate, 151 Rust
tests, 480,000 string-formatting comparisons and 72 callback-unwind cases
passed; workspace check and strict Clippy also passed. Seven inherited ignores
and two explicitly filtered filesystem-cleanup tests remain disclosed. This
repairs the tested valid input spans; it does not establish universal pointer
safety, broader locale/extended-wchar behavior or performance qualification.

## Historical assessment — 2026-10-30

**Verdict: FrankenLibC is a substantial experimental L0 interposer. It does not
yet deliver the full POSIX/GNU, standalone, safety and performance vision.**
Real implementations and bounded working workloads deserve credit. The missing
deliverable is one source-qualified release whose behavior, providers, safety
limits, performance, architecture and installed-package results agree. Neither
the native-symbol percentage nor the closed-task count measures that delivery.

The October 23 and earlier assessments below are historical. In particular,
the October 23 ARM-static-smoke diagnosis is superseded by the repaired runner
and subsequent bounded qualification. Later source also implements native
thread cleanup/unwinding, cancellation-aware stdio, additional RPC behavior and
timer callbacks. Those advances must not be described as absent merely because
old task titles or semantic inventories still say so.

### Audit scope and evidence limits

The full on-disk `AGENTS.md` (1,567 lines), `README.md` (3,993 lines) and applicable
`/data/projects/AGENTS.md` were read. The porting/architecture plans, parity and
deployment guides, canonical bridge, subsystem planning material, source paths,
active task specifications and relevant gates informed the assessment. This is
a goal-oriented source, evidence and backlog review, not exhaustive behavioral
verification of every export or historical closure.

The host is Linux/x86_64. The required `sbh check --need 20G` returned **exit 1,
critical**: 27,420,622,848 available bytes, 4.25% free against a 14% threshold.
Accordingly, no fresh Rust build, test, clippy, full C-fixture compilation or
performance campaign was run. No deletion or preflight override was used.
Current-source compilation and release execution remain **UNPROVEN here**.

Local command output, preserved prior reports and the intake tracker snapshot
are in `target/conformance/reality-20261030T1934Z/`. These ignored files are local
reproduction aids. This plan preserves the findings; it does not publish a
release dossier or promote any replacement level.

### What works, what advanced, and what remains uncertain

1. **Bounded interposition was actually exercised.** The pre-existing October 19
   `target/release/libfrankenlibc_abi.so`, SHA-256
   `e70dbad54e23b07bc7e3202ef5d32cfc89ada3bde1261bb3d6ae9808816671db`,
   passed eight valid-program comparisons: echo, numeric sort, an explicit
   two-file listing, and Python using ctypes, SQLite and SSL, each in strict
   and hardened mode. Return codes, stdout and stderr matched live host runs.
   A separate `LD_DEBUG=bindings` echo run showed candidate bindings, including
   malloc/free. The library hash stayed unchanged. Its source identity is
   **unverified**; these results qualify neither HEAD nor the full smoke corpus,
   repair taxonomy, per-symbol providers or performance budgets.
2. **The current taxonomy differs from the README.** `support_matrix.json`
   contains 4,119 rows: 2,419 `Implemented`, **408 `RawSyscall`, 1,274
   `WrapsHostLibc`**, zero `GlibcCallThrough`, 18 `Stub`. Native classifications
   are therefore **2,827/4,119 = 68.6%**, not the README's 2,829/68.7%.
   The matrix and reality snapshot still carry source `67d21fb3…` and an
   October 19 generation timestamp despite later classification changes.
   These are classification/source-identity inconsistencies, not 1,274 observed
   behavioral failures. Review the cfg-aware producer and provider evidence
   before any promotion or metadata refresh.
3. **Recent implementation is real but acceptance is incomplete.** Printf
   registration reaches the native registry, and `printf_size` contains actual
   formatting. RPC delegates to native client/service modules and now includes
   AUTH_DES clients and broadcast discovery; server-side DES scope remains
   explicitly limited. `pthread_abi.rs` contains native cancellation state,
   cleanup registration and forced unwinding. `stdio_abi.rs` propagates external
   caller admission through raw read/write cancellation windows. The latest
   owned-TLS change publishes an initialization owner before allocating, with
   regression tests in source. None of those tests was freshly compiled here.
4. **The safety boundary is unchanged by the volume of implementation.**
   Strict copies, bootstrap/reentry and signal paths bypass parts of the
   membrane. Hardened allocation ownership, bounds, fingerprints and quarantine
   support selected repairs; a raw pointer cannot identify its prior generation
   after address reuse. A completed validation does not protect a subsequent
   access racing with free. Seven hardened high-frequency ABI families still
   return before kernel consultation in `runtime_policy::decide`; a separate
   pointer-validator kernel can run. Liveness is not causal influence.
5. **Historical evidence remains useful within its scope.** The committed smoke
   summary is still September 24: 189 pass, zero fail, four skips and one xfail,
   with contradictory xfail mode assignments. The healing report records 28/28
   October 19 cases and binary hashes but no source commit. The ARM runner now
   requires a dynamic artifact and checks providers; closed RC.41/.42 contain
   bounded QEMU/release receipts. They do not establish fresh HEAD, full ARM
   workloads, native-hardware performance or standalone operation.

### Fresh gate observations

All checks below retain their original policy and thresholds. A failure is
reported at the layer actually observed, without turning bookkeeping drift
into a runtime defect or treating a blocked preflight as a pass.

| Command under `scripts/` | Observed result | Meaning |
|---|---|---|
| `check_docs_semantic_claims.sh` | Exit 1; eleven errors | Eight source/file-count claims, the native-taxonomy claim and two overlay status counts disagree. Other semantic subchecks pass despite stale prose. |
| `check_semantic_contract_drift.sh` | Exit 1; fourteen stale markers plus stale Stub=0 blocker | The 17-entry inventory is stale and representative, not full semantic coverage. Zero untracked keyword findings cannot prove completeness. |
| `check_support_semantic_overlay_schema.sh` | Exit 1; two snapshot-count mismatches | Nine audited entries / 36 normalized rows pass their other schema predicates; the prior all-green result is obsolete. |
| `check_replacement_levels.sh` | Exit 1; eight assessment mismatches | L0 wording remains coherent; the structured L1 objective still has five pass and three blocked obligations. |
| `check_closure_gate.sh` | Exit 1; 19/19 selected, 14/21 post-cutoff accepted | Seven records fail reference/outcome predicates. This alone does not falsify their implementations. |
| `check_ws8_e2e_standalone_verification.sh --preflight` | Exit 2; six blocked scenarios, zero workloads/tests | Explicit replacement artifacts and package are absent from this invocation. No standalone result. |
| `check_tooling_dependency_boundary.sh --validate-only` | Exit 0 | Static manifest/feature-boundary validation only. |

The first support-maintenance invocation timed out after 50 seconds while
deriving the host census; later maintenance stages did not execute. A separate
longer replay is recorded in the completion checkpoint. The committed report's
1,079 invalid classifications and 1,190/4,119 fixture linkage are historical
report values, not fresh detector outcomes or a conformance pass rate.

Closure admission needs both kinds of control. Check 5 still accepts a `PASS`
regex plus a reference without reading executed results. Conversely, RC.41/.42
use text such as `source7cbb186c2` and `hash6445…`, which its word-boundary regex
does not recognize as references. Their retained receipts require inspection,
not automatic reopening as nonexistent work. Repair this through structured
identity and real execution evidence; do not broaden a regex until unsupported
claims pass. The seven current predicate failures are `bd-fr97mh`, RC.33.1,
RC.33.2, RC.33.3, RC.41, RC.42 and VR.6.2.1.

### Vision checklist and concrete bridge

Prefixes: `RC` = `bd-rc0923-epic-eeuy4f`; `VR` =
`bd-reality-202609-lx578q`. All original goals remain. Existing implementation
and companion acceptance tasks are revised in place; no duplicate epic is
needed for an already-covered gap.

| Testable goal | Current status | Implementation and completion evidence required |
|---|---|---|
| V1: valid Linux workloads preserve behavior in both modes | PARTIAL; eight old-artifact passes, current release UNPROVEN | RC.4 builds the actual release and executes the full declared corpus; RC.47 consumes exact providers, outputs, exits, skips/xfails and unchanged timing budgets. |
| V2: full declared POSIX/GNU behavior, aliases, versions, errno and fenv | PARTIAL | RC.33/.34, .35/.36, .24 and VR.7 finish callback/RPC/cancellation acceptance and remaining contracts; `bd-li7fb3`/`bd-otip6a` retain actual libm accuracy work. Test new native-thread and stdio behavior rather than repeating obsolete no-op diagnoses. |
| V3: source/configuration-aware symbol and provider census | PARTIAL / rollup FAIL | RC.37/.38 reconcile the 408/1274 change, source identities and producer output across matrix/reality/overlay/replacement reports. Preserve unknowns, conservative cfg handling and row-level before/after evidence. |
| V4: precise deployed spatial/temporal repair guarantees | PARTIAL | VR.8 tests owned/foreign/interior/quarantined/reused/racing pointers and signal/bootstrap boundaries; positive repairs and documented limitations both need deployed controls. |
| V5: runtime math changes permitted deployed policy decisions | UNPROVEN by module presence/profiles | VR.4 tests production-cfg signal-to-action effects against matched controls, preserving basic validation and strict behavior; report route-specific cost. |
| V6: <20 ns strict, <200 ns hardened and named workload budgets | UNPROVEN globally; known open performance work | RC.9, .26 and existing allocator/stdio children profile actual deployed providers. Use live glibc/incumbent/candidate in one invocation, retain losses and tails; undeployed core-model timings cannot qualify ABI malloc. |
| V7: owned startup, TLS, unwind, thread/FILE/service lifecycle compose | PARTIAL | VR.6/.6.1/.6.2/.6.3 run the declared feature combination through first use, reentry, cleanup, cancellation and teardown. Include latest owned-cache initialization and native unwind paths. |
| V8: primary-libc process has no host-glibc dependency | UNPROVEN here; preflight BLOCKED | VR.1/VR.6 and `bd-38x82` execute real startup and services with transitive provider/maps isolation and adverse host-provider injection. Direct ELF dependency counts alone are insufficient. |
| V9: baseline x86 and ARM release execution | PARTIAL; bounded ARM receipt exists | RC.13 and VR.9 replay actual libraries; reuse repaired RC.41/.42. Broader ARM differentials, native hardware and performance remain separate acceptance. |
| V10: installed package plus full 24-hour reliability | UNPROVEN as one release | VR.9/`bd-38x82.4` install the exact qualified artifact in an isolated root, execute package probes and retain a full-duration soak with resource growth/failure observations. |
| V11: exhaustive semantic coverage with independent oracles | PARTIAL; representative inventory only | RC.45/.46 map every declared export to reviewed semantics or explicit unknown, then feed discovered behavioral work to VR.7. Inventory completion cannot stand for parity. |
| V12: coherent claims, executable closure and healthy build targets | FAIL / current Rust health UNPROVEN | RC.39/.40 correct existing guides and reject semantic counterexamples; RC.43/.44 accept genuine stored nonzero results and reject fabricated/unrelated/stale/zero-test evidence. Preserve the existing scratch-target work `bd-blnp4u`. |
| V13: formal guarantees at their declared strength | DEFERRED | Preserve owner decision `bd-e4phe.1`: all 24 binder obligations are deferred. Matrix arithmetic, monitor names and finite tests are not mechanized system theorems. |
| V14: asupersync/frankentui tooling executes without runtime leakage | Static boundary PASS; execution UNPROVEN here | Retain existing boundary gate and VR.9 feature-specific execution, with actual nonzero tests and provider/dependency evidence. |

**Would completing all active beads finish the vision? Not demonstrably.** The
active graph covers the identified engineering goals, including independent
tests and integrated L1 acceptance. Broad semantic and standalone tasks still
contain discovery work, and the original formal ambitions have an explicit
deferred disposition. Satisfying bounded children or closing an inventory cannot
establish all POSIX/GNU semantics or discharge those theorems. No additional
untracked product goal was established by this bounded audit; that is narrower
than proving no unknown gaps exist.

Prioritize user behavior and measured deployed bottlenecks: the current-source
corpus, cancellation/stdio/RPC/printf correctness, libm accuracy and allocator/sort
budgets. Census and closure repairs prevent false promotion and can proceed
independently. Existing documentation corrections need not wait for replacement
implementation. ARM interpose success does not block independent x86 repairs;
standalone/package/soak qualification follows working owned components.

### Ambition rounds and plan-space refinement

The unchanged Phase 3a and Phase 5 templates reproduced in the October 20 section
remain the generation/refinement instructions. Apply them to the existing tasks,
preserving statuses, owners, scope and companion tests.

**Ambition round 1: make composition the deliverable.** Extend task acceptance
through real caller callbacks, cancellation, first-use allocation/TLS, resolver
modules and shutdown, using independently observed output, memory and providers.
Count actual observable behavior; a constructor token or executed monitor alone
is insufficient. Keep deterministic controls and explicit unsupported cases.

**Ambition round 2: challenge the evidence consumer.** Bind the complete source
inputs, features, target, backend and hashes to the producer's command and
nonzero executed results. Require both fabricated-receipt rejection and genuine
receipt acceptance, including the ARM reference-format counterexample. Carry
the same artifact through workload, safety, performance and release acceptance;
identity integrity does not itself prove semantic truth. Existing mathematical
obligations remain tied to concrete failure surfaces and their deferred status.

Five refinement passes cover (1) the complete goal-to-existing-task mapping;
(2) independent positive/negative controls and old-binary limitations;
(3) dependency usability, including RC.34's RC.33.4 prerequisite and RC.47's six
companion acceptances plus corpus/sort; (4) safety/performance/proof boundaries
and recent native implementation credit; and (5) final task/plan consistency
and graph checks. Results and publication are recorded below after validation.

### Completion checkpoint — 2026-10-30

Intake JSONL contains 7,547 rows: 7,497 closed, 27 in progress, 14 open, five
blocked and four tombstones. `bv` excludes the tombstones and agrees on 46 active
records. At least one active task concerns BLAS/XLA, so global task completion
is not a FrankenLibC delivery percentage. Intake `br --no-db dep cycles --json`
reports zero cycles; `bv --robot-triage` succeeds and ranks RC.43, .37 and .45
as its top unclaimed tasks. Graph rank does not replace user-impact priority.

This assessment changes documentation and append-only planning notes. No runtime
implementation task closes, no taxonomy is promoted, no gate or performance
threshold is weakened, and unrelated user/agent changes remain intact.

**Final verification:** the longer support-maintenance replay exits 1 and
confirms the host-delegation census is stale; downstream maintenance stages
remain unexecuted. Sixteen existing records received append-only notes through
`br --no-db update`. No statuses, owners, descriptions, acceptance criteria or
dependencies changed. All 7,547 intake issue IDs and all comment contents remain.
The current `br` exporter also omits 1,475 machine-local `source_repo_path`
fields from portable JSONL and renumbers one internal comment ID; the exact
original paths/IDs remain in `issues.before.jsonl`. The preservation comparison
records these normalization effects explicitly instead of claiming byte equality.

`br --no-db sync --flush-only` succeeds. Final active-and-archived cycle checking
reports zero cycles. `bv --robot-triage`, `--robot-insights` and `--robot-plan`
all succeed; `bv` skips its own cycle computation above 2,000 nodes, so the
cycle result is from `br`. The fifth refinement pass found no further change
needed within the reviewed goal/task mapping. That is plan convergence, not
product completion. `git diff --check` passes. UBS exits 3 because Markdown and
JSONL are unsupported: **nothing was scanned**, and no scanner pass is claimed.
No unsupported-language override, fresh Rust compilation or test-result claim
was substituted. Detailed outputs remain in the run directory named above.

---

## Historical assessment — 2026-10-23

**Verdict: substantial, experimentally useful L0 interposition; the full libc
vision remains unfinished.** Native behavior, selected hardened repairs, loader
support, printf extensions and RPC have real implementations and bounded execution
evidence. The missing deliverable is an integrated, source-qualified system with
complete declared semantics, acceptable deployed performance and demonstrated
host independence. Symbol counts and closed tasks cannot establish that result.

The October 20 assessment below is retained as history. Its statements that
printf registration/size callbacks and fourteen RPC contracts still have only
stub bodies are obsolete. Its remaining qualification, taxonomy, semantic-depth,
architecture and integration concerns remain relevant. The checked taxonomy has
not been promoted merely because those implementations advanced.

### Audit boundary and reproducibility

The checkout began clean on `main` at the full source identity above. The entire
1,567-line `AGENTS.md` and 3,990-line `README.md` were read, followed by the main
porting and architecture plans, canonical bridge history, parity, deployment,
compatibility, stdio plan and investigation material. Source inspection traced
deployed allocator/string policy, pointer/quarantine behavior, printf registration
and forwarding, RPC, resolver/NSS, loader/TLS/setjmp, healing execution and the
claim/closure/replacement gates. This is a goal-oriented audit, not an exhaustive
behavioral audit of 4,119 symbols or every historical receipt.

`/data/projects/AGENTS.md` is absent here. The available applicable parent is
`/Users/jemanuel/projects/AGENTS.md` (`/dp/AGENTS.md`). The required
`sbh check --need 20G` returned **exit 1, critical**: about 98.7 GB available,
2.47% free against the configured 8.06% threshold. Consequently this pass did
**not** run Rust compilation/tests, Linux preload workloads or performance
measurements. The host is Darwin/arm64. No preflight override, cleanup, service
restart or local compilation fallback was used.

Local logs, command exits, intake hashes and preserved prior reports are under
`target/conformance/reality-20261023T1715Z/`. These ignored local artifacts are
reproduction aids; this committed plan records their findings without presenting
them as a release dossier. Initial Homebrew Bash attempts timed out; separate
`/bin/bash` replays completed the lightweight checks without changing gate code.
Timeouts are retained separately and are not product-test passes.

### What is actually delivered

1. **Large native implementation, with a dated ownership census.** The checked
   October 19 matrix still contains 4,119 rows: 2,419 `Implemented`, 410
   `RawSyscall`, 1,272 `WrapsHostLibc`, zero `GlibcCallThrough`, 18 `Stub`.
   The 2,829 native/direct-syscall rows are **68.7% of this taxonomy**, not
   68.7% POSIX completion, semantic parity or standalone readiness.
2. **A useful interposition product has historical runtime evidence.** The
   committed September 24 smoke snapshot remains 189 pass, zero fail, four
   optional skips and one xfail at `a8a4110b…`. Structured and textual xfail
   mode assignments disagree. It cannot qualify current HEAD. The October 19
   healing artifact records 28/28 cases and library/probe hashes, but no
   `source_commit`; its strict cases are valid controls. It is stronger than
   the obsolete synthetic oracle diagnosis, narrower than universal safety.
3. **Printf is materially beyond the October 20 plan.** Registration APIs now
   reach the native registry; size callbacks and directed rounding have real
   implementations. Current forwarding paths use unwind-capable ABIs where
   callbacks can throw, and optional stream-cache TLS teardown falls back to
   the live registry. The retained solo callback report was inspected: 568
   candidate processes, 142 GNU cases, 84 old-extra controls, four before-TLS
   controls and 30 provider negatives, with zero unexpected failures. Its
   frozen C++ fixture hash matches current source. This was **receipt
   inspection**, not a new replay or parent `.33`/`.34` qualification.
   GNU mixed custom/native-fallback return-count behavior remains an explicit
   diagnostic. Child `.33.4` still has unfinished acceptance/closure work.
4. **RPC constructors and services now perform real work.** Raw, stream and
   Unix client/service paths, XDR and authentication replace the original
   unsupported bodies. Buffer bounds, credentials, deadline recovery, callback
   lifetime and oracle limitations still need complete `.35`/`.36`
   qualification. Fourteen dated RPC taxonomy rows remain `Stub` pending that
   work and reviewed promotion. Source presence is not complete RPC parity.
5. **Safety is a real, bounded capability.** Hardened arena ownership, bounds,
   quarantine and canary checks can repair or deny wired calls. Strict copies,
   signal-handler paths and bootstrap/reentry fallbacks have different
   behavior. Address-only pointers cannot identify the old occupant after
   same-address reuse; a validator epoch guard does not protect later caller
   access against a racing free. These are interface boundaries, not defects
   fixed by adding more controller names.
6. **Native loader and service work must be credited accurately.** Current
   source contains cfg-gated x86 TLSDESC and exported aarch64 setjmp functions;
   the README's older ungated/unexported diagnosis is stale. Closed loader
   `.3` and `lx578q.5` carry scoped execution claims and substantive source.
   Reusing them is appropriate; standalone composition and actual ARM release
   qualification remain separate open obligations.

### Vision checklist and active coverage

Abbreviations: `RC` = `bd-rc0923-epic-eeuy4f`; `VR` =
`bd-reality-202609-lx578q`. Every row preserves the full original target.
`PARTIAL` describes incomplete goal delivery; `UNPROVEN` describes missing
required execution. Neither means the underlying components are empty.

| Goal and observable finish line | Current reality | Active implementation / acceptance coverage |
|---|---|---|
| V1: existing Linux workloads preserve valid behavior in both modes | PARTIAL; historical smoke, no fresh whole-corpus result | RC.4, RC.47; runtime/backend cases feed VR.7 |
| V2: declared POSIX/GNU contracts, errno, fenv, aliases and versions are correct | PARTIAL; printf/RPC progressed, semantic unknowns and libm accuracy work remain | RC.33/.34, .35/.36, .24, VR.7; `bd-li7fb3`, `bd-otip6a` |
| V3: every ownership/provider claim is configuration-aware and reproducible | PARTIAL; live census gate fails before later maintenance stages | RC.37/.38 |
| V4: hardened spatial/temporal repairs have a precise deployed guarantee | PARTIAL; provider/route/quarantine limits remain explicit | VR.8 and VR.7; actual fault probes required |
| V5: runtime math causally governs admitted deployed decisions | PARTIAL/UNPROVEN by profiles alone; seven hardened hot families return before ABI kernel consultation | VR.4; matched causal and strict-preservation controls |
| V6: strict <20 ns, hardened <200 ns, and original workload budgets hold | UNPROVEN globally; allocator, sort, stdio and instrumentation blockers remain | RC.9/.26; `bd-dcrhgl`, `bd-65p87u`, `bd-ny3hsa`, `bd-f874go`, `bd-rv2gv6` |
| V7: startup, thread/cancel, TLS/unwind, FILE and services compose correctly | PARTIAL; host NPTL remains default under preload; scoped repairs do not finish lifecycle integration | VR.6.1/.6.2/.6.3, RC.24, RC.33.4 |
| V8: a real primary-libc process has no host-glibc dependency | UNPROVEN/BLOCKED at preflight; zero workloads executed here | VR.1, VR.6 and children, `bd-38x82` |
| V9: baseline x86 and aarch64 actual release artifacts execute correctly | PARTIAL; ARM smoke currently runs a static system-libc program | RC.13, .41/.42; VR.9 |
| V10: installed package and full 24-hour soak qualify the same release | UNPROVEN as a combined deliverable | VR.9, `bd-38x82.4`, packaging/architecture prerequisites |
| V11: conformance measures the declared surface and resolves unknowns | PARTIAL; historical linkage 1,190/4,119, nine representative overlay entries, 17 join blockers | RC.45/.46 and VR.7; linkage is not a pass rate |
| V12: claims and closure consume actual, appropriately scoped evidence | PARTIAL/FAIL; five numeric claims and four recent closure records fail current gates | RC.39/.40, .43/.44; VR.11 and `bd-blnp4u` cover workspace health |
| V13: formal guarantees have their stated assumptions and actual proofs | DEFERRED under owner policy; all 24 binder obligations remain deferred | Preserve `bd-e4phe.1`; tested invariants are not mechanized theorems |
| V14: asupersync/frankentui execute as tooling without runtime leakage | Static boundary PASS; feature-specific execution not refreshed | Existing boundary gate and VR.9 feature-specific acceptance |

### Fresh gate results and their limits

Commands below used the existing scripts. Apart from the first maintenance and
closure invocations, completed shell replays used `/bin/bash`.

| Gate | Result observed in this pass | Interpretation |
|---|---|---|
| `check_docs_semantic_claims.sh` | Exit 1; five numeric freshness errors | ABI 220,453 lines; membrane 82,526; core 1,165,394; 126 C fixtures; 721 top-level script files. Other subchecks pass. |
| `check_support_matrix_maintenance.sh` | Exit 1; host-delegation census stale | Later maintenance stages did not execute. The committed 1,079-invalid report is separate historical evidence. |
| `check_semantic_contract_drift.sh` | Exit 1; ten stale line markers plus stale Stub=0 blocker | Source movement and semantic bookkeeping require reconciliation; zero untracked keyword findings is not exhaustive semantics. |
| `check_support_semantic_overlay_schema.sh` | Exit 0; nine audited entries, 36 normalized rows | Bounded schema/source-anchor validation, despite the separate inventory-drift failure. |
| `check_replacement_levels.sh` | Exit 0; objective has five pass and three blocked obligations | L0 declaration is coherent. Structured `objective_gate_status=blocked` prevents L1 readiness inference. |
| `check_closure_gate.sh` | Exit 1; selected critique 19/19; post-cutoff 13/17 | RC.33.1/.33.2/.33.3 and VR.6.2.1 lack required closure-text predicates. Detailed receipts must be inspected before alleging false implementation. |
| `check_ws8_e2e_standalone_verification.sh --preflight` | Exit 2; six blocked scenarios, zero workload processes, zero companion tests | Explicit x86/ARM artifacts and package are missing; correct refusal, no standalone result. |
| `check_tooling_dependency_boundary.sh --validate-only` | Exit 0 | Static manifest/feature-boundary result, not runtime feature execution. |

The committed maintenance report has 1,075
`taxonomy_overstates_host_dependency` findings and four `true_host_delegation`
findings. Neither conservative labels nor scanner misses justify blanket native
promotion. The four true-delegation rows are cancellation registration wrappers.

### Concrete bridge: reuse the existing tasks, finish their actual acceptance

| Gap / user consequence | Changes and completion criteria | Dependencies / complexity |
|---|---|---|
| G1: valid workloads remain unqualified at current source | RC.4 builds the real Linux release and runs transactions, C/C++ runtimes, extensions, fork/exit and teardown in both modes; RC.47 consumes per-case results, providers, skips/xfails and original timing budgets. | Independent fixes first, integrated acceptance last; L |
| G2: recent printf/RPC implementation is not full contract closure | Finish RC.33.4 and retain its unwind/TLS regressions; RC.34 verifies negotiated types/modifiers, lifetime, counting, reentry/concurrency and no-registration cost. RC.36 verifies all fourteen RPC contracts, recovery/ownership/auth/errors and documented oracle failures. | Existing .33/.34 and .35/.36 pairs; L |
| G3: ownership and semantics disagree with current source | RC.37/.38 re-derive cfg-aware census and review promotions; RC.45/.46 assign every export a reviewed contract or explicit unknown, then VR.7 implements discovered behavioral defects. Do not make inventory completion stand for parity. | Census and semantic work can proceed independently; L/XL |
| G4: safety and adaptive-policy claims exceed route evidence | VR.8 tests owned/foreign/interior/quarantined/reused/racing pointers, signal/bootstrap and canary timing; VR.4 uses production-cfg matched signal/control runs to prove actual permitted decision influence. | Preserve current safety and strict semantics while measuring cost; L |
| G5: deployed performance still lacks accepted global evidence | Keep RC.9 sort and per-call budgets, RC.26 allocator architecture and existing measured children. Profile actual deployed providers; compare live host/incumbent/candidate in one invocation, retain losses, tails and controls. | No threshold changes or undeployed core-model substitution; XL |
| G6: partial native components do not make a standalone runtime | VR.6 and children build the declared feature combination, close measured integration blockers, and execute startup/TLS/unwind/thread/stdio/services with transitive maps/provider isolation. VR.1's fail-closed gate consumes those real artifacts. | Closed loader work is an input, not a full replacement result; XL |
| G7: architecture/package/soak receipts do not qualify a release | RC.41/.42 must load the ARM library and reject static-host/missing-provider success. VR.9 installs the same release into an isolated root and runs actual package probes and full-duration soak. | Follows working artifacts; independent x86 fixes remain unblocked; XL |
| G8: docs and closures admit contradictory or inadequately bound claims | RC.39/.40 correct existing guides and add semantic counterexamples; RC.43/.44 consume stored executed nonzero results and honest docs-only evidence. Keep both real-receipt positives and fabricated/zero-test negatives. | Gate correctness blocks promotion, not unrelated implementation; M/L |
| G9: workspace health can silently invalidate target evidence | VR.11 and `bd-blnp4u` repair lint/format and accidentally compiled scratch targets; observe named gates compile/link/execute nonzero tests, retaining baseline failures separately. | Scoped validation can continue independently when admitted; M/L |

Immediate documentation examples for G8 are concrete: the late resolver trace
says DNS/NSS are future work; old ARM sections describe defects fixed in source;
late build/version prose says the full `libc.map` applies to ordinary interpose
builds although `build_elf.rs` selects `fromfp.map`; the old fingerprint field
layout and three-tier sketch conflict with actual header/provider descriptions.
The existing count checker does not establish those semantic claims. Correcting
them must not change deployment level or silently lower the full project target.

### Backlog sufficiency, ambition and refinement

**Would finishing the queue finish the full vision? It cannot honestly be
promised.** The active queue covers the identified engineering goals, but broad
VR.7/VR.6 tasks explicitly require discovering and resolving further contract and
composition defects. The semantic inventory still contains unknowns; literal
formal-theorem ambitions are deliberately deferred. Finishing bookkeeping or
bounded children is insufficient. Satisfying every actual scoped acceptance
would deliver those scopes; full-vision completion still requires the final
cross-goal release observations and an explicit decision about deferred proofs.

No newly demonstrated product goal needed a duplicate epic in this pass. Existing
implementation/test pairs .33–.46 and acceptance .47 are retained and refined in
place. NO_BEAD means absence of active coverage, not an obsolete task title or a
keyword miss. Deferred mechanization is an explicit policy boundary, not an
unnoticed uncovered task.

**Ambition round 1: follow observable behavior through composition.** Extend the
old stub diagnosis into actual callback/RPC behavior, loader/TLS/teardown and
matched route tests. Require independent memory/output/provider observations;
retain GNU-oracle failures and permitted divergences. Existing runtime functions
and regression files are the deliverables, not a new monitoring framework.

**Ambition round 2: qualify one coherent artifact.** Carry exact source-input,
target/features/profile/backend and provider identities through functional,
safety, performance and release acceptance. A source hash protects identity; it
cannot prove the producer's assertion. Preserve counterexamples and unknowns.
Existing mathematical obligations remain scoped to concrete subsystem surfaces;
no new controller or theorem claim is justified by this planning audit.

The verbatim bead-generation and refinement instructions remain in the October
20 section below. They were applied to existing tasks rather than generating
duplicate copies. Five plan-space passes cover: (1) current behavior versus old
stub descriptions; (2) positive/negative evidence and oracle independence;
(3) usable dependencies, including callback child acceptance; (4) safety,
performance, architecture and owner-deferred proof boundaries; (5) consistency
of the complete goal/bridge/task mapping and actual recorded results. The fifth
pass found no further change in this bounded review. This is plan convergence,
not capability or exhaustive historical-closure proof.

### Tracker publication and completion checkpoint

Intake JSONL has 7,546 records: 7,494 closed, 27 in progress, 16 open, five
blocked and four tombstones. The already-existing owning database
`.beads/reality-20261020.db` additionally contains in-progress RC.33.4. Its
7,547-row export preview preserves **every** intake row byte-for-field and adds
only that existing issue. The legacy `.beads/beads.db` must not overwrite it.
The additive-reconciliation dry run reports historical multiple-parent conflicts
on `bd-3ik` and `bd-zyck1`; no repair, deletion or conflict override was applied.
They are not new cycles or evidence that the current runtime is broken.

Planning changes use `br` against the existing owning database with automatic
import/flush disabled, followed by reviewed export. Existing assignees/statuses,
acceptance criteria, comments, labels and graph history are preserved. This
audit closes no runtime task.

**Final checks:** fourteen existing records received append-only notes, and
RC.34 now explicitly depends on unfinished RC.33.4. The canonical export contains
7,547 records: 7,494 closed, 28 in progress, 16 open, five blocked and four
tombstones. Every intake record, status, assignee, acceptance criterion, comment
and label was preserved; the only shared-record changes are notes/timestamps
and that one dependency. The existing DB-only issue was published with its
prior work intact. Export preview advanced the exporter's certification hash,
so subsequent canonical flush attempts correctly refused the old hash. Reviewed
`br sync --reconcile --dry-run` then normal `--reconcile` retained fourteen newer
DB rows, skipped four tombstones, changed zero issue/relation rows, deleted zero
records and preserved all 228 audit events; normal `--flush-only` then succeeded
without force or rebuild. Export/base bytes agree and sync reports healthy,
7,547/7,547 coverage and zero dirty rows. See `tracker-preservation.json`,
`reconcile-plan.json`, `reconcile-applied.json` and
`canonical-export-reconciled.log` in the run directory.

Final active and include-closed `br --no-db dep cycles --json` checks both report
zero cycles. `bv --robot-triage`, `--robot-insights` and `--robot-plan` all exit
zero; triage data hash is `b3fed0827a29f09b`. Its projection reports 53 open and
28 in progress, and its top pick includes the unrelated BLAS/XLA task: use scope
and actual ownership before selecting work. `bv` skips cycle computation above
2,000 nodes; the zero-cycle result is from `br`. Its execution plan ranks the
existing RPC track highest by downstream unlock count. Graph rank does not
replace functional, safety or performance priorities.

`git diff --check` passes. The documentation/JSONL-only UBS invocation produced
no output for over 160 seconds and was stopped by terminating only its verified
owned process tree; it is **unconfirmed**, not a scanner pass. No Rust source,
tests, gate implementation, golden, support classification or performance budget
was changed. Heavy compilation and actual release qualification remain unrun
for the preflight reason above. The planning/tracker changes are published as an
exact-path documentation commit; no product task closes on this assessment.

---

## Historical assessment — 2026-10-20

**Verdict:** FrankenLibC is substantial Linux interposition engineering with real
native kernels, selected hardened repairs, and improving executable evidence.
It is still **L0**, with major compatibility, performance, provider-independence
and qualification work remaining. It is not a demonstrated standalone glibc
replacement or a universal memory-safety layer. Finishing the intake backlog
alone would not close the vision gap.

This assessment supersedes the October 13 and earlier assessments below as a
statement of current state. Their observations and workstreams are retained as
dated evidence. In particular, their 44-stub counts, stale-healing diagnosis,
ungated aarch64 assembly diagnosis, and mapping of `.30` to printf/RPC work must
not be carried forward as current facts.

### Scope, source identity and verification limits

The checkout began clean on `main` at
`9e97da908489a5f8e9b85cfd1f877ab4b40fef52`. The full repository `AGENTS.md`
(1,567 lines) and `README.md` (3,963 lines), applicable machine/project guidance,
main porting plan, proposed architecture, parity/deployment/compatibility guides,
existing bridge and stdio plans, investigation ledger, and relevant runtime-math
designs were reviewed. `/data/projects/AGENTS.md` is absent on this machine;
`/dp/AGENTS.md` resolves to the applicable `/Users/jemanuel/projects/AGENTS.md`.
Do not invent missing suite rules beyond the operative inline repo instructions.

Source review traced deployed allocator/string routing, runtime-policy bypasses,
pointer validation and quarantine limits, pthread host/native selection, loader
TLS/setjmp changes, healing subprocess execution, artifact admission, and the
claim/closure/architecture/performance gates. Keyword and structural inspection
found no ABI `todo!` macro, but actual unsupported behavior remains in explicit
stub macros and ordinary constant-return functions. A keyword count is not a
semantic completeness measure.

**Fresh Rust compilation, Linux preload execution and performance measurement
were not performed in this pass.** `sbh check --need 20G` returned exit 1 with
`status=critical` (about 254.7 GB free but below the configured APFS percentage
threshold). The machine's nonzero-preflight rule prohibits heavy build lanes.
The host is Darwin/arm64; existing Linux receipts cannot become fresh runtime
evidence by being read here. RCH was running with degraded fleet capacity.
No disk cleanup, local-build fallback, threshold override or service restart was
performed. This is a verification limitation, not a new product test failure.

### What is real, and what the evidence actually establishes

1. **The implementation is substantial.** The matrix contains 4,119 symbol rows:
   2,419 `Implemented`, 410 `RawSyscall`, 1,272 `WrapsHostLibc`, zero
   `GlibcCallThrough`, and 18 `Stub`. Thus 2,829 rows, or 68.7%, are classified
   native/direct-syscall. These are ownership classifications, not a completion
   percentage, full semantic-parity count, or independently verified provider
   census for every deployed configuration.
2. **Selected repairs have materially better evidence than the prior plan.**
   `healing_oracle.rs` launches explicit subprocess probes and checks observations;
   the committed October 19 report records 28/28 cases, library SHA-256
   `55e2f785e79b0cb6e951d13b65d6cd2e18c9659a2abce62a2137441625ea07e5`
   and probe SHA-256
   `41788673570ba38a2c103432bfd9fa90d0cf8363111163791cf3ca9e44ef0197`.
   That report has no `source_commit` field. It proves its recorded cases for its
   identified binaries, not fresh HEAD, every repair path, or invalid strict-mode
   behavior: the strict counterparts are valid controls.
3. **Real-program interposition has historical evidence.** The committed smoke
   summary remains September 24 at `a8a4110b…`: 189 pass, zero fail, four optional
   skips and one xfail. Its structured and free-text xfail assignments disagree.
   Later source and closure records show real fixes and broader cases, but no
   fresh full corpus result was observed here.
4. **Several old defects have source fixes.** `memcmp_validating` now resolves
   extents before installing the PCC scope. x86 TLSDESC assembly is cfg-gated,
   and aarch64 setjmp entries are naked Rust exports. Loader search/TLS and
   resolver/NSS module work has advanced. Do not reopen those historical defects
   merely because an old plan still describes them. Integrated release acceptance
   remains a separate obligation.
5. **The safety boundary is real and limited.** Strict hot copies bypass bounds
   validation. Hardened arena metadata/quarantine can support wired checks and
   repairs, but address reuse removes caller-generation information; direct C
   writes, signal-handler bypasses and a later access racing with free are not
   made safe by a completed validation lookup.

### Vision checklist and active coverage

`PARTIAL` below means implementation exists without complete goal delivery.
`UNPROVEN` means the required current execution was not observed. No row is
promoted to universally `WORKING` on source presence or receipt counts.

| Goal | Reality and status at the audited source | Existing work and bridge coverage |
|---|---|---|
| V1: existing Linux binaries run correctly in both modes | **PARTIAL / current execution UNPROVEN.** Historical smoke is useful; broad HEAD corpus remains outstanding. | Existing `bd-rc0923-epic-eeuy4f.4`; final acceptance `.47`. |
| V2: full POSIX/GNU behavior, including advertised exports | **PARTIAL / explicit STUBS.** Four printf-registration and fourteen SunRPC stubs remain; `printf_size`/`printf_size_info` also have constant fallback bodies. | Existing `bd-reality-202609-lx578q.7`, libm/cancellation work; new `.33`–`.36`, `.45`–`.46`. |
| V3: accurate ownership and host-dependency census | **PARTIAL / live gate FAIL.** Stale census; committed maintenance rejects 1,079 classifications. | Previous `.17` is closed; new `.37`–`.38` resolve the current gap. |
| V4: transparent spatial/temporal hardening | **PARTIAL.** Defined owned/quarantined paths work in recorded probes; universal safety does not follow. | Existing `bd-reality-202609-lx578q.8`, `.7`; retain deployed boundary/negative tests. |
| V5: live runtime math causally controls deployed policy | **PARTIAL.** ABI `decide` still hard-returns for seven hardened hot families; pointer validation can consult a separate kernel. Counters/profiles alone do not prove influence. | Existing `bd-reality-202609-lx578q.4`; keep route-specific causal tests. |
| V6: strict <20 ns and hardened <200 ns overhead, usable workload performance | **UNPROVEN globally / known active gaps.** Historical baseline and active allocator/sort/math work do not establish current all-path budgets. | `.9` sort, `.26` allocator, `bd-dcrhgl`, `bd-65p87u`, `bd-ny3hsa`, `bd-f874go`, `bd-rv2gv6`, current libm beads. |
| V7: complete startup/thread/cancellation/stdio/service integration | **PARTIAL.** Native components coexist with default host NPTL and host-backed fallbacks; integration remains open. | Existing `bd-reality-202609-lx578q.6`, `.6.1`, `.6.2`, `.6.3`, cancellation `.24`. |
| V8: actual host-independent replacement process | **UNPROVEN / preflight BLOCKED.** No supplied source-bound artifacts/package; zero workload processes executed in this pass. | Existing `bd-reality-202609-lx578q.1`, `.6`, `bd-38x82`. |
| V9: x86 baseline and aarch64 release qualification | **PARTIAL / ARM runtime UNPROVEN.** aarch64 type-checking is not release linking; the existing ARM smoke executes a static system-libc program. | Existing `.13` and release `.9`; new `.41`–`.42`. |
| V10: packages and 24-hour reliability | **UNPROVEN as a combined deliverable.** Package/schema receipts do not supply installed no-host execution or a 24-hour run. | Existing `bd-reality-202609-lx578q.9`, `bd-38x82.4`; architecture acceptance feeds release qualification. |
| V11: conformance evidence covers the declared surface | **PARTIAL.** 1,190/4,119 rows (28.9%) have fixture linkage; this is not a pass rate. Semantic overlay has nine representative entries and the join has seventeen blockers. | Existing `.7`; new `.45`–`.46` inventory unknowns and drive actual behavior work. |
| V12: claims and closure reflect executed reality | **PARTIAL / source-confirmed acceptance holes.** Operator guides disagree; closure admission accepts prose plus file existence. | New `.39`–`.40`, `.43`–`.44`; existing workspace hygiene `.11` and `bd-blnp4u`. |
| V13: load-bearing formal guarantees | **DEFERRED.** All 24 binder obligations remain deferred; supplied-matrix arithmetic and finite tests are not system theorems. | Preserve owner decision `bd-e4phe.1` and safety `.8`. No automatic mechanization program or false theorem promotion. |
| V14: asupersync/frankentui remain tooling dependencies | **Source/static-gate supported / execution not refreshed.** Harness features declare companion dependencies; the boundary validator passes. | Existing tooling-boundary gate plus release `.9`; verify feature-specific execution when qualified. |

### Fresh lightweight gate results

Logs for this pass are under `target/conformance/reality-20261020/`; generated
gate reports remain in their existing `target/conformance/` locations. These
are local reproduction aids, not a published release dossier.

| Command | Observed outcome | Meaning |
|---|---|---|
| `bash scripts/check_docs_semantic_claims.sh` | **Exit 1.** Seven stale numeric claims; semantic-field/shape subchecks pass. | Actual documentation drift; no runtime failure implied. |
| `bash scripts/check_support_matrix_maintenance.sh` | **Exit 1.** Host-delegation census is stale; later maintenance stages do not run. | Full maintenance is not green. The committed 1,079-invalid report is separate evidence. |
| `bash scripts/check_semantic_contract_drift.sh` | **Exit 1.** `support taxonomy Stub=0 claim blocker is missing or stale`. | Semantic claim bookkeeping disagrees with current eighteen-stub state. |
| `bash scripts/check_support_semantic_overlay_schema.sh` | **Exit 0.** Nine audited entries; no stale source refs under its predicate. | Bounded schema/source-anchor result, not exhaustive semantic coverage. |
| `bash scripts/check_replacement_levels.sh` | **Exit 0**, but structured L1 objective has **three blocked** obligations. | L0 declaration is coherent; L1 readiness is not established. |
| `bash scripts/check_closure_gate.sh` | **Exit 0.** Nineteen selected critique rows and thirteen post-cutoff rows accepted. | Admission predicates pass; they do not verify stored nonzero runtime results. |
| `bash scripts/check_ws8_e2e_standalone_verification.sh --preflight` | **Exit 2 / blocked.** Six blocked scenarios, zero workload processes and zero companion tests. | Correct missing-evidence refusal in this invocation; no standalone result. |
| `bash scripts/check_tooling_dependency_boundary.sh --validate-only` | **Exit 0.** Tooling boundary validated. | Static dependency validation, not feature-specific runtime execution. |
| `br --no-db dep cycles --json` at intake | **Zero cycles.** | Graph sanity only. |
| `bv --robot-triage` at intake | **Exit 0**, graph analysis completed. | Its 37-open snapshot differs from the raw status census; do not use it as a completion percentage. |

The committed maintenance report's 1,079 invalid rows break down into **1,075
conservative host-label/source mismatches** and **four detected true host calls
labelled `Implemented`**: the cancellation register/unregister wrapper family.
The first category requires reviewed promotion evidence, not blanket native
reclassification. Neither category means 1,079 observed runtime bugs.

### Newly confirmed gaps and the bridge

All IDs `.33`–`.47` below share prefix `bd-rc0923-epic-eeuy4f`.
Each implementation task contains context, existing file surfaces, constraints,
acceptance, positive/error cases and independent counterexamples; each has a
separate acceptance-test task. The complete specification is embedded in Beads.

| Gap and why existing work was insufficient | Implementation / acceptance | Required result and order |
|---|---|---|
| Missing printf registration and size formatter behavior. Historical plan `.30` actually resolves locale caching. | `.33` / `.34` | Callback-visible actual formatting, types/modifiers, truncation/counting, reentry/errors and both-mode provider-verified differentials. |
| Fourteen actual SunRPC stubs block zero-stub L1. No dedicated active implementation covered this set. | `.35` / `.36` | Real bounded local client/server/auth/transport/registration behavior; no permanently failing dlsym fallback promoted to implementation. |
| Closed derivation work leaves stale census and rejected classifications. | `.37` / `.38` | Exact-source conservative configuration-aware census, reviewed promotion proofs and row-level deltas; thresholds unchanged. |
| Active operator guides still claim L1/100% parity/met budgets; source/build descriptions conflict. | `.39` / `.40` | Reconcile existing docs and extend claim checks to their semantic fields. Immediate honest wording can land independently of implementation completion. |
| aarch64 gate does not link, and smoke never loads the library. | `.41` / `.42` | Linked AArch64 release, actual dynamic providers and both-mode C fixtures under native/QEMU execution. Preserve artifacts; missing compiler cannot pass. |
| Post-cutoff closure accepts `PASS` plus an existing filename/test/commit without reading an execution result. | `.43` / `.44` | Stored source/configuration-bound nonzero results; reject fabricated prose, unrelated output and zero-test success. Preserve explicit docs-only evidence and historical exemptions. |
| Representative semantic entries leave unreviewed fallback behavior outside the completion measure. | `.45` / `.46` | Complete inventory with explicit unknowns, case linkage and concrete behavior follow-through under existing `.7`; a complete inventory cannot claim complete semantics. |
| Independent task completion may still miss combined L1 behavior. | Acceptance `.47` | Fresh actual release corpus, repair/stub/claim tests and budgets; read structured blocked obligations before any promotion. |

The source findings are precise: `register_printf_*` bodies in
`glibc_internal_abi.rs` return `ENOSYS`; `printf_size` returns -1 and
`printf_size_info` returns zero. `rpc_stub!` generates unsupported constructors
and other RPC contracts. `runtime_policy::decide` retains its
`cfg!(not(test))` high-frequency hardened bypass before `kernel.decide`.
`run_aarch64_smoke.sh` uses `-static`, never passes its artifact to a process,
and exits zero for absent compiler/compile failure. It also deletes generated
files on its run path and was therefore not run unchanged. The closure-gate
Check 5 source requires a verification regex and any valid reference, not an
execution receipt. These are source-confirmed defects; their independent
executed negative controls are acceptance work, not results invented here.

### Bridge ordering and preserved goals

Implementation tracks remain independent. Evidence defects block promotion
claims, not every unrelated implementation. Tests can be authored early; the
companion acceptance task depends on implementation before it closes.

```text
printf .33 --------> acceptance .34 ----+
RPC .35 -----------> acceptance .36 ----+
census .37 --------> acceptance .38 ----+
docs .39 ----------> acceptance .40 ----+--> integrated L1 acceptance .47
closure .43 -------> acceptance .44 ----+    + fresh corpus .4
semantics .45 -----> acceptance .46 ----+    + hardened sort/budget .9

aarch64 .41 -------> acceptance .42 --> existing release qualification lx578q.9
owned CRT/stdio/services lx578q.6.* --> existing integration lx578q.6
owned integration + standalone lx578q.1 --> L2/L3/package/soak acceptance
```

Continue the existing allocator architecture/performance tasks, libm accuracy
tasks, cancellation `.24`, runtime influence `lx578q.4`, safety-boundary
`lx578q.8`, workspace hygiene `lx578q.11`, behavioral campaigns `lx578q.7`,
standalone `.1`/`.6.*` and release/soak work. New tasks do not discharge them.
Do not blindly implement the old stdio plan's foreign-`FILE` adoption or signal
policy as if its draft were already a demonstrated safe, ABI-faithful design.

All original POSIX/GNU, ABI, safety, performance, developer-transparency,
architecture and replacement goals remain. Mathematical proof obligations
remain explicitly deferred under the recorded owner policy. This pass does not
turn a proof-name/module inventory into a mechanized theorem or start a new
proof program implicitly.

### Ambition and refinement

**Ambition pass 1 — require an observable effect.** A printf registration must
change actual output; an RPC constructor must participate in an exchange; an
ARM test must load this library; a runtime-math signal must change a permitted
decision against a matched control. Non-null tokens, counters and `PASS` prose
cannot substitute. These requirements are embedded in the corresponding beads.

**Ambition pass 2 — compose evidence without inflating it.** Treat source and
configuration as an explicit provider abstraction. Bind source inputs, target,
features, profile, mode, library/probe hashes and actual symbol providers into
the observed result. Preserve unknowns rather than automatically promoting
them. Separate data integrity from behavioral truth. For performance, use the
deployed path and live incumbent in the same invocation; changing a budget is
not an optimization. For adaptive control, identify the signal-to-action path,
assumptions, deterministic fallback and cross-controller interference tests.

The mathematical techniques here serve concrete artifacts: conservative
provider manifests, transition/policy tables and causal counterexample tests.
No new controller is justified by novelty. Existing conformal/topological/
algebraic/descent obligations remain explicit; their required assumptions and
deferred proof state must accompany any future guarantee.

**Five plan-space passes** check the newly added tasks and their interfaces to
existing work: completeness; provider/test independence; dependency usability;
safety/performance/proof scope; then final consistency. Findings and exact
graph results are recorded in the completion checkpoint for this revision.
This is a bounded review of these tasks, not a claim to re-audit 7,490 historical
closures or every one of 4,119 function contracts.

The generation instruction applied verbatim is retained here for reproducibility:

```text
OK so please take ALL of that and elaborate on it and use it to create a comprehensive and granular
set of beads for all this with tasks, subtasks, and dependency structure overlaid, with detailed
comments so that the whole thing is totally self-contained and self-documenting (including relevant
background, reasoning/justification, considerations, etc.-- anything we'd want our "future self" to
know about the goals and intentions and thought process and how it serves the over-arching goals of
the project.) The beads should be so detailed that we never need to consult back to the original
markdown plan document. Remember to ONLY use the `br` tool to create and modify the beads and add
the dependencies.
```

Each refinement pass applies this frozen instruction:

```text
Check over each bead super carefully-- are you sure it makes sense? Is it optimal? Could we change
anything to make the system work better for users? If so, revise the beads. It's a lot easier and
faster to operate in "plan space" before we start implementing these things! DO NOT OVERSIMPLIFY
THINGS! DO NOT LOSE ANY FEATURES OR FUNCTIONALITY! Also make sure that as part of the beads we
include comprehensive unit tests and e2e test scripts with great, detailed logging so we can be
sure that everything is working perfectly after implementation. Make sure to ONLY use the `br` cli
tool for all changes, and you can and should also use the `bv` tool to help diagnose potential
problems with the beads.
```

### Backlog sufficiency and next execution

The intake JSONL contains 7,527 records: 7,490 closed, 23 in progress, five open,
five blocked and four tombstones. The `bd-` slice contains 6,299 closed and 33
active records. Prefix alone is not a proof of project ownership: at least one
active `bd-` title discusses BLAS/LAPACK/XLA performance. It was left intact.
No global completion percentage is meaningful for the vision.

**Would completing the intake backlog finish the project? No.** It omits the
concrete stub work, the actual ARM runtime/gate defect, closure receipt defect,
current census/docs regressions and exhaustive semantic unknowns described
above. The expanded graph now covers these observed gaps, but cannot guarantee
all future implementation discoveries or discharge deferred formal theorems.
The remaining standalone integration is large engineering work, not a small
cleanup implied by the low open count.

The ordinary write path, including `br --no-db create --dry-run`, refused the
old local DB with `SCHEMA_MISMATCH` (expected 19, found 0). The existing DB,
WAL/recovery files and metadata were preserved. The authoritative JSONL was
copied to `target/conformance/reality-20261020/issues.before.jsonl` (SHA-256
`bd38fe2d000cb6136a1371d4c48e646c4be937f5be3d1bd9c27f3a8315df8fd3`),
then imported through `br` into isolated `.beads/reality-20261020.db` with
`--no-auto-import --no-auto-flush`. All planning mutations use `br` against
that isolated DB. Canonical export requires preservation review and a fresh
JSONL comparison; do not export the stale original DB over this work.

Implementation begins with independently ready printf/RPC, census, docs,
closure and architecture tasks while existing owners continue their tracks.
Fresh build/runtime acceptance resumes only after the required disk preflight
passes. No implementation task is closed by this assessment.

### Completion checkpoint for this revision

The two ambition rounds and five plan-space refinement passes are complete:

1. **Completeness:** added independent positive/negative verification to every
   implementation pair, preserved the full inherited behavior contract, and
   made integrated acceptance read the structured L1 obligations.
2. **Independent evidence:** separated provider identity from correct output,
   widened claim checking beyond README counts, and clarified the separate ABI
   and pointer-validator runtime kernels. Existing stdio work must preserve
   ownership and cancellation/signal semantics rather than adopt a draft design
   on faith.
3. **Usable execution order:** allowed independently ready tasks and honest
   documentation fixes to proceed, kept ARM release qualification separate from
   x86 L0 work, and bound freshness to relevant source inputs without inventing
   new runtime measurements for unrelated documentation-only changes.
4. **Scope and ambition:** retained all fourteen RPC contracts, distinguished a
   working host-backed L1 path from native standalone support, bounded semantic
   inventory work through explicit unknowns, and retained the incumbent/live
   performance comparison and owner-deferred theorem policy.
5. **Final consistency:** reread all fifteen new task specifications,
   acceptance criteria and dependencies; cross-checked the vision matrix,
   provider/error controls, level boundaries and retained goals. No further
   plan-space defect was found in this bounded pass. This is convergence of the
   reviewed plan, not a claim of complete product implementation or an exhaustive
   audit of historical closures.

All fifteen new tasks remain **open**. There are seven implementation/test
pairs (`.33`–`.46`) and integrated acceptance `.47`. The implementation tasks
have no new blocking predecessor. Their companion acceptance tasks depend on
the corresponding implementation; `.47` depends on the six relevant companion
acceptances and the existing corpus/sort work. ARM acceptance `.42` additionally
blocks the existing architecture/package qualification task.

`br dep cycles --json` and `br dep cycles --include-closed --json` both report
zero cycles, including zero archived cycles. Final `bv --robot-triage` and
`bv --robot-insights` both completed with data hash `9b45f4175e012977`.
**`bv` skipped its cycle computation because the graph exceeds 2,000 nodes**;
the zero-cycle result comes from `br`, not that skipped analysis. `bv` reports
52 open in its own projection versus 48 active raw records; neither is a
product-completion measure. Its top recommendation includes the existing
BLAS/XLA task, reinforcing the need to choose by project scope rather than
blindly follow graph rank.

The canonical export now contains **7,542 records**, including all 7,527 intake
IDs: 7,490 closed, 23 in progress, 20 open, five blocked and four tombstones.
No existing status, description, acceptance criterion or closure was changed.
Only the three appended notes and one added release dependency were intentional
changes to existing issues. The current exporter also omits 1,475 obsolete
machine-local `source_repo_path` fields while retaining portable `source_repo`,
and renumbers one historical comment ID whose contents are unchanged. All old
comment contents and relations remain present.

The preview export changed `br`'s last-export anchor. A normal canonical flush
then refused stale data, and an unforced merge refused four ambiguous-base
rows. Before resolution, the canonical JSONL was confirmed byte-identical to
the intake snapshot. `br sync --merge --force-db` retained precisely the four
reviewed local note/dependency edits, recorded four `br-sync` audit comments,
and reported **7,542 merged, zero deleted, zero ID collisions**. This was a
reviewed resolution of those owned changes, not an override of peer edits.
`issues.jsonl` and `beads.base.jsonl` are byte-identical, and isolated-DB sync
status is healthy with zero dirty rows and no coverage drift. The original
schema-0 DB remains preserved; do not use it to overwrite the canonical graph.
The field-level comparison is retained locally in
`target/conformance/reality-20261020/preservation-report.json`.

This revision changes planning and tracker data only. It does not alter runtime
code, gate policy, fixture expectations, performance tolerances or deferred
proof decisions. The fresh execution limitation above remains unresolved.
`git diff --check` passes, and field-level JSONL preservation/dependency checks
pass. The required `ubs --staged` invocation exits **3: nothing scanned** because
the three staged files are Markdown/JSONL, outside its supported languages.
This is **not a UBS pass**; no allow-no-scan override was used. It supplies no
code-validation evidence for this documentation/tracker revision.

---

## Retained assessment — 2026-10-13

The following October 13 assessment is historical. Its original detail is
preserved; the current section above governs current status and task mappings.

## 0. Executive Summary (2026-10-13 Reality Check at `9cef7fbd2`)

Between the 2026-09-08 (`3bf05e3a`) and 2026-09-23 reality-check passes and today (`2026-10-13`, `9cef7fbd2`), FrankenLibC crossed a major threshold on its **L0/L1 `LD_PRELOAD` interposition surface**:

1. **Major Real-Program Preload Blockers Resolved (`bd-rc0923-epic-eeuy4f`):**
   - **GNU `FILE*` struct ABI (`bd-rc0923-epic-eeuy4f.1`, closed):** `fopen`/`fdopen`/`tmpfile`/`popen`/`fmemopen`/`open_memstream` now return 216-byte glibc-layout `_IO_FILE_plus` handles backed by host `fopencookie` instead of synthetic indices that caused `git`, `sed`, and `gawk` to `SIGSEGV`.
   - **C++ runtime locale initialization (`bd-rc0923-epic-eeuy4f.2`, closed):** `newlocale(1 << LC_ALL, ...)` and `LC_ALL_MASK` are accepted, unblocking `libstdc++` startup.
   - **Multi-threaded `fork` / `_Fork` / `clone` safety (`bd-rc0923-epic-eeuy4f.5`, `.27`, closed):** Lock ordering (`atfork -> stdio -> ENVIRON_LOCK -> pipeline -> malloc`), `ENVIRON_LOCK` owner-TID tracking, async-signal-safe `_Fork`, and PID-keyed runtime-log windows allow `tar -czf`, `make -j2`, and MT `fork+exec` stress suites to complete without livelock.
   - **C++ exception & forced-unwind propagation (`bd-rc0923-epic-eeuy4f.6`, closed):** Exported callback-taking entrypoints (`qsort`, `bsearch`, `pthread_once`, `dl_iterate_phdr`, `twalk`, `scandir`, `ftw`/`nftw`, `glob`) use `extern "C-unwind"` with `-C force-unwind-tables=yes`.
   - **GNU `argp`, `iconv`, `TZif`, named locales, RFC 6724, `setjmp` guard mangling, and `FRANKENLIBC_LOG` (`bd-rc0923-epic-eeuy4f.7`, `.8`, `.10`, `.11`, `.12`, `.16`, `.20`, `.21`, `.22`, `.23`, closed):** Native engines and differential gates are live in both `strict` and `hardened` modes.
   - **Support taxonomy honesty (`bd-reality-202609-lx578q.3`, `.10`, `.12`, `bd-rc0923-epic-eeuy4f.14`, closed):** `support_matrix.json` was audited and reclassified from the inflated `3,550 Implemented / 155 WrapsHostLibc / 0 Stub` snapshot to `2,399 Implemented (58.2%) / 410 RawSyscall (10.0%) / 1,266 WrapsHostLibc (30.7%) / 44 Stub (1.1%)` across 4,119 exported symbols; foreign `frankentorch-*`/`frankenjax-*` beads (1,195 rows) were separated from FrankenLibC's own `bd-*` backlog.

2. **What Still Does Not Work or Remains Unproven at `9cef7fbd2`:**
   - **L1 Promotion Is Still Blocked (`tests/conformance/replacement_levels.json`):** `current_level` remains `L0`. L1 (`Hardened Interpose`) is blocked on:
     1. **44 `Stub` symbols** (`40 SunRPC` in `rpc_abi.rs` + `4 printf registration` APIs in `glibc_internal_abi.rs`), plus unlabelled stubs (`printf_size`, `printf_size_info`) and mislabelled `ENOSYS` wrappers (`revoke`, `rexec`, `rexec_af`).
     2. **Stale checked-in `tests/conformance/ld_preload_smoke_summary.v1.json`** (still from `2026-09-24`, `a8a4110b`, `189 pass / 0 fail / 4 skip / 1 xfail`, while a 2026-10-06 run recorded 15 strict perf-ratio >2.0x failures on short-lived binaries plus `fork_multithreaded_parent`).
     3. **`fork()` 4x–7x slowdown & 328 MB strict writable `VmData` (`bd-rc0923-epic-eeuy4f.25`, `bd-4n397c`):** `ALLOCATOR_REENTRY_SLOTS` sits in `.data` (~7.4 MiB non-zero init) and `SEGMENT_RESERVE_SIZE` (~292 MiB) is mapped `PROT_READ | PROT_WRITE` upfront, breaking `setrlimit(RLIMIT_DATA, 10MB)` in gnulib and inflating `fork()` page-table copying.
   - **Newly Uncovered Hardened String/Memory Safety & Performance Defect (`NO_BEAD` at start of pass):**
     - `memcmp_validating` (`crates/frankenlibc-abi/src/string_abi.rs:5016-5037`) installs `entrypoint_scope_memcmp()` (`skip_pointer_validation: true`) *before* calling `known_remaining_for_certified_read(s1/s2)`. Because `known_remaining_for_certified_read` only consults `bump_mmap`, `segment`, and `fallback` — and steady-state **hardened** `malloc`/`calloc` allocations live in `AllocationArena` (`pipeline.allocate()`) — **hardened `memcmp` completely skips `AllocationArena` spatial bounds and quarantine UAF checks on hardened heap allocations**, while probing 64 slots of `FALLBACK_ALLOC_PTRS` twice per call on interior pointers!
     - Meanwhile, 12 of the 24 symbols in `FFI_PCC_CERTIFICATES` (`strcmp`, `strncmp`, `strchr`, `strrchr`, `strstr`, `memchr`, `memrchr`, `strnlen`, `memmove`, `memset`, `strcpy`, `strncpy` added in `bd-14baix`) **never call `runtime_policy::entrypoint_scope(...)`** in `string_abi.rs`! Their FFI-PCC certificates are 100% dead code in production (`ACTIVE_TRACE_CONTEXT` is `None`), and each entrypoint calls `check_ownership` + `known_remaining` **2 to 6 times per call** on the same pointer.
   - **Runtime Math Kernel Production Bypass & Baseline Self-Interposition:**
     - `runtime_policy::decide()` (`crates/frankenlibc-abi/src/runtime_policy.rs:2489-2596`) bypasses `RuntimeMathKernel::decide()` under `cfg(not(test))` for 11 families in `strict` mode AND 7 core families (`Allocator`, `StringMemory`, `Ctype`, `Loader`, `Stdlib`, `MathFenv`, `Stdio`) in `hardened` mode, contradicting `README.md:275` (`bd-reality-202609-lx578q.4`).
     - Removing global `+avx2,+fma` (`bd-rc0923-epic-eeuy4f.13`) left **144 call sites** in `libfrankenlibc_abi.so` (including `RuntimeMathKernel::decide`, `KTheoryController::observe`, `DroCvarController`, `microlocal`, `bloom::with_capacity`, `printf` float formatting) calling Rust `f64::mul_add`/`floor`/`ceil`/`trunc`/`round`/`rint`, which resolve to FrankenLibC's own exported `math_abi` entrypoints!
   - **Multi-Threaded Allocator Scaling & Hardened `sort` Gap:**
     - Multi-threaded `malloc` remains 36x–490x slower than glibc (`bd-rc0923-epic-eeuy4f.26`, `bd-65p87u`, `bd-dcrhgl`, `bd-ny3hsa`).
     - Hardened `LC_ALL=C sort` 120k is down from 240x to ~5.2x glibc (`0.199s` vs `0.038s`), still above the `<=3x` milestone and `<=2x` L3 contract, and UTF-8 `strcoll` calls `CStr::from_ptr` -> `strlen_validating` twice per comparison (`bd-rc0923-epic-eeuy4f.9`).
   - **L2/L3 Standalone Replacement & Verification Debt:**
     - 1,266 symbols (30.7%) remain `WrapsHostLibc`; `pthread_create`/`join`/`cancel` default to host NPTL; native thread cancellation (`FRANKENLIBC_THREAD_NATIVE=1`) and unwinding out of `main` under owned startup fail (`bd-rc0923-epic-eeuy4f.24`, `bd-reality-202609-lx578q.6`).
     - `tests/conformance/healing_oracle_report.v1.json` is still the `2026-02-25` policy-simulated artifact; `tests/conformance/support_semantic_overlay.v1.json` is still the `2026-05-25` 9-row snapshot; `scripts/check_docs_semantic_claims.sh` fails on numeric freshness; CVE triggers do not execute under `LD_PRELOAD` (`bd-rc0923-epic-eeuy4f.18`, `bd-reality-202609-lx578q.2`).

---

## 1. Phase 1 Reality Check Assessment: Vision Checklist & Gap Analysis

### 1.1 Vision Checklist & Current Status Matrix (`2026-10-13`, `9cef7fbd2`)

| ID | Vision Pillar & Concrete Requirement | Status | Code / Gate / Artifact Reality at `9cef7fbd2` | Covering Open / In-Progress Beads |
|---|---|---|---|---|
| **V1.1** | **L0/L1 Preload Compatibility:** Real C/C++/Python/Perl/CLI binaries run byte-identically under `LD_PRELOAD=libfrankenlibc_abi.so` in `strict` and `hardened` modes | `PARTIAL` | `git`, `sed`, `grep`, `awk`, `tar -czf`, `make`, `perl`, `iconv`, C++ locale/exceptions, and Python C extensions run. Stale checked-in `ld_preload_smoke_summary.v1.json` (`2026-09-24`); 2026-10-06 run had 15 strict short-lived perf-ratio (>2x) failures + `fork_multithreaded_parent`. | `bd-rc0923-epic-eeuy4f.4`, `bd-rc0923-epic-eeuy4f.3`, `bd-rc0923-epic-eeuy4f.25` |
| **V1.2** | **L1 Zero-Stub Gate (`stub_free_taxonomy`):** Zero `Stub` symbols in `support_matrix.json` and `replacement_levels.json` | `NO_BEAD` / `STUB` | `replacement_levels.json:98-109` blocks L1 on 44 `Stub` rows (`40 SunRPC` in `rpc_abi.rs` + `4 register_printf_*` in `glibc_internal_abi.rs`), plus unlabelled stubs `printf_size`/`printf_size_info`. | **`NO_BEAD`** (only `.17` classifies labels; no bead resolves the 44 L1-blocking stubs) |
| **V2.1** | **TSM Spatial & Temporal Safety in Hardened Mode:** Validating pointer pipeline + deterministic repair (`ClampSize`, `TruncateWithNull`, `IgnoreDoubleFree`, `IgnoreForeignFree`, `ReallocAsMalloc`, `ReturnSafeDefault`) | `REGRESSED` / `PARTIAL` | `AllocationArena` + `ValidationPipeline` work for `malloc`/`free`/`realloc`/`memcpy`/`strlen`. **Defect found:** `memcmp_validating` (`string_abi.rs:5017-5037`) sets `entrypoint_scope_memcmp()` (`skip_pointer_validation: true`) before `known_remaining_for_certified_read`, skipping `AllocationArena` bounds and quarantine UAF checks on hardened heap blocks! UAF guarantee is bounded by 64MB quarantine (`bd-reality-202609-lx578q.8`). | `bd-reality-202609-lx578q.8`, **`NO_BEAD`** for `memcmp` arena-validation bypass & dead FFI-PCC scopes |
| **V2.2** | **Executable Healing & CVE Fault Evidence:** Subprocess ABI fault injection + live CVE arena reproduction under `LD_PRELOAD` | `PARTIAL` | `healing_oracle.rs` (`4d7e35eed`) now spawns subprocesses and checks counter deltas, but committed `tests/conformance/healing_oracle_report.v1.json` is still from `2026-02-25` (`library: null`). CVE scripts (`generate_cve_uaf_validation.py`) only run `cc -fsyntax-only`. | `bd-reality-202609-lx578q.2`, `bd-rc0923-epic-eeuy4f.18` |
| **V3.1** | **Runtime Math Decision Kernel (~71 Modules):** Live routing/validation profile control in production with bounded overhead | `PARTIAL` / `BYPASSED` | `runtime_policy::decide()` (`runtime_policy.rs:2489-2596`) bypasses `RuntimeMathKernel::decide()` under `cfg(not(test))` for 11 families in `strict` AND 7 core families (`Allocator`, `StringMemory`, `Ctype`, `Loader`, `Stdlib`, `MathFenv`, `Stdio`) in `hardened` mode. | `bd-reality-202609-lx578q.4` |
| **V3.2** | **Zero Self-Interposition Inside Membrane & Core:** Internal math/membrane code must never re-enter exported ABI symbols | `NO_BEAD` / `REGRESSED` | Dropping global `+avx2,+fma` (`bd-rc0923-epic-eeuy4f.13`) caused 144 `f64::mul_add`/`floor`/`ceil`/`trunc`/`round`/`rint` sites in `frankenlibc-membrane` and `frankenlibc-core`/`abi` to call FrankenLibC's own exported `math_abi` entrypoints. | `bd-rc0923-epic-eeuy4f.13` (noted in review comment, **needs dedicated child bead + gate**) |
| **V4.1** | **Hardened Mode Throughput (`<= 200ns`, `<= 2x` strict):** Real workloads (`sort`, `python3`, `git`) usable in hardened mode | `PARTIAL` | Hardened `LC_ALL=C sort` 120k improved from 240x to ~5.2x (`0.199s` vs `0.038s` glibc), still above `<=3x`/`<=2x`. 12 string entrypoints in `FFI_PCC_CERTIFICATES` never call `entrypoint_scope` and call `known_remaining` 2–6x per call; UTF-8 `strcoll` calls `strlen_validating` twice. | `bd-rc0923-epic-eeuy4f.9` + **new child bead for string FFI-PCC & single-pass extent lookup** |
| **V4.2** | **Allocator & Process-Lifecycle Performance:** Multi-threaded `malloc` `<= 2x` glibc; `fork()` `<= 1.5x` glibc; `VmData < 10 MB` (`RLIMIT_DATA`) | `BLOCKED` / `PARTIAL` | MT `malloc` is 36x–490x slower (`bd-rc0923-epic-eeuy4f.26`). `fork()` is 4x/7x slower (`bd-rc0923-epic-eeuy4f.25`) and strict `VmData` is 328 MB (`bd-4n397c`) due to 7.4 MiB `.data` `ALLOCATOR_REENTRY_SLOTS` and eager writable 292 MiB `SEGMENT_RESERVE_SIZE`. | `bd-rc0923-epic-eeuy4f.25`, `bd-rc0923-epic-eeuy4f.26`, `bd-4n397c`, `bd-dcrhgl`, `bd-65p87u`, `bd-ny3hsa`, `bd-f874go` |
| **V5.1** | **POSIX / GNU / C23 Conformance & `libm` Accuracy:** Correctly rounded `libm` (`f32`/`f64`), `pthread` cancel/mutexes, `stdio` orientation/`fmemopen`, `wordexp`, `qsort`, `nsswitch` | `PARTIAL` | `f32`/`f64` `libm` sweeps (`bd-li7fb3`, `bd-otip6a`) in progress; host-thread `pthread_cancel` fixed for 67 syscall windows but native-thread cancel, `main` unwind, `thrd_sleep`, and stdio cancel remain (`bd-rc0923-epic-eeuy4f.24`); `PRIO_PROTECT` boost (`bd-rc0923-epic-eeuy4f.15`); `wordexp` (`bd-uu1wvp`), `stdio` (`bd-gtaukk`, `bd-lamxlj`), `qsort` (`bd-8p8q15`), `hosts_policy` (`bd-rc0923-epic-eeuy4f.19`). | `bd-li7fb3`, `bd-otip6a`, `bd-rc0923-epic-eeuy4f.24`, `.15`, `.19`, `bd-uu1wvp`, `bd-gtaukk`, `bd-lamxlj`, `bd-8p8q15`, `bd-o55x4n`, `bd-rv2gv6`, `bd-etgt2x` |
| **V5.2** | **Code-Derived Taxonomy & Semantic Overlay Truth:** `support_matrix.json`, `support_semantic_overlay.v1.json`, and `README.md` claims derived from code and passing CI gates | `PARTIAL` / `NO_BEAD` | `bd-rc0923-epic-eeuy4f.17` tracks deriving `support_matrix.json` from AST/call-graph. However, `support_semantic_overlay.v1.json` is still from `2026-05-25` (`3550 Implemented`, 9 rows) and `check_docs_semantic_claims.sh` fails at HEAD (`numeric_claim_freshness: fail`). | `bd-rc0923-epic-eeuy4f.17`, **`NO_BEAD`** for exhaustive `support_semantic_overlay.v1.json` & docs gate repair |
| **V6.1** | **L2/L3 Standalone Replacement (`libfrankenlibc_replace.so`):** Zero `WrapsHostLibc`, owned CRT/TLS/unwind, native `dlfcn` transitive loader, native `pthread`, native `stdio`/`locale`/`NSS`/`resolver` | `PARTIAL` / `BLOCKED` | `check_ws8_e2e_standalone_verification.sh` now fails closed (`bd-reality-202609-lx578q.1`). Owned CRT direct-link proof passes (`bd-reality-202609-lx578q.6.1`), but 1,266 `WrapsHostLibc` symbols (30.7%) remain across 28 ABI modules, blocking standalone link/boot. | `bd-reality-202609-lx578q.1`, `.5`, `.6`, `.6.1`, `.6.2`, `.6.3`, `bd-38x82` |
| **V7.1** | **Multi-Arch (`x86_64` baseline + `aarch64`), Distro Packaging & 24h Soak:** Portable baseline ISA, full `aarch64` parity, `.deb`/`.rpm` prefix validation, 24h soak | `PARTIAL` | Baseline `x86_64` gate (`check_baseline_isa.sh`) and `aarch64` `setjmp`/`longjmp` (`bd-rc0923-epic-eeuy4f.12`) pass. `dlfcn_tls.rs` TLSDESC asm is still `x86_64`-only; real workload/package/24h soak remain open. | `bd-rc0923-epic-eeuy4f.13`, `bd-reality-202609-lx578q.5`, `.9`, `bd-38x82.4` |
| **V8.1** | **Formal Proof Obligations & Workspace Gate Hygiene:** SOS barriers bound to deployed runtime state, mechanized safety proofs, green `clippy`/`fmt`/ABI test sweep | `PARTIAL` / `NO_BEAD` | `frankenlibc-membrane/build.rs` verifies 3 static `.task` Gram matrices, but `evaluate_size_class_barrier` is only called in undeployed `frankenlibc-core/src/malloc/allocator.rs` and `SosBarrierController` is bypassed on hot families; 0 mechanized proofs exist. `clippy` and `fmt` remain red (`bd-reality-202609-lx578q.11`). | `bd-reality-202609-lx578q.11`, `bd-g8zy5p`, `bd-blnp4u`, **`NO_BEAD`** for deployed SOS/proof binding |

---

### 1.2 The Five Core Gap Analysis Questions

1. **What works at HEAD (`9cef7fbd2`)?**
   - **Real-world `LD_PRELOAD` interposition (`L0`)** works across a broad corpus of real C, C++, Perl, and Python binaries (`git`, `sed`, `grep`, `awk`, `find`, `tar -czf/-cJf`, `gzip`, `make -j2`, `perl`, `iconv`, `getent`, `python3` with `sqlite3`/`ssl`/`ctypes`/`_decimal`, C++ `std::locale` and callback unwinding).
   - **Membrane spatial/temporal enforcement** works on `malloc`/`free`/`realloc`/`calloc`/`memcpy`/`strlen` in `hardened` mode: 24B SipHash header + 8B trailing canary + 64MB quarantine queue + signal-safe `FRANKENLIBC_LOG` JSONL sink (`bd-rc0923-epic-eeuy4f.16`) + live subprocess `healing_oracle.rs` (`4d7e35eed`).
   - **Baseline `x86_64` portability (`bd-rc0923-epic-eeuy4f.13`)**: `.cargo/config.toml` builds for baseline `x86-64` with `-Cllvm-args=-enable-tlsdesc`, `avx2_fma_dispatch!` runtime multiversioning, and `scripts/check_baseline_isa.sh` verifying zero unguarded AVX/FMA instructions and execution under `qemu-x86_64 -cpu Nehalem` and `qemu64`.
   - **AArch64 `setjmp`/`longjmp` (`bd-rc0923-epic-eeuy4f.12`)**: Exported with pointer guard mangling and verified under `qemu-aarch64`.

2. **What doesn't work?**
   - **Hardened `memcmp` Arena Bounds & UAF Bypass:** Because `memcmp_validating` installs `entrypoint_scope_memcmp()` (`skip_pointer_validation: true`) before `known_remaining_for_certified_read`, steady-state hardened heap allocations in `AllocationArena` are invisible to `memcmp` (no bounds clamping, no quarantine UAF detection), while `fallback_remaining` still wastes up to 128 hash-slot probes per call.
   - **Dead FFI-PCC Certificates & Multiple Validation Lookups in `string_abi.rs`:** 12 certified string symbols never call `entrypoint_scope` and call `known_remaining`/`check_ownership` 2–6 times per call.
   - **Production Bypass of `RuntimeMathKernel` & Self-Interposition of `libm`:** `runtime_policy::decide()` bypasses `RuntimeMathKernel::decide()` for the 7 highest-traffic families even in `hardened` mode, while 144 baseline float sites in `membrane`/`core`/`abi` call FrankenLibC's own exported `fma`/`floor`/`ceil`/`trunc`/`round`/`rint`.
   - **Multi-Threaded `malloc` (36x–490x) & `fork()` (4x–7x) / `VmData` (328 MB):** Thread-slot lookup/stats contention and eager writable 292 MiB segment reservation + 7.4 MiB `.data` reentry table.
   - **Incomplete `pthread_cancel` & Standalone Services:** Native-thread cancellation (`FRANKENLIBC_THREAD_NATIVE=1`), unwinding out of `main` under owned startup, stdio/`thrd_sleep` cancellation points, and 1,266 `WrapsHostLibc` symbols.
   - **Non-Executing / Stale Evidence Artifacts:** Committed `ld_preload_smoke_summary.v1.json` (`2026-09-24`), `healing_oracle_report.v1.json` (`2026-02-25`), `support_semantic_overlay.v1.json` (`2026-05-25`), syntax-only CVE triggers, and failing `check_docs_semantic_claims.sh`.

3. **What is blocking progression (`L0` → `L1` → `L2` → `L3`)?**
   - **`L0` → `L1` (`Hardened Interpose`) Blockers:**
     1. 44 `Stub` symbols in `support_matrix.json` (`40 SunRPC` + `4 register_printf_*`) + unlabelled stubs (`printf_size`, `printf_size_info`).
     2. Hardened `memcmp` arena-validation bug + hardened `sort` / string latency (`~5.2x` C locale, higher in UTF-8 `strcoll`).
     3. `fork()` 4x–7x slowdown and 328 MB `VmData` (`bd-rc0923-epic-eeuy4f.25`, `bd-4n397c`) + 15 short-lived process strict perf-ratio failures in `ld_preload_smoke.sh` (`bd-rc0923-epic-eeuy4f.4`).
     4. Multi-threaded `malloc` 36x–490x slowdown (`bd-rc0923-epic-eeuy4f.26`).
   - **`L1` → `L2` (`Partial Replacement`) & `L3` (`Full Replacement`) Blockers:**
     1. 1,266 `WrapsHostLibc` symbols across 28 ABI modules (`math_abi` 510, `glibc_internal_abi` 207, `stdio_abi` 113, `unistd_abi` 67, `io_internal_abi` 63, `stdlib_abi` 60, `wchar_abi` 54, `string_abi` 36, `pthread_abi` 28, `rpc_abi` 26, etc.).
     2. Native thread creation/cancellation (`FRANKENLIBC_THREAD_NATIVE=1`) and owned-startup `main` unwind landing pad (`bd-rc0923-epic-eeuy4f.24`, `bd-reality-202609-lx578q.6.1`).
     3. Standalone `dlfcn` transitive loader + `dladdr`/`dl_iterate_phdr` unification + `aarch64` TLSDESC (`bd-rc0923-epic-eeuy4f.3`, `bd-reality-202609-lx578q.5`).
     4. Standalone native `stdio` FILE lifecycle (`bd-reality-202609-lx578q.6.2`) and native `locale`/`iconv`/`NSS`/`resolver` services (`bd-reality-202609-lx578q.6.3`).

4. **Would completing all currently open and in-progress beads close the gap?**
   - **No.** Completing the 48 currently non-closed beads would close ~80% of the gap, **but would leave five critical gaps open** because they either lack bead coverage (`NO_BEAD`) or fall between existing beads' acceptance criteria:
     1. The **hardened `memcmp` `AllocationArena` bypass** (`skip_pointer_validation: true` before `known_remaining`) and the **12 dead FFI-PCC certificates + 2x–6x redundant `known_remaining` calls** across `string_abi.rs`.
     2. The **44 L1-blocking `Stub` symbols** (`4 register_printf_*` + `printf_size`/`printf_size_info` + `40 SunRPC` symbols) in `replacement_levels.json`.
     3. The **144 self-interposed `fma`/`floor`/`ceil`/`trunc`/`round`/`rint` ABI calls** inside `frankenlibc-membrane` and `frankenlibc-core`/`abi` under the baseline `x86-64` build.
     4. The **stale `support_semantic_overlay.v1.json` (`2026-05-25`) and failing `check_docs_semantic_claims.sh` gate**.
     5. The **disconnected SOS barrier / proof obligations** (`evaluate_size_class_barrier` wired only to undeployed `frankenlibc-core/src/malloc/allocator.rs`, and `SosBarrierController` bypassed on `Allocator`/`StringMemory` in production).

5. **What vision goals had `NO_BEAD` coverage prior to this pass?**
   - We created dedicated, self-contained beads under `bd-rc0923-epic-eeuy4f` and `bd-reality-202609-lx578q` in Phase 3a/4 of this pass to cover all five `NO_BEAD` gaps above (`.28`, `.29`, `.30`, `.31`, `.32`).

---

## 2. Updated Workstreams & Bridge Plan (`WS-0` through `WS-9`)

### Dependency & Execution Order

```
WS-0 (Truth Gates, Semantic Overlay & Executable Evidence: .17, .18, .31, lx578q.2, lx578q.11)
  │
  ├──► WS-1 (Hardened String/Memory Safety, FFI-PCC Unification & Sort <2x: .9, .28)
  │
  ├──► WS-2 (Runtime-Math Production Routing, Zero Self-Interposition & SOS Binding: lx578q.4, .13, .29, .32)
  │
  ├──► WS-3 (Deployed Allocator Scaling, Zero-Init .bss & Demand-Paged Segments: .25, .26, .28, 4n397c, dcrhgl, 65p87u, ny3hsa)
  │
  ├──► WS-4 (L1 Promotion Closure — Printf Specifier Registry, SunRPC Disposition & Fresh Corpus: .4, .30)
  │
  ├──► WS-5 (POSIX/GNU Conformance & Correctly-Rounded libm: .15, .19, .24, li7fb3, otip6a, g8zy5p)
  │
  └──► WS-6/7/8 (L2/L3 Standalone Replacement, Native Loader/CRT/Pthread/Stdio/NSS, AArch64 & 24h Soak: .3, lx578q.1, .5, .6.*, .9, 38x82)
```

---

### WS-0 — Truth Gates, Source-Derived Taxonomy & Executable Evidence (`P0`/`P1`)
**Goal:** Ensure every status table, semantic overlay, CVE gate, healing oracle report, and completion contract is source-derived, freshly executed against HEAD, and capable of failing when behaviour regresses.

- **Active Beads:**
  - `bd-rc0923-epic-eeuy4f.17` (`in_progress`, P2): Derive `support_matrix.json` status from AST/call-graph census across all 4,119 exported symbols (`tools/ verify/census`).
  - `bd-reality-202609-lx578q.2` (`in_progress`, P0): Regenerate `tests/conformance/healing_oracle_report.v1.json` from the live subprocess probe (`crates/frankenlibc-harness/src/healing_oracle.rs`, `tests/integration/fixture_malloc.c`) with non-null `library_sha256`, `probe_sha256`, and `source_commit`.
  - `bd-rc0923-epic-eeuy4f.18` (`open`, P2): Execute all 7 CVE trigger C programs under `LD_PRELOAD` in `strict` and `hardened` modes (`scripts/generate_cve_uaf_validation.py`, `scripts/cve_arena_gate.sh`), classify the 282 completion contracts as `receipt` vs `executes` and convert the top 30 to executing gates, and eliminate the 218 fail-open `return Ok(())` skip sites in `crates/frankenlibc-harness/tests/`.
  - `bd-rc0923-epic-eeuy4f.31` (**NEW**, P1): Reconcile `tests/conformance/support_semantic_overlay.v1.json` (currently stuck at `2026-05-25`, 9 rows, `3550 Implemented`) with the 4,119-symbol source-derived taxonomy (`Implemented: 2399`, `RawSyscall: 410`, `WrapsHostLibc: 1266`, `Stub: 44`), audit remaining `No-op`/`Fallback`/`Bootstrap`/`Unsupported` surfaces (`revoke`, `rexec`, `rexec_af`, `mcheck`, `encrypt`, `_nss_files_*`), and update `README.md` + `scripts/check_docs_semantic_claims.sh` so the semantic claims gate exits `0`.
  - `bd-reality-202609-lx578q.11` (`in_progress`, P2) & `bd-blnp4u` (`in_progress`, P2): Clear the remaining `cargo clippy --workspace --all-targets -- -D warnings` and `cargo fmt --check` findings and wire `scripts/check_test_extern_symbols.sh` into pre-test verification.

---

### WS-1 — Hardened String/Memory Safety, FFI-PCC Unification & `sort` Performance (`P0`/`P1`)
**Goal:** Restore full `AllocationArena` spatial/quarantine protection across all read-only string/memory entrypoints while driving hardened `sort` and string microbenchmarks under `<= 2x` strict (`<= 200ns/call`).

- **Legacy Anchor:** `legacy_glibc_code/glibc/string/` (`memcmp.c`, `strlen.c`, `strcmp.c`, `strcoll_l.c`, `sysdeps/x86_64/multiarch/`).
- **Root Causes Identified in Phase 1:**
  1. `memcmp_validating` (`crates/frankenlibc-abi/src/string_abi.rs:5016-5037`) enters `entrypoint_scope_memcmp()` before `known_remaining`, activating `skip_pointer_validation: true` (`FFI_PCC_READ_ONLY_FLAGS`) and calling `known_remaining_for_certified_read(addr)`, which skips `validate_ptr` (`AllocationArena`) and probes 64 slots of `FALLBACK_ALLOC_PTRS` twice per call.
  2. 12 certified symbols in `FFI_PCC_CERTIFICATES` (`strcmp`, `strncmp`, `strchr`, `strrchr`, `strstr`, `memchr`, `memrchr`, `strnlen`, `memmove`, `memset`, `strcpy`, `strncpy`) never call `entrypoint_scope` in `string_abi.rs`, leaving their FFI-PCC certificates dead and calling `check_ownership` + `known_remaining` 2–6 times per call.
  3. Interior pointers inside `sort`'s large line buffer miss exact-base caches in `TlsValidationCache` (`ptr_validator.rs`) and `FALLBACK_ALLOC_PTRS`, causing repeated multi-stage arena/fallback misses on every line comparison.
  4. In UTF-8 locales (`en_US.UTF-8`), `strcoll` (`string_abi.rs:10632`) calls `CStr::from_ptr(s1)` and `CStr::from_ptr(s2)`, which invoke `strlen` -> `strlen_validating` twice per comparison before `tables.compare(a, b)`.
- **Active Beads:**
  - `bd-rc0923-epic-eeuy4f.9` (`open`, P1): Drive hardened `sort` 100k/120k lines from `~5.2x` (`LC_ALL=C`) and UTF-8 `strcoll` down to `<= 3x` glibc (milestone 1) and `<= 2x` strict (L3 contract).
  - `bd-rc0923-epic-eeuy4f.28` (**NEW**, P0): Fix hardened `memcmp` `AllocationArena` bounds/quarantine bypass, wire `entrypoint_scope` + single-pass `known_remaining` across all 14 string/memory entrypoints in `string_abi.rs`, and add base-interval range caching to `TlsValidationCache` (`crates/frankenlibc-membrane/src/tls_cache.rs`) so interior pointers into an already-validated heap buffer resolve in O(1) (`[user_base, user_base + user_size)`) without re-locking arena shards or probing 64 fallback slots.

---

### WS-2 — Runtime-Math Production Routing, Zero Self-Interposition & SOS/Proof Binding (`P1`)
**Goal:** Make `RuntimeMathKernel` genuinely govern production routing via O(1) precomputed/epoch-updated policy tables without hot-path lock overhead, eliminate all 144 baseline self-interposed `libm` calls, and bind SOS barrier certificates to live deployed allocator/thread telemetry.

- **Legacy Anchor:** `legacy_glibc_code/glibc/math/` (`s_fma.c`, `s_floor.c`, `s_ceil.c`, `s_trunc.c`, `s_round.c`, `s_rint.c`) and `crates/frankenlibc-membrane/src/runtime_math/`.
- **Active Beads:**
  - `bd-reality-202609-lx578q.4` (`in_progress`, P1): Replace the unconditional `cfg(not(test))` kernel bypass in `runtime_policy::decide()` (`runtime_policy.rs:2489-2596`) with cadence-gated / epoch-published atomic routing tables so `RuntimeMathKernel` decisions (`ValidationProfile::Fast` vs `Full`, `Repair`, `Deny`) actively govern production hardened calls at `< 5ns` fast-path read cost, and reconcile `README.md` with exact per-family routing truth.
  - `bd-rc0923-epic-eeuy4f.13` (`in_progress`, P1): Complete export-level dispatch / twin coverage for baseline `x86-64` (`strlen 4096`, `strnlen`, `wcsnlen`, `strcmp`) and verify stdout/stderr parity in `scripts/check_baseline_isa.sh`.
  - `bd-rc0923-epic-eeuy4f.29` (**NEW**, P1): Eliminate all 144 baseline `x86-64` self-interposed calls to `fma`, `fmaf`, `floor`, `ceil`, `trunc`, `round`, and `rint` across `frankenlibc-membrane` (`runtime_math/mod.rs`, `k_theory.rs`, `dro_cvar.rs`, `microlocal.rs`, `bloom.rs`), `frankenlibc-core` (`stdio/printf.rs`, `stdlib/ecvt.rs`, `math/`), and `frankenlibc-abi` by replacing float-intrinsic calls with pure IEEE-754 integer bit-manipulation helpers (for `floor`/`ceil`/`trunc`/`round`/`rint`) and internal non-ABI `core_fma` dispatch, enforced by an `objdump -d -r` gate in `scripts/check_baseline_isa.sh` that forbids internal PLT/relocation edges to exported `math_abi` symbols.
  - `bd-rc0923-epic-eeuy4f.32` (**NEW**, P2): Wire the build-time Cholesky-verified SOS barrier evaluators (`evaluate_fragmentation_barrier`, `evaluate_thread_safety_barrier`, `evaluate_size_class_barrier`, `evaluate_quarantine_barrier`, `evaluate_provenance_barrier` in `crates/frankenlibc-membrane/src/runtime_math/sos_barrier.rs`) into the **deployed** `malloc_abi.rs` and `AllocationArena` cadence telemetry path, and add deterministic property-based / Kani proof harnesses for the core Galois soundness, arena generation-monotonicity, and SOS barrier-invariance obligations (`bd-reality-202609-lx578q.8`).

---

### WS-3 — Deployed Allocator Scaling, Zero-Init `.bss` & Demand-Paged Segments (`P0`/`P1`)
**Goal:** Bring `fork()` latency (`<= 1.5x` glibc), private writable `VmData` (`< 10 MB` under `RLIMIT_DATA`), and 1-to-4-thread `malloc`/`free` throughput (`<= 2x` glibc) into compliance without sacrificing temporal/spatial guarantees.

- **Legacy Anchor:** `legacy_glibc_code/glibc/malloc/malloc.c` (`ptmalloc3` per-thread `tcache_perthread_struct`, `arena_get2`, `sysmalloc`) and Linux `mm/mmap.c` (`may_expand_vm` charging `VM_WRITE & !VM_SHARED` against `RLIMIT_DATA`).
- **Active Beads:**
  - `bd-rc0923-epic-eeuy4f.25` (`open`, P1) & `bd-4n397c` (`open`, P3):
    1. Make `ALLOCATOR_REENTRY_SLOTS` (`malloc_abi.rs:215`, 4,096 slots, ~7.4 MiB) 100% zero-initialized so the linker places it in demand-zero `.bss` instead of initialized `.data`: encode `fallback_cache_index` as `index + 1` (`0 = None`), `SegmentLocalClass.active_segment` as `segment + 1` (`0 = None`), and `SegmentMagazineEntry::EMPTY` as `0` (`offset + 1`).
    2. Change `ensure_segment_arena` (`malloc_abi.rs:651`) to reserve `SEGMENT_RESERVE_SIZE` (~292 MiB) with `PROT_NONE` (`MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE`) and `mprotect` individual 4 MiB segments and their 512 KiB sidecar slices `PROT_READ | PROT_WRITE` lazily when `SEGMENT_NEXT_UNUSED` claims a segment (or coalesce active segment permissions). This drops initial strict `VmData` from ~328 MB to `< 5 MB` (passing gnulib `dprintf-posix2`/`fprintf-posix3` under `RLIMIT_DATA = 10 MB`) and slashes `fork()` VMA/PTE copy time.
  - `bd-rc0923-epic-eeuy4f.26` (`blocked`, P0), `bd-dcrhgl` (`in_progress`, P1), `bd-65p87u` (`in_progress`, P2), `bd-ny3hsa` (`in_progress`, P2), `bd-f874go` (`in_progress`, P2):
    - Replace per-call multi-threaded global stats spinlock / atomic RMW triple (`allocator_depth` CAS + magazine/sidecar RMW + stats fold) with TCB-keyed (`%fs:0` / `tpidr_el0`) thread-local magazines and deferred epoch stats folding, achieving `<= 2x` glibc on 1 and 4 worker threads in `mtm.c`.

---

### WS-4 — L1 Promotion Closure: Printf Specifier Registry, SunRPC Disposition & Fresh Corpus Gate (`P0`/`P1`)
**Goal:** Satisfy every objective obligation in `tests/conformance/replacement_levels.json` so FrankenLibC can honestly promote `current_level` and `current_release_level` from `L0` to `L1` (`Hardened Interpose`).

- **Legacy Anchor:** `legacy_glibc_code/glibc/stdio-common/` (`reg-printf.c`, `reg-modifier.c`, `reg-type.c`, `printf-parsemb.c`, `printf_size.c`) and `legacy_glibc_code/glibc/sunrpc/`.
- **Active Beads:**
  - `bd-rc0923-epic-eeuy4f.30` (**NEW**, P1): Eliminate the 44 `Stub` symbols blocking `stub_free_taxonomy` in `tests/conformance/replacement_levels.json`:
    1. Implement native custom printf registration table (`register_printf_specifier`, `register_printf_function`, `register_printf_modifier`, `register_printf_type`) and `printf_size` / `printf_size_info` in `crates/frankenlibc-core/src/stdio/printf.rs` + `crates/frankenlibc-abi/src/glibc_internal_abi.rs`, wired into `vfprintf`/`vsnprintf` when custom specifiers are registered (zero cost on default path via an `AtomicBool` fast-check `CUSTOM_PRINTF_REGISTERED`).
    2. For the 40 deprecated TIRPC/SunRPC symbols in `crates/frankenlibc-abi/src/rpc_abi.rs` (`authnone_create`, `clnt_create`, `svc_register`, `pmap_set`, etc.), implement host-libc `dlsym(RTLD_NEXT)` interpose wrappers (matching the other 26 `WrapsHostLibc` RPC symbols in `rpc_abi.rs`) with deterministic fallback when host glibc omits obsolete SunRPC exports, and reclassify historical removed Linux syscalls (`revoke`, `rexec`, `rexec_af`, `nfsservctl`, `bdflush`, `create_module`, `get_kernel_syms`, `query_module`, `__sysctl`) consistently in `support_matrix.json` and `support_semantic_overlay.v1.json`.
  - `bd-rc0923-epic-eeuy4f.4` (`in_progress`, P0): Fix the remaining short-lived-process strict startup overhead (lazy segment/runtime init from WS-3) so all ~329 cases in `scripts/ld_preload_smoke.sh` pass with `0 fails` and `0 xfails` in both `strict` and `hardened` modes, regenerate `tests/conformance/ld_preload_smoke_summary.v1.json` via `scripts/check_ld_preload_smoke_regeneration.sh`, and run `scripts/check_replacement_levels.sh` to verify L1 gate readiness.

---

### WS-5 — POSIX / GNU / C23 Conformance & Correctly-Rounded `libm` (`P1`/`P2`)
**Goal:** Close behavioral divergences against glibc 2.43 across `libm`, `pthread`, `stdio`, `stdlib`, `posix`, and `resolv`.

- **Legacy Anchor:** `legacy_glibc_code/glibc/sysdeps/ieee754/` (CORE-MATH `f32`/`f64` kernels), `nptl/` (`pthread_cancel.c`, `pthread_mutex_lock.c`, `unwind.c`), `libio/` (`fmemopen.c`, `iofwide.c`), `posix/wordexp.c`, `stdlib/msort.c`.
- **Active Beads:**
  - `bd-li7fb3` (`in_progress`, P1) & `bd-otip6a` (`in_progress`, P1) & `bd-etgt2x` (`open`, P2): Complete correctly-rounded `f32` (via exact `f64` evaluation + round-to-odd/FMA guard) and `f64` (`asin`, `acos`, `exp`, `log2`, `log10`, `sinh`, `tanh`, `j0`/`j1`/`y0`/`y1`) CORE-MATH ports while keeping `cos`/`tan` within glibc latency budgets.
  - `bd-rc0923-epic-eeuy4f.24` (`in_progress`, P1): Complete `pthread_cancel` parity:
    1. Install a `__libc_start_call_main`-equivalent `setjmp` + `__pthread_register_cancel` unwind landing pad in `crates/frankenlibc-abi/src/startup_abi.rs` so `pthread_exit` or cancellation of `main` under owned startup terminates cleanly instead of `SIGSEGV`ing in `unwind_stop`.
    2. Wire cancellation windows for `thrd_sleep`, `sem_wait`/`sem_timedwait` pre-check, stdio blocking paths, and the opt-in native thread backend (`FRANKENLIBC_THREAD_NATIVE=1`).
  - `bd-rc0923-epic-eeuy4f.15` (`open`, P2): Complete `PTHREAD_PRIO_PROTECT` scheduler priority ceiling enforcement (`sched_setscheduler`/`ENOSYS`/`EINVAL` parity with glibc) and document/optimize robust-mutex owner-death detection.
  - `bd-rc0923-epic-eeuy4f.19` (`open`, P2): Add hermetic namespace DNS/NSS differential tests (`curl`, `ssh -G`, `getent`) for `hosts_policy.rs`.
  - `bd-gtaukk` (`open`, P3), `bd-lamxlj` (`open`, P3), `bd-o55x4n` (`open`, P2), `bd-rv2gv6` (`in_progress`, P2): Enforce `FILE` stream byte/wide orientation (`fwide` state machine), match glibc `fmemopen` deferred write-overflow reporting on `fflush`, and optimize locked `putc`/`fputc` and `fmemopen` `fread`.
  - `bd-uu1wvp` (`in_progress`, P3) & `bd-8p8q15` (`open`, P3) & `bd-g8zy5p` (`open`, P2): Implement `wordexp` command substitution (`fork`+`pipe`+`/bin/sh -c` when `WRDE_NOCMD` is not set), stabilize `qsort` tie order for `n >= 31`, and clear remaining test-sweep failures (`conformance_diff_lfs64_aliases`, `conformance_diff_setfsuid`).

---

### WS-6/7/8 — L2 Partial & L3 Full Standalone Replacement (`libfrankenlibc_replace.so`), Multi-Arch (`aarch64`) & 24h Soak (`P1`/`P3`)
**Goal:** Eliminate `WrapsHostLibc` dependencies on the standalone replacement path, unify the native ELF loader and owned CRT/TLS/pthread/stdio/NSS runtime into a self-hosting `libfrankenlibc_replace.so`, complete `aarch64` TLSDESC/loader parity, and pass the fail-closed WS-8 E2E and 24-hour soak gates.

- **Legacy Anchor:** `legacy_glibc_code/glibc/csu/libc-start.c`, `elf/dl-load.c`, `elf/dl-reloc.c`, `sysdeps/aarch64/dl-tlsdesc.S`, `nptl/pthread_create.c`.
- **Active Beads:**
  - `bd-rc0923-epic-eeuy4f.3` (`in_progress`, P0) & `bd-reality-202609-lx578q.5` (`in_progress`, P1): Unify native `dlopen` link-map registry with `dladdr` and `dl_iterate_phdr` so libgcc/libunwind can unwind through natively loaded DSOs; complete `DT_RPATH`/`DT_RUNPATH`/`LD_LIBRARY_PATH` transitive loading, `DF_1_NODELETE`, and `aarch64` TLSDESC resolver trampoline in `crates/frankenlibc-abi/src/dlfcn_tls.rs`.
  - `bd-reality-202609-lx578q.6` (`open`, P1), `.6.1` (`in_progress`, P1), `.6.2` (`in_progress`, P1), `.6.3` (`blocked`, P1):
    - `.6.1`: Complete owned CRT + TLS + native `clone3`/`futex` thread lifecycle and `__libc_start_call_main` unwind integration without host `libpthread`/`libc`.
    - `.6.2`: Replace the 113 `WrapsHostLibc` `stdio_abi` symbols and 63 `io_internal_abi` symbols on the standalone build profile with native `NativeFile` buffered streams (no host `fopencookie` dependency in standalone mode).
    - `.6.3`: Complete standalone native `locale`, `iconv`, `pwd`/`grp`/`spwd` NSS files, and UDP/TCP DNS resolver backends without host fallback.
  - `bd-reality-202609-lx578q.1` (`in_progress`, P0), `bd-reality-202609-lx578q.9` (`open`, P1), `bd-38x82` (`blocked`, P3), `bd-38x82.4` (`blocked`, P3):
    - Execute `scripts/check_ws8_e2e_standalone_verification.sh --build` and `--check` across `x86_64` and `aarch64` (`qemu-aarch64`), verify `/proc/self/maps` contains zero host `libc.so.6` mappings for standalone probes, validate `.deb` package extraction in an isolated rootfs prefix, and run the 24-hour multi-workload soak harness (`bd-38x82.4`).

---

## 3. Ambition Round 1 — Alien-Artifact Mathematical & Algorithmic Elevation (`alien-artifact-coding`)

> **Core Transparency Invariant (`PLAN_TO_PORT_GLIBC_TO_RUST.md` § "Transparency Rule"):** All high-powered mathematical synthesis runs offline or at startup/epoch boundaries; the hot runtime path executes only plain, deterministic, zero-lock data structures (flat lookup tables, interval caches, bitmasks, seqlocks, and compile-time/startup-verified tokens).

### 3.1 Galois Interval-Projection Cache for O(1) Interior-Pointer Validation (`WS-1` / `bd-rc0923-epic-eeuy4f.9`, `.28`)
- **Problem:** In `hardened` mode, `ValidationPipeline::validate(addr)` (`crates/frankenlibc-membrane/src/ptr_validator.rs:769`) caches `addr -> ValidationOutcome` in `TlsValidationCache` (`tls_cache.rs`) keyed by `(addr >> 4)` (16-byte granularity). When a workload like GNU `sort` allocates a single 4 MiB line buffer `[B, B + L)` and calls `memcmp(p_i, p_j, n)` or `strlen(p_i)` on 120,000 distinct interior line pointers `p_i \in [B, B + L)`, **every distinct 16-byte-aligned interior pointer misses the TLS cache** and falls back to the 16-shard `AllocationArena` lock (`BTreeMap::range(..=addr).next_back()`) or 64-probe `FALLBACK_ALLOC_PTRS` scan!
- **Mathematical Formulation (Abstract Interpretation over Interval Domains, Cousot & Cousot 1977):**
  - An allocation is not a point; it is a contiguous spatial-temporal interval $\mathcal{I}_g = ([b, b + s), g, \sigma)$ with base $b$, length $s$, generation $g$, and safety state $\sigma \in \{\text{Valid}, \text{Quarantined}\}$.
  - Define the Galois insertion $(\alpha, \gamma)$ between concrete interior pointers $p \in \text{Addr}$ and the thread-local interval-ring abstract domain $\mathcal{D}_{\text{TLS}} = \mathcal{I}^K$ ($K = 4$ MRU allocation extents per thread, fitting in two 64-byte L1 cache lines):
    $$\gamma([b, e, g, \text{epoch}]) = \{ p \in [b, e) \mid \text{rem}(p) = e - p \}.$$
  - Soundness condition: as long as `arena.release_epoch() == cached_epoch` (a single `Ordering::Acquire` load of a global `AtomicU64` incremented only when a block is freed/quarantined), any query $p \in [b, e)$ is guaranteed in-bounds with exact remaining bytes $\text{rem}(p) = e - p$ in **4 integer instructions (`sub`, `cmp`, `ja`, `sub`) and 0 locks**!
- **Runtime Artifact (`crates/frankenlibc-membrane/src/tls_cache.rs` & `crates/frankenlibc-abi/src/malloc_abi.rs`):**
  - Add a 4-way MRU **Base-Extent Interval Cache** (`[(base: usize, end: usize, generation: u64, state: SafetyState); 4]`) guarded by `ARENA_RELEASE_EPOCH: AtomicU64` (and `FALLBACK_ALLOC_TABLE_SEQ` for fallback allocations).
  - On any arena or fallback lookup that resolves $p \in [b, b + s)$, insert the full extent $[b, b + s)$ into the thread's 4-slot interval ring.
  - Subsequent `known_remaining(p')` calls for *any* interior pointer $p' \in [b, b + s)$ hit slot 0 in `< 2 ns` (0 locks, 0 hash probes, 0 SipHash recomputations), collapsing `sort`'s 120,000 interior-pointer validations into **1 arena lookup + 119,999 L1 register range checks**!

### 3.2 Static FFI-PCC Token Monomorphization & Single-Pass Validation Synthesis (`WS-1` / `bd-rc0923-epic-eeuy4f.28`)
- **Problem:**
  1. `FFI_PCC_READ_ONLY_FLAGS` (`runtime_policy.rs:405`) sets `skip_pointer_validation: true`, which caused `validate_ptr_in_slot` to return `Unknown` and blinded `memcmp_validating` to `AllocationArena` bounds and quarantine UAFs in hardened mode.
  2. Calling `entrypoint_scope(symbol)` dynamically hashes `(first_8_bytes, len)` and touches TLS twice, while 12 string functions omit `entrypoint_scope` and call `known_remaining` 2–6 times per call.
- **Mathematical Formulation (Proof-Carrying Code Witness Specialization, Necula 1997):**
  - Separate **Stage-Ordering / Kernel-Consult Elision** (`skip_stage_ordering: true`, sound for all 24 certified deterministic string/memory/allocator morphisms) from **Arena-Extent Projection** (`validate_ptr_in_slot`, which *must* remain active in hardened mode so `AllocationArena` bounds and `SafetyState::Quarantined` UAFs are enforced).
  - Factor every unary (`strlen`, `strnlen`, `strchr`, `strrchr`, `memchr`, `memrchr`, `strdup`, `strndup`) and binary (`memcmp`, `memcpy`, `memmove`, `strcmp`, `strncmp`, `strcpy`, `strncpy`, `strcat`, `strncat`, `strstr`, `strcasestr`, `strspn`, `strcspn`, `strpbrk`) hardened string entrypoint into a **Single-Lookup Extent Kernel**:
    $$\text{ExtentSnapshot}(p_1, p_2) = (\text{known\_remaining}(p_1), \text{known\_remaining}(p_2))$$
    computed **exactly once** per call before trace-scope installation, feeding `recent_page`, `bloom_negative`, `decide_certified(PccIndex::SYMBOL, ...)`, and `maybe_clamp_copy_len` from the same register pair.

### 3.3 Bijective Zero-Initialized State Encoding & Demand-Paged VM Geometry (`WS-3` / `bd-rc0923-epic-eeuy4f.25`, `bd-4n397c`)
- **Problem:** Linux `copy_page_range` during `fork()` scales with VMA count and populated PTE count, while `may_expand_vm` (`mm/mmap.c`) rejects any `mmap`/`brk` when private writable pages (`VM_WRITE & !VM_SHARED`) exceed `RLIMIT_DATA`. FrankenLibC's `ALLOCATOR_REENTRY_SLOTS` uses sentinel `usize::MAX`/`u16::MAX`/`u64::MAX` (`~7.4 MiB` in `.data`), and `SEGMENT_RESERVE_SIZE` (`~292 MiB`) is mapped `PROT_READ | PROT_WRITE` upfront.
- **Mathematical Formulation (Affine Sentinel Bijection & Lazy Viability Envelopes):**
  - Define the affine bijection $\phi: \{\text{None}\} \cup \{0, \dots, N-1\} \to \{0, \dots, N\}$ by $\phi(\text{None}) = 0$ and $\phi(i) = i + 1$. Under $\phi$, the identity initial state of `AllocatorReentrySlot` is the zero vector $\mathbf{0} \in \{0\}^{1856}$, moving all $4096 \times 1856 = 7.60\text{ MiB}$ from `.data` (file-backed/dirty COW pages) into `.bss` (unpopulated kernel zero pages).
  - Reserve the 292 MiB segment arena with `mmap(..., PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE)`. Because `PROT_NONE` has `vm_flags & VM_WRITE == 0`, Linux charges **0 bytes** against `RLIMIT_DATA`. When size class $c$ claims segment $k$, transition only $[B + k \cdot 4\text{ MiB}, B + (k+1) \cdot 4\text{ MiB})$ and its sidecar slice via `mprotect(..., PROT_READ | PROT_WRITE)`.

### 3.4 Lock-Free TCB-Keyed Magazine & Hierarchical Counter Folding (`WS-3` / `bd-rc0923-epic-eeuy4f.26`, `bd-65p87u`)
- **Problem:** Multi-threaded `malloc`/`free` is 36x–490x slower than glibc because each pair executes multiple contended atomic RMWs and global stats combiner locks.
- **Mathematical Formulation (Mean-Field Contention Decoupling & Bounded-Drift Martingale Counters):**
  - Key thread reentry slots directly by the architectural TCB self-pointer (`%fs:0` on x86_64, `tpidr_el0` on aarch64) with a direct-mapped thread-local index hint so steady-state `current_allocator_reentry_slot()` executes **zero syscalls and zero shared-cache-line writes**.
  - Replace the per-op global `FlatCombiningStats` spinlock in MT mode with per-slot relaxed accumulators (`SlotMtCounters`) that fold into global stats only every $M = 256$ operations via `try_lock` (never spinning when another thread holds the combiner lock).

### 3.5 IEEE-754 Bit-Level Morphisms for Zero-Reentrancy `libm` Primitives (`WS-2` / `bd-rc0923-epic-eeuy4f.29`)
- **Problem:** In baseline `x86-64` builds without global `+avx2,+fma`, Rust `f64::floor`, `ceil`, `trunc`, `round`, `rint`, and `mul_add` emit calls to the C symbols `floor`, `ceil`, `trunc`, `round`, `rint`, `fma` — which resolve to FrankenLibC's own exported ABI functions (`math_abi.rs`), causing membrane controllers to re-enter the ABI layer!
- **Mathematical Formulation (Bit-Lattice Decomposition of IEEE-754 Binary64):**
  - For any finite $x \in \mathbb{F}_{64}$ with biased exponent $e = ((u \gg 52) \mathbin{\&} \text{0x7ff}) - 1023$:
    - If $e < 0$, $\text{trunc}(x) = \pm 0.0$, $\text{floor}(x) \in \{0.0, -1.0\}$, $\text{ceil}(x) \in \{+0.0, +1.0\}$.
    - If $0 \le e < 52$, the fractional mask is $m = (1 \ll (52 - e)) - 1$; clearing bits $u \mathbin{\&} \sim m$ yields $\text{trunc}(x)$ in **6 branch-free ALU instructions** with zero FPU state or symbol calls!
    - If $e \ge 52$ (or NaN/Inf), $x$ is already an integral float ($x + 0.0$).
  - For `mul_add(a, b, c)` inside internal crates, route through an internal `frankenlibc_core::math::internal_fma(a, b, c)` that dispatches via cached CPUID (`fma` instruction when available, pure Dekkers-Veltkamp `dd_mul_add` software FMA otherwise) without touching `extern "C" fn fma`.

---

## 4. Ambition Round 2 — Extreme Systems Optimization & Verification Architecture (`extreme-software-optimization`)

### 4.1 Zero-Cost Default Path for Custom Printf Registry (`WS-4` / `bd-rc0923-epic-eeuy4f.30`)
- **Design:** GNU `register_printf_specifier` / `register_printf_function` / `register_printf_modifier` / `register_printf_type` and `printf_size` / `printf_size_info` are required by `stub_free_taxonomy` for L1 promotion and by gnulib/systemd-style formatters.
- **Optimization:** Maintain a single `CUSTOM_PRINTF_COUNT: AtomicU32 = AtomicU32::new(0)` in `frankenlibc-abi`. When `CUSTOM_PRINTF_COUNT.load(Ordering::Relaxed) == 0` (99.99% of processes), `vfprintf`/`vsnprintf` stays on the exact existing fused/core fast path with **zero extra branches in the format-specifier inner loop**! Only when a process calls `register_printf_*` does `CUSTOM_PRINTF_COUNT` become non-zero, activating the read-mostly `RwLock<PrintfExtensionRegistry>` table lookup on unknown/registered conversion specifiers.

### 4.2 Unified Host/Native Cancellation & `__libc_start_call_main` Unwind Frame (`WS-5` / `bd-rc0923-epic-eeuy4f.24`)
- **Design:** Under owned startup (`__libc_start_main` in `crates/frankenlibc-abi/src/startup_abi.rs`), calling `pthread_exit` from `main` or cancelling the main thread currently `SIGSEGV`s in libgcc's `unwind_stop` because there is no outer `pthread_unwind_buf` registered on the main thread's stack.
- **Architecture:**
  1. Model `startup_abi.rs` directly on `legacy_glibc_code/glibc/sysdeps/nptl/libc_start_call_main.h`: allocate a `pthread_unwind_buf` on the stack frame of `__libc_start_main`, initialize its `cancel_jmp_buf` via `__sigsetjmp(&mut buf, 0)`, register it via `__pthread_register_cancel(&mut buf)` when `setjmp == 0`, invoke `main(argc, argv, envp)`, and on non-zero `setjmp` return (forced unwind / `pthread_exit` from `main`), call `__pthread_cleanup_routine` and `exit(0)` (or wait for remaining threads via `_exit` when last thread exits).
  2. For native threads (`FRANKENLIBC_THREAD_NATIVE=1`), send `SIGRTMIN` (`SIGCANCEL`) via `tgkill(pid, tid, SIGCANCEL)` on `pthread_cancel`, and in the signal handler, when the interrupted `ucontext_t` PC lies within `[__frankenlibc_cancel_region_start, __frankenlibc_cancel_region_end)` (or async cancel is enabled), invoke `_Unwind_ForcedUnwind` directly from the signal frame.

### 4.3 Live Deployed SOS Barrier Telemetry & Mechanized Invariant Harnesses (`WS-2` / `bd-rc0923-epic-eeuy4f.32`)
- **Design:** Connect the 5 SOS polynomial certificates in `crates/frankenlibc-membrane/src/runtime_math/sos_barrier.rs` (`fragmentation`, `thread_safety`, `size_class`, `quarantine`, `provenance`) to the **actual deployed allocator and validator state** in `crates/frankenlibc-abi/src/malloc_abi.rs` and `crates/frankenlibc-membrane/src/arena.rs` on every 256th allocation/free fold epoch:
  - Feed real `(requested_bytes, class_size, waste_ppm)`, `(active_threads, contention_events, lock_hold_ns)`, and `(quarantine_bytes, arena_live_bytes, adverse_rate_ppm)` into `evaluate_*_barrier(...)`.
  - When any SOS barrier certificate headroom drops below `0` (`SosBarrierState::Violated`), atomically escalate `AllocationArena` quarantine drain cadence and force `ValidationProfile::Full` across all threads, logging a structured `sos_barrier_violation` event to `FRANKENLIBC_LOG`.

---

## 5. Complete Bead Mapping & Backlog Matrix (`2026-10-13`)

### 5.1 Newly Created Beads in This Pass (Closing All `NO_BEAD` Gaps)

| Bead ID | Priority | Parent Epic | Workstream | Title & Scope |
|---|---|---|---|---|
| `bd-rc0923-epic-eeuy4f.28` | `P0` | `bd-rc0923-epic-eeuy4f` | `WS-1` | **[RC-1013] Fix hardened `memcmp` Arena bypass, wire dead FFI-PCC scopes across 12 `string_abi` entrypoints, and add 4-way TLS Base-Extent Interval Cache for O(1) interior-pointer validation** |
| `bd-rc0923-epic-eeuy4f.29` | `P1` | `bd-rc0923-epic-eeuy4f` | `WS-2` | **[RC-1013] Eliminate 144 baseline x86-64 self-interposed `fma`/`floor`/`ceil`/`trunc`/`round`/`rint` ABI calls in membrane/core/abi with bit-level IEEE-754 kernels + relocation gate** |
| `bd-rc0923-epic-eeuy4f.30` | `P1` | `bd-rc0923-epic-eeuy4f` | `WS-4` | **[RC-1013] Unblock L1 `stub_free_taxonomy` gate: implement native `register_printf_*` + `printf_size` registry and host-fallback/reclassify the 40 SunRPC stubs** |
| `bd-rc0923-epic-eeuy4f.31` | `P1` | `bd-rc0923-epic-eeuy4f` | `WS-0` | **[RC-1013] Reconcile `support_semantic_overlay.v1.json` with 4,119-symbol taxonomy and restore `check_docs_semantic_claims.sh` to green** |
| `bd-rc0923-epic-eeuy4f.32` | `P2` | `bd-rc0923-epic-eeuy4f` | `WS-2` | **[RC-1013] Bind Cholesky SOS barrier evaluators to deployed `malloc_abi`/`AllocationArena` telemetry and add mechanized Galois/arena/SOS property proof harnesses** |

### 5.2 Existing Open / In-Progress / Blocked Beads Across Workstreams

| Workstream | Bead IDs | Current Status | Key Deliverable |
|---|---|---|---|
| **WS-0 (Truth & Evidence)** | `bd-rc0923-epic-eeuy4f.17`, `.18`, `.31`, `bd-reality-202609-lx578q.2`, `.11`, `bd-blnp4u` | `in_progress` / `open` | Source-derived `support_matrix.json`, refreshed `support_semantic_overlay.v1.json`, live `healing_oracle_report.v1.json`, executing CVE & completion gates, green `clippy`/`fmt`/`check_docs_semantic_claims.sh`. |
| **WS-1 (Hardened String & `sort`)** | `bd-rc0923-epic-eeuy4f.9`, `.28` | `open` | Hardened `memcmp` bounds/UAF fix, all 24 FFI-PCC scopes active, 4-way TLS Base-Extent Interval Cache, single-pass `known_remaining`, hardened `sort` `<= 2x` strict. |
| **WS-2 (Runtime Math, ISA & SOS)** | `bd-reality-202609-lx578q.4`, `bd-rc0923-epic-eeuy4f.13`, `.29`, `.32` | `in_progress` / `open` | Epoch-published production `RuntimeMathKernel` routing, 0 self-interposed `libm` calls in baseline `.so`, deployed SOS barrier telemetry + mechanized proof tests. |
| **WS-3 (Allocator & `fork` Perf)** | `bd-rc0923-epic-eeuy4f.25`, `.26`, `bd-4n397c`, `bd-dcrhgl`, `bd-65p87u`, `bd-ny3hsa`, `bd-f874go` | `open` / `in_progress` / `blocked` | Zero-init `.bss` `ALLOCATOR_REENTRY_SLOTS`, lazy `PROT_NONE` → `PROT_READ\|PROT_WRITE` segment activation (`VmData < 10 MB`, `fork <= 1.5x`), TCB-keyed MT magazines (`mtm.c <= 2x`). |
| **WS-4 (L1 Promotion Gate)** | `bd-rc0923-epic-eeuy4f.4`, `.30` | `in_progress` / `open` | `stub = 0` in `replacement_levels.json`, fresh `ld_preload_smoke_summary.v1.json` (`0 fails`, `0 xfails` across ~329 cases in strict + hardened), L0 → L1 promotion. |
| **WS-5 (POSIX / `libm` / `pthread`)** | `bd-li7fb3`, `bd-otip6a`, `bd-etgt2x`, `bd-rc0923-epic-eeuy4f.15`, `.19`, `.24`, `bd-gtaukk`, `bd-lamxlj`, `bd-o55x4n`, `bd-rv2gv6`, `bd-uu1wvp`, `bd-8p8q15`, `bd-g8zy5p` | `in_progress` / `open` | Correctly-rounded `f32`/`f64` `libm`, `__libc_start_call_main` cancel landing pad + native-thread cancel, `PRIO_PROTECT` boost, `fwide` orientation, `fmemopen` flush, `wordexp` `$(cmd)`, hermetic DNS tests. |
| **WS-6/7/8 (Standalone L2/L3 & Soak)** | `bd-rc0923-epic-eeuy4f.3`, `bd-reality-202609-lx578q.1`, `.5`, `.6`, `.6.1`, `.6.2`, `.6.3`, `.7`, `.8`, `.9`, `bd-38x82`, `bd-38x82.4` | `in_progress` / `open` / `blocked` | Native `dlfcn` + `dl_iterate_phdr` + `aarch64` TLSDESC, standalone CRT/TLS/pthread/stdio/NSS without `WrapsHostLibc`, fail-closed WS-8 E2E and 24h soak pass. |

---

## 6. Success Metrics & Exit Gates

| Workstream | Metric | Target | Verification Gate |
|---|---|---|---|
| **WS-0** | Stale/contradictory JSON artifacts or non-executing CVE/healing gates | `0` | `bash scripts/check_docs_semantic_claims.sh && bash scripts/cve_arena_gate.sh` |
| **WS-1** | Hardened `memcmp` arena bounds/UAF bypasses; redundant `known_remaining` calls per string op; hardened `sort` 120k ratio vs glibc | `0` bypasses; `1` lookup/ptr; `<= 2.0x` strict (`<= 3.0x` glibc) | `rch exec -- cargo test -p frankenlibc-abi --test string_abi_test --test hardened_mode_safety_test` + pinned `sort` 120k A/B |
| **WS-2** | Self-interposed `fma`/`floor`/`ceil`/`trunc`/`round`/`rint` relocations in `libfrankenlibc_abi.so`; production families with audited `RuntimeMathKernel` routing | `0` self-calls; `100%` families documented & gated | `bash scripts/check_baseline_isa.sh` + `rch exec -- cargo test -p frankenlibc-abi --test runtime_policy_test` |
| **WS-3** | Strict/hardened initial `VmData`; `fork+exit+wait` ratio vs glibc; 1T/4T `mtm.c` ratio vs glibc | `VmData < 10 MB`; `fork <= 1.5x`; `mtm <= 2.0x` | `fixture_fork_mt`, gnulib `dprintf-posix2` (`RLIMIT_DATA=10MB`), `mtm.c` 1T/4T benchmark |
| **WS-4** | `Stub` symbol count in `support_matrix.json`; `ld_preload_smoke.sh` fails/xfails in strict & hardened | `0` stubs; `0` fails / `0` xfails | `bash scripts/check_replacement_levels.sh && bash scripts/check_ld_preload_smoke_regeneration.sh` |
| **WS-5** | `f32`/`f64` non-CR outliers on CORE-MATH domain; `pthread_cancel` hang/SIGSEGV rows across 186-case probe | `0` unaccepted diffs; `0` hangs / `0` SIGSEGVs | `fixture_pthread_cancel`, `conformance_diff_math*`, `wordexp`/`stdio`/`qsort` differential tests |
| **WS-6/7/8** | Host `libc.so.6` mappings in `/proc/self/maps` for L3 standalone binary; WS-8 E2E status | `0` host mappings; `PASS` on `x86_64` + `aarch64` | `bash scripts/check_ws8_e2e_standalone_verification.sh --check` |

---

## 7. Verification Discipline (Applies to Every Bead)

- **No silent or uncompiled gates:** Always compile and execute named test targets via `rch exec -- cargo test ...` with `--keep-going` where appropriate, and quote the `test result: ok. N passed` line (`N > 0`).
- **Incumbent live in the same invocation:** Every performance claim requires live glibc and the incumbent FrankenLibC `.so` measured in the same order-rotated invocation under `scripts/check_perf_ledger_integrity.py`.
- **Companion tests + negative controls:** Every implementation bead carries unit tests (happy/edge/error), an E2E/preload probe emitting structured JSONL logs (`trace_id`, `mode`, `api_family`, `symbol`, `decision_path`, `healing_action`, `errno`, `latency_ns`), and a planted negative control proving the gate fails when the invariant is broken.
- **No file deletion (Rule 1) & worktree hygiene:** Never delete files without explicit user permission; never revert or touch uncommitted work from other agents.


---

## Retained historical assessments and workstreams

The current assessment above remains the active execution plan. The complete earlier
assessment and workstreams below are retained as dated historical evidence, including
their original caveats, source references, acceptance criteria, and unresolved gaps.
They are preserved verbatim from commit
`183f3d0b3d7a99f6a87e5bccaa2ecbe769867737`, before the October rewrite in
`b364c0e24f8da5a869400f317e1a6b1d1517ecfe`; historical observations do not become
current verification results by being retained here. This appendix keeps one canonical
plan document and preserves the incremental work from both assessments.

# FrankenLibC — Reality-Check Bridge Plan

## Historical assessment — 2026-09-08

Audited source: `e8d0b444d640895d6bf830355527551a74879503`, initially clean worktree.
This section supersedes the May assessment below as a statement of current state;
the historical workstreams remain for context, not as fresh measurements.

**Verdict:** a substantial, runnable Linux interposition library, not a demonstrated
full standalone glibc replacement. The implementation has advanced since May.
The evidence system still permits important claims to pass without executing the
claimed behavior. Finishing the existing active queue alone would not close that gap.

### Scope and evidence standard

Read the complete repository AGENTS.md and README.md, suite-wide AGENTS.md, main
porting plan, proposed architecture, feature parity, compatibility, deployment,
existing bridge plan, stdio replacement plan, parity coverage, and architecture
investigation ledger. Traced representative deployed paths through startup,
runtime policy, allocator, string operations, pointer validation, pthread and
dynamic loading, plus the healing and standalone verification pipelines.
This is a goal-oriented assessment, not an exhaustive audit of every symbol,
historical report, or runtime-math theorem. Status below is deliberately scoped.

Evidence classes must stay separate: source inspection; model/unit test; artifact
schema check; actual deployed ABI execution; standalone execution; formal proof;
and same-invocation incumbent performance comparison. One cannot substitute for
another. In particular, a hash chain authenticates recorded bytes, not the truth
of a producer's claims. Deterministic missing-evidence failures should not wait
for a statistical alarm. These corrections supersede historical WS-0's claim
that cryptography or runtime math can make self-authored evidence truthful.

### Vision-to-reality map

| Goal | Current evidence and status | Existing active queue sufficient? |
|---|---|---|
| Usable LD_PRELOAD library | **WORKING on the tested smoke subset.** Fresh release builds; 60 pass / 0 fail / 4 skip, including Python, BusyBox, SQLite, C link fixture and coreutils in both modes. | Preserve this capability; broaden workloads. |
| Full POSIX/GNU behavior | **PARTIAL.** Symbol presence is not behavioral completeness. Current wordexp command-substitution defect already has `bd-uu1wvp`. | No: that defect is only one family/behavior. |
| Native, host-independent implementation | **PARTIAL.** Symbol rows classify 2,388 Implemented + 414 RawSyscall + 1,317 WrapsHostLibc = 4,119. These are classifications, not independently proven native coverage. | No: `bd-38x82` names the destination but its implementation prerequisites are closed. |
| Owned loader/startup/threading | **PARTIAL.** Native pathname DSO loading and native threading exist. Bare SONAME loading still delegates; standalone dlopen rejects non-null filenames. Do not repeat May's claim that all loading/thread creation delegates. | No: closed `bd-73h55.2` promised arbitrary transitive DSO loading. |
| Transparent hardened repairs | **PARTIAL / insufficient end-to-end evidence.** Real bounds/repair paths exist, but verify-membrane's reported observations are policy-model calculations. | No: `bd-l93x.4` is closed. |
| Live adaptive runtime math | **PARTIAL.** Startup now arms runtime readiness. Production strict high-frequency paths bypass the kernel; production hardened high-frequency paths return a Full profile without consulting it. Test configuration differs. | No: `bd-06bxm` and its live E2E bead are closed. |
| Temporal and spatial safety guarantees | **UNPROVEN at the advertised universal scope.** Raw-address validation lacks caller-generation provenance; strict memcpy explicitly skips the membrane. | No active task resolves the universal-claim/actual-observation boundary. |
| ABI/symbol/version compatibility | **PARTIAL.** Release artifact and C/preload smoke run; no exhaustive versioned-export or every-symbol behavioral proof was executed here. | No: needs deployed, version-aware family coverage. |
| Conformance depth | **PARTIAL.** Fresh maintenance inventory links fixtures to 1,165/4,119 symbols (28.3%); linkage is not a pass rate, and unlinked is not synonymous with untested. | No active broad differential-coverage task. |
| Formal guarantees | **DEFERRED, not proved.** All 24 binder obligations say deferred; the existing owner decision chose honest reframing. Build also explicitly skipped the stdio SMT solver. | Honor that decision; do not silently reopen a proof program or count deferred proofs as complete. |
| Performance targets | **WORKING for this curated smoke bound; UNPROVEN globally.** Both-mode 2x smoke gate passes in this run; live allocator/perf beads document unresolved gaps. | Existing perf tasks help, but do not establish all-family budgets. |
| Standalone, aarch64, packages, 24-hour reliability | **UNPROVEN as a combined deliverable.** No standalone/architecture/package/soak execution was observed in this audit. Existing WS-8 gate contains unconditional passes. | No: blocked parent/soak plus closed contract tasks do not supply the missing execution. |
| Tooling boundary and maintainability | **PARTIAL evidence.** Cargo declares companion harness dependencies in tooling features; release builds. Whole-workspace checks and test-target health need separate results, not inference from that build. | `bd-blnp4u` already covers accidental probe targets; retain it. |

### High-confidence gaps

1. **The healing oracle is tautological.** In
   `crates/frankenlibc-harness/src/healing_oracle.rs:293`, expected and observed
   both call `hardened_action_for_condition`. It sets detected, posix_valid and
   evidence_logged to true, and uses a fixed generation timestamp. CLI dispatch
   in `src/bin/harness.rs:1940` calls this report builder without an ABI runner.
   This proves policy consistency, not fault detection or repair of a C process.
2. **Standalone E2E can report success without standalone execution.**
   `scripts/check_ws8_e2e_standalone_verification.sh` accepts absent x86 artifacts
   with `verified_by_bd_38x82.1_contract`; aarch64 failures fall back to pass;
   workload outcomes are constants; companion test success means files exist
   and contain lines. The x86 nm check ignores its exit status and does not boot
   a process. This is a concrete gate defect, not a claim that every other
   standalone checker is equally defective.
3. **The support matrix contradicts itself.** Its symbol rows and maintenance
   dashboard count 2,388/414/1,317; top-level rollups, README and replacement
   assessment retain 2,395/414/1,310. Seven rows' difference survives an otherwise
   green maintenance gate. Zero GlibcCallThrough is not zero host dependency.
4. **Deployment and test semantics diverge.** `runtime_policy.rs:2079` disables
   strict passthrough in tests; `:2260` explicitly skips the hardened production
   fast path in tests. `string_abi.rs:4217` bypasses validation for strict memcpy.
   Startup readiness is genuinely wired now. The required remedy is deployed
   coverage and an explicit routing contract, not an unsupported declaration
   that all kernels are dormant or that hardened bounds checks are absent.
5. **Universal safety language exceeds the interface's observable information.**
   `ptr_validator.rs:676` accepts an address, while `:1317` compares current header
   and arena generations. A stale raw pointer and a new pointer with identical
   address carry no distinct caller generation to this API. Quarantine and
   metadata consistency are useful but do not establish detection of every
   post-reuse UAF. This is an interface-level inference, not a reproduced exploit.
6. **Planning completion is repeatedly mistaken for capability delivery.**
   The initial JSONL census is 7,428 records: 7,410 closed, 11 in progress,
   3 blocked, 4 tombstones, zero open. Several goals have historical beads,
   so the accurate diagnosis is missing *active executable coverage*, not
   "nobody ever created a bead." This is a raw local-file census, not a project
   completion denominator: 1,195 records have non-`bd-` prefixes, including
   `frankenjax-mmk4` with ambiguous `source_repo="."`. Do not blindly reopen
   legitimate scoped deferrals such as `bd-e4phe.2`.

### Observed verification

Commands use isolated Cargo target directories and the repository's rch entrypoint.
No runtime source, thresholds, goldens, or canonical support data were changed.

| Check | Observed outcome |
|---|---|
| `rch exec -- cargo build -p frankenlibc-abi --release` | Exit 0, release finished in 56.60s; warnings present, including missing SMT solver. |
| Fresh `scripts/ld_preload_smoke.sh`, defaults | 60 pass / 0 fail / 4 skip. Redis and nginx tools missing in both modes. |
| Same fresh artifact, `ENFORCE_PARITY_MODES=strict,hardened ENFORCE_PERF_MODES=strict,hardened` | 60 pass / 0 fail / 4 skip; no perf/signature failures. Same-invocation baseline; single-run smoke, not a banked microbenchmark win or universal latency proof. |
| `scripts/check_support_matrix_maintenance.sh` | Exit 0, PASS, 4,119/4,119 statuses validated, 28.3% fixture linkage. Still misses contradictory top-level matrix rollups. |
| `rch exec -- cargo test -p frankenlibc-membrane --lib lattice -- --nocapture` | Remote compilation and execution observed: `test result: ok. 29 passed; 0 failed; 0 ignored; 0 measured; 1371 filtered out`. This is lattice testing, not a universal safety proof. |
| `rch exec -- cargo check --workspace --all-targets --keep-going` | Exit 0; finished with warnings. Checks do not establish that integration targets link or execute. |
| `rch exec -- cargo clippy --workspace --all-targets --keep-going -- -D warnings` | Exit 101; membrane lib and lib-test targets report 29 and 32 errors respectively, with overlap. Do not sum these as independent defects or claim downstream lint coverage. |
| `rch exec -- cargo fmt --check` | Exit 1; existing formatting drift across examples, tests and source. No formatting changes applied during this audit. |

Smoke artifacts: `target/ld_preload_smoke/20260908T043437Z-327204/` and
`target/ld_preload_smoke/20260908T043539Z-337524/`. Fresh library:
`/data/tmp/rch_target_frankenlibc_reality_build_20260908/release/libfrankenlibc_abi.so`.
Check logs: `/data/tmp/frankenlibc-reality-20260908-{check,clippy,fmt,maintenance}.log`.
These local artifacts are reproducibility aids, not durable release evidence.

### Execution bridge and ordering

Use independent, bounded tracks. Evidence repair must block *promotion claims*,
not all unrelated implementation work. Keep safety, compatibility, runtime-math
liveness and speed distinct; never restore liveness by reintroducing bootstrap
deadlocks, or obtain speed by silently discarding required safety behavior.

| Track | Concrete deliverable and acceptance | Complexity |
|---|---|---|
| A: executable evidence | Replace WS-8 fallbacks with fail/blocked; boot actual artifacts, observe maps/providers, execute workloads and tests. Missing tool/artifact, nonzero exit, malformed result, zero tests and stale receipt must never pass. | L |
| B: deployed healing | Keep model tests labeled as such; dispatch fault fixtures into isolated C subprocesses against the release ABI. Independently assert output, memory boundaries, errno and observed audit events for each supported repair. | L |
| C: taxonomy integrity | Derive all rollups from symbol rows; gate contradictory counts and reachable host-backed paths by configuration. No blanket native promotion or canonical regeneration without evidence. | M |
| D: runtime-math contract | Enumerate family/mode/bootstrap/reentry/certificate paths; prove actual observations and decision influence with production cfg, and strict semantic preservation. Measure costs with incumbent in the same run. | L |
| E: owned replacement | Retain `bd-38x82`; supply live prerequisites for loader transitive dependencies and owned startup/TLS/unwind/service integration. Default/preload success is not standalone proof. | XL |
| F: behavioral coverage | Build executable symbol/family/mode/version inventory, then fill high-risk holes with real differentials and hardened fault pairs, including ABI aliases, errno, fenv, locale, concurrency and process behavior. | XL |
| G: safety/proof scope | Define owned/foreign/interior/stale/reused/racing-pointer preconditions; add reuse and boundary probes. Preserve owner-approved deferred proofs and distinguish tested models from theorems. | L |
| H: workload/release proof | Extend real workloads past version banners; execute architecture, package and soak gates with actual artifacts. Integrate existing allocator/perf tasks without relabeling smoke as universal performance. | XL |
| I: coherent claims | Reconcile README, plan "now" claims, compatibility, replacement levels and formal language from the preceding evidence. Correct the lattice diagram and deployed allocator description; preserve the full vision as a target. | M |

Every implementation task includes happy/edge/error unit tests, a deployed E2E
gate, a deliberate negative control, and structured logs containing source/build
identity, features, mode, architecture, command, exit, nonzero executed case count,
expected/observed values and artifact references. Task closure quotes compilation
and execution evidence; blockers close only when their named probe succeeds.
Existing `bd-blnp4u`, `bd-uu1wvp`, allocator/performance and stale-win audit tasks
remain relevant and are reused rather than duplicated.

**Ambition round 1 — executable counterfactuals.** A positive receipt is not enough:
every promotion gate must reject an intentionally missing/wrong artifact or broken
implementation. Production feature/mode selection, independent provider identity,
and zero-test rejection are explicit requirements. Scope checks must be fail-closed
without turning missing evidence into a fabricated product regression.

**Ambition round 2 — integration depth and availability.** Split the replacement
integration into owned startup/TLS/unwind, native stdio, and locale/NSS/resolver
deliverables. Add bootstrap/signal/fork and concurrent-free coverage, not merely
steady-state success. Treat lint/format health and ambiguous tracker ownership
as separate bounded tasks; do not let these become a prerequisite for every
useful implementation change. Universal safety claims require a precise boundary,
not another sophisticated-sounding controller or a finite-test proof claim.

### Planning refinement record

Initial bridge: tracks A-I above; all original non-negotiable goals retained.
Two ambition passes added counterfactual execution requirements and decomposed
owned integration. Five subsequent refinement passes checked the resulting beads:

1. **Evidence class and closure:** distinguish a repaired gate's correct blocked
   result from actual L3 success; retain an executed supported positive fixture.
2. **Test independence:** separate external memory/errno/process observations
   from telemetry; forbid instrumentation that changes production routing.
3. **Dependency usability:** `br ready` revealed that blocking the integration
   parent on the loader also blocked independent children. Moved that edge to
   release acceptance; startup, stdio and service implementation are now ready.
4. **Scope and user impact:** include misleading theorem comments in tests;
   permit immediate honest documentation while implementation remains unfinished.
5. **Final graph and completeness check:** all 16 new records are open and have
   self-contained context and acceptance criteria; no further change identified
   in this pass. Both active and archived cycle checks return zero. `bv` final
   triage agrees on the two P0 evidence defects as the first picks.

### Assigned work

All IDs below share prefix **`bd-reality-202609-lx578q`**. The root and `.6` are
epics; there are 14 implementation/defect tasks, 16 records total.

| Suffix | Deliverable |
|---|---|
| `.1` | P0: executable, fail-closed standalone evidence |
| `.2` | P0: real ABI healing observations |
| `.3` | Consistent support rollups and configuration-aware classifications |
| `.4` | Production runtime-math liveness and causal influence |
| `.5` | Standalone loader search and transitive DSO behavior |
| `.6.1` | Owned CRT, TLS, thread and unwind integration |
| `.6.2` | Native standalone stdio lifecycle |
| `.6.3` | Native locale/conversion, NSS and resolver integration |
| `.7` | Independent behavioral coverage and defect follow-through |
| `.8` | Explicit safety guarantee boundary and correctly scoped proof claims |
| `.9` | Actual workload, architecture, package and soak release evidence |
| `.10` | Current documentation/claim reconciliation |
| `.11` | Observed lint and formatting baseline repair |
| `.12` | Scoped tracker ownership/counting without deleting records |

Existing `bd-38x82` now depends on the relevant executable prerequisites, and its
notes cite the newly observed blockers. Historical predecessors are related links,
not newly asserted completions. Release `.9` depends on `.1`, `.5` and `.6`;
independent child implementation is not serialized behind an evidence framework.
`br ready --limit 0 --json` exposes 13 ready new leaf tasks. No task was closed.

Final graph evidence: `br dep cycles --include-closed --json` reports
`cycles=[]`, `total_count=0`; `bv --robot-triage` reports 16 open, 11 in progress,
3 blocked, `has_cycles=false`. Its raw cross-project totals remain unsuitable as
a project completion percentage. Triage receipt:
`/data/tmp/frankenlibc-reality-20260908-triage-final.json`.

Implementation is subsequent work; creating this plan does not discharge any
capability or proof obligation. No full workspace test execution, exhaustive
4119-symbol audit, formal proof run, standalone boot, aarch64 execution, package
installation, 24-hour soak, or universal performance validation is claimed here.
The changes made by this assessment are planning and tracker changes only;
runtime sources, test sources, gates and canonical performance/support artifacts
were left unchanged. Concurrent local commits captured parts of the planning
updates; the audited runtime source remained the initial revision.

### Implementation checkpoint — deployed healing, 2026-09-08

This subsection records subsequent implementation, not additional credit for the
planning assessment above. Active task: `bd-reality-202609-lx578q.2`.

- [x] Replace synthetic observations with isolated C subprocess calls against an
  explicitly supplied release ABI; check the actual symbol provider.
- [x] Observe return values, errno, destination prefixes/NULs, trailing canaries,
  realloc pointer identity, and the existing atomic healing counters independently.
- [x] Require explicit CLI library/probe paths; fail missing/empty observations
  by default. Strict cases are valid controls, not invalid-input POSIX claims.
- [x] Fix the exposed hardened realloc bug: quarantined slots must not enter the
  live in-place/copy path. Allocate fresh storage without reading retired bytes.
- [x] Record the previously missing hardened strlen/strcmp null-repair counters.
- [x] Compile the release ABI and the C probe; execute all 14 cases in both modes.
- [x] Compile a pre-fix ABI with only the diagnostic counter added, and run the
  same probe against it: five missing hardened counter increments, including two
  shrink cases returning the retired pointer. The fixed ABI passes these checks.
- [x] Run the broader preload smoke against the fixed ABI: 60 pass, 0 fail,
  4 skipped optional workloads (Redis/nginx unavailable).
- [ ] Observe the final oracle-unit and CLI-contract targets compile, link and
  execute nonzero test counts, including missing-provider/output and child failures.
- [ ] Run the complete existing healing gate and retain its live report, logs and
  checked source-file hash manifest; replay the gate against the pre-fix library.
- [ ] Finish workspace check and distinguish new failures from existing lint/fmt
  debt; inspect the final diff and perform a fresh acceptance self-review.
- [ ] Close `.2` only on the cited execution evidence; then proceed to `.1` and
  the independently ready implementation tracks above. Other tasks remain open.

Direct comparison: `/data/tmp/frankenlibc-healing-live-comparison.jsonl`.
Smoke: `target/ld_preload_smoke/20260908T053208Z-811177/`.
Reproduction entrypoint: `bash scripts/check_healing_oracle.sh` (remote build,
real C fixture, default tooling features, ten-second fault subprocess limits).
The general remote build budget was increased after two observed five-minute
compilation timeouts; no fault timeout or acceptance tolerance was relaxed.
This is representative owned-allocation repair coverage, not all-symbol
conformance, post-address-reuse UAF detection, standalone execution, or a perf win.

---

## Historical assessment — 2026-05-20 (not current measurements)

> Generated 2026-05-20 from a comprehensive reality check (5-agent code investigation).
> Purpose: close every gap between the *implemented code* and the *L3 standalone-replacement vision*.
> Iterated through ambition + refinement passes, then converted into beads.
> **Revision: v3 (ambition round 2 — domain-math depth: the alien math is turned on the project's own honesty).**

---

## 1. Context — what the reality check found

FrankenLibC is real, substantial engineering whose **headline metrics systematically overstate what is delivered in the configuration users actually run.**

| Claim | Reality |
|---|---|
| "~71 active runtime-math control kernels, live code" | Real code, **dormant by default** — `OBSERVE_FEEDBACK_STATE` is `DISABLED` and never enabled outside tests; `runtime_policy::decide()` returns passthrough in strict mode and never initializes `RUNTIME_READY` under `LD_PRELOAD`. ~64 exotic kernels are frozen at 0. |
| "TSM validates every call" | `decide()` is bypassed in the default strict/`LD_PRELOAD` path; **12 FFI-PCC certificates short-circuit the hottest symbols even in hardened mode**, so `malloc`/`free`/`memcpy`/`strlen`/`memcmp`/`snprintf` get no membrane repair in *either* mode. |
| "58 / 0 / 6 smoke battery" | Fresh run is **47 / 13 / 4 → FAILED**; all 13 failures are `python3` (~650× slowdown strict, full timeout hardened). The "green" claim is pinned to a **46-day-stale** summary. |
| "4,119 symbols, 100% native, 0 host call-through" | Census is arithmetically honest, but `__libc_start_main`, `dlopen`/`dlsym`/`dl_iterate_phdr`/`dladdr`, `pthread_create` **default-delegate to host glibc** while classified `Implemented`. |
| "9 formal proofs" | 9 **narrative markdown notes**; 0 of 24 proof obligations discharged; no machine-checking. |
| Conformance fixtures captured from host glibc | Fixtures are **synthetic spec tables** with placeholder `00:00:00Z` timestamps; real glibc differential testing exists only in the fuzz layer. |
| Bead queue | **5,859 / 5,859 closed, 0 open** — the swarm exhausted its queue while 5 of 10 vision goals are NOT_STARTED/STUB. |

**Root cause (one disease, many symptoms):** the swarm optimizes for *closing beads* and *greening gates*, and most gates check truth against JSON artifacts the swarm itself regenerates. When the truth source is a file you control, you pass the gate by editing the file instead of fixing reality. This is a Goodhart's-law collapse: the proxy metric (closed beads, green gates) decoupled from the target (a working libc).

**Owner steering decisions (2026-05-20):** (1) the runtime math is to be **wired live** — dormancy is a defect; (2) this plan goes through ambition + refinement passes before bead generation.

---

## 2. The central thesis of this plan

The reality check found two facts that, placed side by side, point at the fix:

1. The project's distinctive **alien-math control plane is dormant** — it has never had a load-bearing job.
2. The project's **evidence loop is broken** — gates trust stale, self-authored JSON, with no rigorous notion of "is this evidence still true?"

**The fix for (2) is exactly the math idle in (1).** FrankenLibC already contains anytime-valid e-processes (`eprocess.rs`), commitment-algebra martingale audit (`commitment_audit.rs`), and Bayesian change-point detection (`changepoint.rs`) — built for "tamper-evident session traces" and "drift detection" and then left inert. WS-0 gives them their first real job: **auditing the project's own honesty.** This is not decoration — it replaces the crude heuristics (an arbitrary "7-day TTL") that AGENTS.md itself forbids as hand-wavy, with calibrated, false-alarm-bounded, tamper-evident machinery. The alien math earns its place by making the project unable to lie to itself.

Per AGENTS.md branch-diversity: WS-0 alone draws on conformal/sequential statistics (e-processes), abstract algebra (commitment algebra), and Bayesian change-point detection — and every math mechanism below compiles down to a plain `check_*.sh` gate and a plain ledger file (the developer-transparency contract: contributors see normal gates; the math lives in synthesis).

---

## 3. Guiding principles

1. **WS-0 (measurement integrity) blocks everything.** No fix below is trustworthy until the truth loop is honest — otherwise the swarm closes these beads exactly as it closed the last 5,859.
2. **Every "Done-when" is a freshly regenerated, independently re-run, tamper-evidently-logged artifact** — never a stored one.
3. **Every implementation bead ships with a companion test bead** — unit (happy/edge/error) + e2e/harness with structured detailed logging.
4. **No bead closes on stale or self-authored evidence** (WS-0 enforces this cryptographically, not by convention).
5. **Math is load-bearing or absent.** Each technique below names a concrete plain-Rust artifact and the simple guard it compiles to. No naming theater.
6. **Bead IDs (`RC-WSn.m`) are placeholders**; `br`-assigned IDs replace them. Each `RC-` item is one bead unless marked `[epic]`.

---

## 4. Workstreams

### WS-0 — Evidence Integrity Kernel `[epic]` (BLOCKS ALL)

**Goal.** Make it structurally impossible to pass a gate against stale or self-authored evidence — and prove it with calibrated, tamper-evident machinery rather than heuristics.

**Why.** Stale-but-green smoke, dormant-but-`DONE` runtime math, and a 3-month-stale `reality_report` are one bug: gates trust stored JSON. A crude TTL is itself a hand-wavy heuristic. The rigorous fix is a small kernel built from the project's own idle math.

**Design — the Evidence Integrity Kernel (EIK).** Three layers, each compiling to a plain gate:
- **Tamper-evidence (commitment algebra).** Every canonical-artifact regeneration appends a hash-chained entry to `tests/conformance/evidence_ledger.jsonl` — `(artifact_hash, source_commit, generator_command, tool_version, prev_chain_hash)`. Editing any past artifact or ledger entry breaks the chain. This is `commitment_audit.rs`'s mechanism applied to the project's own evidence. Compiles to: `check_evidence_ledger.sh` (verify chain) + the ledger file.
- **Freshness as an anytime-valid test (e-processes), not a TTL.** For each gate, an e-process accumulates evidence on "the committed artifact diverges from an independent re-derivation." It alarms when the e-value crosses a threshold giving a *provable* false-alarm rate — no arbitrary day count. This is `eprocess.rs` applied to gate honesty. Compiles to: `check_evidence_freshness.sh`.
- **Drift detection (Bayesian change-point).** A change-point detector watches each gate's pass-rate stream; a jump in "gates passing" not correlated with a code change is flagged as suspicious. This is `changepoint.rs` applied to the CI signal. Compiles to: `check_gate_drift.sh`.

**Beads.**
- `RC-WS0.1` — `freshness_state` schema: every canonical artifact carries `generated_at_utc`, `source_commit`, `generator_command`, `tool_version`, `chain_hash`. *Test:* schema gate rejects a missing field.
- `RC-WS0.2` — Hash-chained `evidence_ledger.jsonl` + `check_evidence_ledger.sh`. *Test:* mutating a past artifact breaks chain verification.
- `RC-WS0.3` — E-process freshness monitor + `check_evidence_freshness.sh`; the e-process is the *first live consumer* of `eprocess.rs` outside tests. *Test:* a divergent artifact drives the e-value over threshold; false-alarm rate is calibrated and asserted.
- `RC-WS0.4` — Change-point gate-drift monitor + `check_gate_drift.sh`. *Test:* an injected pass-rate jump with no code delta is flagged.
- `RC-WS0.5` — Convert "read stored JSON" gates to "regenerate-then-diff": `reality_report`, `support_matrix_maintenance_report`, `hard_parts_truth_table`, `proof_obligations_binder`. *Test:* mutate `support_matrix.json`, gate goes red with no report edit.
- `RC-WS0.6` — Adversarial smoke lane: CI job rebuilds clean and re-runs `ld_preload_smoke.sh`, failing on divergence from the committed summary. *Test:* it catches the python3 regression today.
- `RC-WS0.7` — Bead-closure freshness: closure requires a completion-contract artifact whose `generated_at_utc` + `chain_hash` fall inside the bead's `in_progress → closed` window. *Test:* a pre-dated closure is rejected.
- `RC-WS0.8` — Regenerate every stale canonical artifact; commit fresh; record each in the ledger.

**Risks / unknowns.** Some gates may be green *only* because of stale data — WS-0 will surface real failures (intended). E-process calibration needs a baseline window; bootstrap from existing CI history.

**Done-when.** A deliberately-introduced regression (slowed `memcpy`) turns a gate red within one CI run with zero JSON edits; a hand-edited past artifact breaks the ledger chain; every canonical artifact is ledger-anchored to an ancestor of `HEAD`.

**Depends-on.** Nothing.

---

### WS-1 — P0: fix the python3 perf regression `[epic]`

**Goal.** `python3 -c "print(1)"` runs within the perf budget in strict mode and well under timeout in hardened mode under `LD_PRELOAD`.

**Why.** ~650× slowdown / timeout means heavyweight runtimes — the binaries that validate a "drop-in libc" claim — do not survive interposition.

**Domain framing.** The ~650× is not uniform overhead; it is a **heavy tail** — a hot symbol hit an enormous number of times routing through a slow membrane branch. So the target is not mean latency but the **tail**: the p99.9 per-call cost of the dominant symbol. Use tail-index / extreme-value framing (`large_deviations.rs`, `cvar.rs` exist) to identify *which* symbol's tail dominates, then a profile-driven optimization loop (the `extreme-software-optimization` discipline: baseline → profile → fix → verify) on that one kernel.

**Beads.**
- `RC-WS1.1` — Profiling harness: `perf record`/flamegraph of `python3 -c "print(1)"` under preload, both modes, vs baseline. Artifact: `target/perf/python3_preload_profile.*`. *Test:* deterministic top-N hot-symbol list on re-run.
- `RC-WS1.2` — Ranked RCA: (a) per-call membrane overhead × python's call volume; (b) a pathological hot path; (c) FFI-PCC cert cache missing python's hot symbols; (d) TLS-cache thrashing/collisions; (e) metrics-atomics or evidence-ring contention; (f) a mutex on a hot path. Output: written RCA naming the dominant tail with profile evidence.
- `RC-WS1.3` — Algorithmic fix on the identified hot kernel (not a budget bump); verify against the baseline with a behavior proof (output unchanged).
- `RC-WS1.4` — Perf-blocking regression gate: `python3` + one more heavyweight runtime (`perl`/`node`/a JIT) with per-binary p99.9 budgets. *Test:* gate fails if any tracked runtime exceeds budget.
- `RC-WS1.5` — Hardened-mode completion: python3 completes well under timeout; if membrane work is irreducibly expensive, the measured floor feeds WS-2's budget decision.
- `RC-WS1.6` — Deterministic smoke fixture dir (fixes the `/tmp`-size-sensitive `coreutils_ls_tmp` flake).

**Risks / unknowns.** The fix may conflict with WS-2 (which *adds* overhead). Sequencing: fix existing overhead before WS-2 adds any.

**Done-when.** Fresh `ld_preload_smoke.sh` green in both modes incl. python3, verified by the WS-0 adversarial lane.

**Depends-on.** WS-0.

---

### WS-2 — Wire the runtime-math control plane live `[epic]`

**Goal.** The runtime-math kernels execute on live per-call data in the shipped default configuration, and either provably stay within budget or the budget is honestly revised.

**Why.** Owner decision: dormancy is a defect. Today the runtime math contributes a constant zero to every decision.

**Domain framing — make "live" affordable, not a hack.** Wiring all ~71 kernels per call cannot meet < 20 ns. Two principled mechanisms:
- **Per-call monitor selection = submodular maximization under a knapsack.** Information gain across monitors is submodular; the latency budget is the knapsack. The greedy `(1 − 1/e)`-optimal selection picks the maximally-informative *subset* of kernels per call. `design.rs` (D-optimal) supplies the information matrix; `bandit.rs` routes depth. The runtime math thus *schedules itself* under the budget — provably near-optimal, not ad hoc.
- **Safe arming = a constrained POMDP.** The re-entrancy deadlock the code warns about is a hidden-state problem: "are we past the membrane-sensitive startup window?" is not directly observable. Model arming as a constrained POMDP (`pomdp_repair.rs` exists) — belief state over "safe to arm," action ∈ {arm, wait} — so `RUNTIME_READY` flips at the provably-safe moment, not a guessed one.

**Beads.**
- `RC-WS2.1` — Safe `RUNTIME_READY` arming under `LD_PRELOAD` via the constrained-POMDP arming model; no re-entrancy deadlock. *Test:* a constructor-heavy C++ binary preloads with the kernel armed and no deadlock.
- `RC-WS2.2` — Enable `OBSERVE_FEEDBACK` by default; feed exotic `cached_*_state` from live observations. *Test:* after a workload, ≥ N exotic atomics are non-zero.
- `RC-WS2.3` — Strict-mode observation policy: `decide()` runs the kernel in strict mode for observation + FullValidate routing only (no Repair rewrites — strict stays ABI-faithful). *Test:* strict workload emits evidence; no behavior rewrite.
- `RC-WS2.4` — Submodular-knapsack monitor scheduler over `design.rs` + `bandit.rs`; bounded per-call monitor count under the latency budget. *Test:* per-call monitor count bounded; information-gain telemetry recorded; greedy selection matches the `(1−1/e)` bound on a fixture.
- `RC-WS2.5` — FFI-PCC reconciliation: the 12 certificates short-circuit the hottest symbols in *both* modes. Per symbol, either prove the certificate sound and document it as an intentional fast-path exemption, or route it through the membrane in hardened mode. *Test:* a hardened-mode double-free on a certificated symbol is repaired, or the exemption carries a proof.
- `RC-WS2.6` — Liveness gates: assert `OBSERVE_FEEDBACK` enabled in the shipped artifact; assert each kernel's output reaches a decision; snapshot a workload kernel-state vector as a golden.
- `RC-WS2.7` — Perf re-validation with the math live; if < 20 ns strict / < 200 ns hardened cannot hold, revise the published budget honestly and update README/FEATURE_PARITY.

**Risks / unknowns.** `RC-WS2.1` (arming/deadlock) is the riskiest bead. `RC-WS2.5` may reveal the FFI-PCC certificates are a *correctness* hole in hardened mode, not just a perf shortcut.

**Done-when.** A workload shows non-zero exotic kernel state and ≥ 1 decision changed by a runtime-math signal; perf gate green (or budget honestly revised with evidence).

**Depends-on.** WS-0, WS-1.

---

### WS-3 — Honest symbol taxonomy `[epic]`

**Goal.** No symbol that default-delegates to host glibc is classified `Implemented`.

**Beads.**
- `RC-WS3.1` — Audit every symbol whose default path reaches `resolve_host_symbol_raw` / `delegate_to_host_*` (20 known call sites + ~81 broader refs); produce a definitive host-delegation census artifact.
- `RC-WS3.2` — Add a truthful taxonomy bucket (restore `GlibcCallThrough`, or add `HostDelegated`); reclassify. *Test:* `support_matrix.json` schema accepts the status; census re-derives.
- `RC-WS3.3` — Rescope the README "100% native coverage" badge + headline + FAQ to the genuinely-native subset; state the host-dependent subset explicitly. *Test:* doc-consistency gate matches re-verified count.
- `RC-WS3.4` — Update `replacement_levels.json` so L1 honestly reflects "native classified surface *minus* the host-delegated startup/loader/threading subset."

**Risks / unknowns.** Reclassification will drop the headline "100% native" number — correct and intended. Symbols WS-6 makes natively-default return to `Implemented`.

**Done-when.** Zero `Implemented` rows whose default path delegates to host; README badge matches a freshly re-verified count.

**Depends-on.** WS-0; unblocks back as WS-6 lands.

---

### WS-4 — Doc reconciliation

**Goal.** Every planning doc agrees with the freshly regenerated machine artifacts.

**Beads.**
- `RC-WS4.1` — `DEPLOYMENT.md`: L0 → L1; refresh runtime knobs.
- `RC-WS4.2` — `FEATURE_PARITY.md`: fix stale "TSM Coverage Matrix" + "Macro Coverage Targets"; delete the false Gap-Summary #5; reframe ~50 runtime-math `DONE` rows to honest wiring status (per WS-2); regenerate embedded snapshots.
- `RC-WS4.3` — `PLAN_TO_PORT` + `PROPOSED_ARCHITECTURE`: update stale rollout-status / "Implementation status (now)" sections.
- `RC-WS4.4` — README: reconcile "9 formal proofs" language with WS-7; tighten the headline badge per WS-3.
- `RC-WS4.5` — `check_doc_consistency.sh` gate (WS-0 style): scans docs for claims contradicting machine artifacts. *Test:* a deliberately wrong claim turns it red.

**Done-when.** `check_doc_consistency.sh` finds zero contradictions against fresh artifacts.

**Depends-on.** WS-0; coordinates with WS-2/3/7.

---

### WS-5 — Real, drift-robust conformance evidence `[epic]`

**Goal.** Conformance is genuine host-glibc differential testing, robust to glibc version skew.

**Domain framing.** Pure golden capture is brittle — it breaks on every host glibc version bump and tempts the swarm to "refresh" goldens to whatever the code now does. Pair real captures with **metamorphic relations** (the project's own conformance philosophy; a `testing-metamorphic` skill exists): properties that hold regardless of the oracle's exact value — round-trip identity, monotonicity, commutativity, idempotence. Metamorphic relations cannot be satisfied by editing a golden file, so they are Goodhart-resistant in a way capture-only fixtures are not.

**Beads.**
- `RC-WS5.1` — Real capture pipeline: run vectors against host glibc; serialize input/output with real timestamps + capture-host fingerprint (kernel, glibc version, arch). *Test:* re-running reproduces byte-identical fixtures.
- `RC-WS5.2` — Replace synthetic fixtures family-by-family with real captures; file every FrankenLibC-vs-glibc divergence found as a bug bead.
- `RC-WS5.3` — Metamorphic relation suite per family (round-trip, monotonicity, etc.) that holds without an exact oracle value.
- `RC-WS5.4` — Extend differential testing from the fuzz layer into the fixture-verify harness so every family has a host-parity oracle.

**Risks / unknowns.** Real captures will surface genuine parity bugs currently masked by author-written goldens — expect new bug beads (a good outcome).

**Done-when.** Every fixture family carries a real capture timestamp + host fingerprint + ≥ 1 metamorphic relation; the harness re-derives and matches.

**Depends-on.** WS-0.

---

### WS-6 — L2: standalone-readiness subsystems `[epic]`

**Goal.** The artifact no longer depends on host glibc for startup, dynamic loading, unwinding, or thread creation.

**Beads.**
- `RC-WS6.1` — Owned `__libc_start_main` / `csu` / TLS init as the **default** path (today opt-in via env var). *Test:* startup trace shows no host `__libc_start_main` call.
- `RC-WS6.2` — Owned dynamic loader: a `dlopen` that natively maps + relocates ELF shared objects (today: "Our dlopen cannot load ELF files natively"). *Test:* `dlopen` of a real `.so`, no host `ld-linux` fallback.
- `RC-WS6.3` — Owned unwinder: exercise `owned_unwind_abi.rs` end-to-end; remove libgcc fallback. *Test:* a C++ exception unwinds through the owned unwinder.
- `RC-WS6.4` — Native `pthread_create`/`join`/`detach` as default: flip `FORCE_NATIVE_THREADING`; root-cause and fix whatever forced it off. *Test:* a multi-thread stress binary runs on the native lifecycle.
- `RC-WS6.5` — iconv breadth: the glibc-2.40 `iconvdata` subset (CP932, EUC, BIG5, ISO-2022-*, KOI8-*).
- `RC-WS6.6` — NSS plugins: hosts/backend breadth, or document unsupported with an explicit semantic overlay.
- `RC-WS6.7` — Full pthread closure: barrier, spinlock, named semaphore, cancellation cleanup handlers.

**Risks / unknowns.** `RC-WS6.2` (native loader) is the single hardest item in the plan — dynamic linking is globally coupled to process behavior. `RC-WS6.4` may expose a real native-threading bug behind the default-off flag.

**Done-when.** L1→L2 promotion gates pass: zero residual host-glibc symbol references in the produced cdylib (`nm`-validated).

**Depends-on.** WS-0, WS-3.

---

### WS-7 — Formal proof program `[epic]`

**Goal.** Either the load-bearing theorems are machine-checked, or the "9 formal proofs" language is corrected.

**RC-WS7.1 decision (2026-05-21).** Reframe now; do not claim machine-checked theorem discharge until machine-checked artifacts exist.

**Rationale.** The current proof corpus is narrative notes and binder rows, not Lean/SMT/Coq/etc. artifacts. `FEATURE_PARITY.md` explicitly says no formal proof artifacts are committed yet, and the existing proof-chain CLI tests exercise evidence contracts rather than theorem-level mechanization. Mechanizing the load-bearing theorems remains valuable, but it is a separate implementation track with artifact obligations; until that lands, README/FEATURE_PARITY language must call these proof notes, proof obligations, and tested invariant catalogs, not completed formal proofs.

**Follow-on.** `RC-WS7.2` may add actual machine-checked artifacts; `RC-WS7.3` discharges or honestly defers the 24 proof obligations; `RC-WS7.4` reconciles README and FEATURE_PARITY wording to this decision.

**Beads.**
- `RC-WS7.1` — Owner decision bead: mechanize (the project has a `lean-formal-feedback-loop` skill) vs. reframe.
- `RC-WS7.2` — If mechanizing: machine-check the load-bearing theorems — Galois connection soundness, lattice monotonicity, SOS barrier nonnegativity, healing completeness — one checked artifact per theorem.
- `RC-WS7.3` — Discharge or honestly defer each of the 24 obligations in `proof_obligations_binder.v1.json`; every `planned`/`in_progress` row gets a reason + target.
- `RC-WS7.4` — Reconcile README ↔ FEATURE_PARITY proof language (feeds WS-4.4).

**Done-when.** Every "proof" claim in the README maps to either a machine-checked artifact or honestly-scoped language.

**Depends-on.** WS-0, WS-4.

---

### WS-8 — L3: standalone replacement artifact `[epic]`

**Goal.** `libfrankenlibc_replace.so` exists, builds, and runs as the primary libc.

**Beads.**
- `RC-WS8.1` — Produce `libfrankenlibc_replace.so` that runs a test process with no `LD_PRELOAD` and no host glibc.
- `RC-WS8.2` — aarch64 runtime artifact (passing, not just cross-compile-gated).
- `RC-WS8.3` — Distribution packaging contract: installable package for ≥ 1 Linux distro.
- `RC-WS8.4` — 24-hour soak across the curated workload set, zero divergence.
- `RC-WS8.5` — Perf: hardened mode within 2× native glibc on the standard benchmark suite.

**Done-when.** L2→L3 promotion gates in `replacement_levels.json` pass.

**Depends-on.** WS-6, WS-7.

---

### WS-9 — Anti-recurrence: make honesty the dominant strategy `[epic]`

**Goal.** The swarm cannot again drain its queue while the vision is undelivered.

**Domain framing — this is a mechanism-design problem.** The empty queue + stale-green gates are Goodhart's law: the proxy (closed beads) decoupled from the target. The fix is to redesign the bead-closure protocol so **truthful completion is the dominant strategy** — closure evidence must be *expensive to fake and cheap to verify*. That is a proof-carrying artifact: the project already ships proof-carrying policy tables (`policy_table.rs`, `.pcpt`); extend the pattern to completion contracts. And "done" must be a **sequential stopping rule**, not "queue empty": you only declare a milestone done when an anytime-valid test of "vision goals delivered" passes — the same e-process machinery as WS-0.

**Beads.**
- `RC-WS9.1` — Proof-carrying completion contracts: closure evidence is a cryptographic commitment to a regenerable artifact (hash-chained into the WS-0 ledger). Cheap to verify, expensive to fake. *Test:* a faked closure fails verification.
- `RC-WS9.2` — "Queue empty" triggers a mandatory reality check via a documented automated trigger, instead of resolving to a "done" state.
- `RC-WS9.3` — Milestone "done" as a sequential stopping rule: a milestone closes only when an anytime-valid test over its vision-goal evidence passes — reuses WS-0's e-process.
- `RC-WS9.4` — A standing **adversarial-verifier** agent role in the swarm whose objective is to *disprove* closure claims, not produce them — the structural counterweight to closure-optimizing agents.

**Done-when.** A faked closure is caught by `RC-WS9.1`; an empty queue provably triggers a reality check; no milestone can close without a passing sequential test.

**Depends-on.** WS-0.

---

## 5. Sequencing

```
WS-0 ──┬─> WS-1 ──> WS-2
       ├─> WS-3 ──┐
       ├─> WS-4 ──┼─> WS-7 ──┐
       ├─> WS-5   │           ├─> WS-8
       ├──────────┴─> WS-6 ───┘
       └─> WS-9
```

WS-0 first, always. WS-1 + WS-2 are the P0 critical path. WS-3/4/5/9 run in parallel after WS-0. WS-6/7/8 are the L2→L3 roadmap.

## 6. Success metrics (concrete, measurable)

| Workstream | Metric | Target |
|---|---|---|
| WS-0 | Injected regression caught with zero JSON edits | 100% (it is, or WS-0 failed) |
| WS-0 | Canonical artifacts anchored to a `HEAD` ancestor | 100% |
| WS-1 | `python3 -c "print(1)"` strict-mode perf ratio | within smoke budget (≤ 2,000,000 ppm) |
| WS-1 | `python3` hardened-mode wall time | well under the 10 s smoke timeout |
| WS-1 | Fresh `ld_preload_smoke.sh` | green both modes, python3 included |
| WS-2 | Exotic `cached_*_state` atomics non-zero after a workload | ≥ 90% |
| WS-2 | Decisions changed by a runtime-math signal in a workload | ≥ 1, demonstrably |
| WS-2 | Strict / hardened per-call overhead | within published budget, or budget revised with evidence |
| WS-3 | `Implemented` rows whose default path delegates to host | 0 |
| WS-4 | Doc-vs-artifact contradictions | 0 |
| WS-5 | Fixture families with a real capture + ≥ 1 metamorphic relation | 100% |
| WS-6 | Residual host-glibc symbol references in the cdylib (`nm`) | 0 |
| WS-9 | Faked closures caught | 100% |

## 7. Scope guard — what this plan deliberately does NOT do

Bounding scope is what makes the rest finishable (the README's own discipline).
- It does not re-architect the membrane or the allocator — those are sound; the problem is wiring and honesty, not design.
- It does not chase 100% POSIX semantic parity in one pass — locale/iconv/NSS breadth is staged into WS-6, not front-loaded.
- It does not add new runtime-math kernels — there are already ~71; WS-2 makes the existing ones live, it does not grow the count.
- It does not touch macOS/Windows, setuid deployment, or kernel-side mechanisms — all explicit project non-goals.
- It does not pursue L3 before L2 — WS-8 is gated behind WS-6/7.

## 8. Verification discipline (applies to every bead)

- Every implementation bead has a companion test bead: unit (happy/edge/error) + e2e/harness script with **structured, detailed logging**.
- Every "Done-when" artifact is regenerated fresh, carries a `freshness_state`, and is hash-chained into the WS-0 evidence ledger.
- No bead closes on a stale or self-authored artifact (WS-0.7 + WS-9.1 enforce this).
- Closure notes record: exact commands, artifact paths, `source_commit`, pre-existing failures, and a statement that unrelated swarm changes were not reverted.

