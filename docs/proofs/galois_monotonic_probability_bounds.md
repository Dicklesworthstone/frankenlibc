# Galois Connection + Monotonic Safety + Allocation-Integrity Bounds (bd-34s.3)

## Scope
- This artifact covers the membrane-foundation theorems assigned to `bd-34s.3`.
- Covered proof surfaces:
  - Galois connection between the C-facing pointer abstraction and the richer safety-state model.
  - Monotonic safety-lattice behavior under new information.
  - Allocation-integrity bounds for fingerprints, canaries, and generation counters.

## Theorem Bundle
### 1. Galois Connection
For every live pointer classification in the declared membrane domain:

`gamma(alpha(c)) >= c`

Operationally, valid requests are never denied by the abstraction/concretization round-trip, and oversize live-pointer requests are healed rather than rejected.

### 2. Monotonic Safety
The safety lattice satisfies the required algebra:
- `join` is commutative,
- `join` is associative,
- `join` is idempotent,
- `join(a, b)` never increases permissiveness relative to either input.

This is the formal statement behind the project invariant that new evidence only tightens safety.

### 3. Allocation-Integrity Bounds
- A single blind guess of an undisclosed, uniformly unpredictable 64-bit fingerprint succeeds with probability `2^-64`. This is a conditional model, not a measured property of the process/time/address key initialization. Birthday collisions across many tags obey a different bound.
- Generation changes are included in the keyed input. Finite regression samples check distinct outputs, but do not establish collision freedom. Raw pointers carry no generation: a stale pointer after same-address reuse resolves to the current allocation, so this is not a `P = 1` UAF-detection theorem.
- The trailing canary (`crates/frankenlibc-membrane/src/fingerprint.rs`, `Canary::derive`) is keyed independently from the header fingerprint using a separate process-random secret `K_tail`: `SipHash-1-3(K_tail, base_addr || size || generation || header_hash)`, serialized as eight little-endian bytes. This replaced the former single-key `h XOR 0xDEADBEEFCAFEBABE` (and earlier rank-32 `h XOR rotate_left(h, 32) XOR constant`) derivations so disclosing a header fingerprint no longer reveals the trailing canary directly.
- Because `K_tail` is independent of the header key `K_hdr`, the trailing canary acts as a separate 64-bit keyed authentication tag bound to `(base_addr, size, generation, header_hash)` rather than a deterministic XOR of the header hash. Key entropy, repeated guesses, and arbitrary memory-disclosure attacks remain separate obligations outside this bounded model.
- Checked byte changes are detected by equality comparison. The retained exhaustive single-byte test enumerates one canary's altered bytes; it does not prove that all writes hit a canary or reach validation. The unchanged 24-byte header/8-byte tail applies to hardened arena allocations, not strict segment or host allocations. Direct C accesses, signal/bootstrap bypasses, concurrent access after validation, and same-address reuse remain outside this width repair.

## Machine-Checked Traceability Anchors
- `crates/frankenlibc-membrane/src/galois.rs:278`
  Galois round-trip proof over live-pointer requests.
- `crates/frankenlibc-membrane/src/galois.rs:352`
  null-preservation proof for the abstraction function.
- `crates/frankenlibc-membrane/src/lattice.rs:129`
  join commutativity.
- `crates/frankenlibc-membrane/src/lattice.rs:151`
  join associativity.
- `crates/frankenlibc-membrane/src/lattice.rs:175`
  join idempotence.
- `crates/frankenlibc-membrane/src/lattice.rs:428`
  monotonicity proof: join never increases permissiveness.
- `crates/frankenlibc-membrane/src/lattice.rs:493`
  permission-consistency proof for read/write projections.
- `crates/frankenlibc-membrane/src/fingerprint.rs:308`
  empirical collision-resistance support for the 64-bit fingerprint model.
- `crates/frankenlibc-membrane/src/fingerprint.rs:351`
  generation-change proof underlying the tracked UAF story.
- `crates/frankenlibc-membrane/src/fingerprint.rs:380`
  single-bit fingerprint sensitivity proof.
- `crates/frankenlibc-membrane/src/fingerprint.rs:414`
  exhaustive single-byte canary corruption detection proof.
- `crates/frankenlibc-membrane/src/fingerprint.rs:445`
  fingerprint serialization bijection proof.
- `crates/frankenlibc-membrane/src/fingerprint.rs`:
  `canary_derivation_preserves_full_width`, `canary_width_check_rejects_legacy_fold`,
  `canary_derivation_known_vectors_and_layout`, and
  `prop_canary_preserves_hash_differences` exercise the actual canary derivation.
  These are Rust regression tests plus the affine-map argument above, not completed
  machine-checked cryptographic proofs. Historical line-number anchors may move.
- `crates/frankenlibc-membrane/src/arena.rs:731`
  strict generation monotonicity across alloc/free cycles.
- `crates/frankenlibc-membrane/src/arena.rs:769`
  double-free detection proof.

## Evidence and Reproduction
- Galois theorem:
  `rch exec -- cargo test -p frankenlibc-membrane proof_galois_connection_valid_operations_never_denied --lib -- --nocapture`
- Monotonic safety theorem:
  `rch exec -- cargo test -p frankenlibc-membrane proof_join_never_increases_permissiveness --lib -- --nocapture`
- Allocation-integrity bounds:
  `rch exec -- cargo test -p frankenlibc-membrane proof_generation_change_always_changes_hash --lib -- --nocapture`
  `rch exec -- cargo test -p frankenlibc-membrane proof_canary_detects_all_single_byte_corruptions --lib -- --nocapture`
  `rch exec -- cargo test -p frankenlibc-membrane fingerprint::tests --lib -- --nocapture`
- Binder gate:
  `bash scripts/check_proof_binder.sh`
- Traceability refresh:
  `python3 scripts/gentoo/proof_binder_validator.py --dry-run --format json --no-hashes --output tests/conformance/proof_traceability_check.json`

## Current Status
- Status: binder-wired and real-solver discharged for `bd-34s.3` / `bd-reality-202609-lx578q.40` / `.41`.
- Completed in this phase: `PO-09` (EBR grace period + live `loom` concurrency checks in `crates/frankenlibc-membrane/tests/loom_concurrency_proofs.rs`), `PO-22` (Galois connection `galois_connection.smt2`), `PO-23` (Monotonic safety lattice `lattice_monotonicity.smt2`), and `PO-24` (Dual-key canary non-leakage `dual_key_canary_nonleakage.smt2`) are executed against real `z3` (`unsat`-of-negation) via `scripts/check_proof_obligations.sh` alongside six additional solver-discharged obligations (`10/24` discharged, `14/24` explicitly `deferred` in `tests/conformance/proof_obligations_binder.v1.json`).
- Remaining after bead closure: stronger full-codebase mechanization beyond the checked Z3/`loom`/Rust proof surface (for example, Lean/Coq/Kani over the remaining `14/24` deferred obligations tracked in `bd-reality-202609-lx578q.70`).
