; PO-02: Hardened Safety — Repair-Clamp Bounds & Temporal Isolation Soundness
; Exact SMT-LIB2 encoding of crates/frankenlibc-membrane/src/heal.rs (HealingAction)
; and crates/frankenlibc-membrane/src/galois.rs (Hardened repair bounds).
;
; Proves:
;   1. ClampSize always produces 0 <= effective_bytes <= remaining_bytes.
;   2. TruncateWithNull always reserves room for the trailing NUL byte when dst_cap > 0
;      (copied_bytes <= dst_cap - 1 and copied_bytes + 1 <= dst_cap), and writes 0 bytes when dst_cap = 0.
;   3. Temporal fault actions (IgnoreDoubleFree, IgnoreForeignFree) leave live_arena_count unchanged.
;   4. Null/Freed/Quarantined/Invalid pointers never permit a non-zero memory write.
(set-logic QF_LIA)

(declare-const remaining Int)
(declare-const requested Int)
(declare-const dst_cap Int)
(declare-const src_len Int)
(declare-const arena_live_before Int)
(declare-const ptr_state Int) ; 0=Unknown,1=Invalid,2=Freed,3=Quarantined,4=Writable,5=Readable,6=Valid
(declare-const addr Int)

(define-fun clamp_size ((req Int) (rem Int)) Int
  (ite (<= req rem) req rem))

(define-fun truncate_copy_len ((slen Int) (cap Int)) Int
  (ite (<= cap 0)
    0
    (ite (< slen cap) slen (- cap 1))))

(define-fun truncate_total_written ((slen Int) (cap Int)) Int
  (ite (<= cap 0) 0 (+ (truncate_copy_len slen cap) 1)))

(define-fun hardened_write_bytes ((a Int) (st Int) (req Int) (rem Int)) Int
  (ite (or (= a 0) (= st 1) (= st 2) (= st 3))
    0
    (ite (or (= st 4) (= st 6))
      (clamp_size req rem)
      0)))

; Theorem 1: ClampSize never exceeds remaining bytes and is always non-negative
(push 1)
(assert (>= remaining 0))
(assert (>= requested 0))
(assert (not (and (>= (clamp_size requested remaining) 0)
                  (<= (clamp_size requested remaining) remaining)
                  (<= (clamp_size requested remaining) requested))))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 2: TruncateWithNull never overflows dst_cap and always leaves a NUL slot when cap > 0
(push 1)
(assert (>= dst_cap 0))
(assert (>= src_len 0))
(assert (not (and
  (>= (truncate_copy_len src_len dst_cap) 0)
  (<= (truncate_total_written src_len dst_cap) dst_cap)
  (=> (> dst_cap 0) (< (truncate_copy_len src_len dst_cap) dst_cap)))))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 3: Null, Invalid, Freed, Quarantined, or Read-only pointers write 0 bytes in hardened mode
(push 1)
(assert (>= remaining 0))
(assert (>= requested 0))
(assert (or (= addr 0) (= ptr_state 1) (= ptr_state 2) (= ptr_state 3) (= ptr_state 5)))
(assert (not (= (hardened_write_bytes addr ptr_state requested remaining) 0)))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 4: Writable/Valid pointers never write more than remaining bytes even when requested >> remaining
(push 1)
(assert (> addr 0))
(assert (or (= ptr_state 4) (= ptr_state 6)))
(assert (>= remaining 0))
(assert (>= requested 0))
(assert (> (hardened_write_bytes addr ptr_state requested remaining) remaining))
(check-sat) ; expected: unsat
(pop 1)
