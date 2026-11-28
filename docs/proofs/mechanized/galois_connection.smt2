; PO-22: Galois Connection Soundness — gamma(alpha(c)) >= c
; Exact SMT-LIB2 encoding of crates/frankenlibc-membrane/src/galois.rs
;
; SafetyState encoding:
;   0 = Unknown, 1 = Invalid, 2 = Freed, 3 = Quarantined,
;   4 = Writable, 5 = Readable, 6 = Valid
; Action kind encoding:
;   0 = Deny, 1 = Heal (ClampSize), 2 = Proceed
(set-logic QF_LIA)

(declare-const addr Int)
(declare-const state Int)
(declare-const has_rem Bool)
(declare-const remaining Int)
(declare-const requested Int)

(define-fun is_valid_state ((s Int)) Bool (and (<= 0 s) (<= s 6)))
(define-fun is_live ((s Int)) Bool (or (= s 4) (= s 5) (= s 6)))

; alpha: SafetyAbstraction::abstract_pointer
(define-fun alpha_state ((a Int) (s Int)) Int
  (ite (= a 0) 1 s))

; gamma kind: SafetyAbstraction::concretize_decision
(define-fun gamma_kind ((a Int) (s Int) (hrem Bool) (rem Int) (req Int)) Int
  (ite (= a 0)
    0
    (ite (is_live s)
      (ite hrem
        (ite (> req rem) 1 2)
        2)
      (ite (= s 0) 2 0))))

; gamma effective_size
(define-fun gamma_size ((a Int) (s Int) (hrem Bool) (rem Int) (req Int)) Int
  (ite (= a 0)
    0
    (ite (is_live s)
      (ite hrem
        (ite (> req rem) rem req)
        req)
      (ite (= s 0) req 0))))

; Theorem 1: Valid live in-bounds C operations always Proceed with full requested size
(push 1)
(assert (and (> addr 0) (is_live state) has_rem (>= remaining 0) (>= requested 0) (<= requested remaining)))
(assert (not (and
  (= (gamma_kind addr (alpha_state addr state) has_rem remaining requested) 2)
  (= (gamma_size addr (alpha_state addr state) has_rem remaining requested) requested))))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 2: Live oversized operations always Heal(ClampSize) to remaining, never Deny
(push 1)
(assert (and (> addr 0) (is_live state) has_rem (>= remaining 0) (> requested remaining)))
(assert (not (and
  (= (gamma_kind addr (alpha_state addr state) has_rem remaining requested) 1)
  (= (gamma_size addr (alpha_state addr state) has_rem remaining requested) remaining))))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 3: Null pointers always abstract to Invalid and concretize to Deny
(push 1)
(assert (and (= addr 0) (is_valid_state state) (>= requested 0)))
(assert (not (and
  (= (alpha_state addr state) 1)
  (= (gamma_kind addr (alpha_state addr state) has_rem remaining requested) 0))))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 4: Temporal/invalid states (Quarantined=3, Freed=2, Invalid=1) always Deny
(push 1)
(assert (and (> addr 0) (or (= state 1) (= state 2) (= state 3)) (>= requested 0)))
(assert (not (= (gamma_kind addr (alpha_state addr state) has_rem remaining requested) 0)))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 5: Unknown/foreign non-null pointers Proceed without over-restricting
(push 1)
(assert (and (> addr 0) (= state 0) (>= requested 0)))
(assert (not (and
  (= (gamma_kind addr (alpha_state addr state) has_rem remaining requested) 2)
  (= (gamma_size addr (alpha_state addr state) has_rem remaining requested) requested))))
(check-sat) ; expected: unsat
(pop 1)
