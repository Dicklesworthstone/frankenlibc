; PO-01: Strict Mode Immutability & Defined-Input Pass-Through Refinement
; Exact SMT-LIB2 encoding of crates/frankenlibc-membrane/src/config.rs (SafetyLevel)
; and crates/frankenlibc-membrane/src/galois.rs (Strict-mode defined-input preservation).
;
; Mode encoding: 0 = Strict, 1 = Hardened, 2 = Off
; Action encoding: 0 = Deny, 1 = Heal, 2 = Proceed
(set-logic QF_LIA)

(declare-const initial_mode Int)
(declare-const next_mode Int)
(declare-const latched Bool)
(declare-const env_override Int)

; Process-lifetime mode latch transition: once latched, mode is immutable
; regardless of subsequent environment mutations or call-site requests.
(define-fun valid_mode ((m Int)) Bool (or (= m 0) (= m 1) (= m 2)))
(define-fun step_mode ((cur Int) (is_latched Bool) (req Int)) Int
  (ite is_latched cur req))

; Strict-mode action for a live, non-null, in-bounds pointer (requested <= remaining)
(declare-const addr Int)
(declare-const state Int)
(declare-const remaining Int)
(declare-const requested Int)
(define-fun is_live ((s Int)) Bool (or (= s 4) (= s 5) (= s 6)))
(define-fun strict_action ((m Int) (a Int) (s Int) (rem Int) (req Int)) Int
  (ite (and (= m 0) (> a 0) (is_live s) (>= rem 0) (>= req 0) (<= req rem)) 2 0))
(define-fun strict_eff_size ((m Int) (a Int) (s Int) (rem Int) (req Int)) Int
  (ite (= (strict_action m a s rem req) 2) req 0))

; Theorem 1: Once latched in Strict (0), no env mutation can switch mode to Hardened or Off
(push 1)
(assert (valid_mode initial_mode))
(assert (valid_mode env_override))
(assert (= initial_mode 0))
(assert latched)
(assert (= next_mode (step_mode initial_mode latched env_override)))
(assert (not (= next_mode 0)))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 2: Two-step inductive mode immutability for ANY latched mode
(push 1)
(assert (valid_mode initial_mode))
(assert (valid_mode env_override))
(assert latched)
(assert (not (= (step_mode (step_mode initial_mode latched env_override) true (+ env_override 1)) initial_mode)))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 3: Defined in-bounds calls in Strict mode always Proceed with unmodified requested size
(push 1)
(assert (= initial_mode 0))
(assert (> addr 0))
(assert (is_live state))
(assert (>= remaining 0))
(assert (>= requested 0))
(assert (<= requested remaining))
(assert (not (and
  (= (strict_action initial_mode addr state remaining requested) 2)
  (= (strict_eff_size initial_mode addr state remaining requested) requested))))
(check-sat) ; expected: unsat
(pop 1)
