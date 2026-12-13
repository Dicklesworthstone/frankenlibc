; PO-07: SOS Barrier Positivity & Arena Transition Invariance
; Exact SMT-LIB2 QF_NRA encoding binding crates/frankenlibc-membrane/src/runtime_math/sos_barrier.rs
; polynomial barrier certificate B(x) to AllocationArena pressure/quarantine/fragmentation dynamics.
;
; Normalized state variables in [0, 1]:
;   f = fragmentation_ratio, q = quarantine_fill_ratio, p = pressure_ratio
; Quadratic SOS barrier certificate:
;   B(f, q, p) = 1.0 - (f*f + q*q + p*p)
; Safe operating region S = { (f, q, p) in [0,1]^3 : f^2 + q^2 + p^2 <= 0.75 }
; Unsafe overflow region U = { (f, q, p) in [0,1]^3 : f^2 + q^2 + p^2 >= 1.25 }
;
; Admitted healing/drain transition T(f, q, p) = (f', q', p'):
;   When quarantine drain / healing fires, 0 <= f' <= 0.9*f, 0 <= q' <= 0.8*q, 0 <= p' <= 0.95*p.
;
; Proves:
;   1. Positivity on safe set: x in S => B(x) >= 0.25 > 0.
;   2. Negativity on unsafe set: x in U => B(x) <= -0.25 < 0.
;   3. Forward invariance under admitted drain/heal transition:
;      x in S and T(x) = x' => B(x') >= B(x) and x' in S.
(set-logic QF_NRA)

(declare-const f Real)
(declare-const q Real)
(declare-const p Real)
(declare-const f2 Real)
(declare-const q2 Real)
(declare-const p2 Real)

(define-fun norm2 ((a Real) (b Real) (c Real)) Real
  (+ (* a a) (* b b) (* c c)))

(define-fun barrier ((a Real) (b Real) (c Real)) Real
  (- 1.0 (norm2 a b c)))

(define-fun in_unit_cube ((a Real) (b Real) (c Real)) Bool
  (and (>= a 0.0) (<= a 1.0) (>= b 0.0) (<= b 1.0) (>= c 0.0) (<= c 1.0)))

; Theorem 1: Strict positivity of barrier B(x) >= 0.25 on safe arena region S
(push 1)
(assert (in_unit_cube f q p))
(assert (<= (norm2 f q p) 0.75))
(assert (< (barrier f q p) 0.25))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 2: Strict negativity of barrier B(x) <= -0.25 on unsafe region U
(push 1)
(assert (>= f 0.0))
(assert (>= q 0.0))
(assert (>= p 0.0))
(assert (>= (norm2 f q p) 1.25))
(assert (> (barrier f q p) (- 0.25)))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 3: Forward invariance — admitted arena quarantine drain/reclaim step
; strictly preserves S and never decreases B(x)
(push 1)
(assert (in_unit_cube f q p))
(assert (<= (norm2 f q p) 0.75))
(assert (and (>= f2 0.0) (<= f2 (* 0.9 f))))
(assert (and (>= q2 0.0) (<= q2 (* 0.8 q))))
(assert (and (>= p2 0.0) (<= p2 (* 0.95 p))))
(assert (not (and (>= (barrier f2 q2 p2) (barrier f q p))
                  (<= (norm2 f2 q2 p2) 0.75))))
(check-sat) ; expected: unsat
(pop 1)
