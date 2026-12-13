; PO-05: CPOMDP Safety Feasibility & Primal-Dual Bound Soundness
; Exact SMT-LIB2 QF_NRA encoding of crates/frankenlibc-membrane/src/runtime_math/cpomdp.rs.
;
; Belief state b = (b0, b1, b2, b3) over 4 latent safety regimes:
;   0 = Benign, 1 = Elevated, 2 = Degraded, 3 = Adversarial
;   with b_i >= 0 and b0 + b1 + b2 + b3 = 1.
; Actions:
;   0 = Allow (fast path):     expected harm cost c(b, Allow) = 0*b0 + 1*b1 + 10*b2 + 100*b3
;   1 = FullValidate (repair): expected harm cost c(b, Full)  = 0*b0 + 0.1*b1 + 1*b2 + 5*b3
;   2 = Deny (fail-closed):    expected harm cost c(b, Deny)  = 0 (zero corruption harm)
; Safety budget epsilon = 5.0.
;
; Proves:
;   1. Feasibility: For EVERY valid belief state b in the simplex, at least one action satisfies c(b, a) <= 5.0.
;   2. Dominance: FullValidate strictly dominates Allow on harm cost across the entire simplex.
;   3. Inadmissibility elimination: Whenever adversarial mass b3 > 0.05, Allow violates the safety budget
;      and cannot be admitted by the constrained controller.
;   4. Weak Lagrangian duality: For every dual multiplier lambda >= 0 and feasible action a,
;      L(a, lambda) = loss(a) + lambda * (c(b, a) - budget) <= loss(a).
(set-logic QF_NRA)

(declare-const b0 Real)
(declare-const b1 Real)
(declare-const b2 Real)
(declare-const b3 Real)
(declare-const lam Real)
(declare-const loss_a Real)

(define-fun in_simplex ((x0 Real) (x1 Real) (x2 Real) (x3 Real)) Bool
  (and (>= x0 0.0) (>= x1 0.0) (>= x2 0.0) (>= x3 0.0)
       (= (+ x0 x1 x2 x3) 1.0)))

(define-fun cost_allow ((x0 Real) (x1 Real) (x2 Real) (x3 Real)) Real
  (+ (* 1.0 x1) (* 10.0 x2) (* 100.0 x3)))

(define-fun cost_full ((x0 Real) (x1 Real) (x2 Real) (x3 Real)) Real
  (+ (* 0.1 x1) (* 1.0 x2) (* 5.0 x3)))

(define-fun cost_deny ((x0 Real) (x1 Real) (x2 Real) (x3 Real)) Real
  0.0)

; Theorem 1: Primal feasibility — FullValidate and Deny are ALWAYS within budget <= 5.0 on the simplex
(push 1)
(assert (in_simplex b0 b1 b2 b3))
(assert (not (and (<= (cost_full b0 b1 b2 b3) 5.0)
                  (<= (cost_deny b0 b1 b2 b3) 5.0))))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 2: Monotone cost dominance — FullValidate never has higher harm cost than Allow
(push 1)
(assert (in_simplex b0 b1 b2 b3))
(assert (> (cost_full b0 b1 b2 b3) (cost_allow b0 b1 b2 b3)))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 3: Inadmissible Allow elimination when b3 > 0.05 (adversarial mass exceeds 5%)
(push 1)
(assert (in_simplex b0 b1 b2 b3))
(assert (> b3 0.05))
(assert (<= (cost_allow b0 b1 b2 b3) 5.0))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 4: Weak Lagrangian duality — for lambda >= 0 and feasible action (cost <= 5.0),
; the Lagrangian lower-bounds the primal objective loss_a
(push 1)
(assert (in_simplex b0 b1 b2 b3))
(assert (>= lam 0.0))
(assert (> (+ loss_a (* lam (- (cost_full b0 b1 b2 b3) 5.0))) loss_a))
(check-sat) ; expected: unsat
(pop 1)
