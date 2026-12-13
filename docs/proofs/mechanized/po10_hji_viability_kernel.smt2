; PO-10: HJI Discrete Viability Kernel Fixed-Point & Forward Viability Soundness
; Exact SMT-LIB2 QF_LRA encoding of crates/frankenlibc-membrane/src/runtime_math/hji_reachability.rs.
;
; Discrete Hamilton-Jacobi-Isaacs viability backup operator:
;   T(V)(x) = min(l(x), max_{u in {Allow, Heal, Deny}} min_{d in {Benign, Adv}} V(f(x, u, d)))
; where l(x) is the signed safety margin (l(x) >= 0 iff x in target safe set K).
;
; Proves:
;   1. Monotonicity of Bellman backup: V1 <= V2 pointwise => T(V1)(x) <= T(V2)(x).
;   2. Fixed-point soundness: If V = T(V) and V(x) >= 0, then l(x) >= 0 (x is inside K)
;      AND there exists a control u (Heal or Deny) such that for all disturbances d, V(f(x,u,d)) >= 0.
;   3. Bounded contraction preservation: |V1 - V2| <= delta pointwise => |T(V1)(x) - T(V2)(x)| <= delta.
(set-logic QF_LRA)

(define-fun rmin ((a Real) (b Real)) Real (ite (<= a b) a b))
(define-fun rmax ((a Real) (b Real)) Real (ite (>= a b) a b))

; Bellman backup over 3 controls (u0=Allow, u1=Heal, u2=Deny) x 2 disturbances (d0=Benign, d1=Adv)
(define-fun hji_backup ((lx Real) (v00 Real) (v01 Real) (v10 Real) (v11 Real) (v20 Real) (v21 Real)) Real
  (rmin lx (rmax (rmin v00 v01) (rmax (rmin v10 v11) (rmin v20 v21)))))

(declare-const lx Real)
(declare-const vx Real)
(declare-const a00 Real) (declare-const a01 Real)
(declare-const a10 Real) (declare-const a11 Real)
(declare-const a20 Real) (declare-const a21 Real)
(declare-const b00 Real) (declare-const b01 Real)
(declare-const b10 Real) (declare-const b11 Real)
(declare-const b20 Real) (declare-const b21 Real)
(declare-const delta Real)

; Theorem 1: Monotonicity of HJI Bellman operator
(push 1)
(assert (<= a00 b00)) (assert (<= a01 b01))
(assert (<= a10 b10)) (assert (<= a11 b11))
(assert (<= a20 b20)) (assert (<= a21 b21))
(assert (> (hji_backup lx a00 a01 a10 a11 a20 a21)
           (hji_backup lx b00 b01 b10 b11 b20 b21)))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 2: Viability fixed-point invariance — V(x) = T(V)(x) >= 0 implies:
;   (a) x is currently safe (lx >= 0), AND
;   (b) at least one control keeps the next state viable under BOTH disturbances
(push 1)
(assert (= vx (hji_backup lx a00 a01 a10 a11 a20 a21)))
(assert (>= vx 0.0))
(assert (not (and
  (>= lx 0.0)
  (or (and (>= a00 0.0) (>= a01 0.0))
      (and (>= a10 0.0) (>= a11 0.0))
      (and (>= a20 0.0) (>= a21 0.0))))))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 3: Non-expansiveness in L-infinity norm: |a_ij - b_ij| <= delta => |T(a) - T(b)| <= delta
(push 1)
(assert (>= delta 0.0))
(assert (and (<= (- a00 b00) delta) (<= (- b00 a00) delta)))
(assert (and (<= (- a01 b01) delta) (<= (- b01 a01) delta)))
(assert (and (<= (- a10 b10) delta) (<= (- b10 a10) delta)))
(assert (and (<= (- a11 b11) delta) (<= (- b11 a11) delta)))
(assert (and (<= (- a20 b20) delta) (<= (- b20 a20) delta)))
(assert (and (<= (- a21 b21) delta) (<= (- b21 a21) delta)))
(assert (or (> (- (hji_backup lx a00 a01 a10 a11 a20 a21) (hji_backup lx b00 b01 b10 b11 b20 b21)) delta)
            (> (- (hji_backup lx b00 b01 b10 b11 b20 b21) (hji_backup lx a00 a01 a10 a11 a20 a21)) delta)))
(check-sat) ; expected: unsat
(pop 1)
