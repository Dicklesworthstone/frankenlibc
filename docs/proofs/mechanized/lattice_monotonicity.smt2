; PO-23: Monotonic Safety Lattice & Non-Resurrection Theorem
; Exact SMT-LIB2 encoding of crates/frankenlibc-membrane/src/lattice.rs
;
; 7-state diamond lattice:
;   0 = Unknown, 1 = Invalid, 2 = Freed, 3 = Quarantined,
;   4 = Writable, 5 = Readable, 6 = Valid
(set-logic QF_LIA)

(define-fun valid_s ((s Int)) Bool (and (<= 0 s) (<= s 6)))
(define-fun can_read ((s Int)) Bool (or (= s 6) (= s 5)))
(define-fun can_write ((s Int)) Bool (or (= s 6) (= s 4)))
(define-fun is_live ((s Int)) Bool (or (= s 6) (= s 5) (= s 4)))

(define-fun ljoin ((a Int) (b Int)) Int
  (ite (= a b) a
  (ite (= a 6) b
  (ite (= b 6) a
  (ite (or (and (= a 5) (= b 4)) (and (= a 4) (= b 5))) 3
  (ite (<= a b) a b))))))

(define-fun lmeet ((a Int) (b Int)) Int
  (ite (= a b) a
  (ite (or (and (= a 5) (= b 4)) (and (= a 4) (= b 5))) 6
  (ite (>= a b) a b))))

(declare-const a Int)
(declare-const b Int)
(declare-const c Int)

; Theorem 1: Commutativity of join & meet
(push 1)
(assert (and (valid_s a) (valid_s b)))
(assert (or (not (= (ljoin a b) (ljoin b a))) (not (= (lmeet a b) (lmeet b a)))))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 2: Associativity of join & meet
(push 1)
(assert (and (valid_s a) (valid_s b) (valid_s c)))
(assert (or
  (not (= (ljoin (ljoin a b) c) (ljoin a (ljoin b c))))
  (not (= (lmeet (lmeet a b) c) (lmeet a (lmeet b c))))))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 3: Idempotence & absorption laws
(push 1)
(assert (and (valid_s a) (valid_s b)))
(assert (or
  (not (= (ljoin a a) a))
  (not (= (lmeet a a) a))
  (not (= (ljoin a (lmeet a b)) a))
  (not (= (lmeet a (ljoin a b)) a))))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 4: Strict non-increasing permissiveness & non-resurrection under join
(push 1)
(assert (and (valid_s a) (valid_s b)))
(assert (or
  (and (can_read (ljoin a b)) (not (and (can_read a) (can_read b))))
  (and (can_write (ljoin a b)) (not (and (can_write a) (can_write b))))
  (and (not (is_live a)) (is_live (ljoin a b)))))
(check-sat) ; expected: unsat
(pop 1)
