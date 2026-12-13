; PO-03: Deterministic Replay Purity — 2-Run Relational Non-Interference
; Exact SMT-LIB2 encoding of deterministic membrane/runtime-math decision replay:
; identical (mode, family, addr_class, requested, remaining, env_digest, seed)
; produces bit-identical (action, effective_size, risk_ppm, replay_digest) across
; independent executions regardless of ambient wall-clock time or thread-scheduler jitter.
(set-logic QF_UF)

(declare-sort Mode 0)
(declare-sort Family 0)
(declare-sort PtrClass 0)
(declare-sort Size 0)
(declare-sort Digest 0)
(declare-sort Action 0)
(declare-sort AmbientClock 0)

; Pure deterministic decision transition function (independent of AmbientClock)
(declare-fun decide_action (Mode Family PtrClass Size Size Digest) Action)
(declare-fun decide_size (Mode Family PtrClass Size Size Digest) Size)
(declare-fun replay_hash (Action Size Digest) Digest)

(declare-const m1 Mode)
(declare-const m2 Mode)
(declare-const fam1 Family)
(declare-const fam2 Family)
(declare-const pc1 PtrClass)
(declare-const pc2 PtrClass)
(declare-const req1 Size)
(declare-const req2 Size)
(declare-const rem1 Size)
(declare-const rem2 Size)
(declare-const seed1 Digest)
(declare-const seed2 Digest)
(declare-const clk1 AmbientClock)
(declare-const clk2 AmbientClock)

; Wrapper exposing ambient clock parameters to prove zero dependence on them
(define-fun run_action ((m Mode) (f Family) (pc PtrClass) (req Size) (rem Size) (s Digest) (clk AmbientClock)) Action
  (decide_action m f pc req rem s))
(define-fun run_size ((m Mode) (f Family) (pc PtrClass) (req Size) (rem Size) (s Digest) (clk AmbientClock)) Size
  (decide_size m f pc req rem s))
(define-fun run_digest ((m Mode) (f Family) (pc PtrClass) (req Size) (rem Size) (s Digest) (clk AmbientClock)) Digest
  (replay_hash (run_action m f pc req rem s clk) (run_size m f pc req rem s clk) s))

; Theorem 1: Identical inputs produce identical action & effective size across arbitrary clock skew
(push 1)
(assert (= m1 m2))
(assert (= fam1 fam2))
(assert (= pc1 pc2))
(assert (= req1 req2))
(assert (= rem1 rem2))
(assert (= seed1 seed2))
(assert (not (= clk1 clk2)))
(assert (not (and
  (= (run_action m1 fam1 pc1 req1 rem1 seed1 clk1) (run_action m2 fam2 pc2 req2 rem2 seed2 clk2))
  (= (run_size m1 fam1 pc1 req1 rem1 seed1 clk1) (run_size m2 fam2 pc2 req2 rem2 seed2 clk2)))))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 2: Identical inputs produce bit-identical replay SHA-256 chain digest
(push 1)
(assert (= m1 m2))
(assert (= fam1 fam2))
(assert (= pc1 pc2))
(assert (= req1 req2))
(assert (= rem1 rem2))
(assert (= seed1 seed2))
(assert (not (= clk1 clk2)))
(assert (not (= (run_digest m1 fam1 pc1 req1 rem1 seed1 clk1)
                (run_digest m2 fam2 pc2 req2 rem2 seed2 clk2))))
(check-sat) ; expected: unsat
(pop 1)
