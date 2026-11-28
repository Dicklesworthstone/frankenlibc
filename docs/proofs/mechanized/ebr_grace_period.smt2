; PO-09 (EBR Component): 3-Epoch Grace Period Soundness
; Exact inductive invariant encoding of crates/frankenlibc-membrane/src/ebr.rs
;
; In EbrCollector:
;   - Items retired at global_epoch = e enter bucket (e mod 3).
;   - try_advance() requires every pinned guard to satisfy pinned_epoch >= current.
;   - On advance current -> new_epoch = current + 1, try_advance() detaches bucket
;     (new_epoch mod 3) BEFORE publishing global_epoch = new_epoch.
;   - Therefore every item detached at new_epoch was retired at epoch e <= new_epoch - 3.
;   - And every active pinned reader satisfies pinned_epoch >= current = new_epoch - 1.
;   - Hence pinned_epoch >= new_epoch - 1 >= e + 2 > e + 1: no reader pinned at <= e + 1
;     can ever observe an item retired at e being reclaimed.
(set-logic QF_LIA)

(declare-const current Int)
(declare-const new_epoch Int)
(declare-const retire_epoch Int)
(declare-const pinned_epoch Int)

; Theorem 1: Inductive grace-period safety (3-epoch collector forbids reclaiming while pinned <= e + 1)
(push 1)
(assert (>= current 0))
(assert (= new_epoch (+ current 1)))
; Bucket (new_epoch mod 3) contains only items from previous cycle (retire_epoch <= new_epoch - 3)
(assert (>= retire_epoch 0))
(assert (<= retire_epoch (- new_epoch 3)))
; try_advance precondition: all pinned guards satisfy pinned_epoch >= current
(assert (>= pinned_epoch current))
; Negated safety goal: can any active guard be pinned at <= retire_epoch + 1?
(assert (<= pinned_epoch (+ retire_epoch 1)))
(check-sat) ; expected: unsat
(pop 1)

; Negative Control (Mutant B): 1-epoch reclamation (retire_epoch = new_epoch - 1) IS unsafe!
(push 1)
(assert (>= current 0))
(assert (= new_epoch (+ current 1)))
(assert (= retire_epoch (- new_epoch 1)))
(assert (>= pinned_epoch current))
(assert (<= pinned_epoch (+ retire_epoch 1)))
(check-sat) ; expected: sat (premature reclamation counterexample!)
(pop 1)
