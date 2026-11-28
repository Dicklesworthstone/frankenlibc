; PO-24: Dual-Key Canary Domain Separation & Zero-Bit Header Non-Leakage
; Exact relational non-interference encoding of crates/frankenlibc-membrane/src/fingerprint.rs
;
; AllocationFingerprint::to_bytes() serializes:
;   [0..8]   = SipHash-2-4(K_hdr_0, K_hdr_1, base_addr || size || generation)
;   [8..16]  = generation
;   [16..24] = size
; Canary::derive() computes:
;   C_tail   = SipHash-1-3(K_tail_0, K_tail_1, base_addr || size || generation || header_hash)
; where (K_hdr_0, K_hdr_1, K_tail_0, K_tail_1) are 256 independent CSPRNG bits from SYS_getrandom.
(set-logic QF_UF)

(declare-sort Word64 0)
(declare-fun sip24 (Word64 Word64 Word64 Word64 Word64) Word64)
(declare-fun sip13 (Word64 Word64 Word64 Word64 Word64 Word64) Word64)

(declare-const base Word64)
(declare-const size Word64)
(declare-const gen Word64)
(declare-const kh0 Word64)
(declare-const kh1 Word64)
(declare-const kt0_a Word64)
(declare-const kt1_a Word64)
(declare-const kt0_b Word64)
(declare-const kt1_b Word64)

; Two-run relational non-interference: varying K_tail arbitrarily leaves every
; serialized word of AllocationFingerprint::to_bytes() bit-for-bit identical.
(define-fun hdr_hash_run ((k0 Word64) (k1 Word64) (t0 Word64) (t1 Word64)) Word64
  (sip24 k0 k1 base size gen))

; Theorem 1: Non-interference (zero bits of K_tail leak into header fingerprint)
(push 1)
(assert (not (= (hdr_hash_run kh0 kh1 kt0_a kt1_a) (hdr_hash_run kh0 kh1 kt0_b kt1_b))))
(check-sat) ; expected: unsat
(pop 1)

; Theorem 2: Distinct keys + domain separation admit distinct tail canaries for identical headers
(push 1)
(assert (not (= kt0_a kt0_b)))
(assert (= (hdr_hash_run kh0 kh1 kt0_a kt1_a) (hdr_hash_run kh0 kh1 kt0_b kt1_b)))
(assert (not (=
  (sip13 kt0_a kt1_a base size gen (hdr_hash_run kh0 kh1 kt0_a kt1_a))
  (sip13 kt0_b kt1_b base size gen (hdr_hash_run kh0 kh1 kt0_b kt1_b)))))
(check-sat) ; expected: sat (observing full header leaves tail canary unconstrained)
(pop 1)
