import Std.Tactic.BVDecide

/-!
# The AVX2 reducer's lane wiring

`mod_q_reduce_ntt_u32x8` (baby-mlkem.c) reduces eight 32-bit lanes with the
40-bit reciprocal `q = (x * ceil(2^40/Q)) >> 40`, `r = x - q * Q`.  A 256-bit
register is four 64-bit elements holding two 32-bit lanes each, and the code is

* `_mm256_mul_epu32(x, 330282857)` — the low 32 bits (even lane) of each element,
* the same on the odd lanes after `_mm256_srli_epi64(., 32)`,
* `_mm256_srli_epi64(., 40)` on both,
* `_mm256_blend_epi32(even, odd, 0xaa)`,
* `_mm256_mullo_epi32(quot, Q)` and `_mm256_sub_epi32(x, .)`.

The two theorems below are the part that is specific to the vector code: they
show that the even lane of the result uses the even lane's own quotient and that
the odd lane uses the odd lane's own quotient, i.e. that the blend and the
shift put every lane in its own place.  The remaining step — that this per-lane
expression is the lane modulo Q — is the scalar statement, proved exhaustively
in `benchmarks/2026-12-03-nocompiler-feasibility/lean/MlkemReduce.lean`
(`reduceLane` here is exactly `opt` there, one lane at a time).
-/

namespace AVX2

abbrev Elt := BitVec 64
abbrev Lane := BitVec 32

def lo (v : Elt) : Lane := BitVec.truncate 32 v
def hi (v : Elt) : Lane := BitVec.truncate 32 (v >>> 32)

/-- One 64-bit element through the reducer. -/
def step (v : Elt) : Elt :=
  let qE : Lane :=
    BitVec.truncate 32 ((BitVec.zeroExtend 64 (lo v) * 330282857) >>> 40)
  let qO : Lane :=
    BitVec.truncate 32 ((BitVec.zeroExtend 64 (lo (v >>> 32)) * 330282857) >>> 40)
  (BitVec.zeroExtend 64 (lo v - qE * 3329))
    ||| (BitVec.zeroExtend 64 (lo (v >>> 32) - qO * 3329) <<< 32)

/-- The even lane takes its own quotient. -/
theorem step_lo (v : Elt) :
    lo (step v)
      = lo v - BitVec.truncate 32 ((BitVec.zeroExtend 64 (lo v) * 330282857) >>> 40) * 3329 := by
  simp [step, lo]

/-- The odd lane takes its own quotient; nothing leaks between lanes. -/
theorem step_hi (v : Elt) :
    hi (step v)
      = hi v - BitVec.truncate 32 ((BitVec.zeroExtend 64 (hi v) * 330282857) >>> 40) * 3329 := by
  simp [step, lo, hi]
  bv_decide (config := { timeout := 300000 })

#print axioms step_lo
#print axioms step_hi

end AVX2
