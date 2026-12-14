import Std.Tactic.BVDecide

/-!
# M3d: the layer's block and lane mapping

The AVX2 layers walk the polynomial in blocks of 16 coefficients.  A block is
eight pairs: lane `i` reads the coefficients at `f + start + i` and
`f + start + 8 + i`, multiplies the second by `zeta[i]`, and writes back
`a + t` and `q + a - t` (the lazy form in `ntt_butterfly8_avx2` /
`ntt_butterfly2x4_lazy_avx2`).

What is *data* arithmetic is the butterfly itself, proved in the earlier files.
What this file states is the mapping: a block is eight independent lanes, each
computed from its own pair and its own twiddle.  The address arithmetic that
says lane `i` is coefficient `start + i` is not data arithmetic; it is checked
against the build by `scripts/verify_ntt_butterfly_asm.sh` and by review.
-/

namespace AVX2BF

abbrev W32 := BitVec 32

/-- The tail layer's reduction, repeated here so this file is self-contained. -/
def reduce32 (x : W32) : W32 :=
  let q : W32 := BitVec.truncate 32 (((BitVec.zeroExtend 64 x) * 330282857) >>> 40)
  x - q * 3329

/-- One block: eight lanes, each with its own pair `(a i, b i)` and twiddle
    `z i`.  The outputs are the layer's `a + t` and `q + a - t`. -/
def blockStep (a b z : Fin 8 → W32) : Fin 8 → W32 × W32 :=
  fun i =>
    let t := reduce32 (b i * z i)
    (a i + t, a i + 3329 - t)

/-- The first and second output lanes are the pair's sum and difference. -/
theorem blockStep_lanes (a b z : Fin 8 → W32) (i : Fin 8) :
    (blockStep a b z i).1 = a i + reduce32 (b i * z i) ∧
      (blockStep a b z i).2 = a i + 3329 - reduce32 (b i * z i) := by
  simp [blockStep]

/-- A lane's output depends only on that lane's inputs: if two vectors agree on
    lane `i`, the block step agrees on lane `i`, whatever the other lanes hold. -/
theorem blockStep_lane_local (a b a' b' z : Fin 8 → W32) (i : Fin 8)
    (ha : a' i = a i) (hb : b' i = b i) :
    blockStep a' b' z i = blockStep a b z i := by
  simp [blockStep, ha, hb]

#print axioms blockStep_lanes
#print axioms blockStep_lane_local

end AVX2BF
