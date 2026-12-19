import LayerL1

/-!
# M3d: the eight-lane lazy L1 benchmark step

The 32-bit benchmark helper `ntt_butterfly2x4_lazy_avx2` gathers eight pairs
from a 16-coefficient block. For lane `i`, the first offset is
`4 * (i / 2) + i % 2` and the second is two coefficients later.
This file starts with the gathered operands and proves that each lane
computes its own sum and lazy difference. `AddressLanes.lean` models the
gather and scatter orders for this benchmark and the 16-lane AVX2 product.
-/

namespace AVX2BF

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
