import Std.Tactic.BVDecide

/-!
# M3f: the distance-8 partition for L3

L3 pairs `f[16k + i]` with `f[16k + 8 + i]` for `i < 8`. This file checks
the scalar partition over all 256 coefficients. `AddressLanes.lean` models
the physical lane order and the other two tail layers, L2 and L1.
-/

namespace AVX2BF

/-- The 128 L3 pairs in scalar order, with block `k < 16` and offset `i < 8`. -/
def layerPairs : List (Nat × Nat) :=
  (List.range 16).flatMap fun k =>
    (List.range 8).map fun i => (16 * k + i, 16 * k + 8 + i)

/-- How many pairs mention coefficient `j`. -/
def mentionCount (pairs : List (Nat × Nat)) (j : Nat) : Nat :=
  (pairs.filter fun p => p.1 == j || p.2 == j).length

/-- Every coefficient in `[0, 256)` is mentioned exactly once. -/
theorem partition : (List.range 256).all (fun j => mentionCount layerPairs j == 1) = true := by
  native_decide

/-- No pair has equal operands, so the sum and difference write two different
    coefficients. -/
theorem pairs_distinct : layerPairs.all (fun p => p.1 != p.2) = true := by
  native_decide

/-- The pairs are exactly 128, so 128 butterflies cover the 256 coefficients. -/
theorem pair_count : layerPairs.length = 128 := by native_decide

/-- The two halves of a block are disjoint: the first operand of every pair is
    below the block's midpoint and the second at or above it. -/
theorem halves_disjoint :
    layerPairs.all (fun p => p.1 % 16 < 8 && 8 <= p.2 % 16) = true := by
  native_decide

#print axioms partition
#print axioms pairs_distinct
#print axioms halves_disjoint

end AVX2BF
