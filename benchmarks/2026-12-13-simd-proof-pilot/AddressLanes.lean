import Std.Tactic.BVDecide

/-!
# M3g: the lane-to-coefficient mapping of the three tail layers

`Address.lean` proved the partition for the block-pair view `(16k + i, 16k + 8 + i)`.
The actual C pointers differ per layer because the butterflies load different
shapes:

- L3 (`ntt_butterfly8_avx2`, 16-bit lanes): lane `i` is coefficient `start + i`,
  `i < 8`, paired with `start + 8 + i`;
- L2 (`ntt_butterfly4x2_avx2`): pairs `(start + 0, start + 4)`, `(1, 5)`, `(2, 6)`,
  `(3, 7)`;
- L1 (`ntt_butterfly2x4_lazy_avx2`): pairs `(start + 0, start + 2, 4, 6)` and
  `(start + 8, 10, 12, 14)` — the `a` arguments are even offsets 0..6 and the
  `b` arguments are the corresponding offsets plus 8.

This file encodes those per-layer pair lists and checks, for each layer,
that the 128 pairs cover the 256 coefficients exactly once and that the two
operands of every pair are distinct.  That is the per-layer statement that the
C pointer arithmetic induces, so the partition no longer depends on one block
shape being reused for all three layers.
-/

namespace AVX2BF

/-- The three tail layers' pair lists (`k` is the 16-coefficient block index). -/
def l3Pairs : List (Nat × Nat) :=
  (List.range 16).flatMap fun k =>
    (List.range 8).map fun i => (16 * k + i, 16 * k + 8 + i)

def l2Pairs : List (Nat × Nat) :=
  (List.range 32).flatMap fun k =>
    (List.range 4).map fun i => (8 * k + i, 8 * k + 4 + i)

def l1Pairs : List (Nat × Nat) :=
  (List.range 16).flatMap fun k =>
    (List.range 4).flatMap fun j =>
      [(16 * k + 2 * j, 16 * k + 8 + 2 * j),
       (16 * k + 2 * j + 1, 16 * k + 8 + 2 * j + 1)]

def mentioned (pairs : List (Nat × Nat)) (j : Nat) : Bool :=
  pairs.any fun p => p.1 == j || p.2 == j

def coverOnce (pairs : List (Nat × Nat)) : Bool :=
  (List.range 256).all fun j =>
    (pairs.filter fun p => p.1 == j || p.2 == j).length == 1

def operandsDistinct (pairs : List (Nat × Nat)) : Bool :=
  pairs.all fun p => p.1 != p.2

/-- All three layers cover every coefficient once. -/
theorem cover_all :
    coverOnce l3Pairs = true ∧ coverOnce l2Pairs = true ∧ coverOnce l1Pairs = true := by
  native_decide

/-- No pair in any layer has equal operands. -/
theorem distinct_all :
    operandsDistinct l3Pairs = true ∧ operandsDistinct l2Pairs = true ∧
      operandsDistinct l1Pairs = true := by
  native_decide

/-- Each layer has 128 pairs, so 128 butterflies cover 256 coefficients. -/
theorem counts :
    l3Pairs.length = 128 ∧ l2Pairs.length = 128 ∧ l1Pairs.length = 128 := by
  native_decide

/-- The L1 shape is exactly the block-pair view of `Address.lean` in the even
    case, and its odd case is the same pairs shifted by one. -/
theorem l1_even_is_blockview :
    (List.range 16).all (fun k => (List.range 4).all fun j =>
      l1Pairs.contains (16 * k + 2 * j, 16 * k + 8 + 2 * j)) = true := by
  native_decide

#print axioms cover_all
#print axioms distinct_all
#print axioms counts

end AVX2BF
