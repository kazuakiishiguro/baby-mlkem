import Std.Tactic.BVDecide

/-!
# M3c: pointwise truncation for eight 32-bit lanes

The 32-bit AVX2 benchmark packs its results with `pack_i32x8_to_i16x8`.
For results below `2^16`, these lemmas prove that truncation preserves
each lane's unsigned value. They assume pointwise evaluation and a range
bound. The C packing instructions and their lane order are outside this model.
-/

namespace AVX2BF

abbrev W16 := BitVec 16
abbrev W32 := BitVec 32

/-- Truncating a 32-bit lane to 16 bits preserves unsigned values below `2^16`. -/
theorem pack_exact (x : W32) (h : x.toNat < 65536) :
    (BitVec.truncate 16 x).toNat = x.toNat := by
  have htr : BitVec.truncate 16 x = BitVec.ofNat 16 x.toNat := rfl
  rw [htr, BitVec.toNat_ofNat]
  omega

/-- Element-wise application: a vector of results is the pointwise result. -/
def vmap8 (f : W32 → W32) (v : Fin 8 → W32) : Fin 8 → W32 := fun i => f (v i)

/-- The layer's vector step is the pointwise butterfly, and packing its lanes
    back gives the per-lane values exactly. -/
theorem layer_pointwise (f : W32 → W32) (v : Fin 8 → W32)
    (h : ∀ i, (f (v i)).toNat < 65536) (i : Fin 8) :
    (BitVec.truncate 16 (vmap8 f v i)).toNat = (f (v i)).toNat := by
  simpa only [vmap8] using pack_exact (f (v i)) (h i)

/-- The same statement for a vector of pairs, which is how the tail butterfly
    loads its operands: each lane of the result belongs to its own lane of the
    input. -/
theorem layer_pointwise_pair (g : W32 → W32 → W32) (a b : Fin 8 → W32)
    (h : ∀ i, (g (a i) (b i)).toNat < 65536) (i : Fin 8) :
    (BitVec.truncate 16 (g (a i) (b i))).toNat = (g (a i) (b i)).toNat :=
  pack_exact (g (a i) (b i)) (h i)

#print axioms pack_exact
#print axioms layer_pointwise

end AVX2BF
