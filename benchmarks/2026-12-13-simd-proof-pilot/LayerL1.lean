import ForwardFactors
import Std.Tactic.BVDecide

/-!
# M3b: the benchmark's 32-bit lazy tail

The benchmark helper ntt_butterfly2x4_lazy_avx2 multiplies ordinary
coefficients by ZETA[64..127]. Its reciprocal reduction uses 32-bit products.
The forward AVX2 product instead uses the 16-bit factors checked in M2.
-/

namespace AVX2BF

abbrev W32 := BitVec 32

/-- `mod_q_reduce_ntt_u32x8`: the 40-bit reciprocal quotient, then `x - q*Q`. -/
def reduce32 (x : W32) : W32 :=
  let q : W32 := BitVec.truncate 32 (((BitVec.zeroExtend 64 x) * 330282857) >>> 40)
  x - q * 3329

/-- The last 64 ordinary roots, indexed from ZETA[1]. -/
def tailTwiddles : List W32 :=
  (shippedTwiddles.drop 63).map fun z => BitVec.ofNat 32 z.root

theorem tail_twiddles_count : tailTwiddles.length = 64 := by native_decide

/-- For every shipped tail twiddle and every coefficient in `[0, q)`, the
    40-bit reciprocal reduction gives the product modulo q. -/
theorem tail_reduce_correct :
    tailTwiddles.all (fun z => (List.range 3329).all fun n =>
      let b : W32 := BitVec.ofNat 32 n
      reduce32 (b * z) = (b * z) % 3329) = true := by
  native_decide

/-- The butterfly's add and subtract do not leave the 16-bit range.  Stated on
    the integer values: with both operands below q, `a + t` and `a + q - t` are
    below `2^16`, so packing them into 16-bit lanes is exact. -/
theorem tail_add_sub_range (a t : Nat) (ha : a < 3329) (ht : t < 3329) :
    a + t < 65536 ∧ a + 3329 - t < 65536 := by
  omega

#print axioms tail_reduce_correct
#print axioms tail_add_sub_range

end AVX2BF
