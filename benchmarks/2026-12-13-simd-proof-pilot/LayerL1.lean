import Std.Tactic.BVDecide

/-!
# M3b: the tail layer's butterfly

The lazy AVX2 tail layer (`ntt_butterfly2x4_lazy_avx2`) does not use the 16-bit
Montgomery form: it multiplies 32-bit lanes and reduces with
`mod_q_reduce_ntt_u32x8`, the 40-bit reciprocal

    q = (x * 330282857) >> 40,   r = x - q * 3329

which the repository has already proved (exhaustively over 66 million inputs,
`MlkemReduce.lean`) and whose lane wiring is proved (`MachineAvx2.lean`).

This file states the layer's arithmetic in Lean and checks it over the shipped
constants: for every distinct twiddle of `ZETA_NTT_TAIL_L1[16]` and every
coefficient in `[0, q)`, the 32-bit reduction returns the coefficient times the
twiddle modulo q.  Coefficients and twiddles are in `[0, q)` at this layer (the
head layers leave them there), so the product is far below the 346,084,868 bound
of the reciprocal.
-/

namespace AVX2BF

abbrev W32 := BitVec 32

/-- `mod_q_reduce_ntt_u32x8`: the 40-bit reciprocal quotient, then `x - q*Q`. -/
def reduce32 (x : W32) : W32 :=
  let q : W32 := BitVec.truncate 32 (((BitVec.zeroExtend 64 x) * 330282857) >>> 40)
  x - q * 3329

/-- The distinct twiddle values of the shipped tail layer. -/
def tailTwiddles : List W32 :=
  [17, 233, 268, 319, 375, 403, 561, 583, 641, 723, 733, 756, 757, 885, 886, 939, 952, 1026, 1029, 1063, 1092, 1100, 1143, 1212, 1409, 1461, 1584, 1637, 1645, 1651, 1703, 1722, 1789, 1847, 1874, 2037, 2090, 2099, 2110, 2150, 2154, 2156, 2288, 2298, 2308, 2337, 2388, 2437, 2466, 2549, 2594, 2649, 2662, 2687, 2761, 2773, 2775, 2789, 2804, 2935, 3015, 3050, 3220, 3281]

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
