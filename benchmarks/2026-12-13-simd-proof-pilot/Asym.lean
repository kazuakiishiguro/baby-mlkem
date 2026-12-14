import Std.Tactic.BVDecide

/-!
# M3e: the GCC AVX-512 asymmetric accumulator

`ntt_acc4_asym_c0_factor_mont_gcc_avx512` multiplies only the **odd** 16-bit
lanes and leaves the even ones alone:

    weighted = ntt_mont_mul_precomp_i16x32_avx512(y, gamma_lo, gamma_hi)
    result   = _mm512_mask_mov_epi16(y, 0xaaaaaaaa, weighted)

The per-lane arithmetic is the same three-instruction Montgomery form as M2, and
`verify_zeta_precomp.py` checks `gamma_lo = gamma_hi * QINV (mod 2^16)` for the
`GAMMA_MONT_*` tables.  What is new here is the mask: bit `2j+1` of `0xaaaaaaaa`
selects lane `2j+1`, so odd lanes get the product and even lanes keep `y`.  This
file proves that correspondence and the resulting lane locality.
-/

namespace AVX2BF

abbrev W16 := BitVec 16
abbrev W32 := BitVec 32

/-- The mask the accumulator uses. -/
def asymMask : W32 := 0xaaaaaaaa

/-- Bit `i` of the mask, which is what `_mm512_mask_mov_epi16` reads. -/
def maskBit (i : Nat) : Bool := (asymMask >>> i) &&& 1 == 1

/-- The mask selects exactly the odd lanes, for every lane index. -/
theorem mask_selects_odd :
    (List.range 32).all (fun i => maskBit i == (i % 2 == 1)) = true := by
  native_decide

/-- One lane through the accumulator: odd lanes take the weighted value, even
    lanes keep `y`. -/
def asymLane (y w : W16) (odd : Bool) : W16 := if odd then w else y

/-- An even lane is unchanged; an odd lane is the Montgomery product. -/
theorem asym_even_unchanged (y w : W16) : asymLane y w false = y := by simp [asymLane]
theorem asym_odd_weighted (y w : W16) : asymLane y w true = w := by simp [asymLane]

/-- The accumulator's lane locality: a lane's output depends only on that lane's
    `y` and the corresponding weighted value. -/
theorem asym_lane_local (y w : W16) (odd : Bool) :
    asymLane y w odd = if odd then w else y := rfl

#print axioms mask_selects_odd
#print axioms asym_even_unchanged

end AVX2BF
