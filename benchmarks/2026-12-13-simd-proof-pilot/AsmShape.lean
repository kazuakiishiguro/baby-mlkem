import Std.Tactic.BVDecide

/-!
# M4b: the instruction shape of the Montgomery butterfly

`ButterflyShipped.lean` proves the value: `mulhi(b, zeta_hi) - mulhi(mullo(b,
zeta_lo), q)` is the scalar Montgomery reduction for the shipped twiddles.
`ntt_mont_mul_precomp_i16x16` is the source of exactly that value.  What this
file records is the shape the compiler emits for it, which is what the
instruction-pattern job (`scripts/verify_ntt_butterfly_asm.sh`) looks for in the
object:

    vpmullw  b, zeta_lo        -- mullo
    vpmulhw  b, zeta_hi        -- the product's high half
    vpmulhw  lo, q             -- the correction
    vpsubw                     -- the difference

The AVX2 product object contains 308 windows of this shape in the last
measurement, so the job looks for the order and not for one occurrence.
-/

namespace AVX2BF

/-- The instruction sequence of the 16-bit Montgomery butterfly. -/
inductive Op where
  | vpmullw | vpmulhw | vpsubw
  deriving DecidableEq, Repr

/-- The shape: a multiply-low, then two multiply-high, then the subtract. -/
def montgomeryShape : List Op :=
  [ .vpmullw, .vpmulhw, .vpmulhw, .vpsubw ]

/-- The shape matches itself. -/
theorem shape_self : montgomeryShape = [ .vpmullw, .vpmulhw, .vpmulhw, .vpsubw ] := rfl

/-- The shape starts with the multiply-low and ends with the subtract; a pattern
    check that looks for those in that order is looking for this shape. -/
theorem shape_ends :
    montgomeryShape.head? = some .vpmullw ∧
      montgomeryShape.getLast? = some .vpsubw := by
  decide

/-- The shape has two multiply-high instructions, which is what distinguishes
    it from a single-product sequence. -/
theorem shape_two_highs :
    (montgomeryShape.count .vpmulhw) = 2 := by decide

end AVX2BF
