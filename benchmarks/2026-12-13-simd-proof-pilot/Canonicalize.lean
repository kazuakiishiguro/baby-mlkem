import ButterflyShipped

/-!
# Final signed AVX2 reduction

One lane of `ntt_canonicalize_signed_avx2`. The arithmetic shift acts on
the signed high half. Both the low product and subtraction use 16 bits.
-/

namespace AVX2BF

def barrettResidual (v : W16) : W16 :=
  let quot := (mulhi v 20159).sshiftRight 10
  v - mullo quot Q

/-- When r < Q, the wrapped subtraction is larger in unsigned order.
    The same lane operation is used at both vector widths. -/
def canonicalize (v : W16) : W16 :=
  let r := barrettResidual v
  if BitVec.ult (r - Q) r then r - Q else r

/-- Exhaust all 65,536 inputs, including values outside the forward NTT bound. -/
theorem canonicalize_all : ∀ v : W16,
    (0 ≤ (barrettResidual v).toInt ∧ (barrettResidual v).toInt ≤ 3329) ∧
    (canonicalize v).toInt = v.toInt % 3329 := by
  native_decide

theorem barrett_residual_range (v : W16) :
    0 ≤ (barrettResidual v).toInt ∧ (barrettResidual v).toInt ≤ 3329 :=
  (canonicalize_all v).1

theorem canonicalize_correct (v : W16) :
    (canonicalize v).toInt = v.toInt % 3329 :=
  (canonicalize_all v).2

#print axioms canonicalize_all

end AVX2BF
