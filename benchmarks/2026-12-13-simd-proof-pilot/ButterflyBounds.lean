import ButterflyShipped
import Std.Tactic.BVDecide

/-!
# M3a: signed output range and the two 16-bit butterfly operations

Use exactly the kernel and shipped factors of M2. The no-wrap statements
are conditional on the input bounds at a call site.
-/

namespace AVX2BF

/-- The result of the butterfly lies strictly between `-q` and `q`. -/
def inQRange (v : W16) : Bool := decide (v.toInt > -3329 && v.toInt < 3329)

theorem kernel_in_q_range :
    shippedTwiddles.all (fun z => (List.range 65536).all fun n =>
      inQRange (kernel (BitVec.ofNat 16 n) z.hi z.lo)) = true := by
  native_decide

/-- Adding a value in `(-q, q)` to a coefficient of magnitude at most
    `2^15 - q` does not wrap the 16-bit add: the sign-extended result is the
    sign-extended sum, i.e. the computation is the one on the integers. -/
theorem add_no_wrap (a t : W16)
    (ha_lo : BitVec.sle (-(29439 : W32)) (BitVec.signExtend 32 a))
    (ha_hi : BitVec.sle (BitVec.signExtend 32 a) (29439 : W32))
    (ht_lo : BitVec.slt (-(3329 : W32)) (BitVec.signExtend 32 t))
    (ht_hi : BitVec.slt (BitVec.signExtend 32 t) (3329 : W32)) :
    BitVec.signExtend 32 (a + t) = BitVec.signExtend 32 a + BitVec.signExtend 32 t := by
  bv_decide (config := { timeout := 300000 })

/-- The same bound suffices for subtraction. -/
theorem sub_no_wrap (a t : W16)
    (ha_lo : BitVec.sle (-(29439 : W32)) (BitVec.signExtend 32 a))
    (ha_hi : BitVec.sle (BitVec.signExtend 32 a) (29439 : W32))
    (ht_lo : BitVec.slt (-(3329 : W32)) (BitVec.signExtend 32 t))
    (ht_hi : BitVec.slt (BitVec.signExtend 32 t) (3329 : W32)) :
    BitVec.signExtend 32 (a - t) = BitVec.signExtend 32 a - BitVec.signExtend 32 t := by
  bv_decide (config := { timeout := 300000 })

#print axioms kernel_in_q_range
#print axioms add_no_wrap
#print axioms sub_no_wrap

end AVX2BF
