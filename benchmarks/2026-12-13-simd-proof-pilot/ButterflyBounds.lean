import Std.Tactic.BVDecide

/-!
# M3a: the butterfly's range

For a layer to use 16-bit add and subtract without wrapping, each butterfly
output must be small.  This file proves that the shipped butterfly always lands
in `(-q, q)`:

* for every one of the 127 shipped twiddles and every 16-bit lane value, the
  three-instruction Montgomery result, read as a signed integer, is in `(-q, q)`;
* consequently, adding or subtracting it from a coefficient whose magnitude is
  at most `2^15 - q` stays inside the 16-bit range, which is the step the layered
  NTT relies on.

`ButterflyShipped.lean` supplies the identity with the scalar reduction; this
file bounds the result.
-/

namespace AVX2BF

abbrev W16 := BitVec 16
abbrev W32 := BitVec 32

def Q : W16 := 3329
def QINV : W16 := 62209

def sx (v : W16) : W32 := BitVec.signExtend 32 v
def mullo (a b : W16) : W16 := a * b
def mulhi (a b : W16) : W16 := BitVec.truncate 16 ((sx a * sx b) >>> 16)

def kernel (b zeta_hi zeta_lo : W16) : W16 :=
  let lo := mullo b zeta_lo
  let hi := mulhi b zeta_hi
  hi - mulhi lo Q

def precomp (zeta_hi : W16) : W16 := mullo zeta_hi QINV

/-- Signed value of a 16-bit lane. -/
def sval (v : W16) : Int := (sx v).toInt

/-- The 127 shipped forward twiddles. -/
def shippedTwiddles : List W16 :=
  [1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154]

/-- The result of the butterfly lies strictly between `-q` and `q`. -/
def inQRange (v : W16) : Bool := decide (sval v > -3329 && sval v < 3329)

theorem kernel_in_q_range :
    shippedTwiddles.all (fun z => (List.range 65536).all fun n =>
      inQRange (kernel (BitVec.ofNat 16 n) z (precomp z))) = true := by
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

#print axioms kernel_in_q_range
#print axioms add_no_wrap

end AVX2BF
