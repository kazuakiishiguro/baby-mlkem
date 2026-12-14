import Std.Tactic.BVDecide

/-!
# The AVX2 butterfly over the shipped twiddle table

`Butterfly.lean` states the per-lane identity

    kernel b zeta_hi (precomp zeta_hi) = montgomeryReduce (sx b * sx zeta_hi)

and `bv_decide` does not close it: the statement has two free 16-bit variables
and two variable-by-variable 32-bit products, and the SAT encoding did not finish
in thirty minutes.

So the identity is checked for the twiddles the ship actually uses: the 127
entries of `ZETA[128]` in `ntt_roots_generated.h` (index 0 is unused), each
against all 65,536 values of a 16-bit lane.  `native_decide` evaluates the
statement, which is the same technique the repository already uses for the
scalar reduction.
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

def montgomeryReduce (a : W32) : W16 :=
  let t : W16 := BitVec.truncate 16 (a * sx QINV)
  let corr : W32 := sx t * sx Q
  BitVec.truncate 16 ((a - corr) >>> 16)

/-- The 127 twiddles of the shipped forward NTT (`ZETA[1..127]`). -/
def shippedTwiddles : List W16 :=
  [1729, 2580, 3289, 2642, 630, 1897, 848, 1062, 1919, 193, 797, 2786, 3260, 569, 1746, 296, 2447, 1339, 1476, 3046, 56, 2240, 1333, 1426, 2094, 535, 2882, 2393, 2879, 1974, 821, 289, 331, 3253, 1756, 1197, 2304, 2277, 2055, 650, 1977, 2513, 632, 2865, 33, 1320, 1915, 2319, 1435, 807, 452, 1438, 2868, 1534, 2402, 2647, 2617, 1481, 648, 2474, 3110, 1227, 910, 17, 2761, 583, 2649, 1637, 723, 2288, 1100, 1409, 2662, 3281, 233, 756, 2156, 3015, 3050, 1703, 1651, 2789, 1789, 1847, 952, 1461, 2687, 939, 2308, 2437, 2388, 733, 2337, 268, 641, 1584, 2298, 2037, 3220, 375, 2549, 2090, 1645, 1063, 319, 2773, 757, 2099, 561, 2466, 2594, 2804, 1092, 403, 1026, 1143, 2150, 2775, 886, 1722, 1212, 1874, 1029, 2110, 2935, 885, 2154]

/-- Check one twiddle against every 16-bit lane value. -/
def checkTwiddle (z : W16) : Bool :=
  (List.range 65536).all fun n =>
    let b : W16 := BitVec.ofNat 16 n
    kernel b z (precomp z) == montgomeryReduce (sx b * sx z)

/-- The shipped table satisfies the identity for every lane value. -/
theorem shipped_twiddles_ok : shippedTwiddles.all checkTwiddle = true := by
  native_decide

#print axioms shipped_twiddles_ok

end AVX2BF
