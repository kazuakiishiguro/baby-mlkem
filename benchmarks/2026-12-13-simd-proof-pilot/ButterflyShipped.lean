import ForwardFactors

/-!
# M2: the shipped 16-bit forward Montgomery multiply

The checker generates ForwardFactors from the AVX2 head and reversed inverse
tables. Each entry contains an ordinary root and the two signed factors read
by the product. Check both the scalar Montgomery reduction and the resulting
residue for all signed 16-bit inputs, including those outside [0, q).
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

def validFactor (z : ForwardFactor) : Bool :=
  decide (0 < z.root ∧ z.root < 3329) &&
  z.hi.toInt == ((z.root : Int) * 65536 + 1664) % 3329 - 1664 &&
  z.lo == precomp z.hi

theorem shipped_factors_ok :
    shippedTwiddles.length = 127 ∧
    (shippedTwiddles.map (·.hi)).Nodup ∧
    shippedTwiddles.all validFactor = true := by
  native_decide

def checkTwiddle (z : ForwardFactor) : Bool :=
  (List.range 65536).all fun n =>
    let b := BitVec.ofNat 16 n
    let result := kernel b z.hi z.lo
    result == montgomeryReduce (sx b * sx z.hi) &&
    result.toInt % 3329 == (b.toInt * (z.root : Int)) % 3329

theorem shipped_twiddles_ok : shippedTwiddles.all checkTwiddle = true := by
  native_decide

#print axioms shipped_factors_ok
#print axioms shipped_twiddles_ok

end AVX2BF
