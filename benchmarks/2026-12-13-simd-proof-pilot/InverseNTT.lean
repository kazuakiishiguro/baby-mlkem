import ForwardNTT
import InverseFactors
import InverseLanes

/-!
# AVX2 inverse NTT

The scalar reference consumes ordinary roots in descending order and scales
all outputs by 128⁻¹. The 16-bit path fuses the first three stages within
32-word blocks and folds the scaling into two final Montgomery products.
Both Clang and GCC reduce the sums at distances 8 and 64. GCC also reduces
at distances 16 and 32.
-/

namespace AVX2BF

deriving instance DecidableEq for ForwardFactor

/-- Inverse factor number 127 comes first in the shipped inverse table.
    The last stage uses two separate scaled factors. -/
def inverseFactor (z : Nat) : ForwardFactor :=
  inverseTwiddles.getD (127 - z) inverseScale

def inverseRoot (z : Nat) : Int :=
  (shippedTwiddles.getD (z - 1) inverseScale).root

/-- Check actual HI and LO, including every index used in the first six
    stages. All ordinary roots come from the independent forward table. -/
theorem inverse_factors_ok :
    inverseTwiddles.length = 126 ∧
    (∀ i : Fin 126, inverseFactor (i.val + 2) ∈ shippedTwiddles ∧
      ((inverseFactor (i.val + 2)).root : Int) = inverseRoot (i.val + 2)) ∧
    inverseTwiddles = shippedTwiddles.reverse.take 126 ∧
    inverseRoot 1 = 1729 ∧ inverseScale.root = 3303 ∧
    (inverseZetaScale.root : Int) = inverseRoot 1 * 3303 % 3329 ∧
    128 * 3303 % 3329 = 1 ∧
    validFactor inverseScale = true ∧ validFactor inverseZetaScale = true := by
  set_option maxHeartbeats 5000000 in decide +kernel

/-- No index is truncated by Fin.ofNat in inverseScalarStep. The first six
    stages select roots 127 through 2 and only the final one uses root 1. -/
theorem inverse_sites : ∀ (s : Fin 7) (i : Fin 256),
    let d := 2 <<< s.val
    let group := i.val / (2 * d)
    let a := 2 * d * group + i.val % d
    let z := (127 >>> s.val) - group
    a < 256 ∧ a + d < 256 ∧ (i.val = a ∨ i.val = a + d) ∧
    (if s.val = 6 then z = 1 else 2 ≤ z ∧ z ≤ 127) := by
  set_option maxHeartbeats 5000000 in decide +kernel

/-- Barrett's uncorrected result can be q on a negative multiple. -/
theorem inverse_barrett : ∀ x : W16,
    0 ≤ (barrettResidual x).toInt ∧ (barrettResidual x).toInt ≤ 3329 ∧
    (barrettResidual x).toInt % 3329 = x.toInt % 3329 := by
  native_decide

def inverseBound (n : Nat) : Int :=
  if n % 3 = 0 then 3329 else if n % 3 = 1 then 6658 else 13316

def inverseRange (n : Nat) (v : W16) : Prop :=
  -inverseBound n ≤ v.toInt ∧ v.toInt ≤ inverseBound n

def reduceSum (gcc : Bool) (s : Nat) : Bool :=
  s == 2 || s == 5 || (gcc && (s == 3 || s == 4))

theorem inverse_bounds : ∀ (s : Fin 7) (gcc : Bool),
    inverseBound s.val ≤ 13316 ∧ 3329 ≤ inverseBound (s.val + 1) ∧
    (reduceSum gcc s.val = false →
      2 * inverseBound s.val ≤ inverseBound (s.val + 1)) := by
  decide +kernel

/-- At most three consecutive lazy levels bound the magnitude by 8q = 26632. -/
theorem inverse_no_wrap (s : Fin 7) (a b : W16)
    (ha : inverseRange s.val a) (hb : inverseRange s.val b) :
    (a + b).toInt = a.toInt + b.toInt ∧ (b - a).toInt = b.toInt - a.toInt := by
  have h := (inverse_bounds s false).1
  unfold inverseRange at ha hb
  rw [BitVec.toInt_add, BitVec.toInt_sub]
  constructor <;> apply Int.bmod_eq_of_le <;> omega

def inverseLazy (gcc : Bool) (s z : Nat) (sum : Bool) (a b : W16) : W16 :=
  if sum then
    if reduceSum gcc s then barrettResidual (a + b) else a + b
  else
    let t := inverseFactor z
    kernel (b - a) t.hi t.lo

def inverseOrdinary (_s z : Nat) (sum : Bool) (a b : Int) : Int :=
  if sum then (a + b) % 3329 else ((b - a) % 3329 * inverseRoot z) % 3329

private theorem rem_mul (x y : Int) : (x % 3329 * y) % 3329 = (x * y) % 3329 := by
  rw [Int.mul_emod x, Int.mul_emod (x % 3329), Int.emod_emod]

theorem inverse_lane (gcc : Bool) (s : Fin 6) (z : Nat) (hz : 2 ≤ z ∧ z ≤ 127)
    (sum : Bool) (a b : W16) (ha : inverseRange s.val a) (hb : inverseRange s.val b) :
    let v := inverseLazy gcc s.val z sum a b
    inverseRange (s.val + 1) v ∧
    v.toInt % 3329 = inverseOrdinary s.val z sum (a.toInt % 3329) (b.toInt % 3329) := by
  obtain ⟨hp, hm⟩ := inverse_no_wrap ⟨s.val, by omega⟩ a b ha hb
  have hbound := (inverse_bounds ⟨s.val, by omega⟩ gcc).2
  change 3329 ≤ inverseBound (s.val + 1) ∧
    (reduceSum gcc s.val = false → 2 * inverseBound s.val ≤ inverseBound (s.val + 1)) at hbound
  cases sum
  · have ht := inverse_factors_ok.2.1 ⟨z - 2, by omega⟩
    change inverseFactor (z - 2 + 2) ∈ shippedTwiddles ∧
      ((inverseFactor (z - 2 + 2)).root : Int) = inverseRoot (z - 2 + 2) at ht
    rw [Nat.sub_add_cancel hz.1] at ht
    obtain ⟨hr, he⟩ := lane_product _ ht.1 (b - a)
    simp only [inverseLazy, inverseOrdinary, Bool.false_eq_true, ite_false]
    constructor
    · unfold inverseRange
      omega
    · rw [he, hm, ht.2, ← Int.sub_emod, rem_mul]
  · simp only [inverseLazy, inverseOrdinary, ite_true, ← Int.add_emod, ← hp]
    cases h : reduceSum gcc s.val
    · have := hbound.2 h
      simp only [Bool.false_eq_true, ite_false, and_true]
      unfold inverseRange at *
      omega
    · have hr := inverse_barrett (a + b)
      simp only [ite_true, hr.2.2, and_true]
      unfold inverseRange
      omega

def inverseSteps {α : Type} (op : Nat → Nat → Bool → α → α → α)
    (xs : Poly α) : Nat → Poly α
  | 0 => xs
  | n + 1 => inverseScalarStep op n (inverseSteps op xs n)

/-- At every intermediate stage each coefficient has both its promised
    signed bound and the same residue as the scalar reference. -/
theorem inverse_invariant (gcc : Bool) (xs : Poly W16)
    (hin : ∀ i, 0 ≤ (xs i).toInt ∧ (xs i).toInt < 3329)
    (n : Nat) (h : n ≤ 6) (i : Fin 256) :
    let v := inverseSteps (inverseLazy gcc) xs n i
    inverseRange n v ∧
    v.toInt % 3329 = inverseSteps inverseOrdinary (fun j => (xs j).toInt) n i := by
  induction n generalizing i with
  | zero =>
    obtain ⟨hl, hu⟩ := hin i
    exact ⟨by simp [inverseSteps, inverseRange, inverseBound]; omega, Int.emod_eq_of_lt hl hu⟩
  | succ k ih =>
    have hz := (inverse_sites ⟨k, by omega⟩ i).2.2.2
    simp only [show k ≠ 6 by omega, ite_false] at hz
    simp only [inverseSteps, inverseScalarStep]
    specialize ih (Nat.le_of_succ_le h)
    rw [← (ih _).2, ← (ih _).2]
    exact inverse_lane gcc ⟨k, h⟩ _ hz _ _ _ (ih _).1 (ih _).1

/-- ntt_mont_canonical_i16x16 adds q exactly on negative lanes. -/
def inverseCanonical (v : W16) : W16 :=
  v + (v.sshiftRight 15 &&& Q)

/-- Separate low and high halves of the final length-128 butterfly. -/
def inverseScaled (_s _z : Nat) (sum : Bool) (a b : W16) : W16 :=
  let t := if sum then inverseScale else inverseZetaScale
  inverseCanonical (kernel (if sum then a + b else b - a) t.hi t.lo)

/-- Check the two final products and sign corrections on every signed
    input. In the reference, root multiplication and scaling are separate. -/
theorem inverse_scale : ∀ x : W16,
    (inverseCanonical (kernel x inverseScale.hi inverseScale.lo)).toInt =
        x.toInt * 3303 % 3329 ∧
    (inverseCanonical (kernel x inverseZetaScale.hi inverseZetaScale.lo)).toInt =
        x.toInt * inverseRoot 1 % 3329 * 3303 % 3329 := by
  native_decide

theorem inverse_final_lane (sum : Bool) (a b : W16)
    (ha : inverseRange 6 a) (hb : inverseRange 6 b) :
    (inverseScaled 6 1 sum a b).toInt =
      inverseOrdinary 6 1 sum (a.toInt % 3329) (b.toInt % 3329) * 3303 % 3329 := by
  obtain ⟨hp, hm⟩ := inverse_no_wrap 6 a b ha hb
  cases sum
  · simp only [inverseScaled, inverseOrdinary, Bool.false_eq_true, ite_false]
    rw [(inverse_scale _).2, hm, ← Int.sub_emod, rem_mul _ (inverseRoot 1)]
  · simp only [inverseScaled, inverseOrdinary, ite_true]
    rw [(inverse_scale _).1, hp, ← Int.add_emod, rem_mul]

def inverseBeforeFinal (gcc : Bool) (xs : Poly W16) : Poly W16 :=
  let op := inverseLazy gcc
  let front := inverseFused op xs
  if gcc then inverseGCCFused op front else inverseClangLevels op front

theorem inverse_before_final_eq (gcc : Bool) (xs : Poly W16) :
    inverseBeforeFinal gcc xs = inverseSteps (inverseLazy gcc) xs 6 := by
  have hf := funext (inverse_fused_correct (inverseLazy gcc) xs)
  funext i
  unfold inverseBeforeFinal
  simp only [hf]
  split
  · exact inverse_gcc_fused_correct _ _ i
  · exact inverse_clang_levels_correct _ _ i

/-- The scale loop loads two 16-word vectors at j and j + 128,
    advancing j by 16. Each half produces one of the two output vectors. -/
def inverseFinalOffset (i : Fin 256) : Nat :=
  let j := 16 * (i.val / 16 % 8)
  j + i.val % 16

theorem inverse_final_sites : ∀ i : Fin 256,
    let j := inverseFinalOffset i
    let d := 2 <<< 6
    let group := i.val / (2 * d)
    let a := 2 * d * group + i.val % d
    j + 128 < 256 ∧ a = j ∧ a + d = j + 128 ∧ (127 >>> 6) - group = 1 ∧
    (i.val == a) = decide (i.val < 128) := by
  set_option maxHeartbeats 5000000 in decide +kernel

def inverseFast (gcc : Bool) (xs : Poly W16) : Poly W16 := fun i =>
  let before := inverseBeforeFinal gcc xs
  let j := inverseFinalOffset i
  inverseScaled 6 1 (i.val < 128) (before (Fin.ofNat 256 j))
    (before (Fin.ofNat 256 (j + 128)))

def inverseReference (xs : Poly Int) : Poly Int := fun i =>
  inverseSteps inverseOrdinary xs 7 i * 3303 % 3329

/-- Both reduction schedules return the exact canonical scalar result
    for every output of every canonical input polynomial. -/
theorem inverse_correct (gcc : Bool) (xs : Poly W16)
    (hin : ∀ i, 0 ≤ (xs i).toInt ∧ (xs i).toInt < 3329) (i : Fin 256) :
    let v := inverseFast gcc xs i
    0 ≤ v.toInt ∧ v.toInt < 3329 ∧
    v.toInt = inverseReference (fun j => (xs j).toInt) i := by
  have he : (inverseFast gcc xs i).toInt =
      inverseReference (fun j => (xs j).toInt) i := by
    obtain ⟨_, hj, hb, hz, hs⟩ := inverse_final_sites i
    have h := inverse_invariant gcc xs hin 6 (by decide)
    unfold inverseFast inverseReference
    rw [show (7 : Nat) = 6 + 1 from rfl, inverseSteps, inverse_before_final_eq]
    simp only [inverseScalarStep]
    rw [hs, hb, hz, hj]
    rw [← (h _).2, ← (h _).2]
    exact inverse_final_lane _ _ _ (h _).1 (h _).1
  refine ⟨?_, ?_, he⟩ <;> rw [he] <;> unfold inverseReference <;> omega

#print axioms inverse_correct

end AVX2BF
