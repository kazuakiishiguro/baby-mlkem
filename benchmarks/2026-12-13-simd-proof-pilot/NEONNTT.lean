import NEONSchedule
import ForwardFactors

/-!
# AArch64 NEON NTT

Use only the ordinary roots of the generated factors. Index zero in the
model denotes the separate inverse scale, never a butterfly root.
The scalar and vector models share the sites checked in NEONSchedule.
-/
namespace NEON

abbrev W16 := BitVec 16

def root (k : Nat) : Int :=
  if k = 0 then 3303 else
    ((AVX2BF.shippedTwiddles.getD (k - 1) ⟨0, 0, 0⟩).root : Int)

/-- Signed saturating doubling multiply high, with or without rounding.
    Products of signed 16-bit operands can only saturate at the upper end. -/
def high (rounding : Bool) (x y : W16) : W16 :=
  let bias : Int := if rounding then 16384 else 0
  BitVec.ofInt 16 (min 32767 ((x.toInt * y.toInt + bias) / 32768))

def factor (z : W16) : W16 := z * 10 - high true z 5138

def product (x : W16) (z : Int) : W16 :=
  let w := BitVec.ofInt 16 z
  x * w - high true x (factor w) * 3329

def center (x : W16) : W16 :=
  let m := BitVec.ofInt 16 (((high false x 20159).toInt + 1024) / 2048)
  x - m * 3329

def canonical (x : W16) : W16 := x + (x.sshiftRight 15 &&& 3329)

theorem roots_ok :
    AVX2BF.shippedTwiddles.length = 127 ∧ 128 * root 0 % 3329 = 1 ∧
    ∀ k : Fin 128, 0 < root k.val ∧ root k.val < 3329 := by
  native_decide

/-- Check each reachable multiplier, including the negative boundary. -/
theorem product_all : ∀ k : Fin 128, ∀ x : W16,
    -26632 ≤ x.toInt → x.toInt < 26632 →
    let t := product x (root k.val)
    (-3329 < t.toInt ∧ t.toInt < 3329) ∧
      t.toInt % 3329 = (x.toInt * root k.val) % 3329 := by
  native_decide

theorem center_all : ∀ x : W16,
    (-1664 ≤ (center x).toInt ∧ (center x).toInt ≤ 1664) ∧
    (center x).toInt % 3329 = x.toInt % 3329 := by
  native_decide

theorem canonical_all : ∀ x : W16, -3329 < x.toInt → x.toInt < 3329 →
    (canonical x).toInt = x.toInt % 3329 := by
  native_decide

def bound (inv : Bool) (n : Nat) (x : W16) : Prop :=
  if inv then -3329 < x.toInt ∧ x.toInt < 3329
  else -3328 * (n : Int) ≤ x.toInt ∧ x.toInt ≤ 3328 * ((n : Int) + 1)

def vectorLane (inv : Bool) (k : Nat) (sum : Bool) (a b : W16) : W16 :=
  if inv then
    if sum then center (a + b) else product (b - a) (root k)
  else
    let t := product b (root k)
    if sum then a + t else a - t

def scalarLane (inv : Bool) (k : Nat) (sum : Bool) (a b : Int) : Int :=
  if inv then
    if sum then (a + b) % 3329 else ((b - a) % 3329 * root k) % 3329
  else
    let t := (b * root k) % 3329
    (if sum then a + t else a - t) % 3329

private theorem rem_mul (x y : Int) : (x % 3329 * y) % 3329 = (x * y) % 3329 := by
  rw [Int.mul_emod x, Int.mul_emod (x % 3329), Int.emod_emod]

theorem forward_lane (s : Fin 7) (k : Nat) (hk : k < 128) (sum : Bool)
    (a b : W16) (ha : bound false s.val a) (hb : bound false s.val b) :
    let v := vectorLane false k sum a b
    bound false (s.val + 1) v ∧
    v.toInt % 3329 = scalarLane false k sum (a.toInt % 3329) (b.toInt % 3329) := by
  simp only [bound, Bool.false_eq_true, ite_false] at ha hb
  obtain ⟨ht, he⟩ := product_all ⟨k, hk⟩ b (by omega) (by omega)
  let t := product b (root k)
  have hr : -3329 < t.toInt ∧ t.toInt < 3329 := ht
  have hp : (a + t).toInt = a.toInt + t.toInt := by
    rw [BitVec.toInt_add]
    apply Int.bmod_eq_of_le <;> omega
  have hm : (a - t).toInt = a.toInt - t.toInt := by
    rw [BitVec.toInt_sub]
    apply Int.bmod_eq_of_le <;> omega
  have hmz : t.toInt % 3329 = (b.toInt % 3329 * root k) % 3329 :=
    he.trans (rem_mul _ _).symm
  cases sum
  · change bound false (s.val + 1) (a - t) ∧
      (a - t).toInt % 3329 = (a.toInt % 3329 - (b.toInt % 3329 * root k) % 3329) % 3329
    exact ⟨by simp only [bound, Bool.false_eq_true, ite_false, hm]; omega,
           by rw [hm, Int.sub_emod, hmz]⟩
  · change bound false (s.val + 1) (a + t) ∧
      (a + t).toInt % 3329 = (a.toInt % 3329 + (b.toInt % 3329 * root k) % 3329) % 3329
    exact ⟨by simp only [bound, Bool.false_eq_true, ite_false, hp]; omega,
           by rw [hp, Int.add_emod, hmz]⟩

theorem inverse_lane (s : Fin 7) (k : Nat) (hk : k < 128) (sum : Bool)
    (a b : W16) (ha : bound true s.val a) (hb : bound true s.val b) :
    let v := vectorLane true k sum a b
    bound true (s.val + 1) v ∧
    v.toInt % 3329 = scalarLane true k sum (a.toInt % 3329) (b.toInt % 3329) := by
  simp only [bound, ite_true] at ha hb
  have hp : (a + b).toInt = a.toInt + b.toInt := by
    rw [BitVec.toInt_add]
    apply Int.bmod_eq_of_le <;> omega
  have hm : (b - a).toInt = b.toInt - a.toInt := by
    rw [BitVec.toInt_sub]
    apply Int.bmod_eq_of_le <;> omega
  cases sum
  · obtain ⟨hr, he⟩ := product_all ⟨k, hk⟩ (b - a) (by omega) (by omega)
    simp only [vectorLane, scalarLane, Bool.false_eq_true, ite_false, ite_true]
    refine ⟨hr, ?_⟩
    rw [he, hm, ← Int.sub_emod, rem_mul]
  · obtain ⟨hr, he⟩ := center_all (a + b)
    simp only [vectorLane, scalarLane, bound, ite_true]
    exact ⟨by omega, by rw [he, hp, Int.add_emod]⟩

abbrev Poly (α : Type) := Fin 256 → α

def stages {α : Type} (inv : Bool) (op : Nat → Bool → α → α → α)
    (xs : Poly α) : (n : Nat) → n ≤ 7 → Poly α
  | 0, _ => xs
  | n + 1, h => fun i =>
    let p := site inv ⟨n, h⟩ i
    let prev := stages inv op xs n (Nat.le_of_succ_le h)
    op p.zeta (i.val == p.a) (prev (Fin.ofNat 256 p.a)) (prev (Fin.ofNat 256 p.b))

theorem invariant (inv : Bool) (xs : Poly W16)
    (hin : ∀ i, 0 ≤ (xs i).toInt ∧ (xs i).toInt < 3329)
    (n : Nat) (h : n ≤ 7) (i : Fin 256) :
    let v := stages inv (vectorLane inv) xs n h i
    bound inv n v ∧
    v.toInt % 3329 = stages inv (scalarLane inv) (fun j => (xs j).toInt) n h i := by
  induction n generalizing i with
  | zero =>
    obtain ⟨hl, hu⟩ := hin i
    exact ⟨by cases inv <;> simp [stages, bound] <;> omega, Int.emod_eq_of_lt hl hu⟩
  | succ k ih =>
    have hz : (site inv ⟨k, h⟩ i).zeta ≤ 127 :=
      (valid_sites inv ⟨k, h⟩ i).2.2.2.2.1
    simp only [stages]
    specialize ih (Nat.le_of_succ_le h)
    rw [← (ih _).2, ← (ih _).2]
    cases inv
    · exact forward_lane ⟨k, h⟩ _ (Nat.lt_succ_of_le hz) _ _ _ (ih _).1 (ih _).1
    · exact inverse_lane ⟨k, h⟩ _ (Nat.lt_succ_of_le hz) _ _ _ (ih _).1 (ih _).1

theorem forward_correct (xs : Poly W16)
    (hin : ∀ i, 0 ≤ (xs i).toInt ∧ (xs i).toInt < 3329) (i : Fin 256) :
    let v := stages false (vectorLane false) xs 7 (by decide) i
    (-23296) ≤ v.toInt ∧ v.toInt ≤ 26624 ∧
    (canonical (center v)).toInt =
      stages false (scalarLane false) (fun j => (xs j).toInt) 7 (by decide) i := by
  obtain ⟨hr, he⟩ := invariant false xs hin 7 (by decide) i
  simp only [bound, Bool.false_eq_true, ite_false] at hr
  obtain ⟨hc, hm⟩ := center_all (stages false (vectorLane false) xs 7 (by decide) i)
  exact ⟨hr.1, hr.2, (canonical_all _ (by omega) (by omega)).trans (hm.trans he)⟩

theorem inverse_correct (xs : Poly W16)
    (hin : ∀ i, 0 ≤ (xs i).toInt ∧ (xs i).toInt < 3329) (i : Fin 256) :
    let v := stages true (vectorLane true) xs 7 (by decide) i
    (canonical (product v (root 0))).toInt =
      stages true (scalarLane true) (fun j => (xs j).toInt) 7 (by decide) i * 3303 % 3329 := by
  obtain ⟨hr, he⟩ := invariant true xs hin 7 (by decide) i
  simp only [bound, ite_true] at hr
  obtain ⟨ht, hm⟩ := product_all 0 (stages true (vectorLane true) xs 7 (by decide) i)
    (by omega) (by omega)
  rw [← he, rem_mul]
  exact (canonical_all _ ht.1 ht.2).trans hm

#print axioms forward_correct
#print axioms inverse_correct
end NEON
