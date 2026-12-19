import ButterflyBounds
import Canonicalize
import AddressLanes

/-!
# Seven lazy AVX2 forward stages

At stage s, pair coefficients at distance 128 >> s. Compute the two
outputs from the same previous state. The lazy model uses signed 16-bit
arithmetic and a final Barrett reduction. The scalar model reduces after
each butterfly with ordinary roots and integer remainder.
-/

namespace AVX2BF

/-- M2 and M3a, instantiated at a specific shipped factor and lane. -/
theorem lane_product (z : ForwardFactor) (hz : z ∈ shippedTwiddles) (b : W16) :
    let t := kernel b z.hi z.lo
    (-3329 < t.toInt ∧ t.toInt < 3329) ∧
    t.toInt % 3329 = (b.toInt * (z.root : Int)) % 3329 := by
  have hn : b.toNat ∈ List.range 65536 := List.mem_range.mpr b.isLt
  have hr := List.all_eq_true.mp (List.all_eq_true.mp kernel_in_q_range z hz) b.toNat hn
  have he := List.all_eq_true.mp (List.all_eq_true.mp shipped_twiddles_ok z hz) b.toNat hn
  simp [inQRange] at hr
  simp at he
  exact ⟨hr, he.2⟩

def stageRange (s : Nat) (x : W16) : Prop :=
  -3328 * (s : Int) ≤ x.toInt ∧ x.toInt ≤ 3328 * ((s : Int) + 1)

/-- A coefficient can grow by at most 3328 in either direction per stage.
    Prove both signed operations are exact before using their residues. -/
theorem stage_no_wrap (s : Fin 7) (a t : W16) (ha : stageRange s.val a)
    (ht : -3329 < t.toInt ∧ t.toInt < 3329) :
    (a + t).toInt = a.toInt + t.toInt ∧ (a - t).toInt = a.toInt - t.toInt := by
  unfold stageRange at ha
  rw [BitVec.toInt_add, BitVec.toInt_sub]
  constructor <;> apply Int.bmod_eq_of_le <;> omega

def lazyLane (a b : W16) (z : ForwardFactor) (sum : Bool) : W16 :=
  let t := kernel b z.hi z.lo
  if sum then a + t else a - t

def scalarLane (a b : Int) (z : ForwardFactor) (sum : Bool) : Int :=
  let t := (b * (z.root : Int)) % 3329
  (if sum then a + t else a - t) % 3329

theorem lane_step (s : Fin 7) (a b : W16) (z : ForwardFactor)
    (hz : z ∈ shippedTwiddles) (sum : Bool) (ha : stageRange s.val a) :
    stageRange (s.val + 1) (lazyLane a b z sum) ∧
    (lazyLane a b z sum).toInt % 3329 =
      scalarLane (a.toInt % 3329) (b.toInt % 3329) z sum := by
  obtain ⟨ht, he⟩ := lane_product z hz b
  obtain ⟨hp, hm⟩ := stage_no_wrap s a _ ha ht
  have hmul : (b.toInt * (z.root : Int)) % 3329 =
      (b.toInt % 3329 * (z.root : Int)) % 3329 := by
    rw [Int.mul_emod b.toInt, Int.mul_emod (b.toInt % 3329) (z.root : Int), Int.emod_emod]
  unfold stageRange at *
  cases sum
  · simp only [lazyLane, scalarLane, Bool.false_eq_true, ite_false, hm]
    exact ⟨by omega, by rw [Int.sub_emod, he, hmul]⟩
  · simp only [lazyLane, scalarLane, ite_true, hp]
    exact ⟨by omega, by rw [Int.add_emod, he, hmul]⟩

/-- The pair that produces output i at stage s. Root indices start at 1. -/
def site (s : Fin 7) (i : Fin 256) : Access :=
  let d := 128 >>> s.val
  let group := i.val / (2 * d)
  let a := 2 * d * group + i.val % d
  ⟨a, a + d, 128 / d + group, a, a + d⟩

theorem valid_sites : ∀ s i,
    let p := site s i
    p.a < 256 ∧ p.b < 256 ∧ p.a < p.b ∧ 1 ≤ p.zeta ∧ p.zeta ≤ 127 ∧
    (i.val = p.a ∨ i.val = p.b) := by
  native_decide

/-- Both outputs must select the same reads and the same root. -/
theorem paired_sites : ∀ s i,
    let p := site s i
    site s ⟨p.a, (valid_sites s i).1⟩ = p ∧
    site s ⟨p.b, (valid_sites s i).2.1⟩ = p := by
  native_decide

def orderedSites (s : Fin 7) : List Access :=
  ((List.finRange 256).filter fun i => i.val == (site s i).a).map (site s)

/-- The four head loops load groups of 16 adjacent coefficients.
    After 2^s - 1 prior groups, the next scalar root is ZETA[2^s]. -/
def headSchedule (s : Fin 4) : List Access :=
  let groups := 2 ^ s.val
  let d := 128 / groups
  (List.range groups).flatMap fun k =>
    (List.range (d / 16)).flatMap fun j =>
      (List.range 16).map fun lane =>
        let a := k * (2 * d) + 16 * j + lane
        ⟨a, a + d, groups + k, a, a + d⟩

theorem head_sites : ∀ s : Fin 4,
    orderedSites ⟨s.val, by omega⟩ = headSchedule s := by
  native_decide

/-- Export stage, vector, lane, operand indices, root and destinations in
    physical order for the independent Clang syntax tree check. -/
def emitHeadSchedule : IO Unit := do
  for s in List.finRange 4 do
    for (p, n) in (headSchedule s).zipIdx do
      let block := n / 16
      let lane := n % 16
      IO.println s!"{s.val} {block} {lane} {p.a} {p.b} {p.zeta} {p.storeA} {p.storeB}"

/-- The last three stages use the scalar schedule checked by M3g. -/
theorem tail_sites (l : TailLayer) :
    let s : Fin 7 := ⟨7 - l.log2len, by cases l <;> decide⟩
    orderedSites s = scalarSchedule l := by
  cases l <;> native_decide

abbrev Poly (α : Type) := Fin 256 → α
abbrev Butterfly (α : Type) := α → α → ForwardFactor → Bool → α

def step {α : Type} (op : Butterfly α) (s : Fin 7) (xs : Poly α) : Poly α :=
  fun i =>
    let p := site s i
    have h := valid_sites s i
    have hz : p.zeta - 1 < shippedTwiddles.length := by
      rw [shipped_factors_ok.1]
      have hbound : p.zeta ≤ 127 := h.2.2.2.2.1
      omega
    op (xs ⟨p.a, h.1⟩) (xs ⟨p.b, h.2.1⟩) shippedTwiddles[p.zeta - 1]
      (i.val == p.a)

def stages {α : Type} (op : Butterfly α) (xs : Poly α) :
    (n : Nat) → n ≤ 7 → Poly α
  | 0, _ => xs
  | n + 1, h => step op ⟨n, h⟩ (stages op xs n (Nat.le_of_succ_le h))

/-- For every canonical input polynomial, the stage invariant carries both
    the signed bounds and agreement with the scalar residues. -/
theorem stage_invariant (xs : Poly W16)
    (hin : ∀ i, 0 ≤ (xs i).toInt ∧ (xs i).toInt < 3329)
    (n : Nat) (h : n ≤ 7) (i : Fin 256) :
    let v := stages lazyLane xs n h i
    stageRange n v ∧
    v.toInt % 3329 = stages scalarLane (fun j => (xs j).toInt) n h i := by
  induction n generalizing i with
  | zero =>
    obtain ⟨hl, hu⟩ := hin i
    exact ⟨by simp [stages, stageRange]; omega, Int.emod_eq_of_lt hl hu⟩
  | succ k ih =>
    simp only [stages, step]
    specialize ih (Nat.le_of_succ_le h)
    rw [← (ih _).2, ← (ih _).2]
    exact lane_step ⟨k, h⟩ _ _ _ (List.getElem_mem _) _ (ih _).1

theorem forward_correct (xs : Poly W16)
    (hin : ∀ i, 0 ≤ (xs i).toInt ∧ (xs i).toInt < 3329) (i : Fin 256) :
    let v := stages lazyLane xs 7 (by decide) i
    (-23296) ≤ v.toInt ∧ v.toInt ≤ 26624 ∧
    (canonicalize v).toInt = stages scalarLane (fun j => (xs j).toInt) 7 (by decide) i := by
  obtain ⟨hr, he⟩ := stage_invariant xs hin 7 (by decide) i
  exact ⟨hr.1, hr.2, (canonicalize_correct _).trans he⟩

#print axioms forward_correct

end AVX2BF
