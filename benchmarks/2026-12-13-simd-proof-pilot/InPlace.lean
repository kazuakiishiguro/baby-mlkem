import ForwardNTT

/-!
# In-place execution of the seven AVX2 forward stages

A vector operation gathers 16 pairs before writing the sums and differences.
The next operation sees those stores. Each of the 256 cells is optional so
an invalid access or an ambiguous store cannot supply an arbitrary value.
-/

namespace AVX2BF

def physicalSchedule (reverse : Bool) (s : Fin 7) : List Access :=
  let path := if reverse then TailPath.reversed else .normal
  if h : s.val < 4 then headSchedule ⟨s.val, h⟩
  else if s.val = 4 then vectorSchedule path .l3
  else if s.val = 5 then vectorSchedule path .l2
  else vectorSchedule path .l1

/-- Pairs writing coefficient i in vector operation k. -/
def writers (reverse : Bool) (s : Fin 7) (k : Nat) (i : Fin 256) : List Access :=
  let lanes := ((physicalSchedule reverse s).drop (16 * k)).take 16
  lanes.filter fun p => i.val == p.storeA || i.val == p.storeB

/-- Number the scalar butterflies in loop order. Reordering the lanes within
    a 16-pair operation leaves the operation number unchanged. -/
def owner (s : Fin 7) (i : Fin 256) : Nat :=
  let d := 128 >>> s.val
  let a := (site s i).a
  (a / (2 * d) * d + a % d) / 16

theorem vector_partition : ∀ (reverse : Bool) (s : Fin 7),
    (physicalSchedule reverse s).length = 128 ∧
    ∀ i : Fin 256, owner s i < 8 ∧
      ∀ k : Fin 8, writers reverse s k.val i =
        if owner s i = k.val then [site s i] else [] := by
  native_decide

/-- A pair's operands are both still live when the vector reads them. -/
theorem same_owner (s : Fin 7) (i : Fin 256) :
    owner s ⟨(site s i).a, (valid_sites s i).1⟩ = owner s i ∧
    owner s ⟨(site s i).b, (valid_sites s i).2.1⟩ = owner s i := by
  simp only [owner, (paired_sites s i).1, (paired_sites s i).2, and_self]

abbrev Buffer := Poly (Option W16)

def writeLane (mem : Buffer) (i : Fin 256) (p : Access) : Option W16 :=
  if h : p.a < 256 ∧ p.b < 256 ∧ 0 < p.zeta ∧ p.zeta - 1 < shippedTwiddles.length then do
    let a ← mem ⟨p.a, h.1⟩
    let b ← mem ⟨p.b, h.2.1⟩
    return lazyLane a b shippedTwiddles[p.zeta - 1] (i.val == p.storeA)
  else none

/-- All writes of the same vector use the same pre-store buffer. -/
def writeBlock (reverse : Bool) (s : Fin 7) (k : Nat) (mem : Buffer) : Buffer :=
  fun i => match writers reverse s k i with
    | [] => mem i
    | [p] => writeLane mem i p
    | _ => none

def blocks (reverse : Bool) (s : Fin 7) (mem : Buffer) : Nat → Buffer
  | 0 => mem
  | k + 1 => writeBlock reverse s k (blocks reverse s mem k)

/-- After k operations, precisely the earlier vectors have their final
    values. Later vectors still see both original operands. -/
theorem block_invariant (reverse : Bool) (s : Fin 7) (xs : Poly W16)
    (k : Nat) (hk : k ≤ 8) (i : Fin 256) :
    blocks reverse s (some ∘ xs) k i =
      some (if owner s i < k then step lazyLane s xs i else xs i) := by
  induction k generalizing i with
  | zero => simp [blocks]
  | succ k ih =>
    specialize ih (Nat.le_of_succ_le hk)
    have hw := ((vector_partition reverse s).2 i).2 ⟨k, hk⟩
    simp only [blocks, writeBlock, hw]
    by_cases he : owner s i = k
    · have hs := valid_sites s i
      have hv : (site s i).a < 256 ∧ (site s i).b < 256 ∧
          0 < (site s i).zeta ∧ (site s i).zeta - 1 < shippedTwiddles.length := by
        rw [shipped_factors_ok.1]
        omega
      simp only [he, ↓reduceIte, writeLane, hv, ih, (same_owner s i).1,
        (same_owner s i).2, Nat.lt_irrefl, Nat.lt_succ_self]
      rfl
    · have hl : owner s i < k + 1 ↔ owner s i < k := by omega
      simp only [he, ↓reduceIte, ih, hl]

theorem in_place_layer (reverse : Bool) (s : Fin 7) (xs : Poly W16) :
    blocks reverse s (some ∘ xs) 8 = some ∘ step lazyLane s xs := by
  funext i
  rw [block_invariant reverse s xs 8 (by decide), ite_eq_left ((vector_partition reverse s).2 i).1]
  rfl

def inPlace (reverse : Bool) (xs : Poly W16) : (n : Nat) → n ≤ 7 → Buffer
  | 0, _ => some ∘ xs
  | n + 1, h => blocks reverse ⟨n, h⟩ (inPlace reverse xs n (Nat.le_of_succ_le h)) 8

theorem in_place_stages (reverse : Bool) (xs : Poly W16) (n : Nat) (h : n ≤ 7) :
    inPlace reverse xs n h = some ∘ stages lazyLane xs n h := by
  induction n with
  | zero => rfl
  | succ n ih => rw [inPlace, ih, in_place_layer, stages]

/-- The final loop updates 16 consecutive coefficients per iteration. -/
def finish (mem : Buffer) : Nat → Buffer
  | 0 => mem
  | k + 1 => fun i =>
    let v := finish mem k i
    if 16 * k ≤ i.val ∧ i.val < 16 * (k + 1) then v.map canonicalize else v

theorem finish_prefix (mem : Buffer) (n : Nat) (i : Fin 256) :
    finish mem n i =
      if i.val < 16 * n then (mem i).map canonicalize else mem i := by
  induction n with
  | zero => simp [finish]
  | succ n ih =>
    rw [finish]
    simp only [ih]
    grind

theorem in_place_correct (reverse : Bool) (xs : Poly W16)
    (hin : ∀ i, 0 ≤ (xs i).toInt ∧ (xs i).toInt < 3329) (i : Fin 256) :
    (finish (inPlace reverse xs 7 (by decide)) 16 i).map BitVec.toInt =
      some (stages scalarLane (fun j => (xs j).toInt) 7 (by decide) i) := by
  rw [finish_prefix, ite_eq_left i.isLt, in_place_stages, ← (forward_correct xs hin i).2.2]
  rfl

#print axioms in_place_correct

end AVX2BF
