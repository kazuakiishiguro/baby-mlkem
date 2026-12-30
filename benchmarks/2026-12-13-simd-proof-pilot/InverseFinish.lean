-- SPDX-License-Identifier: Apache-2.0
import InverseNTT

/-!
# AVX2 final inverse additions

The inverse result and the noise inputs are canonical 16-bit words. The
single add, two-add and Clang message paths use different reductions.
The scalar specification takes the message bits in little-endian order.
-/
namespace AVX2BF

abbrev CanonicalPoly (xs : Poly W16) := ∀ i, 0 ≤ (xs i).toInt ∧ (xs i).toInt < 3329
abbrev Message := Fin 32 → BitVec 8

def subtractQ (x : W16) : W16 :=
  let mask : W16 := if BitVec.slt (Q - 1) x then -1 else 0
  x - (mask &&& Q)

/-- The two signed corrections in ntt_canonicalize_i16x16. -/
def finishSigned (x : W16) : W16 :=
  inverseCanonical (inverseCanonical (barrettResidual x) - Q)

theorem finish_reductions : ∀ x : W16,
    (0 ≤ x.toInt → x.toInt ≤ 6656 → (subtractQ x).toInt = x.toInt % 3329) ∧
    (0 ≤ x.toInt → x.toInt ≤ 8321 →
      (subtractQ (subtractQ x)).toInt = x.toInt % 3329) ∧
    (finishSigned x).toInt = x.toInt % 3329 := by
  native_decide

theorem finish_add (x y : W16) (hx : 0 ≤ x.toInt ∧ x.toInt < 3329)
    (hy : 0 ≤ y.toInt ∧ y.toInt < 3329) :
    (x + y).toInt = x.toInt + y.toInt ∧
    (subtractQ (x + y)).toInt = (x.toInt + y.toInt) % 3329 := by
  have h : (x + y).toInt = x.toInt + y.toInt := by
    rw [BitVec.toInt_add]
    apply Int.bmod_eq_of_le <;> omega
  exact ⟨h, by rw [(finish_reductions _).1 (by omega) (by omega), h]⟩

def inverseAdd (gcc : Bool) (xs noise : Poly W16) : Poly W16 := fun i =>
  subtractQ (inverseFast gcc xs i + noise i)

def inverseAddRef (xs noise : Poly W16) : Poly Int := fun i =>
  (inverseReference (fun j => (xs j).toInt) i + (noise i).toInt) % 3329

theorem inverse_add_correct (gcc : Bool) (xs noise : Poly W16)
    (hx : CanonicalPoly xs) (hn : CanonicalPoly noise) (i : Fin 256) :
    (inverseAdd gcc xs noise i).toInt = inverseAddRef xs noise i := by
  obtain ⟨hl, hu, he⟩ := inverse_correct gcc xs hx i
  unfold inverseAdd inverseAddRef
  rw [(finish_add _ _ ⟨hl, hu⟩ (hn i)).2, he]

theorem inverse_add2_correct (gcc : Bool) (xs a b : Poly W16)
    (hx : CanonicalPoly xs) (ha : CanonicalPoly a) (hb : CanonicalPoly b) (i : Fin 256) :
    (finishSigned (inverseFast gcc xs i + a i + b i)).toInt =
      (inverseReference (fun j => (xs j).toInt) i + (a i).toInt + (b i).toInt) % 3329 := by
  obtain ⟨hl, hu, he⟩ := inverse_correct gcc xs hx i
  have h := (finish_add _ _ ⟨hl, hu⟩ (ha i)).1
  have := ha i
  have hb' := hb i
  rw [(finish_reductions _).2.2, BitVec.toInt_add, h, Int.bmod_eq_of_le (by omega) (by omega), he]

theorem inverse_sub_correct (gcc : Bool) (xs a : Poly W16)
    (hx : CanonicalPoly xs) (ha : CanonicalPoly a) (i : Fin 256) :
    (finishSigned (a i - inverseFast gcc xs i)).toInt =
      ((a i).toInt - inverseReference (fun j => (xs j).toInt) i) % 3329 := by
  obtain ⟨hl, hu, he⟩ := inverse_correct gcc xs hx i
  have := ha i
  rw [(finish_reductions _).2.2, BitVec.toInt_sub, Int.bmod_eq_of_le (by omega) (by omega), he]

/-- The Clang block broadcasts two little-endian bytes and masks lane 15
    with 0x8000, including when the broadcast has a negative signed value. -/
def messageMask (bits : W16) (lane : Nat) : W16 :=
  let zeroMask : W16 := if bits &&& (1 <<< lane) == 0 then -1 else 0
  ~~~zeroMask &&& 1665

theorem message_mask_ok : ∀ (lo hi : BitVec 8) (k : Fin 16),
    (messageMask (hi ++ lo) k.val).toInt =
      if (if k.val < 8 then lo else hi).getLsbD (k.val % 8) then 1665 else 0 := by
  native_decide

/-- In ADDMSG64, each dword is shifted by 3,2,1,0. The byte shuffle
    selects the low or high word. Shifts 12,8,4,0 feed the sign masks
    before the 64-bit unpacks and the final 128-bit permutations. -/
def gccMessageBit (i : Fin 256) : Nat :=
  let block := i.val / 32 % 4
  let word := i.val / 16 % 2
  let shift := 3 - i.val % 4
  let left := 12 - 4 * (i.val / 4 % 4)
  128 * (i.val / 128) + 32 * block + 16 * word + (15 - left - shift)

/-- Clang processes two 16-lane blocks per iteration in each half. -/
def messageOffset (i : Fin 256) : Nat :=
  16 * (i.val / 128) + 4 * (i.val / 32 % 4) + 2 * (i.val / 16 % 2)

theorem message_sites : ∀ i : Fin 256,
    gccMessageBit i = i.val ∧ messageOffset i + 1 < 32 ∧
    (if i.val % 16 < 8 then messageOffset i else messageOffset i + 1) = i.val / 8 ∧
    i.val % 16 % 8 = i.val % 8 := by
  decide +kernel

def messageValue (msg : Message) (i : Fin 256) : Int :=
  if (msg (Fin.ofNat 32 (i.val / 8))).getLsbD (i.val % 8) then 1665 else 0

def messageLane (gcc : Bool) (msg : Message) (i : Fin 256) : W16 :=
  if gcc then
    let k := gccMessageBit i
    if (msg (Fin.ofNat 32 (k / 8))).getLsbD (k % 8) then 1665 else 0
  else
    let off := messageOffset i
    messageMask (msg (Fin.ofNat 32 (off + 1)) ++ msg (Fin.ofNat 32 off)) (i.val % 16)

theorem message_lane_ok (gcc : Bool) (msg : Message) (i : Fin 256) :
    (messageLane gcc msg i).toInt = messageValue msg i := by
  obtain ⟨hg, _, hoff, hk⟩ := message_sites i
  cases gcc
  · simp only [messageLane, Bool.false_eq_true, ite_false, messageValue]
    rw [message_mask_ok _ _ ⟨i.val % 16, by omega⟩]
    simp only [hk]
    split at hoff <;> simp only [*, ite_true, ite_false]
  · simp only [messageLane, ite_true, hg, messageValue]
    split <;> rfl

def inverseMessage (gcc : Bool) (xs noise : Poly W16) (msg : Message) : Poly W16 := fun i =>
  let x := inverseFast gcc xs i
  let m := messageLane gcc msg i
  if gcc then subtractQ (x + subtractQ (noise i + m))
  else subtractQ (subtractQ (x + noise i + m))

def inverseMessageRef (xs noise : Poly W16) (msg : Message) : Poly Int := fun i =>
  (inverseReference (fun j => (xs j).toInt) i + (noise i).toInt + messageValue msg i) % 3329

theorem inverse_message_correct (gcc : Bool) (xs noise : Poly W16) (msg : Message)
    (hx : CanonicalPoly xs) (hn : CanonicalPoly noise) (i : Fin 256) :
    (inverseMessage gcc xs noise msg i).toInt = inverseMessageRef xs noise msg i := by
  obtain ⟨hl, hu, he⟩ := inverse_correct gcc xs hx i
  have h := hn i
  have hm := message_lane_ok gcc msg i
  have hb : 0 ≤ messageValue msg i ∧ messageValue msg i ≤ 1665 := by
    unfold messageValue
    split <;> omega
  unfold inverseMessage inverseMessageRef
  dsimp only
  split
  · have h1 := (finish_add _ _ h (show 0 ≤ (messageLane gcc msg i).toInt ∧
        (messageLane gcc msg i).toInt < 3329 by omega)).2
    rw [(finish_add _ _ ⟨hl, hu⟩ ⟨by rw [h1]; omega, by rw [h1]; omega⟩).2, h1, hm, he,
      Int.add_assoc, Int.add_emod_emod]
  · have h1 := (finish_add _ _ ⟨hl, hu⟩ h).1
    have h2 : (inverseFast gcc xs i + noise i + messageLane gcc msg i).toInt =
        (inverseFast gcc xs i).toInt + (noise i).toInt + messageValue msg i := by
      rw [BitVec.toInt_add, h1, hm]
      apply Int.bmod_eq_of_le <;> omega
    rw [(finish_reductions _).2.1 (by omega) (by omega), h2, he]

end AVX2BF
