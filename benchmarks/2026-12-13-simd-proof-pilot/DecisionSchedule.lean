-- SPDX-License-Identifier: Apache-2.0
import ImplicitRejection

/-!
An operational model of the two fixed-length loops in the rejection decision.
Each read produces a byte and its address event together. Branch observations
are loop continuation decisions. The arithmetic primitives have fixed costs
in this model. Both candidate keys have already been computed.
-/
namespace Rejection

inductive Buffer where
  | ciphertext | recomputed | candidate | fallback | output

inductive Event where
  | guard (more : Bool)
  | read (src : Buffer) (offset : Nat)
  | write (dst : Buffer) (offset : Nat)
  | xorExtend | orWord | makeMask | hideMasks | andByte | orByte

abbrev Run (α : Type) := α × List Event

def load (src : Buffer) (bytes : Bytes) (i : Nat) : Run Byte :=
  (bytes i, [.read src i])

def binary {α β γ : Type} (op : Event) (f : α → β → γ)
    (x : Run α) (y : Run β) : Run γ :=
  (f x.1 y.1, x.2 ++ y.2 ++ [op])

/-- A prefix of the iterations, before the final exit decision. -/
def iterations {α : Type} (body : Nat → α → Run α) (init : α) : Nat → Run α
  | 0 => (init, [])
  | i + 1 =>
    let prev := iterations body init i
    let step := body i prev.1
    (step.1, prev.2 ++ (.guard true :: step.2))

theorem iterations_same {α : Type} (f g : Nat → α → Run α) (x y : α)
    (h : ∀ i a b, (f i a).2 = (g i b).2) (n : Nat) :
    (iterations f x n).2 = (iterations g y n).2 := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [iterations, ih]
    rw [h n _ (iterations g y n).1]

def compareStep (a b : Bytes) (i : Nat) (d : Word) : Run Word :=
  let delta := binary .xorExtend (fun (x y : Byte) => (x ^^^ y).zeroExtend 32)
    (load .ciphertext a i) (load .recomputed b i)
  binary .orWord (· ||| ·) (d, []) delta

def chooseStep (k j : Bytes) (m : Byte) (i : Nat) (out : List Byte) : Run (List Byte) :=
  let keep := binary .andByte (· &&& ·) (load .candidate k i) (~~~m, [])
  let reject := binary .andByte (· &&& ·) (load .fallback j i) (m, [])
  let value := binary .orByte (· ||| ·) keep reject
  (out ++ [value.1], value.2 ++ [.write .output i])

def decision (a b k j : Bytes) (n len : Nat) : Run (List Byte) :=
  let cmp := iterations (compareStep a b) 0 n
  let result := iterations (chooseStep k j (mask cmp.1)) [] len
  (result.1, cmp.2 ++ [.guard false, .makeMask, .hideMasks] ++ result.2 ++ [.guard false])

theorem compare_refines (a b : Bytes) (n : Nat) :
    (iterations (compareStep a b) 0 n).1 = (scan a b n).1 := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [iterations, compareStep, binary, load, scan, ih]

theorem choose_refines (k j : Bytes) (m : Byte) (len : Nat) :
    (iterations (chooseStep k j m) [] len).1 = (selectBytes k j m len).1 := by
  induction len with
  | zero => rfl
  | succ n ih => simp only [iterations, chooseStep, binary, load, selectBytes, choose, ih]

open scoped Classical in
theorem decision_value (a b k j : Bytes) (n len : Nat) :
    (decision a b k j n len).1 =
      (List.range len).map (if ∀ i < n, a i = b i then k else j) := by
  simp only [decision, compare_refines, choose_refines, decision_correct]

theorem comparison_schedule (a b a' b' : Bytes) (n : Nat) :
    (iterations (compareStep a b) 0 n).2 = (iterations (compareStep a' b') 0 n).2 :=
  iterations_same _ _ _ _ (by intros; rfl) n

theorem selection_schedule (k j k' j' : Bytes) (m m' : Byte) (len : Nat) :
    (iterations (chooseStep k j m) [] len).2 = (iterations (chooseStep k' j' m') [] len).2 :=
  iterations_same _ _ _ _ (by intros; rfl) len

/-- The two executions may even disagree about whether the ciphertext matches. -/
theorem decision_schedule (a b k j a' b' k' j' : Bytes) (n len : Nat) :
    (decision a b k j n len).2 = (decision a' b' k' j' n len).2 := by
  simp only [decision]
  rw [comparison_schedule a b a' b' n, selection_schedule k j k' j' _
    (mask (iterations (compareStep a' b') 0 n).1) len]

/-- An observation may depend on the whole history of addresses and operations. -/
theorem decision_cost (observe : List Event → Nat) (a b k j a' b' k' j' : Bytes)
    (n len : Nat) :
    observe (decision a b k j n len).2 = observe (decision a' b' k' j' n len).2 :=
  congrArg observe (decision_schedule a b k j a' b' k' j' n len)

/-- The two unsigned 12-bit values extracted by validate_ek agree with
    slicing the little-endian 24-bit word, before any modular reduction. -/
theorem key_fields (a b c : Byte) :
    let x := a.zeroExtend 32
    let y := b.zeroExtend 32
    let z := c.zeroExtend 32
    let packed := x ||| (y <<< 8) ||| (z <<< 16)
    (x ||| ((y &&& 15) <<< 8)) = (packed &&& 4095) ∧
    ((y >>> 4) ||| (z <<< 4)) = (packed >>> 12) := by
  dsimp
  bv_decide

/-- The final one-bit test in validate_dk, applied to H(ek) and the
    stored digest. This statement makes no assumption about hash security. -/
theorem digest_ok (a b : Bytes) (n : Nat) :
    ((1 : Byte) ^^^ (mask (scan a b n).1 &&& 1)) = 1 ↔ ∀ i < n, a i = b i := by
  rw [← scan_zero]
  generalize (scan a b n).1 = d
  unfold mask
  bv_decide

end Rejection
