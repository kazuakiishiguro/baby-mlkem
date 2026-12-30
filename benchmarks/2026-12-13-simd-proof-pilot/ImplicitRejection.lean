-- SPDX-License-Identifier: Apache-2.0
import Std.Tactic.BVDecide

/-!
The fixed-size decision in ML-KEM-768 decapsulation. Each comparison step
reads the two ciphertext bytes at its index. Each selection step reads
both key bytes and writes one output byte. The lists record these indices
in execution order. The model assumes ordinary bit-vector operations and
identity compiler barriers. It starts with both candidate keys available.
-/
namespace Rejection

abbrev Byte := BitVec 8
abbrev Word := BitVec 32
abbrev Bytes := Nat → Byte

def scan (a b : Bytes) : Nat → Word × List Nat
  | 0 => (0, [])
  | i + 1 =>
    let (d, trace) := scan a b i
    (d ||| (a i ^^^ b i).zeroExtend 32, trace ++ [i])

theorem step_zero (d : Word) (x y : Byte) :
    d ||| (x ^^^ y).zeroExtend 32 = 0 ↔ d = 0 ∧ x = y := by
  bv_decide

theorem scan_zero (a b : Bytes) (n : Nat) :
    (scan a b n).1 = 0 ↔ ∀ i < n, a i = b i := by
  induction n with
  | zero => simp [scan]
  | succ n ih =>
    simp only [scan, step_zero, ih, Nat.forall_lt_succ_right]

def mask (d : Word) : Byte := (0 - ((d ||| (0 - d)) >>> 31)).truncate 8

theorem mask_correct (d : Word) : mask d = if d = 0 then 0 else 255 := by
  unfold mask
  bv_decide

def choose (k j m : Byte) : Byte := (k &&& (~~~m)) ||| (j &&& m)

theorem choose_correct (k j : Byte) (d : Word) :
    choose k j (mask d) = if d = 0 then k else j := by
  rw [mask_correct]
  split <;> unfold choose <;> bv_decide

def selectBytes (k j : Bytes) (m : Byte) : Nat → List Byte × List Nat
  | 0 => ([], [])
  | i + 1 =>
    let (out, trace) := selectBytes k j m i
    (out ++ [choose (k i) (j i) m], trace ++ [i])

theorem select_correct (k j : Bytes) (d : Word) (n : Nat) :
    (selectBytes k j (mask d) n).1 =
      (List.range n).map (if d = 0 then k else j) := by
  induction n with
  | zero => rfl
  | succ n ih =>
    simp only [selectBytes, choose_correct, ih, List.range_succ, List.map_append,
      List.map_singleton]
    split <;> rfl

-- The API instantiates n with 1088 and len with 32.
open scoped Classical in
theorem decision_correct (a b k j : Bytes) (n len : Nat) :
    (selectBytes k j (mask (scan a b n).1) len).1 =
      (List.range len).map (if ∀ i < n, a i = b i then k else j) := by
  simp only [select_correct, scan_zero]

theorem scan_indices (a b : Bytes) (n : Nat) :
    (scan a b n).2 = List.range n := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [scan, ih, List.range_succ]

theorem select_indices (k j : Bytes) (m : Byte) (n : Nat) :
    (selectBytes k j m n).2 = List.range n := by
  induction n with
  | zero => rfl
  | succ n ih => simp only [selectBytes, ih, List.range_succ]

/- The scalar message path uses arithmetic corrections on canonical inputs.
   In each case the 32-bit wrapped difference represents a signed quantity
   in the interval [-3329, 3329). -/

def correct (t : Word) : Word := t + ((0 - (t >>> 31)) &&& 3329)

theorem add_correct (x y : Word) (hx : x < 3329) (hy : y < 3329) :
    correct (x + y - 3329) = if x + y < 3329 then x + y else x + y - 3329 := by
  unfold correct
  bv_decide

theorem sub_correct (x y : Word) (hx : x < 3329) (hy : y < 3329) :
    correct (x - y) = if x < y then x + 3329 - y else x - y := by
  unfold correct
  bv_decide

theorem message_addend (bit : Word) (h : bit = 0 ∨ bit = 1) :
    (0 - bit) &&& 1665 = if bit = 0 then 0 else 1665 := by
  bv_decide

end Rejection
