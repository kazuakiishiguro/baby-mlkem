-- SPDX-License-Identifier: Apache-2.0
import Keccak

/-!
Word expressions lifted from the GCC and Clang AVX2 permutations and
the nine inputs to Keccak recovered from the fixed-size SHAKE caller.
The trusted lifter tracks register lanes, memory, addresses and loop control.
-/
namespace X86Keccak
open NEON.Keccak (State W scalarRound)

theorem rotate_pair (w : W) (n : Nat) (h : n < 64) :
    (w <<< n ||| w >>> (64-n)) = w.rotateLeft n := by
  rw [BitVec.rotateLeft_def, Nat.mod_eq_of_lt h]

theorem double_shift (w : W) : w + w = w <<< 1 := by
  rw [BitVec.shiftLeft_eq_mul_twoPow]
  change w + w = w * 2
  exact BitVec.mul_two.symm

-- Undo differences in parity and chi XOR grouping between the two compilers.
def normal : Expr → Expr
  | .input i => .input i
  | .rc => .rc
  | .sum a b => plus (normal a) (normal b)
  | .rot a n => .rot (normal a) n
  | .andn a b => .andn (normal a) (normal b)

theorem normal_eval (e : Expr) (r : Regs W) (k : W) :
    (normal e).eval r k = e.eval r k := by
  induction e <;> simp only [normal, Expr.eval, eval_plus, *]

-- Postfix operations are word indices 0..24, RC, XOR, ANDN, ROL and
-- an end marker for each canonical output word.
def parsePacked : Bytes → List Expr → Array Expr → Option (Array Expr)
  | [], [], out => if out.size = 25 then some out else none
  | [], _, _ => none
  | x :: tail, stack, out =>
    if x < 25 then parsePacked tail (.input x :: stack) out
    else if x = 25 then parsePacked tail (.rc :: stack) out
    else match x, stack with
      | 26, b :: a :: rest => parsePacked tail (.sum a b :: rest) out
      | 27, b :: a :: rest => parsePacked tail (.andn a b :: rest) out
      | 255, [a] => parsePacked tail [] (out.push a)
      | n, a :: rest =>
        if 64 < n && n < 128 then parsePacked tail (.rot a (n-64) :: rest) out else none
      | _, _ => none

abbrev Packed := Fin 25 → Expr

def packedCheck (data : Bytes) : Option Packed := do
  guard (data.take 192 == table)
  let words ← parsePacked (data.drop 192) [] #[]
  let terms : Packed := fun i => words[i.val]?.getD .rc
  guard (decide (∀ i, normal (terms i) = expected i))
  return terms

def fromState (s : State) : Regs W := loadState s (fun _ => 0)

def packedStep (terms : Packed) (s : State) (k : W) : State :=
  fun i => (terms i).eval (fromState s) k

def packedPerm (terms : Packed) (s : State) := roundConstants.foldl (packedStep terms) s

def reference (s : State) := roundConstants.foldl scalarRound s

theorem checked_packed {data : Bytes} {terms : Packed} (h : packedCheck data = some terms) :
    packedPerm terms = reference := by
  have good : ∀ i, normal (terms i) = expected i := by
    unfold packedCheck at h
    simp [guard, Option.bind_eq_some_iff] at h
    grind
  have stepEq : packedStep terms = scalarRound := by
    funext s k i
    unfold packedStep
    rw [← normal_eval, good i, eval_expected]
    have proj : project (fromState s) = s := by
      funext j
      simp only [project, fromState, loadState, dite_eq_left j.isLt]
    rw [proj]
  unfold packedPerm reference
  rw [stepEq]

-- IDs are indices into z and c in little-endian words followed by the
-- two literal padding words. A zero ID preserves the previous state word.
def source (n : Nat) : Source :=
  if n = 0 then .literal 0
  else if n ≤ 4 then .seed (8*(n-1))
  else if n ≤ 140 then .ciphertext (8*(n-5))
  else if n = 141 then .literal 0x1f
  else if n = 142 then .literal (0x80 <<< 56)
  else .literal 1

def schedule (plan : Bytes) (b : Fin 9) (i : Fin 25) :=
  source (plan[25*b.val+i.val]?.getD 255)

def planOK (plan : Bytes) : Bool :=
  plan.length == 225 && decide (∀ b i, schedule plan b i = callerWord b i)

#guard !(planOK (List.replicate 225 0))
#guard (parsePacked [0, 26, 255] [] #[]).isNone
#guard (packedCheck (table ++ (List.replicate 25 [0, 255]).flatten)).isNone

def liftedHash (plan : Bytes) (perm : State → State) (z c : Nat → W) : Fin 4 → W :=
  squeeze32 ((List.finRange 9).foldl (fun s b => perm (absorb (schedule plan) z c s b))
    (fun _ => 0))

def shake (z c : Nat → W) := squeeze32 ((List.finRange 9).foldl (referenceStep z c) (fun _ => 0))

theorem checked_plan {plan : Bytes} (ok : planOK plan = true) :
    liftedHash plan reference = shake := by
  simp only [planOK, Bool.and_eq_true, decide_eq_true_eq] at ok
  have words : schedule plan = messageWord :=
    funext fun b => funext fun i => (ok.2 b i).trans (block_layout b i).1
  unfold liftedHash
  rw [words]
  rfl

theorem packed_caller {data plan : Bytes} {terms : Packed} (h : packedCheck data = some terms)
    (ok : planOK plan = true) : liftedHash plan (packedPerm terms) = shake := by
  rw [checked_packed h, checked_plan ok]

def compactPerm (ops : List Op) (s : State) :=
  project (execute roundConstants ops (fromState s) 0).1

theorem compact_caller {image plan : Bytes} {ops : List Op} (h : check image = some ops)
    (ok : planOK plan = true) : liftedHash plan (compactPerm ops) = shake := by
  have perm : compactPerm ops = reference := by
    funext s
    have same := (checked_permutation h (fromState s) (fromState s)).2.2.2.1
    have proj : project (fromState s) = s := by
      funext i
      simp only [project, fromState, loadState, dite_eq_left i.isLt]
    rw [proj] at same
    exact same
  rw [perm, checked_plan ok]

end X86Keccak
open X86Keccak

#print axioms X86Keccak.checked_permutation
#print axioms X86Keccak.checked_reads
#print axioms X86Keccak.checked_rejection
#print axioms X86Keccak.checked_packed
#print axioms X86Keccak.packed_caller
#print axioms X86Keccak.compact_caller

def main (args : List String) : IO Unit := do
  let profile :: files := args | throw (IO.userError "missing profile")
  for path in files do
    let bytes := (← IO.FS.readBinFile path).data.toList.map UInt8.toNat
    unless planOK (bytes.take 225) do throw (IO.userError s!"rejection schedule failed in {path}")
    let payload := bytes.drop 225
    if profile == "avx2" then
      unless (packedCheck payload).isSome do throw (IO.userError s!"AVX2 Keccak failed in {path}")
    else
      unless profile == "avx512" && (check payload).isSome do
        throw (IO.userError s!"AVX-512VL Keccak failed in {path}")
    IO.println s!"keccak_round=PASS profile={profile} rounds=24 rejection_blocks=9 file={path}"
