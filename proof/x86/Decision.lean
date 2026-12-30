-- SPDX-License-Identifier: Apache-2.0
import ImplicitRejection

/-!
A fixed straight-line System V AMD64 instruction subset for mlkem_decide_x86.S.
The same instructions give the encodings, data semantics and public accesses.
The register model tracks live lanes and the flags consumed by this leaf.
The correspondence of the subset with the hardware ISA is assumed.
-/

namespace X86Decision
open Rejection

inductive Profile where
  | avx2 | avx512
  deriving DecidableEq

def width : Profile → Nat
  | .avx2 => 32
  | .avx512 => 64

def count : Profile → Nat
  | .avx2 => 34
  | .avx512 => 17

theorem full_size (p : Profile) : count p * width p = 1088 := by cases p <;> rfl

-- An instruction with an immediate index has no data-dependent addressing.
-- Adjacent register operations which share a value are grouped below.
inductive Op where
  | fence | zero0
  | load (p : Profile) (idx : Nat)
  | diff (p : Profile) (idx : Nat)
  | accum (p : Profile)
  | extract | test | setExtend | neg | broadcast
  | keep | reject | merge | store
  | clearA | clear1 | clear2 | upper | ret

def blocks (p : Profile) : Nat → List Op
  | 0 => [.fence, .zero0]
  | n+1 => blocks p n ++ [.load p n, .diff p n, .accum p]

def reduce : Profile → List Op
  | .avx2 => []
  | .avx512 => [.extract, .accum .avx2]

def finish : List Op :=
  [.test, .setExtend, .neg, .broadcast, .keep, .reject, .merge, .store,
   .clearA, .zero0, .clear1, .clear2, .upper, .ret]

def program (p : Profile) := (blocks p (count p) ++ reduce p) ++ finish

-- RDI and RSI use ModRM base numbers 7 and 6. EVEX full-vector
-- displacements use compressed disp8 units of 64 bytes.
def disp (p : Profile) (base : UInt8) (idx : Nat) : List UInt8 :=
  let off := idx * width p
  if off == 0 then [base]
  else if p == .avx512 then [base + 0x40, idx.toUInt8]
  else if off < 128 then [base + 0x40, off.toUInt8]
  else [base + 0x80, off.toUInt8, (off >>> 8).toUInt8, 0, 0]

def encode : Op → List UInt8
  | .fence => [0x0f, 0xae, 0xe8]
  | .zero0 => [0xc5, 0xfd, 0xef, 0xc0]
  | .load p i => (match p with
      | .avx2 => [0xc5, 0xfe, 0x6f]
      | .avx512 => [0x62, 0xf1, 0xfe, 0x48, 0x6f]) ++ disp p 0x0f i
  | .diff p i => (match p with
      | .avx2 => [0xc5, 0xf5, 0xef]
      | .avx512 => [0x62, 0xf1, 0xf5, 0x48, 0xef]) ++ disp p 0x0e i
  | .accum .avx2 => [0xc5, 0xfd, 0xeb, 0xc1]
  | .accum .avx512 => [0x62, 0xf1, 0xfd, 0x48, 0xeb, 0xc1]
  | .extract => [0x62, 0xf3, 0xfd, 0x48, 0x3b, 0xc1, 1]
  | .test => [0xc4, 0xe2, 0x7d, 0x17, 0xc0]
  | .setExtend => [0x0f, 0x94, 0xc0, 0x0f, 0xb6, 0xc0]
  | .neg => [0xf7, 0xd8]
  | .broadcast => [0xc5, 0xf9, 0x6e, 0xc0, 0xc4, 0xe2, 0x7d, 0x58, 0xc0]
  | .keep => [0xc5, 0xfd, 0xdb, 0x0a]
  | .reject => [0xc5, 0xfd, 0xdf, 0x11]
  | .merge => [0xc5, 0xf5, 0xeb, 0xca]
  | .store => [0xc4, 0xc1, 0x7e, 0x7f, 0x08]
  | .clearA => [0x31, 0xc0]
  | .clear1 => [0xc5, 0xf5, 0xef, 0xc9]
  | .clear2 => [0xc5, 0xed, 0xef, 0xd2]
  | .upper => [0xc5, 0xf8, 0x77]
  | .ret => [0xc3]

-- INT3 is padding after RET. It is never an architectural step.
def textBytes (p : Profile) := (program p).flatMap encode ++ [0xcc]

structure Inputs where
  a : Bytes
  b : Bytes
  k : Bytes
  j : Bytes

structure State where
  v0 : Bytes
  v1 : Bytes
  v2 : Bytes
  eax : Word
  zf : Bool
  out : List Byte

def zero : Bytes := fun _ => 0
def isZero (v : Bytes) := (List.range 32).all (fun i => v i == 0)
def lane (x : Word) (i : Nat) : Byte := x.extractLsb' (8 * (i % 4)) 8

def step (u : Inputs) (s : State) : Op → State
  | .load p n => {s with v1 := fun i => u.a (n * width p + i)}
  | .diff p n => {s with v1 := fun i => s.v1 i ^^^ u.b (n * width p + i)}
  | .accum _ => {s with v0 := fun i => s.v0 i ||| s.v1 i}
  | .extract => {s with v1 := fun i => s.v0 (32 + i)}
  | .test => {s with zf := isZero s.v0}
  | .setExtend => {s with eax := if s.zf then 1 else 0}
  | .neg => {s with eax := 0 - s.eax}
  | .broadcast => {s with v0 := lane s.eax}
  | .keep => {s with v1 := fun i => s.v0 i &&& u.k i}
  | .reject => {s with v2 := fun i => (~~~(s.v0 i)) &&& u.j i}
  | .merge => {s with v1 := fun i => s.v1 i ||| s.v2 i}
  | .store => {s with out := (List.range 32).map s.v1}
  | .clearA => {s with eax := 0, zf := true}
  | .zero0 => {s with v0 := zero}
  | .clear1 => {s with v1 := zero}
  | .clear2 => {s with v2 := zero}
  | .fence | .upper | .ret => s

def run (u : Inputs) (s : State) (ops : List Op) := ops.foldl (step u) s

theorem run_append (u : Inputs) (s : State) (a b : List Op) :
    run u s (a ++ b) = run u (run u s a) b := List.foldl_append

theorem or_diff (x a b : Byte) : (x ||| (a ^^^ b)) = 0 ↔ x = 0 ∧ a = b := by
  simp

theorem split_range (P : Nat → Prop) (n w : Nat) :
    (∀ i < n+w, P i) ↔ (∀ i < n, P i) ∧ (∀ i < w, P (n+i)) := by
  constructor
  · intro h
    exact ⟨fun i hi => h i (by omega), fun i hi => h _ (by omega)⟩
  · rintro ⟨lo, hi⟩ i h
    by_cases e : i < n
    · exact lo i e
    · simpa [Nat.add_sub_of_le (Nat.le_of_not_gt e)] using hi (i-n) (by omega)

theorem accumulated (u : Inputs) (s : State) (p : Profile) (n : Nat) :
    (∀ i < width p, (run u s (blocks p n)).v0 i = 0) ↔
    (∀ i < n * width p, u.a i = u.b i) := by
  induction n with
  | zero => simp [blocks, run, step, zero]
  | succ n ih =>
    rw [blocks, run_append, Nat.succ_mul, split_range (fun i => u.a i = u.b i)]
    simp only [run, List.foldl_cons, List.foldl_nil, step, or_diff] at *
    rw [← ih]
    constructor
    · intro h
      exact ⟨fun i hi => (h i hi).1, fun i hi => (h i hi).2⟩
    · rintro ⟨a,b⟩ i hi
      exact ⟨a i hi, b i hi⟩

theorem reduced (u : Inputs) (s : State) (p : Profile) :
    isZero (run u s (reduce p)).v0 = true ↔ ∀ i < width p, s.v0 i = 0 := by
  cases p with
  | avx2 => simp [run, reduce, isZero, width]
  | avx512 =>
    change _ ↔ ∀ i < 32 + 32, s.v0 i = 0
    rw [split_range (fun i => s.v0 i = 0)]
    simp [run, reduce, step, isZero, forall_and]

theorem mask_lane (z : Bool) (i : Nat) (k j : Byte) :
    let m := lane (0 - (if z then 1 else 0)) i
    (m &&& k) ||| ((~~~m) &&& j) = if z then k else j := by
  have h : i % 4 = 0 ∨ i % 4 = 1 ∨ i % 4 = 2 ∨ i % 4 = 3 := by omega
  unfold lane
  rcases h with h | h | h | h <;> rw [h] <;> cases z <;> simp <;> exact BitVec.allOnes_and

theorem selection (u : Inputs) (s : State) :
    (run u s finish).out = (List.range 32).map (if isZero s.v0 then u.k else u.j) := by
  simp only [run, finish, List.foldl_cons, List.foldl_nil, step]
  apply List.map_congr_left
  intro i _
  have h := mask_lane (isZero s.v0) i (u.k i) (u.j i)
  cases hz : isZero s.v0 <;> simpa only [hz, Bool.false_eq_true, ↓reduceIte] using h

open scoped Classical in
theorem correct (u : Inputs) (s : State) (p : Profile) :
    (run u s (program p)).out =
      (List.range 32).map (if ∀ i < 1088, u.a i = u.b i then u.k else u.j) := by
  rw [program, run_append, selection, run_append]
  have h : isZero (run u (run u s (blocks p (count p))) (reduce p)).v0 = true ↔
      ∀ i < 1088, u.a i = u.b i := by rw [reduced, accumulated, full_size]
  split
  · rename_i heq; rw [ite_eq_left (h.mp heq)]
  · rename_i hne; rw [ite_eq_right (mt h.mpr hne)]

-- A separate link to the existing bytewise decision theorem. The direct
-- correctness proof above does not depend on its native BV decision tactic.
theorem refines (u : Inputs) (s : State) (p : Profile) :
    (run u s (program p)).out =
      (selectBytes u.k u.j (mask (scan u.a u.b 1088).1) 32).1 := by
  rw [program, run_append, selection, run_append, select_correct]
  have eq : isZero (run u (run u s (blocks p (count p))) (reduce p)).v0 = true ↔
      (scan u.a u.b 1088).1 = 0 := by
    rw [reduced, accumulated, full_size, scan_zero]
  simp only [eq]

theorem scrubbed (u : Inputs) (s : State) (p : Profile) :
    let r := run u s (program p)
    r.v0 = zero ∧ r.v1 = zero ∧ r.v2 = zero ∧ r.eax = 0 ∧ r.zf = true := by
  rw [program, run_append]
  exact ⟨rfl,rfl,rfl,rfl,rfl⟩

-- Bases are the five public pointers in ABI order, plus RSP for RET.
inductive Base where
  | ct | recomputed | candidate | fallback | output | stack
  deriving DecidableEq

structure Access where
  base : Base
  off : Nat
  size : Nat
  deriving DecidableEq

def memory : Op → Option Access
  | .load p n => some ⟨.ct, n * width p, width p⟩
  | .diff p n => some ⟨.recomputed, n * width p, width p⟩
  | .keep => some ⟨.candidate, 0, 32⟩
  | .reject => some ⟨.fallback, 0, 32⟩
  | .store => some ⟨.output, 0, 32⟩
  | .ret => some ⟨.stack, 0, 8⟩
  | _ => none

-- Record the PC, instruction bytes and optional base/offset/width.
-- The two register-only pairs each form a single fixed event.
abbrev Event := Nat × List UInt8 × Option Access

def observe (u : Inputs) (s : State) (pc : Nat) : List Op → State × List Event
  | [] => (s, [])
  | op :: tail =>
    let r := observe u (step u s op) (pc + (encode op).length) tail
    (r.1, (pc, encode op, memory op) :: r.2)

theorem observed_value (u : Inputs) (s : State) (pc : Nat) (ops : List Op) :
    (observe u s pc ops).1 = run u s ops := by
  induction ops generalizing s pc with
  | nil => rfl
  | cons op tail ih => exact ih (step u s op) (pc + (encode op).length)

theorem trace_agreement (u v : Inputs) (a b : State) (pc : Nat) (ops : List Op) :
    (observe u a pc ops).2 = (observe v b pc ops).2 := by
  induction ops generalizing a b pc with
  | nil => rfl
  | cons op tail ih =>
    simp only [observe]
    rw [ih (step u a op) (step v b op)]

-- Paired reads are adjacent and cover [0,1088) exactly once in order.
def pair (p : Profile) (i : Nat) : List Access :=
  [⟨.ct, i * width p, width p⟩, ⟨.recomputed, i * width p, width p⟩]

theorem block_reads (p : Profile) (n : Nat) :
    (blocks p n).filterMap memory = (List.range n).flatMap (pair p) := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [blocks, List.filterMap_append, ih, List.range_succ, List.flatMap_append]
    simp [memory, pair]

theorem accesses (p : Profile) :
    (program p).filterMap memory = (List.range (count p)).flatMap (pair p) ++
      [⟨.candidate,0,32⟩, ⟨.fallback,0,32⟩, ⟨.output,0,32⟩, ⟨.stack,0,8⟩] := by
  rw [program, List.filterMap_append, List.filterMap_append, block_reads]
  cases p <;> simp [reduce, finish] <;> rfl

theorem block_partition (p : Profile) :
    (List.range (count p)).flatMap (fun n =>
      (List.range (width p)).map (fun i => n * width p + i)) = List.range 1088 := by
  have h (m : Nat) : (List.range m).flatMap (fun n =>
      (List.range (width p)).map (fun i => n * width p + i)) = List.range (m * width p) := by
    induction m with
    | zero => simp
    | succ n ih =>
      rw [List.range_succ, List.flatMap_append, ih, Nat.succ_mul, List.range_add]
      simp
  rw [h, full_size]

-- The executable predicate is exact byte equality with the modeled
-- sequence. No general-purpose x86 disassembler is in the proof path.
def matchesText (p : Profile) (bytes : List UInt8) : Bool := bytes == textBytes p

#guard (textBytes .avx2).length == 719
#guard (textBytes .avx512).length == 414
example : matchesText .avx2 (textBytes .avx512) = false := by decide
example : matchesText .avx512 ((textBytes .avx512).drop 3) = false := by decide

open scoped Classical in
theorem accepted_leaf (p : Profile) (bytes : List UInt8) (h : matchesText p bytes)
    (u v : Inputs) (a b : State) (pc : Nat) :
    ∃ ops : List Op, bytes = ops.flatMap encode ++ [0xcc] ∧
      (observe u a pc ops).1.out =
        (List.range 32).map (if ∀ i < 1088, u.a i = u.b i then u.k else u.j) ∧
      (observe u a pc ops).2 = (observe v b pc ops).2 := by
  refine ⟨program p, eq_of_beq h, ?_, trace_agreement u v a b pc _⟩
  rw [observed_value, correct]

end X86Decision

open X86Decision

#print axioms X86Decision.accepted_leaf
#print axioms X86Decision.scrubbed
#print axioms X86Decision.accesses
#print axioms X86Decision.block_partition

def main (args : List String) : IO Unit := do
  let name :: paths := args | throw (IO.userError "expected a profile and function bytes")
  let p ← match name with
    | "avx2" => pure Profile.avx2
    | "avx512" => pure Profile.avx512
    | _ => throw (IO.userError "unknown profile")
  if paths.isEmpty then throw (IO.userError "no function bytes")
  for path in paths do
    let bytes ← IO.FS.readBinFile path
    unless matchesText p bytes.data.toList do
      throw (IO.userError s!"{path} differs from the {name} decision program")
    IO.println s!"decision_text={name} bytes={bytes.size} file={path}"
