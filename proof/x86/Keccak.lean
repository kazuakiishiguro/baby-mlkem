-- SPDX-License-Identifier: Apache-2.0
import NEONKeccak

/-!
The compact single-state AVX-512VL permutation in sha3_256_1184_avx512vl.S.
Only the low 64 bits of each XMM register are live. No instruction in the
accepted loop moves data between lanes. The reference is the scalar Keccak
round already used for the NEON model.
-/
namespace X86Keccak
open NEON.Keccak (W State pos unpi neighbor rho scalarRound)

abbrev Regs (α : Type) := Nat → α

-- Inputs 25..31 denote arbitrary temporary registers on entry to a round.
inductive Expr where
  | input (i : Nat)
  | rc
  | sum (x y : Expr)
  | rot (x : Expr) (n : Nat)
  | andn (x y : Expr)
  deriving DecidableEq

def Expr.eval (r : Regs W) (k : W) : Expr → W
  | .input i => r i
  | .rc => k
  | .sum a b => eval r k a ^^^ eval r k b
  | .rot a n => (eval r k a).rotateLeft n
  | .andn b c => ~~~(eval r k b) &&& eval r k c

-- Normalize XOR chains. In particular, column parity can be accumulated
-- in any order. A tie in the ordering can only make the check stricter.
def rank : Expr → Nat
  | .input i => i
  | .rot .. => 32
  | .andn .. => 33
  | .rc => 34
  | .sum .. => 35

def insertTerm (x : Expr) : Expr → Expr
  | .sum y z =>
    if rank x ≤ rank y then .sum x (.sum y z) else .sum y (insertTerm x z)
  | y => if rank x ≤ rank y then .sum x y else .sum y x

def plus : Expr → Expr → Expr
  | .sum x y, z => plus x (plus y z)
  | x, y => insertTerm x y

theorem eval_insert (r : Regs W) (k : W) (x y : Expr) :
    (insertTerm x y).eval r k = x.eval r k ^^^ y.eval r k := by
  induction y <;> simp only [insertTerm] <;> split <;> simp only [Expr.eval, *] <;> ac_rfl

theorem eval_plus (r : Regs W) (k : W) (x y : Expr) :
    (plus x y).eval r k = x.eval r k ^^^ y.eval r k := by
  induction x generalizing y <;> simp only [plus] <;>
    simp only [eval_insert, Expr.eval, BitVec.xor_assoc, *]

-- Symbolic specification in the scalar model's x + 5*y order.
def col (x : Nat) : Expr :=
  let a := fun y => Expr.input (pos x y).val
  plus (plus (plus (plus (a 0) (a 1)) (a 2)) (a 3)) (a 4)

def shuffled (i : Fin 25) : Expr :=
  let src := unpi i
  let x := src.val % 5
  let t := plus (.input src.val) (plus (col (x+4)) (.rot (col (x+1)) 1))
  if rho src = 0 then t else .rot t (rho src)

def expected (i : Fin 25) : Expr :=
  let t := plus (shuffled i) (.andn (shuffled (neighbor i 1)) (shuffled (neighbor i 2)))
  if i.val = 0 then plus t .rc else t

def project (r : Regs W) : State := fun i => r i.val

theorem eval_col (r : Regs W) (k : W) (x : Nat) :
    (col x).eval r k = NEON.Keccak.parity (project r) x := by
  simp only [col, eval_plus, Expr.eval, NEON.Keccak.parity, project]

theorem eval_shuffled (r : Regs W) (k : W) (i : Fin 25) :
    (shuffled i).eval r k = NEON.Keccak.shuffled (project r) i := by
  simp only [shuffled, NEON.Keccak.shuffled, NEON.Keccak.theta]
  split
  · rename_i h
    simp only [eval_plus, eval_col, Expr.eval, h, project]
    have rz (w : W) : w.rotateLeft 0 = w := by
      rw [BitVec.rotateLeft_def, BitVec.ushiftRight_eq_zero (by decide)]
      simp
    rw [rz]
  · simp only [Expr.eval, eval_plus, eval_col, project]

theorem eval_expected (r : Regs W) (k : W) (i : Fin 25) :
    (expected i).eval r k = scalarRound (project r) k i := by
  simp only [expected, scalarRound]
  split <;> simp only [eval_plus, Expr.eval, eval_shuffled]

inductive Op where
  | mov (d a : Nat)
  | xor2 (d a b : Nat)
  | xor3 (d a b : Nat)
  | rol (d a n : Nat)
  | chi (d a b : Nat)
  | loadRC
  | advance
  deriving DecidableEq

def put {α : Type} (r : Regs α) (d : Nat) (x : α) : Regs α :=
  fun i => if i = d then x else r i

-- Materialize each update once during execution of the certificate.
structure Bank where
  read : Regs Expr

def symbolic (s : Bank) : Op → Bank
  | .mov d a => ⟨put s.read d (s.read a)⟩
  | .xor2 d a b => ⟨put s.read d (plus (s.read a) (s.read b))⟩
  | .xor3 d a b => ⟨put s.read d (plus (plus (s.read d) (s.read a)) (s.read b))⟩
  | .rol d a n => ⟨put s.read d (.rot (s.read a) n)⟩
  | .chi d a b => ⟨put s.read d (plus (s.read d) (.andn (s.read a) (s.read b)))⟩
  | .loadRC => ⟨put s.read 29 .rc⟩
  | .advance => s

def step (k : W) (r : Regs W) : Op → Regs W
  | .mov d a => put r d (r a)
  | .xor2 d a b => put r d (r a ^^^ r b)
  | .xor3 d a b => put r d (r d ^^^ r a ^^^ r b)
  | .rol d a n => put r d ((r a).rotateLeft n)
  | .chi d a b => put r d (r d ^^^ (~~~(r a) &&& r b))
  | .loadRC => put r 29 k
  | .advance => r

def interpret (r : Regs W) (k : W) (s : Bank) : Regs W :=
  fun i => (s.read i).eval r k

theorem step_sound (r : Regs W) (k : W) (s : Bank) (op : Op) :
    interpret r k (symbolic s op) = step k (interpret r k s) op := by
  funext i
  cases op <;> simp only [interpret, symbolic, step, put] <;>
    split <;> simp only [eval_plus, Expr.eval]

theorem symbolic_sound (r : Regs W) (k : W) (s : Bank) (ops : List Op) :
    interpret r k (ops.foldl symbolic s) = ops.foldl (step k) (interpret r k s) := by
  induction ops generalizing s with
  | nil => rfl
  | cons op rest ih => rw [List.foldl_cons, ih, step_sound, List.foldl_cons]

def validRound (ops : List Op) : Prop :=
  ∀ i : Fin 25, (ops.foldl symbolic ⟨Expr.input⟩).read i.val = expected i

instance (ops : List Op) : Decidable (validRound ops) := by
  unfold validRound
  infer_instance

def runRound (ops : List Op) (r : Regs W) (k : W) := ops.foldl (step k) r

theorem round_correct {ops : List Op} (ok : validRound ops) (r : Regs W) (k : W) :
    project (runRound ops r k) = scalarRound (project r) k := by
  have h := symbolic_sound r k ⟨Expr.input⟩ ops
  change interpret r k _ = runRound ops r k at h
  rw [← h]
  funext i
  change ((ops.foldl symbolic ⟨Expr.input⟩).read i.val).eval r k = _
  rw [ok i, eval_expected]

theorem permutation_correct {ops : List Op} (ok : validRound ops) (r : Regs W)
    (constants : List W) :
    project (constants.foldl (runRound ops) r) = constants.foldl scalarRound (project r) := by
  induction constants generalizing r with
  | nil => rfl
  | cons k rest ih => rw [List.foldl_cons, ih, round_correct ok, List.foldl_cons]

-- Decode only the unmasked 128-bit register instructions in this loop.
-- P0 has inverted R,X,B,R' extensions. P1 and P2 encode inverted vvvv,V'.
abbrev Bytes := List Nat

def decodeOne : Bytes → Option (Op × Bytes)
  | 0x49 :: 0x83 :: 0xc6 :: 8 :: tail => some (.advance, tail)
  | 0x62 :: 0x41 :: 0xfe :: 8 :: 0x7e :: 0x2e :: tail
  | 0x62 :: 0x41 :: 0xfd :: 8 :: 0x6e :: 0x2e :: tail => some (.loadRC, tail)
  | 0x62 :: p0 :: p1 :: p2 :: opcode :: m :: tail => do
    guard (m ≥ 0xc0 && p1 &&& 0x87 == 0x85 && p2 &&& 0xf7 == 0)
    let ext := p0 ^^^ 0xf0
    let d := ((m >>> 3) &&& 7) + ((ext >>> 4) &&& 8) + (ext &&& 16)
    let b := (m &&& 7) + ((ext >>> 2) &&& 24)
    let a := (((p1 ^^^ 0x78) >>> 3) &&& 15) + (((p2 ^^^ 8) <<< 1) &&& 16)
    match p0 &&& 15, opcode, tail with
    | 1, 0x6f, _ => guard (a = 0); return (.mov d b, tail)
    | 1, 0xef, _ => return (.xor2 d a b, tail)
    | 1, 0x72, n :: rest => guard (d = 1 ∧ n < 64); return (.rol a b n, rest)
    | 3, 0x25, 0x96 :: rest => return (.xor3 d a b, rest)
    | 3, 0x25, 0xd2 :: rest => return (.chi d a b, rest)
    | _, _, _ => none
  | _ => none

def decode : Nat → Bytes → Option (List Op)
  | 0, [] => some []
  | 0, _ => none
  | n+1, bytes => do
    let (op, tail) ← decodeOne bytes
    return op :: (← decode n tail)

-- Check both VPTERNLOGQ immediates in destination, vvvv, r/m bit order.
def ternary (imm : Nat) (x y z : Bool) : Bool :=
  imm.testBit (4*x.toNat + 2*y.toNat + z.toNat)

theorem ternary_tables : ∀ x y z : Bool,
    ternary 0x96 x y z = (x ^^ y ^^ z) ∧
    ternary 0xd2 x y z = (x ^^ (!y && z)) := by decide

#guard decodeOne [0x62,0x61,0xfd,8,0x6f,0xc8] == some (.mov 25 0, [])
#guard (decodeOne [0x62,0x61,0xfd,9,0x6f,0xc8]).isNone   -- masked
#guard (decodeOne [0x62,0x61,0xfd,8,0x6f,0x08]).isNone   -- memory operand
#guard (decode 1 [0x49,0x83,0xc6,8,0]).isNone             -- extra byte

def isMemoryStep : Op → Bool
  | .loadRC | .advance => true
  | _ => false

def valid (ops : List Op) : Bool :=
  ops.filter isMemoryStep == [.loadRC, .advance] && decide (validRound ops)

-- The 25 transfers preceding and following the private call. For XMM16+
-- GNU as and LLVM use different equivalent VMOVQ encodings with disp8*8.
def transfer (gas store : Bool) (i : Nat) : Bytes :=
  let m := (i % 8) * 8 + 7 + (if i == 0 then 0 else 0x40)
  if i < 16 then
    [0xc5, (if store then 0xf9 else 0xfa) - (if i < 8 then 0 else 128),
     if store then 0xd6 else 0x7e, m] ++ (if i == 0 then [] else [8*i])
  else
    [0x62, if i < 24 then 0xe1 else 0x61, if gas || store then 0xfd else 0xfe,
     0x08, if gas then (if store then 0x7e else 0x6e) else (if store then 0xd6 else 0x7e),
     m, i]

def wrapper (gas : Bool) : Bytes :=
  [0x41,0x55,0x41,0x56,0x48,0x83,0xec,8] ++
  (List.range 25).flatMap (transfer gas false) ++
  [0xe8,0xe5,2,0,0] ++ -- call from offset 0x96 to offset 0x380
  (List.range 25).flatMap (transfer gas true) ++
  [0xc5,0xf8,0x77,0x48,0x83,0xc4,8,0x41,0x5e,0x41,0x5d,0xc3]

def prologue (gas : Bool) : Bytes :=
  -- MOV r13d,24 and LEA r14,[RIP + disp32]. The ELF reader has
  -- resolved the RC table and zeroed just the four displacement bytes.
  [0x41,0xbd,24,0,0,0,0x4c,0x8d,0x35,0,0,0,0] ++
  (if gas then [0x66,0x66,0x2e,0x0f,0x1f,0x84,0,0,0,0,0,0x0f,0x1f,0x84,0,0,0,0,0]
   else [0x66,0x66,0x66,0x66,0x66,0x66,0x2e,0x0f,0x1f,0x84,0,0,0,0,0,0x0f,0x1f,0x40,0])

-- DEC r13d, JNE back to the first instruction of this 939-byte body, RET.
def loopEnd : Bytes := [0x41,0xff,0xcd,0x0f,0x85,0x4c,0xfc,0xff,0xff,0xc3]

def parse (entry core : Bytes) : Option (List Op) := do
  guard (entry == wrapper true || entry == wrapper false)
  guard (core.take 32 == prologue true || core.take 32 == prologue false)
  guard (core.length == 981 && core.drop 971 == loopEnd)
  decode 142 ((core.drop 32).take 939)

-- FIPS 202, Algorithms 5 and 6. Generate seven bits per round in
-- low-bit-first order, independently of the assembly's constant table.
def lfsr : Nat → Nat
  | 0 => 1
  | n+1 =>
    let s := lfsr n
    ((2*s) % 256) ^^^ (if s.testBit 7 then 0x71 else 0)

def roundConstants : List W :=
  (List.range 24).map fun i =>
    (List.range 7).foldl (fun w j =>
      if (lfsr (7*i+j)).testBit 0 then w ||| (1 <<< (2^j - 1)) else w) 0

def table : Bytes := roundConstants.flatMap fun w =>
  (List.range 8).map fun i => (w.toNat >>> (8*i)) % 256

#guard roundConstants.head? == some 1
#guard roundConstants.getLast? == some 0x8000000080008008
#guard table.length == 192

def parseImage (image : Bytes) :=
  parse (image.take 309) ((image.drop 309).take 981)

def check (image : Bytes) : Option (List Op) :=
  (parseImage image).filter fun ops => image.drop 1290 == table && valid ops

-- Each event is identified by round number, instruction index and
-- optional read displacement from the round-constant base. Vector values
-- cannot be used as addresses or loop controls in this instruction set.
abbrev Event := Nat × Nat × Option Nat

def observe (k : W) (round : Nat) : List Op → Regs W → Nat → Regs W × List Event
  | [], r, _ => (r, [])
  | op :: rest, r, pc =>
    let e := (round, pc, if op == .loadRC then some (8*round) else none)
    let next := observe k round rest (step k r op) (pc+1)
    (next.1, e :: next.2)

theorem observed (ops : List Op) (k : W) (round pc : Nat) (a b : Regs W) :
    (observe k round ops a pc).1 = runRound ops a k ∧
    (observe k round ops a pc).2 = (observe k round ops b pc).2 := by
  induction ops generalizing a b pc with
  | nil => exact ⟨rfl,rfl⟩
  | cons op rest ih =>
    obtain ⟨value, trace⟩ := ih (pc+1) (step k a op) (step k b op)
    exact ⟨value, congrArg (List.cons _) trace⟩

def execute : List W → List Op → Regs W → Nat → Regs W × List Event
  | [], _, r, _ => (r, [])
  | k :: tail, ops, r, n =>
    let first := observe k n ops r 0
    let next := execute tail ops first.1 (n+1)
    (next.1, first.2 ++ next.2)

theorem execution (keys : List W) (ops : List Op) (a b : Regs W) (n : Nat) :
    (execute keys ops a n).1 = keys.foldl (runRound ops) a ∧
    (execute keys ops a n).2 = (execute keys ops b n).2 := by
  induction keys generalizing a b n with
  | nil => exact ⟨rfl,rfl⟩
  | cons k rest ih =>
    obtain ⟨value, trace⟩ := observed ops k n 0 a b
    obtain ⟨next, same⟩ := ih (observe k n ops a 0).1 (observe k n ops b 0).1 (n+1)
    constructor
    · rw [value] at next
      simpa only [execute, value, List.foldl_cons] using next
    · simp only [execute, trace, same]

theorem checked_permutation {image : Bytes} {ops : List Op}
    (h : check image = some ops) (a b : Regs W) :
    parseImage image = some ops ∧ image.drop 1290 = table ∧
    ops.filter isMemoryStep = [.loadRC, .advance] ∧
    project (execute roundConstants ops a 0).1 = roundConstants.foldl scalarRound (project a) ∧
    (execute roundConstants ops a 0).2 = (execute roundConstants ops b 0).2 := by
  simp only [check, Option.filter_eq_some_iff, valid, Bool.and_eq_true, beq_iff_eq,
    decide_eq_true_eq] at h
  obtain ⟨parsed, rc, mem, good⟩ := h
  obtain ⟨value, trace⟩ := execution roundConstants ops a b 0
  exact ⟨parsed, rc, mem, by rw [value, permutation_correct good], trace⟩

def reads (events : List Event) := events.filterMap (·.2.2)

theorem round_reads (ops : List Op) (k : W) (n pc : Nat) (r : Regs W) :
    reads (observe k n ops r pc).2 =
    (ops.filter isMemoryStep).filterMap (fun op => if op == .loadRC then some (8*n) else none) := by
  induction ops generalizing pc r with
  | nil => rfl
  | cons op rest ih =>
    unfold reads at ih ⊢
    cases op <;> simp [observe, List.filter_cons, isMemoryStep, ih]

theorem execution_reads {ops : List Op} (mem : ops.filter isMemoryStep = [.loadRC, .advance])
    (keys : List W) (a : Regs W) (n : Nat) :
    reads (execute keys ops a n).2 = (List.range' n keys.length).map (8 * ·) := by
  induction keys generalizing a n with
  | nil => rfl
  | cons k tail ih =>
    have one := round_reads ops k n 0 a
    rw [mem] at one
    simp only [reads, execute, List.filterMap_append, List.length_cons, List.range'_succ,
      List.map_cons] at one ih ⊢
    rw [one, ih]
    rfl

theorem checked_reads {image : Bytes} {ops : List Op} (h : check image = some ops) (a : Regs W) :
    let offsets := reads (execute roundConstants ops a 0).2
    offsets = (List.range 24).map (8 * ·) ∧ ∀ p ∈ offsets, p + 8 ≤ 192 := by
  have mem := (checked_permutation h a a).2.2.1
  dsimp only
  rw [execution_reads mem, ← List.range_eq_range', show roundConstants.length = 24 by rfl]
  refine ⟨rfl, ?_⟩
  intro p hp
  obtain ⟨i, hi, rfl⟩ := List.mem_map.mp hp
  have := List.mem_range.mp hi
  omega

/- Model the C caller shake256_mlkem768_rejection in baby-mlkem.c.
   z and c supply little-endian words at byte offsets. The machine-code
   certificate applies to each permutation, not to the caller's loads. -/
inductive Source where
  | seed (offset : Nat)
  | ciphertext (offset : Nat)
  | literal (value : W)
  deriving DecidableEq

def Source.inBounds : Source → Bool
  | .seed p => p % 8 == 0 && p + 8 ≤ 32
  | .ciphertext p => p % 8 == 0 && p + 8 ≤ 1088
  | .literal _ => true

def Source.read (z c : Nat → W) : Source → W
  | .seed p => z p
  | .ciphertext p => c p
  | .literal x => x

-- First copy 4+13 words. XOR seven full blocks from c+104, then
-- four words and the two padding contributions at the final block.
def callerWord (b : Fin 9) (i : Fin 25) : Source :=
  let p := 104 + (b.val - 1) * 136 + 8 * i.val
  if b.val = 0 then
    if i.val < 4 then .seed (8 * i.val)
    else if i.val < 17 then .ciphertext (8 * (i.val - 4)) else .literal 0
  else if b.val < 8 then
    if i.val < 17 then .ciphertext p else .literal 0
  else if i.val < 4 then .ciphertext p
  else if i.val = 4 then .literal 0x1f
  else if i.val = 16 then .literal 0x8000000000000000
  else .literal 0

-- Independent layout of SHAKE256(z || c) at a 136-byte rate.
def messageWord (b : Fin 9) (i : Fin 25) : Source :=
  let offset := 136 * b.val + 8 * i.val
  if i.val ≥ 17 then .literal 0
  else if offset < 32 then .seed offset
  else if offset < 32 + 1088 then .ciphertext (offset - 32)
  else if offset = 32 + 1088 then .literal 0x1f
  else if offset + 8 = 9 * 136 then .literal (0x80 <<< 56)
  else .literal 0

set_option maxHeartbeats 1000000 in
theorem block_layout : ∀ b i, callerWord b i = messageWord b i ∧
    (callerWord b i).inBounds = true := by decide

def absorb (word : Fin 9 → Fin 25 → Source) (z c : Nat → W) (s : State) (b : Fin 9) :
    State := fun i => s i ^^^ (word b i).read z c

def loadState (s : State) (scratch : Regs W) : Regs W :=
  fun i => if h : i < 25 then s ⟨i,h⟩ else scratch i

def callerStep (ops : List Op) (z c : Nat → W) (scratch : Fin 9 → Regs W)
    (s : State) (b : Fin 9) : State :=
  let input := loadState (absorb callerWord z c s b) (scratch b)
  project (execute roundConstants ops input 0).1

def referenceStep (z c : Nat → W) (s : State) (b : Fin 9) : State :=
  roundConstants.foldl scalarRound (absorb messageWord z c s b)

def squeeze32 (s : State) : Fin 4 → W := fun i => s ⟨i.val, by omega⟩

theorem checked_rejection {image : Bytes} {ops : List Op} (h : check image = some ops)
    (z c : Nat → W) (scratch : Fin 9 → Regs W) :
    squeeze32 ((List.finRange 9).foldl (callerStep ops z c scratch) (fun _ => 0)) =
    squeeze32 ((List.finRange 9).foldl (referenceStep z c) (fun _ => 0)) := by
  have agree : callerStep ops z c scratch = referenceStep z c := by
    funext s b
    let input := loadState (absorb callerWord z c s b) (scratch b)
    have perm := (checked_permutation h input input).2.2.2.1
    have load : project input = absorb messageWord z c s b := by
      funext i
      simp only [input, project, loadState, dite_eq_left i.isLt, absorb, (block_layout b i).1]
    rw [load] at perm
    exact perm
  rw [agree]

end X86Keccak
