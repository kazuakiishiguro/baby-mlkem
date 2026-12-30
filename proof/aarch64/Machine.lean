-- SPDX-License-Identifier: Apache-2.0
import Std

/-!
A trace semantics for the small A64 instruction subset in generate.py.
All PC offsets are in words relative to one function. Memory contents,
integer data results and flags are high. Only two kinds of comparison
outcome are released. See README.md for the model's trusted assumptions.
-/

namespace Profile

abbrev Low := { i : Nat // i ≤ 11 ∨ i = 31 } -- x0..x11 and SP
abbrev High := { i : Nat // 12 ≤ i ∧ i ≤ 17 }
abbrev Regs := Nat → Nat
abbrev Code := Array Nat

inductive Release where
  | validation
  | sample
  deriving DecidableEq

inductive Op where
  | sync | isync | flags
  | data (dst : High)
  | load (base : Low) (off width : Nat) (dst : High)
  | store (base : Low) (off width : Nat)
  | set (dst : Low) (src : Option Low) (offset : Nat)
  | jump (target : Nat)
  | test (reg : Low) (zero : Bool) (target : Nat)
  | release (kind : Release) (target : Nat)
  | ret

def modulus := 2^64

def field (w shift mask : Nat) := (w >>> shift) &&& mask

-- Reject backward offsets that go outside the function instead of
-- saturating a negative PC to zero.
def target (pc imm bits : Nat) : Option Nat := do
  if imm < 2^(bits-1) then return pc + imm
  guard (pc + imm ≥ 2^bits)
  return pc + imm - 2^bits

def low (r : Nat) : Option Low :=
  if h : r ≤ 11 ∨ r = 31 then some ⟨r,h⟩ else none

def high (r : Nat) : Option High :=
  if h : 12 ≤ r ∧ r ≤ 17 then some ⟨r,h⟩ else none

def readWord (code : Code) (pc : Nat) := code[pc]?.getD 0

-- The unmodeled data operations have no memory, PC or public-register
-- effects. Reject all other instruction classes, including writeback.
def decode (code : Code) (pc : Nat) : Option Op := do
  let w := readWord code pc
  let d := w &&& 31
  let n := field w 5 31
  if w == 0xd5033f9f then return .sync     -- DSB SY
  if w == 0xd5033fdf then return .isync    -- ISB
  if w == 0xd65f03c0 then return .ret      -- RET x30
  if w &&& 0xfc000000 == 0x14000000 then
    return .jump (← target pc (w &&& 0x03ffffff) 26)
  if w &&& 0xfe000000 == 0xb4000000 then
    guard (d ≤ 11)
    return .test (← low d) (field w 24 1 == 0) (← target pc (field w 5 0x7ffff) 19)
  if w &&& 0xff000010 == 0x54000000 then
    guard (pc > 0)
    let cmp := readWord code (pc-1)
    let dst ← target pc (field w 5 0x7ffff) 19
    if d == 1 && cmp == 0x7100019f then return .release .validation dst
    if d == 2 && (cmp == 0x7134059f || cmp == 0x713405bf) then
      return .release .sample dst
    none
  -- LDR[B] / STR[B], unsigned immediate, no writeback.
  let mem := w &&& 0xff800000
  if mem == 0x39000000 || mem == 0xb9000000 || mem == 0xf9000000 then
    let base ← low n
    let width := 1 <<< (w >>> 30)
    let off := field w 10 4095 * width
    if field w 22 1 == 1 then return .load base off width (← high d)
    guard (d == 31 || (high d).isSome)
    return .store base off width
  let top := w &&& 0xff800000
  if top == 0xd2800000 && d ≤ 11 then -- MOVZ
    return .set (← low d) none (field w 5 65535 <<< (field w 21 3 * 16))
  if top == 0x91000000 || top == 0xd1000000 then -- ADD/SUB X immediate
    let k := field w 10 4095 <<< (field w 22 1 * 12)
    return .set (← low d) (some (← low n)) (if top == 0x91000000 then k else modulus-k)
  if (top == 0x71000000 || top == 0xf1000000) && d == 31 then return .flags
  let dst ← high d
  guard (
    top == 0x11000000 || top == 0x51000000 || -- ADD/SUB W immediate
    w &&& 0x1f200000 == 0x0b000000 ||         -- ADD/SUB shifted register
    w &&& 0x1f000000 == 0x0a000000 ||         -- logical shifted register
    w &&& 0x1f800000 == 0x12000000 ||         -- logical immediate
    w &&& 0x7f800000 == 0x53000000 ||         -- UBFM
    w &&& 0xffe00000 == 0x93c00000 ||         -- EXTR X
    w &&& 0x7f800000 == 0x52800000 ||         -- MOVZ
    w &&& 0x7f800000 == 0x72800000 ||         -- MOVK
    w &&& 0x3fe00800 == 0x1a800000 ||         -- conditional select
    w &&& 0xffe00000 == 0x1b000000 ||         -- MADD/MSUB W
    w &&& 0xffe08000 == 0x9ba00000)           -- UMADDL
  return .data dst

def fenced (code : Code) (pc : Nat) : Bool :=
  readWord code pc == 0xd5033f9f && readWord code (pc+1) == 0xd5033fdf

def Op.next (op : Op) (pc : Nat) (taken : Bool) : Option Nat :=
  match op with
  | .ret => none
  | .jump t => some t
  | .test _ _ t | .release _ t => some (if taken then t else pc + 1)
  | _ => some (pc + 1)

def Op.control : Op → Bool
  | .ret | .jump _ | .test .. | .release .. => true
  | _ => false

-- Include the straight-line path after B and RET. Stop architectural
-- execution at RET and include the two trailing barriers in the check.
def successorOK (code : Code) (pc : Nat) (op : Op) (taken : Bool) : Bool :=
  match op.next pc taken with
  | none => true
  | some t => decide (t ≤ code.size - 3) && (!op.control || fenced code t)

def validAt (code : Code) (pc : Nat) : Bool :=
  match decode code pc with
  | none => false
  | some op =>
    successorOK code pc op true && successorOK code pc op false &&
    (!op.control || fenced code (pc+1)) &&
    (match op with | .ret => pc == code.size - 3 | _ => pc < code.size - 3)

def accepted (code : Code) : Bool :=
  decide (code.size ≥ 5) && fenced code 0 &&
    (List.range (code.size - 2)).all (validAt code)

def agree (a b : Regs) := ∀ r : Low, a r.val = b r.val

def writeReg (regs : Regs) (dst v : Nat) : Regs :=
  fun i => if i = dst then v else regs i

-- Each hidden result may be arbitrary, even on repeated reads.
def Op.update (op : Op) (regs : Regs) (hidden : Nat) : Regs :=
  match op with
  | .load _ _ _ d | .data d => writeReg regs d.val hidden
  | .set d src delta =>
    let x := match src with | some r => regs r.val | none => 0
    writeReg regs d.val ((x + delta) % modulus)
  | _ => regs

abbrev Releases := Release → Nat → Nat → Bool

def Op.taken (op : Op) (r : Regs) (bits : Releases) (pc step : Nat) : Bool :=
  match op with
  | .test i zero _ => (r i.val == 0) == zero
  | .release k _ => bits k pc step
  | _ => true

-- A PC identifies the opcode, access width and direction within fixed code.
abbrev Event := Nat × Option Nat

def Op.observe (op : Op) (r : Regs) (pc : Nat) : Event :=
  match op with
  | .load base off .. | .store base off .. => (pc, some ((r base.val + off) % modulus))
  | _ => (pc, none)

theorem hidden_write {a b : Regs} (h : agree a b) (d : High) (x y : Nat) :
    agree (writeReg a d.val x) (writeReg b d.val y) := by
  intro i
  have ne : i.val ≠ d.val := by have := i.property; have := d.property; omega
  simp [writeReg, ne, h i]

theorem preserve (op : Op) {a b : Regs} (h : agree a b) (x y : Nat) :
    agree (op.update a x) (op.update b y) := by
  cases op <;> try exact h
  case data d | load _ _ _ d => exact hidden_write h d x y
  case set d src k =>
    intro i
    cases src <;> simp [Op.update, writeReg, h _]

theorem observations (op : Op) {a b : Regs} (h : agree a b) (pc : Nat) :
    op.observe a pc = op.observe b pc := by
  cases op <;> simp [Op.observe, h _]

theorem decisions (op : Op) {a b : Regs} (h : agree a b) (bits : Releases) (pc step : Nat) :
    op.taken a bits pc step = op.taken b bits pc step := by
  cases op <;> simp [Op.taken, h _]

theorem valid_of_accepted {code : Code} {pc : Nat}
    (ok : accepted code) (range : pc ≤ code.size - 3) : validAt code pc := by
  simp only [accepted, Bool.and_eq_true, decide_eq_true_eq, List.all_eq_true] at ok
  exact ok.2 pc (List.mem_range.mpr (by omega))

theorem edges {code : Code} {pc : Nat} {op : Op}
    (good : validAt code pc) (d : decode code pc = some op) (prediction : Bool) :
    successorOK code pc op prediction ∧ (!op.control || fenced code (pc+1)) := by
  simp only [validAt, d, Bool.and_eq_true] at good
  cases prediction
  · exact ⟨good.1.1.2, good.1.2⟩
  · exact ⟨good.1.1.1, good.1.2⟩

theorem bounded {code : Code} {pc t : Nat} {op : Op} {taken : Bool}
    (good : validAt code pc) (d : decode code pc = some op)
    (edge : op.next pc taken = some t) : t ≤ code.size - 3 := by
  have e := (edges good d taken).1
  simp only [successorOK, edge, Bool.and_eq_true, decide_eq_true_eq] at e
  exact e.1

-- Option.none is a decoding error. A return ends the prefix, even if
-- there is fuel left. Index both streams by dynamic instruction number,
-- so increasing the fuel extends the same execution.
def run (code : Code) (bits : Releases) (hidden : Nat → Nat) :
    Nat → Nat → Nat → Regs → Option (List Event)
  | 0, _, _, _ => some []
  | fuel+1, step, pc, r => do
    let op ← decode code pc
    let ev := op.observe r pc
    match op.next pc (op.taken r bits pc step) with
    | none => return [ev]
    | some t =>
      let tail ← run code bits hidden fuel (step+1) t (op.update r (hidden step))
      return ev :: tail

-- For each prefix, both runs succeed and have the same PC and address
-- trace. This also covers the RET reached by any terminating execution.
theorem prefix_agreement {code : Code} (ok : accepted code)
    (bits : Releases) (x y : Nat → Nat) (fuel step pc : Nat)
    (range : pc ≤ code.size - 3) {a b : Regs} (h : agree a b) :
    ∃ obs, run code bits x fuel step pc a = some obs ∧ run code bits y fuel step pc b = some obs := by
  induction fuel generalizing step pc a b with
  | zero => exact ⟨[], rfl, rfl⟩
  | succ fuel ih =>
    have good := valid_of_accepted ok range
    cases d : decode code pc with
    | none => simp [validAt, d] at good
    | some op =>
      simp only [run, d, Option.bind_eq_bind, Option.bind_some, decisions op h,
        observations op h]
      cases edge : op.next pc (op.taken b bits pc step) with
      | none => exact ⟨_, rfl, rfl⟩
      | some t =>
        obtain ⟨tail, hx, hy⟩ := ih (step+1) t (bounded good d edge) (preserve op h (x step) (y step))
        exact ⟨op.observe b pc :: tail, by simp [hx], by simp [hy]⟩

theorem entry_agreement {code : Code} (ok : accepted code)
    (bits : Releases) (x y : Nat → Nat) (fuel : Nat)
    {a b : Regs} (h : agree a b) :
    ∃ obs, run code bits x fuel 0 0 a = some obs ∧ run code bits y fuel 0 0 b = some obs :=
  prefix_agreement ok bits x y fuel 0 0 (Nat.zero_le _) h

-- A predicted direct successor or straight-line continuation can issue
-- no data access if DSB SY followed by ISB blocks speculation there.
-- Nothing is assumed about which edge the predictor chooses.
theorem fenced_predictions {code : Code} (ok : accepted code)
    {pc : Nat} (range : pc ≤ code.size - 3) {op : Op}
    (d : decode code pc = some op) (ctrl : op.control) (prediction : Bool) :
    fenced code (pc+1) ∧
    ∀ t, op.next pc prediction = some t → fenced code t := by
  obtain ⟨edge, fall⟩ := edges (valid_of_accepted ok range) d prediction
  constructor
  · simpa [ctrl] using fall
  · intro t h
    simp only [successorOK, h, ctrl, Bool.not_true, Bool.false_or, Bool.and_eq_true] at edge
    exact edge.2

end Profile

#print axioms Profile.entry_agreement
#print axioms Profile.fenced_predictions

open Profile

-- Small positive and negative fixtures for the executable predicate.
private def fixture (w : Nat) : Code :=
  #[0xd5033f9f, 0xd5033fdf, w, 0xd5033f9f, 0xd5033fdf, 0xd65f03c0, 0xd5033f9f, 0xd5033fdf]

example : accepted (fixture 0xb4000020) = true := by decide  -- CBZ x0 to the pair
example : accepted (fixture 0xb400002c) = false := by decide -- high condition
example : accepted (fixture 0xb4000040) = false := by decide -- missing DSB at target
example : accepted (fixture 0xf9400000) = false := by decide -- load into low register
example : accepted (fixture 0xf940018c) = false := by decide -- high address
example : accepted (fixture 0x54000021) = false := by decide -- no release comparison
example : accepted (fixture 0) = false := by decide

private def words (bytes : ByteArray) : IO Code := do
  unless bytes.size % 4 == 0 do throw (IO.userError "partial instruction")
  let mut code := #[]
  for i in [0:bytes.size:4] do
    code := code.push (bytes[i]!.toNat + bytes[i+1]!.toNat * 256 +
      bytes[i+2]!.toNat * 65536 + bytes[i+3]!.toNat * 16777216)
  return code

-- A separate shape check on the normal-return cleanup. Reserve three
-- pages, touching each, and forbid SP changes or transfers into the
-- middle of the allocation or wipe. The exact suffix stores 1,536 zero
-- lanes starting at SP, restores SP, clears x12..x17 and fixes NZCV.
private def frameOK (code : Code) : Bool := Id.run do
  let head : Code := #[0xd5033f9f, 0xd5033fdf,
    0xd14007ff, 0xf90003ff, 0xd14007ff, 0xf90003ff, 0xd14007ff, 0xf90003ff]
  let tail : Code := #[0x910003e6, 0xd280c007, 0xd5033f9f, 0xd5033fdf,
    0xf90000df, 0x910020c6, 0xd10004e7, 0xb5ffff67, 0xd5033f9f, 0xd5033fdf,
    0x91400fff, 0xd280000c, 0xd280000d, 0xd280000e, 0xd280000f, 0xd2800010,
    0xd2800011, 0x7100019f, 0xd65f03c0, 0xd5033f9f, 0xd5033fdf]
  let stop := code.size - tail.size
  unless head.size ≤ stop && code.extract 0 head.size == head &&
      code.extract stop code.size == tail do return false
  for pc in [head.size:stop] do
    match decode code pc with
    | none | some .ret => return false
    | some (.set d ..) => if d.val == 31 then return false
    | some (.jump t) | some (.test _ _ t) | some (.release _ t) =>
      unless head.size ≤ t && t ≤ stop do return false
    | _ => pure ()
  return true

private def check (dir name : String) (samples validations : Nat) : IO Unit := do
  let code ← words (← IO.FS.readBinFile (dir ++ "/" ++ name))
  unless accepted code do
    for pc in [0:code.size-2] do
      unless validAt code pc do
        throw (IO.userError s!"{name} rejected at word {pc}")
    throw (IO.userError s!"{name} has invalid entry or size")
  if name != "clear" && !frameOK code then
    throw (IO.userError s!"{name} has invalid frame or cleanup")
  let mut sm := 0
  let mut va := 0
  for pc in [0:code.size] do
    match decode code pc with
    | some (.release .sample _) => sm := sm + 1
    | some (.release .validation _) => va := va + 1
    | _ => pure ()
  unless (sm,va) == (samples,validations) do
    throw (IO.userError s!"{name} release sites differ from the manifest")
  IO.println s!"{name} words={code.size} sample_sites={sm} validation_sites={va}"

def main (args : List String) : IO Unit := do
  let [dir] := args | throw (IO.userError "expected a directory with eight text sections")
  check dir "clear" 0 0
  check dir "validate_ek" 0 1
  check dir "validate_dk" 0 1
  check dir "keypair_derand" 18 0
  check dir "encaps_derand" 18 0
  check dir "decaps" 18 0
  check dir "encaps_derand_checked" 18 1
  check dir "decaps_checked" 18 1
  IO.println "aarch64_trace_check=PASS"
