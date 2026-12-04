import Std.Tactic.BVDecide

/-!
# Machine-code equivalence proofs without NoCompiler

A tiny RV64 subset (no memory, no branches) is modelled directly in Lean: a
register file and the instructions the two pairs use, each with the semantics
the RISC-V manual gives (`lui` sign-extends, `addiw` wraps at 32 bits,
`srliw`/`sraiw` operate on the low word, `mulhu` is the high half of the
unsigned product).  Both programs of each pair are transcribed from the
assembled bytes (`llvm-objdump`), and equivalence is discharged by `bv_decide`,
Lean's own bit-blasting tactic.  No NoCompiler module is imported.

Results (Lean 4.35.0, no Mathlib):

* `d10_machine_equiv` - clang's `compress_coeff_d10` body against a hand-written
  body with a different tail (`srli 29; andi 1023` instead of `slli 25; srli 54`),
  for every 64-bit input.  Proved in a few seconds.
* `reduce_machine_equiv` - the 32-bit reciprocal plus fixup (15 instructions)
  against the 40-bit reciprocal without fixup (11 instructions), for
  `x < 11075585` (the call-site domain).  This is the pair NoCompiler's
  relational checker rejected; `bv_decide` needs `acNf := true` here and closes
  it in about 20 s.

Both proofs rest only on `propext`, `Classical.choice`, `Quot.sound` and one
`bv_decide` axiom each (Lean's LRAT-checked SAT certificate); `#print axioms`
shows no `sorryAx`.
-/

namespace MC

abbrev W := BitVec 64

inductive Instr where
  | lui   (rd : Nat) (imm : BitVec 32)      -- rd = sext(imm[19:0] << 12)
  | slli  (rd rs : Nat) (sh : Nat)
  | mulhu (rd rs1 rs2 : Nat)
  | addi  (rd rs : Nat) (imm : BitVec 32)
  | addiw (rd rs : Nat) (imm : BitVec 32)
  | andi  (rd rs : Nat) (imm : BitVec 32)
  | add   (rd rs1 rs2 : Nat)
  | and   (rd rs1 rs2 : Nat)
  | mul   (rd rs1 rs2 : Nat)
  | srliw (rd rs : Nat) (sh : Nat)
  | sraiw (rd rs : Nat) (sh : Nat)
  | srli  (rd rs : Nat) (sh : Nat)
  | srai  (rd rs : Nat) (sh : Nat)
  | ret
  deriving DecidableEq, Repr

structure St where
  a0 : W
  a1 : W
  a2 : W
  deriving DecidableEq, Repr

def St.get (s : St) : Nat → W
  | 10 => s.a0
  | 11 => s.a1
  | 12 => s.a2
  | _  => 0

def St.set (s : St) (r : Nat) (v : W) : St :=
  match r with
  | 10 => { s with a0 := v }
  | 11 => { s with a1 := v }
  | 12 => { s with a2 := v }
  | _  => s

/-- `lui` sign-extends the 32-bit result, as RV64 specifies. -/
def luiVal (imm : BitVec 32) : W := BitVec.signExtend 64 (imm <<< 12)

/-- `addiw`: add the sign-extended immediate, wrap at 32 bits, sign-extend. -/
def addiwVal (rs : W) (imm : BitVec 32) : W :=
  BitVec.signExtend 64 (BitVec.truncate 32 (BitVec.add rs (BitVec.signExtend 64 imm)))

/-- `mulhu`: high 64 bits of the unsigned 128-bit product. -/
def mulhuVal (x y : W) : W :=
  BitVec.truncate 64 (((x.zeroExtend 128) * (y.zeroExtend 128)) >>> 64)

def exec (s : St) : Instr → St
  | .lui rd imm   => s.set rd (luiVal imm)
  | .slli rd rs sh => s.set rd (s.get rs <<< sh)
  | .mulhu rd r1 r2 => s.set rd (mulhuVal (s.get r1) (s.get r2))
  | .addi rd rs imm => s.set rd (s.get rs + BitVec.signExtend 64 imm)
  | .addiw rd rs imm => s.set rd (addiwVal (s.get rs) imm)
  | .andi rd rs imm => s.set rd (s.get rs &&& BitVec.signExtend 64 imm)
  | .add rd r1 r2  => s.set rd (s.get r1 + s.get r2)
  | .and rd r1 r2  => s.set rd (s.get r1 &&& s.get r2)
  | .mul rd r1 r2  => s.set rd (s.get r1 * s.get r2)
  | .srliw rd rs sh => s.set rd (BitVec.zeroExtend 64 (BitVec.truncate 32 (s.get rs) >>> sh))
  | .sraiw rd rs sh => s.set rd (BitVec.signExtend 64 (BitVec.sshiftRight (BitVec.truncate 32 (s.get rs)) sh))
  | .srli rd rs sh => s.set rd (s.get rs >>> sh)
  | .srai rd rs sh => s.set rd (BitVec.sshiftRight (s.get rs) sh)
  | .ret           => s

def run (s : St) : List Instr → St
  | []      => s
  | i :: is => run (exec s i) is

/-- clang's body for `compress_coeff_d10`, transcribed from t_d10_orig.o. -/
def progClang : List Instr :=
  [ .lui 11 0x275f7, .slli 11 11 14, .slli 10 10 48, .mulhu 10 10 11,
    .lui 11 0xffec, .addiw 11 11 0x580, .add 10 10 11,
    .slli 10 10 25, .srli 10 10 54, .ret ]

/-- The hand-written alternative: same prefix, `srli 29; andi 1023` tail. -/
def progAlt : List Instr :=
  [ .lui 11 0x275f7, .slli 11 11 14, .slli 10 10 48, .mulhu 10 10 11,
    .lui 12 0xffec, .addiw 12 12 0x580, .add 10 10 12,
    .srli 10 10 29, .andi 10 10 1023, .ret ]

theorem d10_machine_equiv (x : W) :
    (run { a0 := x, a1 := 0, a2 := 0 } progClang).a0
      = (run { a0 := x, a1 := 0, a2 := 0 } progAlt).a0 := by
  simp [run, exec, progClang, progAlt, St.get, St.set, luiVal, addiwVal, mulhuVal]
  bv_decide

#print axioms d10_machine_equiv

end MC

/-! ## The reciprocal reduction pair

Both bodies are transcribed from `llvm-objdump` of
`benchmarks/2026-12-03-nocompiler-feasibility/rv64/orig_one.s` (15 instructions,
32-bit reciprocal plus fixup) and `noc/opt_fixed.s` (11 instructions, 40-bit
reciprocal, no fixup).  The statement is the one NoCompiler could not close: the
two quotients differ, and only the *result* agrees, on the call-site domain. -/

namespace Reduce

open MC

/-- The shipped 32-bit reciprocal plus sign fixup (RV64 encoding, no C ext). -/
def progOrig : List Instr :=
  [ .addi 11 0 315, .mul 11 10 11, .srliw 11 11 20,
    .lui 12 0xfffff, .addi 12 12 0x2ff, .mul 11 11 12, .add 10 10 11,
    .sraiw 11 10 31, .lui 12 1, .addi 12 12 (-0x2ff), .and 11 11 12,
    .add 10 10 11, .slli 10 10 48, .srai 10 10 48, .ret ]

/-- The 40-bit reciprocal: no fixup, `ceil(2^40/Q)` folded in. -/
def progOpt : List Instr :=
  [ .lui 11 0x13afb, .addiw 11 11 0x769, .mul 11 10 11, .srli 11 11 40,
    .lui 12 0xfffff, .addiw 12 12 0x2ff, .mul 11 11 12, .add 10 10 11,
    .slli 10 10 48, .srai 10 10 48, .ret ]

/-- On the call-site domain (`x <= 3328^2 = 11075584`) the two machine codes agree. -/
theorem reduce_machine_equiv (x : W) (hx : x < 11075585) :
    (run { a0 := x, a1 := 0, a2 := 0 } progOrig).a0
      = (run { a0 := x, a1 := 0, a2 := 0 } progOpt).a0 := by
  simp [run, exec, progOrig, progOpt, St.get, St.set, luiVal, addiwVal]
  bv_decide (config := { timeout := 900000, acNf := true })

#print axioms reduce_machine_equiv

end Reduce
