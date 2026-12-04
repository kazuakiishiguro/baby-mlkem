import Std.Tactic.BVDecide

/-!
# x86-64 machine-code equivalence for `mod_q_reduce_ntt_u32`

The shipped x86-64 body (clang -O3) against the 40-bit reciprocal form, both
transcribed from `objdump`.  The subset models what the two bodies use: the
32-bit `imul`/`shrl`/`leal`/`addl` forms (which zero-extend into the 64-bit
register), the 64-bit `imulq`/`shrq`/`addq`, `movzwl`, `cmovnsl` and the sign
flag it reads.

`addl` updates `sf` from the 32-bit result; the other flag-setting instructions
in these bodies are followed by an `addl` before the `cmov`, so tracking `sf` for
`addl` is faithful to the code here.
-/

namespace X64

abbrev W := BitVec 64

inductive Instr where
  | movl   (dst src : Nat)            -- 32-bit move, zero-extends
  | movzwl (dst src : Nat)            -- zero-extend 16 -> 32 -> 64
  | imul32 (dst src : Nat) (imm : BitVec 32)  -- 32-bit three-operand imul
  | imul64 (dst src : Nat) (imm : BitVec 32)  -- 64-bit three-operand imul (imm sign-extended)
  | srl32  (dst : Nat) (sh : Nat)
  | srl64  (dst : Nat) (sh : Nat)
  | lea    (dst base idx : Nat)       -- 32-bit lea of base + idx
  | add32i (dst : Nat) (imm : BitVec 32)
  | add32r (dst src : Nat)
  | add64i (dst : Nat) (imm : BitVec 32)
  | and32i (dst : Nat) (imm : BitVec 32)
  | cmovns (dst src : Nat)            -- move if not sign
  | ret
  deriving DecidableEq, Repr

structure St where
  rax : W
  rcx : W
  rdi : W
  sf  : Bool
  deriving DecidableEq, Repr

def St.get (s : St) : Nat → W
  | 0 => s.rax
  | 1 => s.rcx
  | 7 => s.rdi
  | _ => 0

def St.set (s : St) (r : Nat) (v : W) : St :=
  match r with
  | 0 => { s with rax := v }
  | 1 => { s with rcx := v }
  | 7 => { s with rdi := v }
  | _ => s

/-- Zero-extend a 32-bit result into the 64-bit register (x86-64 writes of a
32-bit register zero the upper half). -/
def zx64 (v : BitVec 32) : W := BitVec.zeroExtend 64 v

/-- The sign flag from a 32-bit result. -/
def sfOf (v : BitVec 32) : Bool := v.msb

def exec (s : St) : Instr → St
  | .movl dst src    => s.set dst (zx64 (BitVec.truncate 32 (s.get src)))
  | .movzwl dst src  => s.set dst (BitVec.zeroExtend 64 (BitVec.truncate 16 (s.get src)))
  | .imul32 dst src imm =>
      s.set dst (zx64 (BitVec.truncate 32 (s.get src) * imm))
  | .imul64 dst src imm =>
      s.set dst (s.get src * BitVec.signExtend 64 imm)
  | .srl32 dst sh => s.set dst (zx64 (BitVec.truncate 32 (s.get dst) >>> sh))
  | .srl64 dst sh => s.set dst (s.get dst >>> sh)
  | .lea dst base idx => s.set dst (zx64 (BitVec.truncate 32 (s.get base) + BitVec.truncate 32 (s.get idx)))
  | .add32i dst imm =>
      let v := BitVec.truncate 32 (s.get dst) + imm
      { s.set dst (zx64 v) with sf := sfOf v }
  | .add32r dst src =>
      let v := BitVec.truncate 32 (s.get dst) + BitVec.truncate 32 (s.get src)
      { s.set dst (zx64 v) with sf := sfOf v }
  | .add64i dst imm => s.set dst (s.get dst + BitVec.signExtend 64 imm)
  | .and32i dst imm => s.set dst (zx64 (BitVec.truncate 32 (s.get dst) &&& imm))
  | .cmovns dst src => if s.sf then s else s.set dst (zx64 (BitVec.truncate 32 (s.get src)))
  | .ret => s

def run (s : St) : List Instr → St
  | []      => s
  | i :: is => run (exec s i) is

/-- The shipped x86-64 body of `mod_q_reduce_ntt_u32` (clang -O3). -/
def progOrig : List Instr :=
  [ .imul32 0 7 315, .srl32 0 20, .imul32 1 0 (-3329),
    .lea 0 1 7, .add32i 0 3329, .add32r 1 7, .cmovns 0 1, .ret ]

/-- The 40-bit reciprocal form, also as clang compiles it. -/
def progOpt : List Instr :=
  [ .movl 0 7, .imul64 0 0 330282857, .srl64 0 40,
    .imul32 0 0 62207, .add32r 0 7, .ret ]

/-- The returned `int16` (low 16 bits of `rax`) agrees on the call-site domain. -/
theorem reduce_x64_equiv (x : W) (hx : x < 11075585) :
    BitVec.truncate 16 (run { rax := 0, rcx := 0, rdi := x, sf := false } progOrig).rax
      = BitVec.truncate 16 (run { rax := 0, rcx := 0, rdi := x, sf := false } progOpt).rax := by
  simp [run, exec, progOrig, progOpt, St.get, St.set, zx64, sfOf]
  bv_decide (config := { timeout := 900000, acNf := true })

#print axioms reduce_x64_equiv

end X64
