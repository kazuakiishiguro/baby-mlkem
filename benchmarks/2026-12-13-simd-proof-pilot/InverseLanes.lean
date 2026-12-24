import Std

/-!
# Fused inverse NTT lanes

Model the first six levels of `ntt_inv_mont_before_final_avx2` on 16-bit
words. In the fused 32-word block and in the GCC 128-word block, each
register lane carries a symbolic tree of inputs and butterfly outputs.
Tree equality checks both operands in order, the stage, the scalar ZETA
index and the choice of sum or product, before interpreting the trees
with any arithmetic. The operator gets the stage so it can reduce sums at
level 2 while leaving them lazy at levels 0 and 1. For the remaining Clang
loops, we compare each output location directly with the scalar schedule.

The model assumes the semantics of the intrinsics and valid 256-word storage.
It makes no assumption about the input values or the twiddle values.
-/

namespace AVX2BF

/-- Scalar inverse layer, indexed by output coefficient. The operator takes
    stage, root index, sum selector, left operand and right operand. -/
def inverseScalarStep {α : Type} (op : Nat → Nat → Bool → α → α → α)
    (s : Nat) (f : Fin 256 → α) (i : Fin 256) : α :=
  let d := 2 <<< s
  let group := i.val / (2 * d)
  let a := 2 * d * group + i.val % d
  let zeta := (127 >>> s) - group
  op s zeta (i.val == a) (f (Fin.ofNat 256 a)) (f (Fin.ofNat 256 (a + d)))

namespace InvLanes

inductive Wire where
  | input (i : Fin 256)
  | butterfly (stage zeta : Nat) (sum : Bool) (left right : Wire)
  deriving DecidableEq

def Wire.eval {α : Type} (op : Nat → Nat → Bool → α → α → α)
    (f : Fin 256 → α) : Wire → α
  | .input i => f i
  | .butterfly s z sum a b => op s z sum (a.eval op f) (b.eval op f)

abbrev Reg := Fin 16 → Wire

/-- Select a 128-bit half from one of the two source registers.
    Both immediate values used here leave the two zeroing bits clear. -/
def permute128 (x y : Reg) (imm : Nat)
    (_enabled : imm &&& 0x88 = 0) : Reg := fun j =>
  let select := (imm >>> (4 * (j.val / 8))) % 4
  let src := if select < 2 then x else y
  src ⟨8 * (select % 2) + j.val % 8, by omega⟩

/-- SHUFPS preserves both words of each selected 32-bit lane. Each
    128-bit half takes its first two lanes from x and the rest from y. -/
def shuffle32 (x y : Reg) (imm : Nat) : Reg := fun j =>
  let lane := (j.val % 8) / 2
  let select := (imm >>> (2 * lane)) % 4
  let src := if lane < 2 then x else y
  src ⟨8 * (j.val / 8) + 2 * select + j.val % 2, by unfold select; omega⟩

/-- Within each half, interleave chunks of two (epi32) or four (epi64)
    words, starting at offset zero for unpacklo and four for unpackhi. -/
def unpack (x y : Reg) (wide upper : Bool) : Reg := fun j =>
  let w := if wide then 4 else 2
  let src := if j.val / w % 2 = 0 then x else y
  let k := 8 * (j.val / 8) + (if upper then 4 else 0)
          + (j.val % 8 / (2 * w)) * w + j.val % w
  src ⟨k, by unfold k w; cases wide <;> cases upper <;> simp <;> omega⟩

/-- Row and lane order of the three dense inverse LO/HI tables. -/
def pair (s : Nat) (block : Fin 8) (a b : Reg) (sum : Bool) : Reg := fun j =>
  let z := (127 >>> s) - block.val * (8 >>> s) - j.val / (2 <<< s)
  .butterfly s z sum (a j) (b j)

/-- The two contiguous stores correspond to the low and high outputs of
    the final VPERM2I128 pair. Block numbers are 0 through 7. -/
def fused (block : Fin 8) (offset : Fin 32) : Wire :=
  let x : Reg := fun j => .input ⟨32 * block.val + j.val, by omega⟩
  let y : Reg := fun j => .input ⟨32 * block.val + 16 + j.val, by omega⟩
  let lo := permute128 x y 0x20 (by decide)
  let hi := permute128 x y 0x31 (by decide)
  let first := pair 0 block (shuffle32 lo hi 0x88) (shuffle32 lo hi 0xdd)
  let lo := unpack (first true) (first false) false false
  let hi := unpack (first true) (first false) false true
  let second := pair 1 block (unpack lo hi true false) (unpack lo hi true true)
  let a := unpack (second true) (second false) true false
  let b := unpack (second true) (second false) true true
  let third := pair 2 block a b
  let out := if offset.val < 16 then permute128 (third true) (third false) 0x20 (by decide)
             else permute128 (third true) (third false) 0x31 (by decide)
  out ⟨offset.val % 16, by omega⟩

def store (i : Fin 256) : Wire :=
  fused ⟨i.val / 32, by omega⟩ ⟨i.val % 32, by omega⟩

/-- Levels 3 through 5 broadcast one twiddle per dense scalar table row. -/
def broadcastPair (s row : Nat) (a b : Reg) : Reg × Reg :=
  let z := (15 >>> (s - 3)) - row
  (fun j => .butterfly s z true (a j) (b j),
   fun j => .butterfly s z false (a j) (b j))

/-- GCC's `ntt_inv_mont_tail_l4_l6_block_avx2` loads eight registers and
    overwrites pairs in place. Each pair below names its register numbers
    and returns the sum in the first register and product in the second. -/
def gccBlock (block : Fin 2) (offset : Fin 128) : Wire :=
  let load : Fin 8 → Reg := fun r j =>
    .input ⟨128 * block.val + 16 * r.val + j.val, by omega⟩
  let p01 := broadcastPair 3 (4 * block.val + 0) (load 0) (load 1)
  let p23 := broadcastPair 3 (4 * block.val + 1) (load 2) (load 3)
  let p45 := broadcastPair 3 (4 * block.val + 2) (load 4) (load 5)
  let p67 := broadcastPair 3 (4 * block.val + 3) (load 6) (load 7)
  let p02 := broadcastPair 4 (2 * block.val + 0) p01.1 p23.1
  let p13 := broadcastPair 4 (2 * block.val + 0) p01.2 p23.2
  let p46 := broadcastPair 4 (2 * block.val + 1) p45.1 p67.1
  let p57 := broadcastPair 4 (2 * block.val + 1) p45.2 p67.2
  let p04 := broadcastPair 5 block.val p02.1 p46.1
  let p15 := broadcastPair 5 block.val p13.1 p57.1
  let p26 := broadcastPair 5 block.val p02.2 p46.2
  let p37 := broadcastPair 5 block.val p13.2 p57.2
  let registers := #v[p04.1, p15.1, p26.1, p37.1, p04.2, p15.2, p26.2, p37.2]
  let output := registers[offset.val / 16]'(by omega)
  output ⟨offset.val % 16, by omega⟩

def gccStore (i : Fin 256) : Wire :=
  gccBlock ⟨i.val / 128, by omega⟩ ⟨i.val % 128, by omega⟩

/-- For each Clang output word, identify the iteration that writes it.
    The C loop over starts advances by 2*length, the vector loop by 16. -/
structure ClangSite where
  row : Nat
  vector : Nat
  lane : Nat
  a : Nat
  b : Nat
  zeta : Nat

def clangOwner (level : Fin 3) (i : Fin 256) : ClangSite :=
  let len := 16 <<< level.val
  let row := i.val / (2 * len)
  let vector := i.val % len / 16
  let lane := i.val % 16
  let start := 2 * len * row
  let a := start + 16 * vector + lane
  ⟨row, vector, lane, a, a + len, (15 >>> level.val) - row⟩

def clangStep {α : Type} (op : Nat → Nat → Bool → α → α → α)
    (level : Fin 3) (f : Fin 256 → α) (i : Fin 256) : α :=
  let p := clangOwner level i
  op (level.val + 3) p.zeta (i.val == p.a)
    (f (Fin.ofNat 256 p.a)) (f (Fin.ofNat 256 p.b))

end InvLanes

open InvLanes

/-- Equality of the full symbolic dataflow trees, including all three
    twiddle selections on each path to an input. -/
theorem inverse_fused_wiring : ∀ i : Fin 256,
    store i = inverseScalarStep Wire.butterfly 2
      (inverseScalarStep Wire.butterfly 1 (inverseScalarStep Wire.butterfly 0 Wire.input)) i := by
  set_option maxHeartbeats 5000000 in decide +kernel

def inverseFused {α : Type} (op : Nat → Nat → Bool → α → α → α)
    (f : Fin 256 → α) (i : Fin 256) : α :=
  (store i).eval op f

theorem inverse_fused_correct {α : Type} (op : Nat → Nat → Bool → α → α → α)
    (f : Fin 256 → α) (i : Fin 256) :
    inverseFused op f i =
      inverseScalarStep op 2 (inverseScalarStep op 1 (inverseScalarStep op 0 f)) i := by
  unfold inverseFused
  rw [inverse_fused_wiring]
  simp only [inverseScalarStep, Wire.eval]

theorem inverse_gcc_fused_wiring : ∀ i : Fin 256,
    gccStore i = inverseScalarStep Wire.butterfly 5
      (inverseScalarStep Wire.butterfly 4 (inverseScalarStep Wire.butterfly 3 Wire.input)) i := by
  set_option maxHeartbeats 5000000 in decide +kernel

def inverseGCCFused {α : Type} (op : Nat → Nat → Bool → α → α → α)
    (f : Fin 256 → α) (i : Fin 256) : α :=
  (gccStore i).eval op f

theorem inverse_gcc_fused_correct {α : Type} (op : Nat → Nat → Bool → α → α → α)
    (f : Fin 256 → α) (i : Fin 256) :
    inverseGCCFused op f i =
      inverseScalarStep op 5 (inverseScalarStep op 4 (inverseScalarStep op 3 f)) i := by
  unfold inverseGCCFused
  rw [inverse_gcc_fused_wiring]
  simp only [inverseScalarStep, Wire.eval]

/-- For levels 3, 4 and 5, every output has a valid C row, vector and lane.
    Both its reads are in bounds, and use the scalar pair and twiddle. -/
theorem inverse_clang_schedule : ∀ (level : Fin 3) (i : Fin 256),
    let p := clangOwner level i
    let d := 2 <<< (level.val + 3)
    let group := i.val / (2 * d)
    let a := 2 * d * group + i.val % d
    p.a = a ∧ p.b = a + d ∧ p.zeta = (127 >>> (level.val + 3)) - group ∧
    p.row < 256 / (2 * d) ∧ 16 * p.vector < d ∧ p.lane < 16 ∧
    p.a < p.b ∧ p.b < 256 ∧ (i.val = p.a ∨ i.val = p.b) := by
  set_option maxHeartbeats 5000000 in decide +kernel

private theorem clang_step_correct {α : Type} (op : Nat → Nat → Bool → α → α → α)
    (level : Fin 3) (f : Fin 256 → α) :
    clangStep op level f = inverseScalarStep op (level.val + 3) f := by
  funext i
  have h := inverse_clang_schedule level i
  simp only [clangStep, inverseScalarStep, h.1, h.2.1, h.2.2.1]

def inverseClangLevels {α : Type} (op : Nat → Nat → Bool → α → α → α)
    (f : Fin 256 → α) (i : Fin 256) : α :=
  clangStep op 2 (clangStep op 1 (clangStep op 0 f)) i

theorem inverse_clang_levels_correct {α : Type} (op : Nat → Nat → Bool → α → α → α)
    (f : Fin 256 → α) (i : Fin 256) :
    inverseClangLevels op f i =
      inverseScalarStep op 5 (inverseScalarStep op 4 (inverseScalarStep op 3 f)) i := by
  simp only [inverseClangLevels, clang_step_correct]
  rfl

end AVX2BF
