import Std.Tactic.BVDecide

/-!
# M3g: AVX2 forward tail schedules

The scalar loop uses distances 8, 4, 2 for L3, L2, L1. The AVX2 product
processes 16 pairs per vector in `ntt_tail_mont_lazy_raw_avx2`. With
`MLKEM_AVX2_REUSE_INV_FORWARD_TAIL`, it reverses groups of adjacent lanes to
use the dense inverse table. The 32-bit `ntt_tail_avx2` benchmark processes
eight pairs per vector.

The theorems compare finite models. Running this file emits the AVX2 model
in physical lane order for comparison with a separately instrumented C run.
All indices count coefficients or scalar ZETA entries, starting at zero.
-/

namespace AVX2BF

inductive TailPath where
  | normal | reversed | benchmark

inductive TailLayer where
  | l3 | l2 | l1

def TailLayer.log2len : TailLayer → Nat
  | .l3 => 3
  | .l2 => 2
  | .l1 => 1

def TailPath.width : TailPath → Nat
  | .benchmark => 8
  | _ => 16

structure Access where
  a : Nat
  b : Nat
  zeta : Nat
  storeA : Nat
  storeB : Nat
  deriving DecidableEq

/-- Scalar forward NTT. The loop enters these layers with k = 16, 32, 64. -/
def scalarSchedule (layer : TailLayer) : List Access :=
  let d := 2 ^ layer.log2len
  let groups := 128 / d
  (List.range groups).flatMap fun k =>
    (List.range d).map fun i =>
      let a := 2 * d * k + i
      ⟨a, a + d, groups + k, a, a + d⟩

/-- Argument offsets for the two gather helpers and matching scatters,
    in units of int16_t. Each argument supplies 8, 4 or 2 consecutive lanes. -/
def groupOffsets (path : TailPath) (layer : TailLayer) : List (Nat × Nat) :=
  let forward := match layer with
    | .l3 => [(0, 8), (16, 24)]
    | .l2 => [(0, 4), (8, 12), (16, 20), (24, 28)]
    | .l1 => [(0, 2), (4, 6), (8, 10), (12, 14),
              (16, 18), (20, 22), (24, 26), (28, 30)]
  match path with
  | .normal => forward
  | .reversed => forward.reverse
  | .benchmark => forward.take (forward.length / 2)

/-- Decode each table lane to a scalar ZETA index independently of the
    gather offsets. The reused table has eight rows per inverse level. -/
def tableIndex (path : TailPath) (layer : TailLayer) (block lane : Nat) : Nat :=
  let level := 3 - layer.log2len
  match path with
  | .normal => (16 <<< level) + block * (2 <<< level) + lane / (8 >>> level)
  | .benchmark => (16 <<< level) + block * (1 <<< level) + lane / (8 >>> level)
  | .reversed =>
    let row := 23 - 8 * level - block
    let inv := row / 8
    (127 >>> inv) - (row % 8) * (8 >>> inv) - lane / (2 <<< inv)

/-- Each store helper writes the sum and difference to the corresponding
    gathered addresses. The C trace checks both destinations separately. -/
def vectorSchedule (path : TailPath) (layer : TailLayer) : List Access :=
  let d := 2 ^ layer.log2len
  (List.range (128 / path.width)).flatMap fun block =>
    let start := 2 * path.width * block
    (groupOffsets path layer).zipIdx.flatMap fun ((a, b), g) =>
      (List.range d).map fun i =>
        let zeta := tableIndex path layer block (g * d + i)
        ⟨start + a + i, start + b + i, zeta, start + a + i, start + b + i⟩

/-- Reorder only the scalar groups inside a 16-lane vector for the reused
    inverse table. Within each group the lane order stays unchanged. -/
def scalarInLaneOrder (path : TailPath) (layer : TailLayer) : List Access :=
  let scalar := scalarSchedule layer
  match path with
  | .reversed =>
    let d := 2 ^ layer.log2len
    (List.range 8).flatMap fun block =>
      (List.range (16 / d)).reverse.flatMap fun g =>
        (scalar.drop (16 * block + g * d)).take d
  | _ => scalar

/-- Exact equality includes both reads, the scalar root index and both stores. -/
theorem exact_schedule (path : TailPath) (layer : TailLayer) :
    vectorSchedule path layer = scalarInLaneOrder path layer := by
  cases path <;> cases layer <;> native_decide

def coverOnce (xs : List Access) : Bool :=
  (List.range 256).all fun j =>
    (xs.filter fun x => x.a == j || x.b == j).length == 1

theorem cover_all (path : TailPath) (layer : TailLayer) :
    coverOnce (vectorSchedule path layer) = true := by
  cases path <;> cases layer <;> native_decide

theorem distinct_all (path : TailPath) (layer : TailLayer) :
    (vectorSchedule path layer).all (fun x => x.a != x.b) = true := by
  cases path <;> cases layer <;> native_decide

theorem counts (path : TailPath) (layer : TailLayer) :
    (vectorSchedule path layer).length = 128 := by
  cases path <;> cases layer <;> native_decide

/-- The former L1 mapping uses L3 addresses. It still covers every coefficient. -/
theorem reject_old_l1 :
    let old := List.zipWith (fun x y : Access => { x with zeta := y.zeta })
      (vectorSchedule .benchmark .l3) (vectorSchedule .benchmark .l1)
    coverOnce old = true ∧ old ≠ scalarInLaneOrder .benchmark .l1 := by
  native_decide

/-- Exchange two distinct L1 roots while preserving every address. -/
theorem reject_swapped_twiddle :
    let swapped := (vectorSchedule .benchmark .l1).map fun x =>
      { x with zeta := if x.zeta = 64 then 65 else if x.zeta = 65 then 64 else x.zeta }
    swapped ≠ scalarInLaneOrder .benchmark .l1 := by
  native_decide

end AVX2BF

open AVX2BF

/-- Emit path, layer, block, lane, a, b, scalar ZETA index, store A, store B. -/
def main : IO Unit := do
  for (name, path) in [("normal", TailPath.normal), ("reversed", .reversed),
                       ("benchmark", .benchmark)] do
    for layer in [TailLayer.l3, .l2, .l1] do
      for (x, n) in (vectorSchedule path layer).zipIdx do
        let block := n / path.width
        let lane := n % path.width
        IO.println s!"{name} {layer.log2len} {block} {lane} {x.a} {x.b} {x.zeta} {x.storeA} {x.storeB}"
