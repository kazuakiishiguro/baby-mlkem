import ForwardNTT
import InverseLanes

/-!
# AVX2 forward register schedule

Reuse the symbolic lanes and x86 shuffle semantics of the inverse model.
A block reads four 8-word groups and writes two vectors. All intermediate
butterflies are in registers. Compare the entire expression tree at each
destination with three successive scalar stages, including the root indices.
-/

namespace AVX2BF.ForwardFused

open InvLanes

def productPair (path : TailPath) (layer : TailLayer) (block : Fin 8)
    (a b : Reg) (sum : Bool) : Reg := fun j =>
  .butterfly (7 - layer.log2len) (tableIndex path layer block.val j.val)
    sum (a j) (b j)

def blockOutput (rev : Bool) (block : Fin 8) (offset : Fin 32) : Wire :=
  let path := if rev then TailPath.reversed else .normal
  let load := fun (upper : Bool) (j : Fin 16) =>
    let first := (j.val < 8) != rev
    let k := 32 * block.val + (if first then 0 else 16) +
             (if upper then 8 else 0) + j.val % 8
    Wire.input ⟨k, by unfold k; split <;> split <;> omega⟩
  let d8 := productPair path .l3 block (load false) (load true)
  let d4 := productPair path .l2 block
    (unpack (d8 (!rev)) (d8 rev) true false) (unpack (d8 (!rev)) (d8 rev) true true)
  let lo := unpack (d4 (!rev)) (d4 rev) true false
  let hi := unpack (d4 (!rev)) (d4 rev) true true
  let d2 := productPair path .l1 block (shuffle32 lo hi 0x88) (shuffle32 lo hi 0xdd)
  let lo := unpack (d2 true) (d2 false) false false
  let hi := unpack (d2 true) (d2 false) false true
  let out := if rev then
      let x := shuffle32 hi hi 0x4e
      let y := shuffle32 lo lo 0x4e
      if offset.val < 16 then permute128 x y 0x31 (by decide)
      else permute128 x y 0x20 (by decide)
    else
      if offset.val < 16 then permute128 lo hi 0x20 (by decide)
      else permute128 lo hi 0x31 (by decide)
  out ⟨offset.val % 16, by omega⟩

def output (rev : Bool) (i : Fin 256) : Wire :=
  blockOutput rev ⟨i.val / 32, by omega⟩ ⟨i.val % 32, by omega⟩

def treeStep (s : Fin 7) (xs : Poly Wire) (i : Fin 256) : Wire :=
  let p := site s i
  let h := valid_sites s i
  .butterfly s.val p.zeta (i.val == p.a)
    (xs ⟨p.a, h.1⟩) (xs ⟨p.b, h.2.1⟩)

theorem wiring : ∀ (rev : Bool) (i : Fin 256),
    output rev i = treeStep 6 (treeStep 5 (treeStep 4 Wire.input)) i := by
  native_decide

def lane (_stage z : Nat) (sum : Bool) (a b : W16) : W16 :=
  if h : z - 1 < shippedTwiddles.length then
    lazyLane a b shippedTwiddles[z - 1] sum
  else 0

def evaluate (xs : Poly W16) (ts : Poly Wire) : Poly W16 :=
  fun i => (ts i).eval lane xs

theorem eval_step (s : Fin 7) (xs : Poly W16) (ts : Poly Wire) :
    evaluate xs (treeStep s ts) = step lazyLane s (evaluate xs ts) := by
  funext i
  have hz : (site s i).zeta - 1 < shippedTwiddles.length := by
    rw [shipped_factors_ok.1]
    have := (valid_sites s i).2.2.2.2.1
    omega
  simp only [evaluate, treeStep, Wire.eval, lane, hz, ↓reduceDIte, step]

/-- Each input of the three stages belongs to this same block. Thus
    stores to earlier blocks cannot affect any later block's inputs. -/
theorem local_reads : ∀ (s : Fin 7) (i : Fin 256), 4 ≤ s.val →
    (site s i).a / 32 = i.val / 32 ∧ (site s i).b / 32 = i.val / 32 := by
  native_decide

theorem correct (rev : Bool) (xs : Poly W16)
    (hin : ∀ i, 0 ≤ (xs i).toInt ∧ (xs i).toInt < 3329) (i : Fin 256) :
    let head := stages lazyLane xs 4 (by decide)
    (canonicalize (evaluate head (output rev) i)).toInt =
      stages scalarLane (fun j => (xs j).toInt) 7 (by decide) i := by
  rw [funext (wiring rev), ← (forward_correct xs hin i).2.2]
  simp only [eval_step]
  rfl

end AVX2BF.ForwardFused
