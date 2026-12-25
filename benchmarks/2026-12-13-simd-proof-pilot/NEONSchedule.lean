import Std

/-!
# AArch64 NEON forward and inverse NTT schedules

The scalar specification numbers butterflies in loop order. The vector model
starts at each physical store slot and follows the packing operations back to
the two input coefficients and the corresponding ZETA index. Each of the 16
vector operations per stage loads both operands before either store.

All addresses count int16_t coefficients. The checks concern the finite C
schedule model. They assume the stated lane semantics of the NEON intrinsics.
-/

namespace NEON

structure Access where
  a : Nat
  b : Nat
  zeta : Nat
  deriving DecidableEq

/-- Stage zero has distance 128 forward and distance 2 inverse. -/
def distance (inverse : Bool) (s : Fin 7) : Nat :=
  if inverse then 2 ^ (s.val + 1) else 2 ^ (7 - s.val)

/-- Scalar butterfly producing output i. The forward root counter starts
    at 1 and increases. The inverse counter starts at 127 and decreases. -/
def site (inverse : Bool) (s : Fin 7) (i : Fin 256) : Access :=
  let d := distance inverse s
  let group := i.val / (2 * d)
  let a := 2 * d * group + i.val % d
  let z := if inverse then (127 >>> s.val) - group else 2 ^ s.val + group
  ⟨a, a + d, z⟩

theorem valid_sites : ∀ inverse s i,
    let p := site inverse s i
    p.a < 256 ∧ p.b < 256 ∧ p.a < p.b ∧ 1 ≤ p.zeta ∧ p.zeta ≤ 127 ∧
    (i.val = p.a ∨ i.val = p.b) := by
  native_decide

theorem paired_sites : ∀ inverse s i,
    let p := site inverse s i
    site inverse s ⟨p.a, (valid_sites inverse s i).1⟩ = p ∧
    site inverse s ⟨p.b, (valid_sites inverse s i).2.1⟩ = p := by
  native_decide

/-- Dividing this ordinal by eight gives the vector operation, with the
    remainder selecting the butterfly lane inside that operation. -/
def ordinal (inverse : Bool) (s : Fin 7) (i : Fin 256) : Nat :=
  let d := distance inverse s
  i.val / (2 * d) * d + i.val % d

structure Store where
  dst : Nat
  lane : Nat
  low : Bool
  reads : Access
  deriving DecidableEq

/-- The two eight-element stores of neon_wide_stage, in memory order.
    Each group consists of len / 8 vector operations. -/
def wideStore (inverse : Bool) (len block slot : Nat) : Store :=
  let first := 256 / (2 * len)
  let i := block / (len / 8)
  let j := 8 * (block % (len / 8))
  let k := if inverse then 2 * first - 1 - i else first + i
  let p := 2 * len * i
  let lane := slot % 8
  let a := p + j + lane
  let dst := if slot < 8 then p + j + lane else p + j + len + lane
  ⟨dst, lane, decide (slot < 8), ⟨a, a + len, k⟩⟩

/-- neon_short_stage at distance four. The low/high halves of x and y
    supply the two operands. Each output register recombines the matching
    halves of the two results. Each root is duplicated four times. -/
def short4Store (inverse : Bool) (i slot : Nat) : Store :=
  let lane := 4 * (slot / 8) + slot % 4
  let a := i + 8 * (lane / 4) + lane % 4
  let k := if inverse then 63 - i / 8 else 32 + i / 8
  let z := if inverse then k - lane / 4 else k + lane / 4
  ⟨i + slot, lane, decide (slot % 8 < 4), ⟨a, a + 4, z⟩⟩

/-- neon_short_stage at distance two. ZIP1/ZIP2 interleave 32-bit words
    from the two outputs. Trace the selected lane through UZP1/UZP2, keeping
    both 16-bit halves of each word. The inverse reverses the four loaded
    roots before ZIP duplicates each one into a pair of adjacent lanes. -/
def short2Store (inverse : Bool) (i slot : Nat) : Store :=
  let word := slot / 2
  let lane := 2 * (word / 2) + slot % 2
  let a := i + 4 * (lane / 2) + lane % 2
  let base := if inverse then 124 - i / 4 else 64 + i / 4
  let offset := if inverse then 3 - lane / 2 else lane / 2
  ⟨i + slot, lane, decide (word % 2 = 0), ⟨a, a + 2, base + offset⟩⟩

def vectorStores (inverse : Bool) (s : Fin 7) (block : Fin 16) : List Store :=
  let len := if inverse then 2 <<< s.val else 128 >>> s.val
  (List.range 16).map fun slot =>
    if len = 4 then short4Store inverse (16 * block.val) slot
    else if len = 2 then short2Store inverse (16 * block.val) slot
    else wideStore inverse len block.val slot

/-- Every coefficient has exactly one writer in its designated vector and
    none elsewhere. Check both input addresses, the root, the lane and the
    destination half against the scalar specification for every store. -/
theorem vector_partition : ∀ (inverse : Bool) (s : Fin 7) (i : Fin 256),
    let n := ordinal inverse s i
    let p := site inverse s i
    n / 8 < 16 ∧ ∀ block : Fin 16,
      ((vectorStores inverse s block).filter fun w => w.dst == i.val) =
        if block.val = n / 8 then [⟨i.val, n % 8, i.val == p.a, p⟩] else [] := by
  native_decide

/-- Both operands belong to the same vector and lane as the output.
    By vector_partition no earlier store can have overwritten either. -/
theorem same_owner : ∀ inverse s i,
    let p := site inverse s i
    ordinal inverse s ⟨p.a, (valid_sites inverse s i).1⟩ = ordinal inverse s i ∧
    ordinal inverse s ⟨p.b, (valid_sites inverse s i).2.1⟩ = ordinal inverse s i := by
  native_decide

/-- The final forward canonicalization and inverse scaling loops both
    load and store the same 32 consecutive vectors of eight coefficients. -/
theorem final_partition : ∀ (i : Fin 256) (block : Fin 32),
    (((List.range 8).map fun lane => 8 * block.val + lane).filter fun j => j == i.val) =
      if block.val = i.val / 8 then [i.val] else [] := by
  native_decide

end NEON
