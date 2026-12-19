import ForwardNTT

/-!
# Byte spans of the forward butterfly accesses

Assume a live buffer of 256 two-byte coefficients and the contiguous access
widths below. Each pair of offsets describes one A and one B access in lane
order. The same spans are used for the in-place stores. These statements
model byte indices and flat 64-bit addresses. C pointer provenance, alignment
and the implementation of the intrinsics are outside the model.
-/

namespace AVX2BF

/-- Eight pairs of 32-byte accesses. The byte distance halves at each stage. -/
def headBases (s : Fin 4) : List (Nat × Nat) :=
  let d := 256 >>> s.val
  (List.range 8).map fun j =>
    let a := 2 * d * (32 * j / d) + (32 * j) % d
    (a, a + d)

/-- Bytes per pointer passed to the gather and scatter helpers. -/
def tailBytes : TailLayer → Nat
  | .l3 => 16
  | .l2 => 8
  | .l1 => 4

/-- A block has two coefficients per vector lane. Within a block, preserve
    the helper argument order, including the reversed product layout. -/
def tailBases (path : TailPath) (layer : TailLayer) : List (Nat × Nat) :=
  (List.range (128 / path.width)).flatMap fun block =>
    let start := 4 * path.width * block
    (groupOffsets path layer).map fun (a, b) => (start + 2 * a, start + 2 * b)

def laneBytes (xs : List Access) (a b : Access → Nat) : List (Nat × Nat) :=
  xs.flatMap fun x => [(2 * a x, 2 * b x), (2 * a x + 1, 2 * b x + 1)]

/-- Expand each contiguous access byte by byte. Require exact agreement
    with the reads and stores separately, and a partition of the buffer
    across both operands in each pass. -/
def ExactSpans (xs : List Access) (width : Nat) (bases : List (Nat × Nat)) : Prop :=
  let pairs := bases.flatMap fun (a, b) =>
    (List.range width).map fun i => (a + i, b + i)
  let bytes := pairs.flatMap fun (a, b) => [a, b]
  (∀ start ∈ bases.flatMap (fun (a, b) => [a, b]), start + width ≤ 512) ∧
  pairs = laneBytes xs Access.a Access.b ∧
  pairs = laneBytes xs Access.storeA Access.storeB ∧
  bytes.Nodup ∧ (∀ i : Fin 512, i.val ∈ bytes)

theorem head_byte_spans : ∀ s : Fin 4,
    ExactSpans (headSchedule s) 32 (headBases s) := by
  unfold ExactSpans
  native_decide

theorem tail_byte_spans (path : TailPath) (layer : TailLayer) :
    ExactSpans (vectorSchedule path layer) (tailBytes layer) (tailBases path layer) := by
  unfold ExactSpans
  cases path <;> cases layer <;> native_decide

/-- The final reduction reads and writes the same contiguous 32-byte
    vector per iteration, in increasing order. -/
theorem final_byte_spans :
    (List.range 16).flatMap (fun k => (List.range 32).map (fun i => 32*k+i)) =
      List.range 512 := by
  native_decide

/-- Every active byte has its mathematical address, even if the last byte
    of the buffer is the last representable address. -/
theorem byte_address_no_wrap {start width : Nat} (bound : start + width ≤ 512)
    (base : BitVec 64) (room : base.toNat + 512 ≤ 2 ^ 64)
    (i : Fin width) :
    (base + BitVec.ofNat 64 start + BitVec.ofNat 64 i.val).toNat =
      base.toNat + start + i.val ∧
    base.toNat + start + i.val < base.toNat + 512 := by
  have active := i.isLt
  simp only [BitVec.toNat_add, BitVec.toNat_ofNat]
  omega

theorem span_address_no_wrap {xs width bases} (h : ExactSpans xs width bases)
    (base : BitVec 64) (room : base.toNat + 512 ≤ 2 ^ 64)
    (start : Nat) (hs : start ∈ bases.flatMap (fun (a, b) => [a, b])) (i : Fin width) :
    (base + BitVec.ofNat 64 start + BitVec.ofNat 64 i.val).toNat =
      base.toNat + start + i.val ∧
    base.toNat + start + i.val < base.toNat + 512 :=
  byte_address_no_wrap (h.1 start hs) base room i

end AVX2BF
