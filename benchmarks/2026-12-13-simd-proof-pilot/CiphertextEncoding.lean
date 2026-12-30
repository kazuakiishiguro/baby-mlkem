-- SPDX-License-Identifier: Apache-2.0
import InverseFinish

/-!
# AVX2 ciphertext compression and byte encoding

The scalar specification rounds to the nearest integer, reduces to d bits
and concatenates the results in order, least significant bits first.
The AVX2 models work backwards from each byte store to the register lanes.
-/
namespace AVX2BF

def compressRef (d : Nat) (x : Int) : BitVec d :=
  BitVec.ofNat d ((x.toNat * 2^d + 1664) / 3329)

/-- VPMULHRSW retains bits 15 through 30 after adding the rounding bit. -/
def mulhrs (a b : W16) : W16 :=
  BitVec.truncate 16 ((sx a * sx b + 16384) >>> 15)

def compress4 (x : W16) : BitVec 4 :=
  BitVec.truncate 4 (mulhrs (mulhi x 20159) 512 &&& 15)

def compress10 (x : W16) : BitVec 10 :=
  let low := mullo x (20159 <<< 3)
  let high := mulhi (x <<< 3) 20159
  let mask : W16 := if BitVec.slt (low ^^^ 32768) ((x + 15) ^^^ 32768) then -1 else 0
  BitVec.truncate 10 (mulhrs (high - (mask >>> 15)) 4096 &&& 1023)

theorem compress_lanes : ∀ x : W16, 0 ≤ x.toInt → x.toInt < 3329 →
    compress4 x = compressRef 4 x.toInt ∧ compress10 x = compressRef 10 x.toInt := by
  native_decide

/-- PACKUSWB, PMADDUBSW with byte weights 1,16, then PACKUSWB. -/
def pack4 (a b : BitVec 4) : BitVec 8 :=
  let u := min a.toNat 255
  let v := min b.toNat 255
  let sum := min (u + 16 * v) 32767
  BitVec.ofNat 8 (min sum 255)

theorem pack4_ok : ∀ a b : BitVec 4, pack4 a b = b ++ a := by
  decide +kernel

/-- PACKUSWB interleaves the two inputs in 128-bit halves. Keep the
    register number when there are two independent packs. -/
def packSource (k : Nat) : Nat :=
  32 * (k / 32) + 16 * (k / 8 % 2) + 8 * (k / 16 % 2) + k % 8

/-- Select a pair of bytes for PMADDUBSW. Clang permutes four qwords
    with 0xd8 before the 128-bit pack. The 64-word path packs again
    before the final eight-dword permutation. -/
def d4Pair (fused : Bool) (j : Nat) : Nat :=
  if fused then
    4 * ((0xd8 >>> (2 * (j % 16 / 4))) % 4) + j % 4
  else
    let lane := [0,4,1,5,2,6,3,7].getD (j % 32 / 4) 0
    packSource (4 * lane + j % 4)

def d4Source (fused : Bool) (j k : Nat) : Nat :=
  let base := if fused then 128 * (j / 64) + 32 * (j % 64 / 16) else 64 * (j / 32)
  base + packSource (2 * d4Pair fused j + k)

theorem d4_sites : ∀ (fused : Bool) (j : Fin 128),
    d4Source fused j.val 0 = 2 * j.val ∧
    d4Source fused j.val 1 = 2 * j.val + 1 ∧ 2 * j.val + 1 < 256 := by
  set_option maxHeartbeats 2000000 in decide +kernel

def encode4 (fused : Bool) (x : Poly (BitVec 4)) (j : Fin 128) : BitVec 8 :=
  pack4 (x (Fin.ofNat 256 (d4Source fused j.val 0)))
        (x (Fin.ofNat 256 (d4Source fused j.val 1)))

def byte4 (x : Poly (BitVec 4)) (j : Fin 128) : BitVec 8 :=
  x (Fin.ofNat 256 (2 * j.val + 1)) ++ x (Fin.ofNat 256 (2 * j.val))

theorem encode4_correct (fused : Bool) (x : Poly (BitVec 4)) (j : Fin 128) :
    encode4 fused x j = byte4 x j := by
  obtain ⟨ha, hb, _⟩ := d4_sites fused j
  unfold encode4 byte4
  rw [ha, hb, pack4_ok]

/-- VPMADDWD forms two 20-bit integers. VPSLLVD shifts only the
    even dword by 12. VPSRLQ joins the two fields in the low 40 bits. -/
def pack10 (a b c d : BitVec 10) : BitVec 64 :=
  let pair := fun (x y : BitVec 10) => x.zeroExtend 32 + y.zeroExtend 32 * 1024
  ((pair c d) ++ (pair a b <<< 12)) >>> 12

theorem pack10_ok (a b c d : BitVec 10) :
    pack10 a b c d = (d ++ c ++ b ++ a).zeroExtend 64 := by
  unfold pack10
  bv_decide

/-- PSHUFB mask in increasing byte order. The entries with the high bit
    set produce zero. PBLENDW 0xe0 selects words 5–7 of the high half.
    The last store uses bytes 0–3 of that same half. -/
def d10Site (j : Nat) : Option (Nat × Nat) :=
  let mask := [0,1,2,3,4,8,9,10,11,12,255,255,255,255,255,255,
               9,10,11,12,255,255,255,255,255,255,0,1,2,3,4,8]
  let k := j % 20
  let pos := if k < 16 then
               if (0xe0 : Nat).testBit (k / 2) then 16 + k else k
             else 16 + (k - 16)
  let idx := mask.getD pos 255
  if idx ≥ 128 then none
  else some (16 * (j / 20) + 8 * (pos / 16) + 4 * (idx / 8), idx % 8)

theorem d10_sites : ∀ j : Fin 320,
    d10Site j.val = some (4 * (j.val / 5), j.val % 5) ∧
    4 * (j.val / 5) + 3 < 256 := by
  set_option maxHeartbeats 2000000 in decide +kernel

def encode10 (x : Poly (BitVec 10)) (j : Fin 320) : BitVec 8 :=
  match d10Site j.val with
  | none => 0
  | some (i, k) =>
    let chunk := pack10 (x (Fin.ofNat 256 i)) (x (Fin.ofNat 256 (i + 1)))
      (x (Fin.ofNat 256 (i + 2))) (x (Fin.ofNat 256 (i + 3)))
    BitVec.truncate 8 (chunk >>> (8 * k))

def byte10 (x : Poly (BitVec 10)) (j : Fin 320) : BitVec 8 :=
  let i := 4 * (j.val / 5)
  let chunk := x (Fin.ofNat 256 (i + 3)) ++ x (Fin.ofNat 256 (i + 2)) ++
    x (Fin.ofNat 256 (i + 1)) ++ x (Fin.ofNat 256 i)
  BitVec.truncate 8 (chunk.zeroExtend 64 >>> (8 * (j.val % 5)))

theorem encode10_correct (x : Poly (BitVec 10)) (j : Fin 320) :
    encode10 x j = byte10 x j := by
  unfold encode10
  rw [(d10_sites j).1]
  simp only [pack10_ok, byte10]

/-- Compose the complete inverse, addition, compression and byte layout.
    Quantification over the input polynomials covers each of the three u
    components independently. -/
theorem inverse_encode10_correct (gcc : Bool) (xs noise : Poly W16)
    (hx : CanonicalPoly xs) (hn : CanonicalPoly noise) (j : Fin 320) :
    encode10 (fun i => compress10 (inverseAdd gcc xs noise i)) j =
      byte10 (fun i => compressRef 10 (inverseAddRef xs noise i)) j := by
  rw [encode10_correct]
  congr 1
  funext i
  have he := inverse_add_correct gcc xs noise hx hn i
  rw [← he]
  apply (compress_lanes _ _ _).2
  all_goals rw [he]; unfold inverseAddRef; omega

theorem inverse_encode4_correct (gcc : Bool) (xs noise : Poly W16) (msg : Message)
    (hx : CanonicalPoly xs) (hn : CanonicalPoly noise) (j : Fin 128) :
    encode4 (!gcc) (fun i => compress4 (inverseMessage gcc xs noise msg i)) j =
      byte4 (fun i => compressRef 4 (inverseMessageRef xs noise msg i)) j := by
  rw [encode4_correct]
  congr 1
  funext i
  have he := inverse_message_correct gcc xs noise msg hx hn i
  rw [← he]
  apply (compress_lanes _ _ _).1
  all_goals rw [he]; unfold inverseMessageRef; omega

#print axioms inverse_encode10_correct
#print axioms inverse_encode4_correct

end AVX2BF
