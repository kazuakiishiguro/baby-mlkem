-- SPDX-License-Identifier: Apache-2.0
import Std

/-!
The paired Keccak-f[1600] kernel in keccakf2_neon. Each register holds
one word from each of two independent states. This model assumes per-lane
EOR3, RAX1, XAR and BCAX semantics. The specification uses a separate
scalar state, the inverse π map, left rotations and the χ equation.
-/

namespace NEON
namespace Keccak

abbrev W := BitVec 64
abbrev State := Fin 25 → W
abbrev Pair := Fin 25 → Fin 2 → W

def project (a : Pair) (lane : Fin 2) : State := fun i => a i lane

def pos (x y : Nat) : Fin 25 := ⟨x % 5 + 5 * (y % 5), by omega⟩
def neighbor (i : Fin 25) (n : Nat) := pos (i.val % 5 + n) (i.val / 5)

/- Scalar reference. The ρ offsets are in source order x + 5y.
   π sends (x,y) to (y,2x+3y), with coordinates modulo five. -/
def rho (i : Fin 25) : Nat :=
  #[0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39,
    41, 45, 15, 21, 8, 18, 2, 61, 56, 14][i.val]!

def unpi (i : Fin 25) : Fin 25 :=
  pos (i.val % 5 + 3 * (i.val / 5)) (i.val % 5)

def parity (a : State) (x : Nat) : W :=
  a (pos x 0) ^^^ a (pos x 1) ^^^ a (pos x 2) ^^^ a (pos x 3) ^^^ a (pos x 4)

def theta (a : State) (i : Fin 25) : W :=
  let x := i.val % 5
  a i ^^^ (parity a (x + 4) ^^^ (parity a (x + 1)).rotateLeft 1)

def shuffled (a : State) (i : Fin 25) : W :=
  (theta a (unpi i)).rotateLeft (rho (unpi i))

def scalarRound (a : State) (rc : W) : State := fun i =>
  let b := shuffled a
  let t := b i ^^^ (~~~(b (neighbor i 1)) &&& b (neighbor i 2))
  if i.val = 0 then t ^^^ rc else t

/- The explicit RHO_PI(source, rotation) assignments in destination order. -/
def schedule (i : Fin 25) : Nat × Nat :=
  #[(0, 0), (6, 44), (12, 43), (18, 21), (24, 14),
    (3, 28), (9, 20), (10, 3), (16, 45), (22, 61),
    (1, 1), (7, 6), (13, 25), (19, 8), (20, 18),
    (4, 27), (5, 36), (11, 10), (17, 15), (23, 56),
    (2, 62), (8, 55), (14, 39), (15, 41), (21, 2)][i.val]!

theorem wiring : ∀ i : Fin 25, schedule i = ((unpi i).val, rho (unpi i)) ∧
    rho (unpi i) < 64 ∧ pos ((unpi i).val / 5)
      (2 * ((unpi i).val % 5) + 3 * ((unpi i).val / 5)) = i := by
  native_decide

def xar (x y : W) (r : Nat) : W :=
  if r = 0 then x ^^^ y else (x ^^^ y).rotateRight (64 - r)

theorem xar_ok (x y : W) (r : Nat) (hr : r < 64) :
    xar x y r = (x ^^^ y).rotateLeft r := by
  unfold xar
  split
  · subst r
    rw [BitVec.rotateLeft_def, BitVec.ushiftRight_eq_zero (by decide)]
    simp
  · rw [BitVec.rotateRight_def, BitVec.rotateLeft_def,
        Nat.mod_eq_of_lt hr, Nat.mod_eq_of_lt (show 64 - r < 64 by omega),
        show 64 - (64 - r) = r by omega, BitVec.or_comm]

def eor3 (x y z : W) := x ^^^ y ^^^ z
def rax1 (x y : W) := x ^^^ y.rotateLeft 1
def bcax (x y z : W) := x ^^^ (y &&& (~~~z))

def column (a : Pair) (x : Nat) (l : Fin 2) : W :=
  eor3 (eor3 (a (pos x 0) l) (a (pos x 1) l) (a (pos x 2) l))
       (a (pos x 3) l) (a (pos x 4) l)

def packedB (a : Pair) : Pair := fun i l =>
  let (src, r) := schedule i
  let x := src % 5
  let d := rax1 (column a (x + 4) l) (column a (x + 1) l)
  xar (a ⟨src % 25, Nat.mod_lt _ (by decide)⟩ l) d r

def pairRound (a : Pair) (rc : W) : Pair := fun i l =>
  let b := packedB a
  let t := bcax (b i l) (b (neighbor i 2) l) (b (neighbor i 1) l)
  if i.val = 0 then t ^^^ rc else t

theorem shuffle_lane (a : Pair) (l : Fin 2) (i : Fin 25) :
    packedB a i l = shuffled (project a l) i := by
  simp only [packedB, (wiring i).1, Nat.mod_eq_of_lt (unpi i).isLt,
             xar_ok _ _ _ (wiring i).2.1]
  rfl

theorem round_lane (a : Pair) (l : Fin 2) (rc : W) :
    project (pairRound a rc) l = scalarRound (project a l) rc := by
  funext i
  change pairRound a rc i l = _
  simp only [pairRound, bcax, shuffle_lane, scalarRound, BitVec.and_comm]

/-- Includes all 24 rounds and repeated permutations for SHAKE refills.
    The equality holds for either lane with arbitrary data in the other. -/
theorem rounds_lane (a : Pair) (l : Fin 2) (constants : List W) :
    project (constants.foldl pairRound a) l =
      constants.foldl scalarRound (project a l) := by
  induction constants generalizing a with
  | nil => rfl
  | cons rc rest ih => rw [List.foldl_cons, List.foldl_cons, ih, round_lane]

/- SHAKE128 matrix entries use adjacent indices (0,1), …, (6,7).
   SHAKE256 noise uses nonces (0,3), (1,4) and (2,5). The first four
   words are the 32-byte seed, loaded little-endian into both lanes. -/
inductive Job where
  | matrix (pair : Fin 4)
  | noise (i : Fin 3)
  deriving DecidableEq

def rateBytes : Job → Nat
  | .matrix _ => 168
  | .noise _ => 136

def suffixBytes (j : Job) (l : Fin 2) : List Nat :=
  match j with
  | .matrix p =>
    let k := 2 * p.val + l.val
    [k / 3, k % 3, 0x1f]
  | .noise i => [i.val + 3 * l.val, 0x1f]

/-- Scalar SHAKE domain byte and final bit, in little-endian word order.
    These bytes are only used at positions following the seed. -/
def padWord (j : Job) (l : Fin 2) (i : Fin 25) : W :=
  BitVec.ofNat 64 ((List.range 8).foldl (fun acc b =>
    let n := 8 * i.val + b
    let byte := if n + 1 = rateBytes j then 0x80
      else ((suffixBytes j l)[n - 32]?).getD 0
    acc + (byte <<< (8 * b))) 0)

def packedPad (j : Job) (l : Fin 2) (i : Fin 25) : W :=
  match j with
  | .matrix p =>
    let k := 2 * p.val + l.val
    if i.val = 4 then BitVec.ofNat 64 (k / 3 ||| ((k % 3) <<< 8) ||| (0x1f <<< 16))
    else if i.val = 20 then 1 <<< 63 else 0
  | .noise n =>
    if i.val = 4 then BitVec.ofNat 64 (0x1f00 + n.val + 3 * l.val)
    else if i.val = 16 then 1 <<< 63 else 0

theorem padding (j : Job) (l : Fin 2) (i : Fin 25) (hi : 4 ≤ i.val) :
    packedPad j l i = padWord j l i := by
  cases j with
  | matrix p =>
    exact (by native_decide : ∀ (p : Fin 4) (l : Fin 2) (i : Fin 25), 4 ≤ i.val →
      packedPad (.matrix p) l i = padWord (.matrix p) l i) p l i hi
  | noise n =>
    exact (by native_decide : ∀ (n : Fin 3) (l : Fin 2) (i : Fin 25), 4 ≤ i.val →
      packedPad (.noise n) l i = padWord (.noise n) l i) n l i hi

def initial (seed : Fin 4 → W) (pad : Fin 25 → W) : State :=
  fun i => if h : i.val < 4 then seed ⟨i.val, h⟩ else pad i

def packedInit (seed : Fin 4 → W) (j : Job) : Pair :=
  fun i l => initial seed (packedPad j l) i

/-- UZP1/UZP2 split each consecutive pair of registers by lane. The
    SHAKE128 block also has a final unpaired word in register 20. -/
def extract (a : Pair) (l : Fin 2) (i : Fin 21) : W :=
  if i.val = 20 then a 20 l else
    let base := 2 * (i.val / 2)
    let pair := (a ⟨base, by omega⟩ l, a ⟨base + 1, by omega⟩ l)
    if i.val % 2 = 0 then pair.1 else pair.2

theorem extract_lane (a : Pair) (l : Fin 2) (i : Fin 21) :
    extract a l i = project a l ⟨i.val, by omega⟩ := by
  unfold extract project
  split
  · congr 2
    apply Fin.ext
    change 20 = i.val
    omega
  · simp only
    split <;> congr 2 <;> omega

/-- At any permutation boundary, including later SHAKE128 blocks,
    extraction gives the same words as a single scalar stream. -/
theorem shake_lane (seed : Fin 4 → W) (j : Job) (l : Fin 2)
    (constants : List W) (i : Fin 21) :
    extract (constants.foldl pairRound (packedInit seed j)) l i =
      constants.foldl scalarRound (initial seed (padWord j l)) ⟨i.val, by omega⟩ := by
  have h : project (packedInit seed j) l = initial seed (padWord j l) := by
    funext k
    unfold project packedInit initial
    split
    · rfl
    · exact padding j l k (by omega)
  rw [extract_lane, rounds_lane, h]

end Keccak
end NEON
