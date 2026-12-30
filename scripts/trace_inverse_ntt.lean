-- SPDX-License-Identifier: Apache-2.0
import CiphertextEncoding

open AVX2BF

/- Compare the exact signed words before scaling as well as the canonical
   output. The reduction schedule differs between the two compilers. -/
private def fixture (n i : Nat) : Nat :=
  match n with
  | 0 => 0
  | 1 => 3328
  | 2 => if i % 2 == 0 then 3328 else 0
  | 3 => i
  | 4 => if i == 0 then 1 else 0
  | 5 => if i == 255 then 3328 else 0
  | _ => ((i + n) ^ 3 + 701 * n * i + 17 * n) % 3329

private def message (n : Nat) : Message := fun i =>
  match n with
  | 0 => 0
  | 1 => 255
  | 2 => if i.val % 2 == 0 then 1 else 128
  | _ => BitVec.ofNat 8 (n * 131 + i.val * (17 + n) + i.val ^ 2)

private def emitBytes {n : Nat} (cc : String) (bytes : Fin n → BitVec 8) : IO Unit := do
  let fields := (List.finRange n).map fun i => toString (bytes i).toNat
  IO.println s!"{cc} {n} {String.intercalate " " fields}"

#eval show IO Unit from do
  for gcc in [false, true] do
    let cc := if gcc then "gcc" else "clang"
    for n in [:12] do
      let xs : Poly W16 := fun i => BitVec.ofNat 16 (fixture n i.val)
      let before := inverseBeforeFinal gcc xs
      let final := Vector.ofFn (inverseFast gcc xs)
      -- All ones in message 1 exercise the 8321 bound with two 3328 inputs.
      let a : Poly W16 := fun i => BitVec.ofNat 16 (fixture (if n == 1 then 1 else n + 1) i.val)
      let b : Poly W16 := fun i => BitVec.ofNat 16 (fixture (if n == 1 then 1 else n + 2) i.val)
      let msg := message n
      let u := Vector.ofFn (inverseAdd gcc xs a)
      let v := Vector.ofFn (inverseMessage gcc xs a msg)
      for i in List.finRange 256 do
        let add2 := finishSigned (final[i] + a i + b i)
        let sub := finishSigned (a i - final[i])
        IO.println s!"{cc} {n} {i.val} {(xs i).toNat} {(before i).toInt} {final[i].toInt} \
          {(a i).toNat} {(b i).toNat} {u[i].toInt} {add2.toInt} {sub.toInt}"
      emitBytes cc msg
      emitBytes cc (encode10 (fun i => compress10 u[i]))
      emitBytes cc (encode4 (!gcc) (fun i => compress4 v[i]))
