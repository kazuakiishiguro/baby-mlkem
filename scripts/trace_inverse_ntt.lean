-- SPDX-License-Identifier: Apache-2.0
import InverseNTT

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

#eval show IO Unit from do
  for gcc in [false, true] do
    let cc := if gcc then "gcc" else "clang"
    for n in [:12] do
      let xs : Poly W16 := fun i => BitVec.ofNat 16 (fixture n i.val)
      let before := inverseBeforeFinal gcc xs
      let final := inverseFast gcc xs
      for i in List.finRange 256 do
        IO.println s!"{cc} {n} {i.val} {(xs i).toNat} {(before i).toInt} {(final i).toInt}"
