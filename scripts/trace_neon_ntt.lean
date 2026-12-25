-- SPDX-License-Identifier: Apache-2.0
import NEONNTT

open NEON

private def fixture (n i : Nat) : Nat :=
  match n with
  | 0 => 0
  | 1 => 3328
  | 2 => if i % 2 == 0 then 3328 else 0
  | 3 => i
  | 4 => if i == 0 then 1 else 0
  | 5 => if i == 255 then 3328 else 0
  | _ => ((i + n) ^ 3 + 701 * n * i + 17 * n) % 3329

/-- Emit all signed stage values and the final canonical output. -/
def main : IO Unit := do
  for inv in [false, true] do
    for n in [:12] do
      let xs : Poly W16 := fun i => BitVec.ofNat 16 (fixture n i.val)
      for s in List.finRange 7 do
        let layer := stages inv (vectorLane inv) xs (s.val + 1) s.isLt
        for i in List.finRange 256 do
          IO.println (layer i).toInt
      for i in List.finRange 256 do
        let v := stages inv (vectorLane inv) xs 7 (by decide) i
        let t := if inv then product v (root 0) else center v
        IO.println (canonical t).toInt
