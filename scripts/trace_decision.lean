-- SPDX-License-Identifier: Apache-2.0
import DecisionSchedule
open Rejection

/- Public, deterministic functional fixtures. Only the model's input and
   result values cross the C boundary. -/
private def bytes (f : Nat → Nat) : Bytes := fun i => BitVec.ofNat 8 (f i)

private def emit (xs : List Byte) : IO Unit :=
  IO.println (String.intercalate " " (xs.map fun x => toString x.toNat))

def main : IO Unit := do
  for f in [0:6] do
    let a := bytes (fun i => 23 * i + f)
    let b := fun i => a i ^^^ (match f with
      | 0 => 0
      | 1 => if i == 0 then 1 else 0
      | 2 => if i == 1087 then 128 else 0
      | 3 => if i == 541 then 255 else 0
      | 4 => if i % 2 == 0 then 15 else 240
      | _ => 0)
    let k := bytes (fun i => 13 * i + 29 * f)
    let j := bytes (fun i => 255 - (17 * i + 11 * f) % 256)
    let d := (iterations (compareStep a b) 0 1088).1
    let run := decision a b k j 1088 32
    emit ((List.range 1088).map a)
    emit ((List.range 1088).map b)
    emit ((List.range 32).map k)
    emit ((List.range 32).map j)
    IO.println s!"{d.toNat} {(mask d).toNat}"
    emit run.1
