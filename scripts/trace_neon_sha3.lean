-- SPDX-License-Identifier: Apache-2.0
import NEONKeccak

open NEON.Keccak

private def constants : List W := [
  0x0000000000000001, 0x0000000000008082, 0x800000000000808a,
  0x8000000080008000, 0x000000000000808b, 0x0000000080000001,
  0x8000000080008081, 0x8000000000008009, 0x000000000000008a,
  0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
  0x000000008000808b, 0x800000000000008b, 0x8000000000008089,
  0x8000000000008003, 0x8000000000008002, 0x8000000000000080,
  0x000000000000800a, 0x800000008000000a, 0x8000000080008081,
  0x8000000000008080, 0x0000000080000001, 0x8000000080008008]

/-- Materialize each scalar round before evaluating the next one. -/
private def permute (a : Array W) : Array W :=
  constants.foldl (fun state rc => Array.ofFn
    (scalarRound (fun i => state[i.val]!) rc)) a

private def init (fixture lane : Nat) : Array W :=
  Array.ofFn fun i : Fin 25 =>
    if fixture = 0 then 0 else
      BitVec.ofNat 64 ((fixture * 50 + i.val * 2 + lane + 1) * 0x9e3779b97f4a7c15)

def main : IO Unit := do
  for n in [:8] do
    let mut a := init n 0
    let mut b := init n 1
    for _ in [:4] do
      a := permute a
      b := permute b
      for i in [:25] do
        IO.println a[i]!.toNat
        IO.println b[i]!.toNat
