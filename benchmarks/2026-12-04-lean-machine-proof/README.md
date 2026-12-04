# Machine-code equivalence proofs without NoCompiler (2026-12-04)

The question this answers: the NoCompiler route could prove algebraic rewrites
but rejected the pair that actually saves cycles (the 40-bit reciprocal) and
rejected hand-written bodies with a different instruction schedule.  Can the
same goal be reached **without NoCompiler**?

Yes.  [`MachineEquiv.lean`](MachineEquiv.lean) models the RV64 subset the two
pairs use directly in Lean — a register file and the instructions, each with the
semantics the ISA manual gives — transcribes both programs of each pair from
their assembled bytes (see [`decoded/`](decoded/)), and discharges equivalence
with `bv_decide`, Lean's own bit-blasting tactic.  It imports only
`Std.Tactic.BVDecide`, no NoCompiler module.

## Results

| theorem | file | pair | statement | proof |
|---|---|---|---|---|
| `d10_machine_equiv` | `MachineEquiv.lean` (RV64) | clang's `compress_coeff_d10` body vs a hand-written body whose tail is `srli 29; andi 1023` instead of `slli 25; srli 54` | equal for **every** 64-bit input | `bv_decide`, seconds |
| `reduce_machine_equiv` | `MachineEquiv.lean` (RV64) | 32-bit reciprocal plus fixup (15 instructions) vs 40-bit reciprocal without fixup (11 instructions) | equal for **`x < 11075585`** | `bv_decide` with `acNf := true`, ~20 s |
| `reduce_x64_equiv` | `MachineX64.lean` (x86-64) | the **shipped x86-64 body** of `mod_q_reduce_ntt_u32` (`imull/shrl/leal/addl/cmovnsl`) vs the reciprocal form (`imulq/shrq/imull/addl`) | equal `int16` result for **`x < 11075585`** | `bv_decide` with `acNf := true`, ~20 s |

Both were rejected by NoCompiler's relational checker in the 2026-12-04 study
(the first because the normal forms of the two tails were kept apart, the second
because the two quotients differ and only the results agree).  `#print axioms`
shows `propext`, `Classical.choice`, `Quot.sound` and one `bv_decide` axiom per
theorem (Lean's LRAT-checked SAT certificate) — no `sorryAx`.

## The x86-64 body

`MachineX64.lean` models the x86-64 subset the pair uses: 32-bit `imull`/`shrl`/
`leal`/`addl` (which zero-extend into the 64-bit register), 64-bit
`imulq`/`shrq`/`addq`, `movl`/`movzwl`, `andl`, `cmovnsl` and the sign flag it
reads (`addl` updates it; the other flag-setting instructions in these bodies are
followed by an `addl` before the `cmov`, so tracking `sf` for `addl` is faithful
here).  Both bodies are transcribed from `decoded/x64_reduce_*.txt`.

`llvm-mca -mcpu=skylake`: the shipped body is 8 instructions / 2.76 cycles per
call (block throughput 2.0), the reciprocal form 6 instructions / 2.01 cycles
(block throughput 2.0), i.e. **-27% cycles** on this leaf.

Scope: this is the **scalar x86-64** function.  The AVX2/AVX-512 kernels that the
product artifact uses on x86-64 are not covered — extending this file means
modelling the vector registers as `BitVec 128/256/512` and the vector
instructions the kernels use, which is the same method.

## The AVX2 reducer's lane wiring

`MachineAvx2.lean` models the 40-bit AVX2 reducer (`mod_q_reduce_ntt_u32x8`)
element by element: a 256-bit register is four 64-bit elements holding two
32-bit lanes, and the file proves that the even lane of the result uses the even
lane's own quotient and the odd lane uses the odd lane's own quotient, i.e. that
`_mm256_srli_epi64(., 32)` and `_mm256_blend_epi32(., ., 0xaa)` place every lane
correctly.  `step_lo` is closed by simplification, `step_hi` by `bv_decide`.

The remaining step — that this per-lane expression is the lane modulo Q — is the
scalar statement, which `benchmarks/2026-12-03-nocompiler-feasibility/lean/MlkemReduce.lean`
checks exhaustively over the domain (the same expression, one lane at a time).
A direct `bv_decide` on `... = x % Q` does not terminate in reasonable time
(the `umod` by 3329 is what the SAT encoding struggles with), which is why the
argument is split this way.

## Running it

```sh
LEAN_DIR=/path/to/a/lean/project ./run.sh
```

The project needs Lean 4.35 and `Std.Tactic.BVDecide`; no Mathlib.  The proofs
are ~20 s wall clock, dominated by the reciprocal pair.

## What this does and does not establish

- It establishes the two statements for the modelled instruction sequences, with
  a machine-checked proof, independently of NoCompiler.
- The trusted base is now **our own model and transcription**: the register file
  and instruction semantics in the Lean file (about 60 lines), the instruction
  lists (compared against `decoded/*.txt`), and Lean's kernel plus the `bv_decide`
  certificate.  NoCompiler's advantage was a *proved* checker against a formal
  machine semantics; here the semantics is small enough to read, but it is not
  proved sound against silicon.
- It says nothing about memory, branches or loops; the pairs are straight-line
  leaf functions.
- On x86-64 only the scalar leaf is covered; the AVX2/AVX-512 kernels are not.
- `x < 11075585` is the call-site bound (`3328^2`); the two bodies differ above
  `13,634,817`, where the original's 32-bit `x*315` wraps.

## Why not add RV64/AArch64 support instead

NoCompiler already supports RV64 and AArch64; the missing piece was never ISA
support but the checker's normal forms.  Adding another target would not have
made these two pairs provable.  The `bv_decide` route covers exactly the
straight-line shape the checker could not, and needs no new tool support.

## Files

- `MachineEquiv.lean` — RV64 model and the two RV64 theorems
- `MachineX64.lean` — x86-64 model and `reduce_x64_equiv`
- `decoded/` — objdump output for every transcribed body (RV64 and x86-64)
- `run.sh` — checks both Lean files against a Lean project with `Std.Tactic.BVDecide`
