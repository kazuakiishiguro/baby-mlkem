# Retry: compile at -O3, optimize for cycles, prove in Lean (2026-12-04)

Question: on the current `main`, can we do what the NoCompiler article does —
compile at `-O3`, rewrite the machine code for fewer cycles, and have Lean 4
prove the rewrite equivalent?

Short answer: **yes for algebraic rewrites, not yet for the cycle-saving one,
and the first version of this study got the reason wrong.** NoCompiler's RV64
model does not support the compressed (C) extension; an assembly that enables C
through `.attribute 5, "rv64imafdc"` is accepted without a diagnostic, and
`dagCheck` then returns `false` because the code cannot be decoded, not because
the two sides differ. With `.option norvc` the straight-line route works: an
algebraic rewrite of `compress_coeff_d10` is proved `total`. The reciprocal
rewrite is still rejected, now with a concrete counterexample report, and adding
the call-site range does not rescue it.

## Method and the RVC trap

Functions were lifted verbatim from `baby-mlkem.c` into [`leaf.c`](leaf.c) and
compiled for RV64 with clang 18.1.3 at `-O3`. Cycles are
`llvm-mca-18 -mcpu=sifive-u74` estimates.

The first attempt assembled the functions with `.attribute 5, "rv64imafdc"`,
which enables the C extension. Clang then emits compressed instructions
(`0x154205ba` is two 16-bit instructions), and NoCompiler's `Code.fetch`
requires 4-byte alignment, so every straight-line pair was rejected — including
a two-instruction function against itself. That looked like a checker
limitation; it was an input the model excludes, accepted without a diagnostic.

Assembling the same sources with `.option norvc` (and without the `c` in the
attribute) changes the answer completely:

| pair | with C | without C |
|---|---|---|
| `f1: addi a0,a0,1; ret` vs itself | reject | **accept, `proof: total`** |
| `compress_coeff_d10` vs the algebraic rewrite | reject | **accept, `proof: total`** |
| `reduce_orig` vs `reduce_opt` (reciprocal) | reject | reject, **with a differing-register report** |

The last row is a rejection with a concrete report. It is *not* explained by a
missing precondition: with `where 0 <= x <= 11075584` on both signatures the
checker records the range in the path (`[2**24 <u a0=false, a0 <u 2**24=true]`)
and still reports the mismatch, because it cannot relate the two divisions.
The report is
`x10: left srai(2^48*a0 + 2^48*(3329 & sraiw(a0 - 3329*srliw(315*a0,20),31)) ...)
      right srai(2^48*a0 + 0xf2ff...*srli(mulhu(2^32*a0, 0x13afb76900000000),40), 48)`,
i.e. the checker normalised both sides, found them different, and said so.

## Measurement (no-C assembly, required by the model)

| function | instructions | cycles/call (U74) |
|---|---:|---:|
| `mod_q_add_i16` | 12 | 12.00 |
| `mod_q_sub_i16` | 9 | 7.00 |
| `compress_coeff_d4` | 9 | 9.00 |
| `compress_coeff_d10` | 10 | 9.00 |
| `reduce_orig` (32-bit reciprocal + fixup) | 15 | 19.00 (rthroughput 7.5) |
| `reduce_opt` (40-bit reciprocal, no fixup) | 13 | **14.00 (rthroughput 6.5, -13%)** |

`reduce_orig` is the form the x86 paths use; on non-x86 targets `main` already
compiles the `reduce_opt` form (`MLKEM_RECIPROCAL_REDUCE`), so the row is a
technique comparison, not a pending change.

For this pair, clang normalises the algebraic rewrite: `((u16)x*1024 + 1664)*161271`
rewritten as `(u16)x*165141504 + 268354944` compiles to the **same body**, so
this rewrite is provable but cycle-neutral. That is a statement about this pair,
not about algebraic rewrites in general. The numeric rewrite that does save cycles
(distributing the 32-bit reciprocal into a 40-bit one) is the one the checker
reports as different — correctly, because the quotients are not equal and the
fixup is what repairs the difference.

A side benefit of checking numerically before proving: the first version of the
algebraic rewrite used `1664*161271 = 268,414,944` instead of `268,354,944` and
differed on 8 of 65,536 inputs. The exhaustive check caught it; the proof would
have failed on a false statement.

## Conclusion

- Compile at `-O3` and measure cycles: **works**.
- Rewrite for fewer cycles: **works on this leaf** (block throughput 7.5 -> 6.5,
  13%). The 18.8% figure from the earlier study came from a hand-written body
  whose final sign extension was 12 bits; the corrected body is 11 instructions
  and still 13.03 cycles, but the earlier asm was wrong and is replaced (see
  `noc/opt_fixed.s` and `noc/simulate.py`: the 12-bit body differs from the
  original from x = 2048 on, the corrected body matches it below 13,632,170).
  The 5-7% per-operation figure is an estimate that scales these leaf numbers by
  x86 stage shares; it is not measured on RISC-V or AArch64 hardware.
- Prove in Lean: **works for rewrites that stay inside the algebraic normal
  forms** (proved `total` above); the reciprocal rewrite is outside them and is
  rejected with a concrete difference, not silently.

Two caveats worth stating plainly:

1. **Compressed instructions must be disabled** for the RV64 route. The tool
   accepts `.attribute 5, "rv64imafdc"` and then fails every proof without
   saying why; a check for `pc % 4` or an error on unsupported encodings would
   save the user this debugging. For the record, the 2026-12-03 study's `orig_signed.s`
   was also assembled with the C extension (44 bytes of RVC), so its rejection
   is confounded in the same way; its number-theory argument is unaffected, but
   that study should be re-read with this in mind.
2. The cycle-saving rewrite needs a hand-written Lean argument about the two
   quotients (the number theory is already machine-checked exhaustively in
   `benchmarks/2026-12-03-nocompiler-feasibility/lean/MlkemReduce.lean`); the
   automatic checkers will not bridge it, because the fact is not an algebraic
   identity of the operands.

## Review

This revision incorporates an independent review and a Codex review
(`gpt-6.2-astra`, xhigh; transcript in [`codex-review.txt`](codex-review.txt)).
Its must-fix items were: the 12-bit sign extension in the earlier baseline
(fixed, `noc/opt_fixed.s`, `noc/simulate.py`), the range facts omitted from the
committed signatures (now `where 0 <= x <= 11075584` in `noc/t_reduce_*.s`, and
the ranged invocation still rejects with the path shown as `a0 < 2^24`), the
`mod_q_add_i16` cycle figure (now 12.00), and the scope of the cycle-neutrality
and per-operation claims (both narrowed above).

## Second round: a different body for the same function

The review asked for a proof of two *distinct* bodies rather than two identical
ones. Two hand-written variants of `compress_coeff_d10` were tried against the
clang body (all no-C; sources in `noc/alt_d10.s`, `noc/alt2_d10.s`, checker in
`noc/alt_check.py`):

| variant | what differs | equal to clang on 65,536 inputs | proof |
|---|---|---|---|
| `alt_d10` | `mul`+`add` on a 64-bit constant instead of `mulhu` of a pre-shifted operand | yes (`alt_check.py`) | rejected, report shows the `mulhu` vs `mul` forms |
| `alt2_d10` | same `mulhu`, but the tail is `srli 29; andi 1023` instead of `slli 25; srli 54` | yes | rejected, report shows `srli(2^25*M + ...)` vs `1023 & srli(M + ..., 29)` |

Both variants are numerically identical to the shipped body on every input, and
both are rejected. The second is the sharper result: the only difference is
`(v << 25) >> 54` versus `(v >> 29) & 1023`, an identity about masked shifts,
and the checker's normal form keeps them apart. So the straight-line route
proves identical bodies and distributive rewrites (the `compress_coeff_d10`
algebraic pair), but not this class of identity, even when both sides are
provably equal on the whole input space.

### Supplying the identity as a Lean-checked rewrite lemma

The masked-shift identity can be stated in the tool's own lemma language and
proved in Lean. `noc/tail2.lem` holds

```
(lemma d10_tail2 (vars v)
  (lhs (srl (+ (* 2^25 v) 0x1ffd8b00000000) 54))
  (rhs (and (srl (+ v 0xffec580) 29) 1023))
  (proof lean d10_tail2.lean d10_tail2))
```

`noc/d10_tail2.lean` proves it with `bv_decide` (checked by `lake env lean`,
exit 0), and the tool accepts it:

```
$ nocompiler equiv lemmas tail2.lem --lean-check
d10_tail2: proved in Lean: d10_tail2
```

The relational checker still does not close the pair. It loads the rule
(`dagn_rules: 1`, `lemma_proofs: {"d10_tail2": "named Lean proof"}`) and then
reports the same two forms as differing, so the rewrite is not applied to
`2^25 * mulhu(...) + const`; reordering the sum's operands in the lemma
(`tail3.lem`) changes nothing. The lemma pipeline itself works — a user-supplied
identity is proved, checked, and loaded — but it does not rescue this class of
rewrite.

That is the final answer to "can we prove a machine-code optimisation here":
compile and measure yes, prove algebraic rewrites yes, prove a rewritten
instruction schedule no — not with this checker, on any of the pairs tried.

## Fourth round: the same two pairs, proved without NoCompiler

The two pairs that NoCompiler rejected are provable directly.  See
[`benchmarks/2026-12-04-lean-machine-proof/`](../2026-12-04-lean-machine-proof/README.md):
an RV64 subset is modelled in Lean, both bodies of each pair are transcribed
from their assembled bytes, and `bv_decide` closes

- `d10_machine_equiv` — the clang body against the `srli 29; andi 1023` variant,
  for every 64-bit input (rejected by the relational checker above);
- `reduce_machine_equiv` — the 32-bit reciprocal plus fixup against the 40-bit
  reciprocal without fixup, for `x < 11075585` (rejected above even with the
  `where` range).

So the answer to "can this be done without NoCompiler" is yes, for the
straight-line pairs: `bv_decide` with `acNf := true` closes the reciprocal pair
in about 20 s.  The trade-off is the trusted base: a small hand-written model and
a manual transcription replace the tool's proved checker.

## What to do next

1. Report the silent `.attribute` acceptance upstream (a rejection or a warning
   when the code contains C instructions).
2. Try a same-size rewrite of a leaf with a *different* instruction schedule
   (independent-instruction rescheduling) and prove those two distinct bodies
   equivalent; that would show a proved, non-trivial rewrite before the larger
   loop work.
3. For hot loops, use the typed route with loop invariants (the shipped
   `sum.s`/`sum_endptr.s` pair proves `total` here), which is where the larger
   cycle wins live (in-loop measurements: AArch64 butterfly 14.0 -> 10.0).
4. Keep the exhaustively checked Lean proof of the number theory as the bridge
   for the reciprocal rewrite, and treat the machine-code link as reviewed.

## Files

- `leaf.c`, `opt.c`, `loop.c`, `noc/red.c` — extracted functions and rewrites
- `noc/` — no-C assemblies and the accepted/rejected proofs of this round
- `probe/` — the two-instruction function that exposed the RVC behaviour
- `noc/t_reduce_*.s` — the reciprocal pair, with and without the `where` range
- `verdicts.txt` — commands and JSON verdicts
