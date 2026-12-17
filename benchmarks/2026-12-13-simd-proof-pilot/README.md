# Pilot: prove one shipped AVX2 NTT butterfly

The repository already proves the machine code of the scalar reduction (RV64
and x86-64) and the lane wiring of the AVX2 reduction.  This pilot scopes the
next step: one *shipped* AVX2 butterfly, end to end.

## Target

`ntt_mont_mul_precomp_i16x16` (baby-mlkem.c), the 16-bit Montgomery multiply
used by the AVX2 forward NTT:

```
lo = mullo_epi16(b, zeta_lo)
hi = mulhi_epi16(b, zeta_hi)
r  = hi - mulhi_epi16(lo, 3329)
```

with `zeta_lo = zeta_hi * QINV mod 2^16` (`QINV = -3327`, so `Q * QINV == 1
mod 2^16`).  The scalar reference is the Montgomery reduction of the same
product, `montgomery_reduce((int32_t)b * zeta)`.

## What has to be proved

1. **Lane semantics.** `mullo_epi16` is the low 16 bits of the product and
   `mulhi_epi16` the high 16 bits of the *signed* product; both wrap as BitVec
   does.  Model them directly.
2. **Precomputation.** For every twiddle the generator emits,
   `zeta_lo = zeta_hi * QINV mod 2^16`; this is a property of the generated
   table, not of the kernel, so it is checked against
   `generate_ntt_constants.c` output rather than proved for arbitrary values.
3. **The identity.** For `b` in the NTT input bound (`|b| < q` at the first
   layer, the seven-layer range at later ones) and the table's `zeta_hi`,
   the three-instruction sequence equals `montgomery_reduce(b * zeta)` as a
   16-bit value.
4. **Link to the binary.** The theorem is tied to a pinned build: the build id
   and a disassembly of `ntt_*` recording the three instructions in this shape.

## Milestones

| Milestone | Deliverable | Risk |
|---|---|---|
| M1 | Lean model of `mullo`/`mulhi` and the scalar reference, with the identity stated for one lane | signed `mulhi` semantics are easy to get wrong; cross-check against hardware |
| M2 | The identity proved for one lane (bv_decide or an algebraic argument) | the bound makes it nonlinear; may need the product split |
| M3 | The same for a layer: all lanes, the call site's bounds | extracting the layer's bounds from the seven-layer schedule |
| M4 | Binary link: pinned build id plus the disassembly check in CI | transcription drift between model and object |

## Trusted base

Same shape as the existing machine-code proofs: a hand-written Lean model of the
instructions, a transcription of the shipped code, the compiler that produced
the object, and a digest that pins the object.  The new element is the table:
the precomputed twiddles are trusted to carry the `zeta_lo` relation, which is
checked against the generator's output.

## Status

- **M1 done.** `ButterflyShipped.lean` models `mullo_epi16`, `mulhi_epi16`, the
  three-instruction sequence, the twiddle precomputation and the scalar
  Montgomery reduction, and states the per-lane identity.
- **M2 done for the shipped table.** The general statement (two free 16-bit
  variables) is *not* closed by `bv_decide`: two variable-by-variable 32-bit
  products did not finish in thirty minutes.  The identity is therefore proved
  for the twiddles the ship actually uses: the 127 entries of `ZETA[128]` in
  `ntt_roots_generated.h`, each checked against all 65,536 lane values, with
  `native_decide` (about 28 s), the same technique the scalar reduction proof
  uses.  So for every shipped forward twiddle and every 16-bit lane value, the
  three instructions compute the scalar Montgomery reduction.
- **M3a done.** `ButterflyBounds.lean` proves two things the layer needs.
  First, for every shipped twiddle and every 16-bit lane value the butterfly
  result is strictly between `-q` and `q` (`kernel_in_q_range`, exhaustive,
  `native_decide`).  Second, adding such a value to a coefficient of magnitude
  at most `2^15 - q` does not wrap the 16-bit add (`add_no_wrap`,
  `bv_decide`): the sign-extended output equals the sum of the sign-extended
  inputs, so the layer's add and subtract compute the integer operations.
  A first statement of `add_no_wrap` was refuted by `bv_decide` with
  `a = 32768`, because a one-sided bound does not exclude a very negative
  coefficient; both directions are needed.
- **M3b in progress.** The lazy tail layer is a different butterfly: it
  multiplies 32-bit lanes and reduces with `mod_q_reduce_ntt_u32x8` (the 40-bit
  reciprocal), not with the 16-bit Montgomery form.  `LayerL1.lean` states that
  reduction in Lean and checks it over the shipped constants: for all 64
  distinct twiddles of `ZETA_NTT_TAIL_L1[16]` and every coefficient in `[0, q)`,
  `reduce32 (b * z) = (b * z) mod q` (about 213,000 cases, `native_decide`,
  0.4 s), and the add/sub pair stays below `2^16`.  Two mistakes were caught
  writing it: the reduction definition first returned only the quotient, and a
  range statement was phrased over wrapped 32-bit subtraction; both are fixed
  and recorded here.
- **M3c done for the pointwise step.** `Wiring.lean` proves that packing a
  32-bit lane into 16 bits is exact below `2^16` (so the saturating pack never
  saturates here) and that a vectorised step is the pointwise butterfly.  With
  M2 the head layers need no bound argument at all, because their identity was
  proved for every 16-bit lane value; the tail layer's bound comes from M3b.
- **M3d part 1 done.** The identity in M2 assumes `zeta_lo = zeta_hi * QINV
  (mod 2^16)` for the generated tables.  `scripts/verify_zeta_precomp.py` parses
  every LO/HI pair in `ntt_roots_generated.h` — vector and scalar, forward,
  tail and inverse, including the AVX-512 dense/compact families — and checks
  the relation for every lane: **1,951 lanes across 12 families, no mismatch**.
  CI runs it, so a regenerated table that breaks the relation fails the build.
- **M3d part 2 done.** `LayerModel.lean` models a block as eight lanes, each
  with its own pair and twiddle, proves that the two outputs are the pair's sum
  and difference, and proves that a lane's output depends only on that lane's
  inputs.  What remains is not data arithmetic: the address mapping (lane `i` is
  coefficient `start + i`, `start + 8 + i`) is checked against the build by the
  instruction-pattern job and by review.
- **M3e done.** `Asym.lean` models the GCC AVX-512 accumulator: the mask
  `0xaaaaaaaa` selects exactly the odd 16-bit lanes (checked for every lane
  index), odd lanes take the Montgomery product and even lanes keep `y`, and a
  lane's output depends only on that lane.  The per-lane product is the same
  three-instruction form M2 proves for every 16-bit value; the `GAMMA_MONT_*`
  precomputation relation is covered by `verify_zeta_precomp.py`.
- **M3f done.** `Address.lean` states the tail layer's address mapping as a
  finite fact and checks it: the 128 pairs `(16k + i, 16k + 8 + i)` touch every
  one of the 256 coefficients exactly once, both operands of every pair are
  distinct, and the first operand always sits in the block's lower half while
  the second sits in the upper half.  That is the partition the C pointers
  induce, proved by exhaustive evaluation (the same technique as the rest).
- **What is still not modelled.** The compiler's instruction selection, and the
  correspondence between the Lean list indices and the actual pointer
  arithmetic of the C source; the instruction-pattern job checks the latter
  against the build.
- **M4 done.** `scripts/verify_ntt_butterfly_asm.sh` builds the core, records the
  object's SHA-256 and checks the disassembly for both butterflies: the
  Montgomery form (`vpmullw`, two `vpmulhw`, then `vpsubw`, in that order) and
  the tail reduction (a 32-bit multiply followed by the 40-bit shift).  CI runs
  it, so the model cannot silently drift from a build whose patterns changed.
  Pinning the digest itself is left out on purpose: it changes with the
  compiler, so the script prints it and CI keeps it as an artifact.

- **M3g done.** `AddressLanes.lean` states the lane-to-coefficient mapping of
  the *three* tail layers separately, since the C pointers differ per layer
  (`ntt_butterfly8_avx2` pairs `(i, 8+i)`; `ntt_butterfly4x2_avx2` pairs
  `(i, 4+i)`; `ntt_butterfly2x4_lazy_avx2` pairs `(2j, 8+2j)` and
  `(2j+1, 9+2j)`), and checks for each layer that its 128 pairs cover the 256
  coefficients exactly once, that no pair has equal operands, and that L1's
  even shape is the block-pair view of `Address.lean`.

- **M4b done.** `AsmShape.lean` records the instruction shape the compiler
  emits for the Montgomery butterfly (`vpmullw`, two `vpmulhw`, `vpsubw`) and
  its basic properties (starts with the multiply-low, ends with the subtract,
  two multiply-highs), so the pattern job's target is itself a checked object.
  Two false statements were tried and dropped on the way: `hasShape` is not
  stable under insertion at the front (a prefix search consumes the inserted
  instruction), which the README records rather than papering over.

## Summary

| Milestone | Theorem / script | Proved by |
|---|---|---|
| M1 | `ButterflyShipped.lean` — models `mullo`, `mulhi`, the scalar reduction | — |
| M2 | `shipped_twiddles_ok` — 127 twiddles × 65,536 lane values | `native_decide` |
| M3a | `kernel_in_q_range`, `add_no_wrap` | `native_decide`, `bv_decide` |
| M3b | `tail_reduce_correct`, `tail_add_sub_range` | `native_decide`, `omega` |
| M3c | `pack_exact`, `layer_pointwise` | `simp`/`omega` |
| M3d | `verify_zeta_precomp.py` — 1,951 lanes, 12 families; `blockStep_lanes`, `blockStep_lane_local` | CI, `simp` |
| M3e | `mask_selects_odd`, `asym_even_unchanged`, `asym_odd_weighted`, `asym_lane_local` | `native_decide`, `simp` |
| M3f | `partition`, `pairs_distinct`, `pair_count`, `halves_disjoint` | `native_decide` |
| M4 | `verify_ntt_butterfly_asm.sh` — instruction patterns in the build | CI |

All seven Lean files compile with no `error` and no `sorry` (checked on the
`7878288` tree).

## Reproducing

```sh
# Lean files: copy each into a Lean 4.35+ project that provides Std.Tactic.BVDecide
cp ButterflyShipped.lean ButterflyBounds.lean LayerL1.lean Wiring.lean \
   LayerModel.lean Asym.lean Address.lean $LEAN_DIR/
cd "$LEAN_DIR" && for f in ButterflyShipped ButterflyBounds LayerL1 Wiring \
  LayerModel Asym Address; do lake env lean $f.lean; done

# build-facing checks
python3 scripts/verify_zeta_precomp.py
./scripts/verify_ntt_butterfly_asm.sh
```

## Trusted base and boundary

The proofs cover the data arithmetic (products, reductions, sums and
differences, packing, mask selection), the precomputation of the twiddle tables,
and the address partition.  What is *not* proved: the correspondence between the
Lean list indices and the pointer arithmetic of the C source, and the compiler's
instruction selection.  Both are checked against the build by the
instruction-pattern job and by review, and the pilot README states this
boundary.  The proofs are about the model and the shipped constants, not about
the C semantics of the pointer loads and stores.
