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

Scoped, not started.  M1 is the first step: write the model and check that the
scalar and the intrinsic forms agree on the NTT's input range, before proving
anything about a whole layer.
