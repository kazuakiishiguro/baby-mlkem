# SIMD pilot for the AVX2 forward NTT

The AVX2 product calls `ntt_mont_lazy_avx2`. Its head and tail multiply
16-bit lanes by precomputed Montgomery factors. The separate benchmark
helper `ntt_tail_avx2` widens lanes to 32 bits and uses ordinary roots.
The checks below keep these paths separate.

## Reproduce from the repository root

Use an x86-64-v3 Linux host with AVX2, Clang, GCC, GNU Make, Python 3,
LLVM objdump and elan. The pilot pins Lean 4.37.0 and uses its standard
library. Run the same proof, trace and disassembly checks as CI with

```sh
elan toolchain install "$(cat benchmarks/2026-12-13-simd-proof-pilot/lean-toolchain)"
make check-ntt-roots
./scripts/verify_simd_proofs.sh
OBJDUMP=llvm-objdump-18 ./scripts/verify_ntt_butterfly_asm.sh
```

Set `OBJDUMP=llvm-objdump` on hosts with unversioned LLVM tools. The
assembly script prints the evidence directory. Set `ASM_EVIDENCE_DIR` to
choose it. Both scripts build in temporary directories.

Run the unit tests for the two AVX2 product layouts with

```sh
flags="-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f"
for cc in clang gcc; do
  make clean && make test test-product CC="$cc" ARCH_CFLAGS="$flags" || exit 1
done
```

The AVX2 tests check all 624 forward HI/LO positions after initialization,
including the runtime GCC layout. The full NTT is compared with a scalar
loop using integer remainder on 256 unit vectors, four boundary or structured
inputs and 1,020 fixed-seed samples. Every case runs in place and out of place.

## What changed after v1.0.7

Two model checks passed on the old tree even though their inputs differed
from the product. The corrections below concern the verification model.

- **Factors.** The old M2 and M3a lists used ordinary roots as HI values.
  For example, the first ordinary root is 1729 and the signed HI is -758.
  The two lists of 127 values have no elements in common.
- **Addresses.** The old L1 list repeated the L3 distance of eight. It
  covered every coefficient exactly once, yet none of its 128 pairs
  matched the scalar L1 loop. The first L1 pairs are (0, 2), (1, 3),
  (4, 6) and (5, 7).

### Factors and arithmetic

`scripts/verify_zeta_precomp.py` recomputes the scalar root order from
seven-bit reversed indices. It checks the expected table lengths and reads
all four 16-bit lanes of each 64-bit word. The checker handles the compact
and split AVX-512 layouts separately. It also checks the external AVX2
assembly constants against the generated header. Empty, missing, truncated
and altered tables have regression tests.

For the Clang AVX2 product, the 15 head vectors come from
`ntt_roots_generated.h`. The tail reuses 24 inverse vectors in
`ntt_roots_avx2_constants.S` in reverse group order. Once all repetitions
have been checked, the script emits one triple per forward root into a
temporary `ForwardFactors.lean`. Both arithmetic proofs import these
values. To inspect them independently, run
`python3 scripts/verify_zeta_precomp.py --emit-lean /tmp/ForwardFactors.lean`.

For each triple and every 16-bit input `b`, Lean checks the following
relations. Here `center` selects the signed representative in [-1664, 1664],
`mulhi` uses signed operands, and `mullo` takes the low 16 bits.

```
hi = center(root * 65536 mod 3329)
lo = hi * (-3327) mod 65536
r  = mulhi(b, hi) - mulhi(mullo(b, lo), 3329)
r  = montgomeryReduce(signed(b) * signed(hi))
signed(r) mod 3329 = signed(b) * root mod 3329
-3329 < signed(r) < 3329
```

This covers 8,323,072 factor/input combinations. The add and subtract
lemmas assume the other operand has magnitude at most 29,439. Establishing
that precondition across every stage remains a separate proof obligation.

### Tail schedules

At distance `d`, scalar group `k` uses root `ZETA[128/d + k]` and reads
and writes `(2*d*k + i, 2*d*k + i + d)` for `0 <= i < d`. L3, L2 and L1
use distances 8, 4 and 2. Lean compares this schedule with explicit gather
offsets and table indices in physical lane order. It covers the normal and
reversed 16-lane product layouts and the eight-lane benchmark layout.

`scripts/verify_ntt_tail_trace.sh` runs the comparison independently of
the other proofs. Its instrumented C translation unit tags the 256 inputs,
identifies the effective scalar root from each actual product, and sends
distinct sum and difference tags through the store helpers. It resets
the inputs for each layer. Each compiler checks 384 product pairs and 384
benchmark pairs against the Lean trace, including both destination addresses.
The hooks expand to no operations in ordinary builds.

### Instruction checks

`scripts/verify_ntt_butterfly_asm.sh` builds with explicit Clang AVX2 flags.
It records the compiler, flags, SHA-256 digests, disassembly and addresses
of one ordered match per symbol. CI uploads these files as
`ntt-butterfly-asm`.

| Artifact | Symbol | Ordered subsequence |
|---|---|---|
| `baby_mlkem768_product.o` | `ntt_mont_lazy_avx2` | `vpmullw vpmulhw vpmulhw vpsubw` |
| `bench_nttc` | `ntt_tail_avx2` | `vpmulld` then `vpsrlq` with immediate 40 |

Prepending instructions preserves a successful subsequence match.
`hasShape_prefix` proves this for arbitrary prefixes. The former AWK
counter restarted on every low multiply and missed the subsequence in
`low high low high sub`. The new matcher accepts that example and rejects
matches split across symbols. No particular number of windows is required.

## Proof inventory

The driver compiles all nine files in a clean directory and checks for
the expected theorem declarations and unfinished proofs.

| File | Main checks |
|---|---|
| `ButterflyShipped.lean` | M1–M2. Factor count, distinct HI values, precomputation, scalar reduction and ordinary residue by `native_decide` |
| `ButterflyBounds.lean` | M3a. Signed range by `native_decide`, conditional add and subtract bounds by `bv_decide` |
| `LayerL1.lean` | M3b. Benchmark reciprocal reduction on 64 ordinary roots × 3,329 coefficients and lazy output bounds |
| `Wiring.lean` | M3c. Exact truncation below 65,536 for pointwise lane operations |
| `LayerModel.lean` | M3d. Lane locality of the eight-lane benchmark step |
| `Asym.lean` | M3e. AVX-512 odd-lane mask selection with the weighted product supplied as input |
| `Address.lean` | M3f. Distance-eight partition for L3 |
| `AddressLanes.lean` | M3g. Exact schedules, coverage, distinct operands, rejection of the old L1 mapping and exchanged roots |
| `AsmShape.lean` | M4b. Subsequence specification, prefix theorem, interleaving, symbol separation and shift examples |

## Verification boundary

Lean checks finite models. The exhaustive `native_decide` results trust
Lean's native evaluation machinery. The table parser, C instrumentation,
compilers, disassembler and Python matcher are outside the Lean proofs.
The C traces test the selected executions. Opcode matches show presence
and order within one symbol. They do not establish register dependencies,
control flow, C pointer semantics or equivalence of the full binary to the
model.
