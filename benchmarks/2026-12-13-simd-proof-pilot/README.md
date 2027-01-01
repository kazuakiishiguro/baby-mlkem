# SIMD verification for NEON and AVX2

## AArch64 NEON

From the repository root on arm64 macOS or AArch64 Linux, use Python 3,
Clang and the pinned Lean toolchain. The driver builds the models in a
temporary directory and checks each named theorem for unfinished proofs.

```sh
elan toolchain install "$(cat benchmarks/2026-12-13-simd-proof-pilot/lean-toolchain)"
./scripts/verify_simd_proofs.sh --neon-only
```

The NEON models use the ordinary roots from the generated forward factors.
The generator compares the root table with powers of 17 in bit-reversed
order. The ARM model assigns index zero to the separate scale 3303 and
checks that multiplying it by 128 gives 1 modulo 3329.

* **Schedule.** `NEONSchedule.lean` traces both stores of each eight-lane
  operation through the wide stages and the two packed stages at distances
  four and two. For both directions it checks that every output has one
  writer, that the writer reads the scalar pair and root and that the
  two operands belong to the same vector and lane.
* **Transforms.** `NEONNTT.lean` models signed doubling multiply-high with
  saturation, optional rounding, low-half operations and sign correction.
  It checks the multiply on the interval [−26,632, 26,632) for 127 roots
  and the inverse scale, and centered reduction over all 65,536 signed
  inputs. Induction over the seven stages gives equality with the scalar
  model for every canonical input polynomial. The forward result before
  normalization lies in [−23,296, 26,624]. The inverse restores a magnitude
  below 3329 after every stage.
* **Polynomial products.** `NEONProducts.lean` bounds three-term dot
  products and six cross terms for 12-bit inputs. The proof covers the
  rounded 32-bit quotient, narrowing of the odd product, multiplication by
  the gamma coefficient and both canonical outputs.
* **Paired Keccak.** `NEONKeccak.lean` checks the 25 source indices and
  rotations in the two-stream permutation against the inverse π map and
  scalar ρ offsets. It proves the right-rotation identity for XAR and
  equality with a scalar round in either lane for arbitrary 64-bit words.
  Induction covers any list of round constants, including repeated
  permutations. The SHAKE128 matrix and SHAKE256 noise models check the
  suffix bytes, domain separation and final padding bit for every paired
  index. Starting with the same four little-endian seed words, the model
  proves that each extracted word agrees with the corresponding scalar
  stream, including register 20 for SHAKE128.
* **Matrix and hash schedule.** Five additional theorems in
  `NEONKeccak.lean` cover the mixed SHAKE128 and hash operations. The
  model checks the nine matrix indices, the three low-lane restarts and
  the lengths and padding of all nine 136-byte blocks of H(ek) and J(z || c).
  The low lane starts each column from its matrix state. The high lane
  evolves as one independent scalar sponge for arbitrary padded input
  blocks. Additional matrix refills take place outside this schedule.
* **Connection to C.** On ARM the driver runs `scripts/trace_neon_ntt.lean`
  and compares 49,152 words with the compiled C helpers. This covers both
  directions, twelve fixtures, all seven signed intermediate states and
  the final canonical values. Run `python3 -B scripts/check_neon_helpers.py`
  separately to exercise the arithmetic helpers without Lean, including
  all 201,228,301 integers in the signed accumulator interval. The macOS
  CI job runs this independent check. On ARM with SHA3, the driver also
  compares `scripts/trace_neon_sha3.lean` with the portable, one-stream
  and two-stream ARM permutations on eight pairs of states, four permutations
  each, for 1,600 words. The macOS job runs the C comparison independently.
  The Linux proof job checks all Lean declarations, including the NEON ones.

The proofs concern arithmetic and lane models. They assume the stated
intrinsic semantics, valid buffers and the generated roots. The finite
checks use Lean's native evaluator. Trace comparisons exercise compiled C
on selected inputs. They do not prove compiler correctness, machine-code
equivalence, general SHAKE correctness or side-channel properties.
The proofs assume the scalar Keccak specification and common round
constants. They exclude the rejection loop and the conversion of SHAKE
output bytes to polynomial coefficients.

## AVX2

The AVX2 product calls `ntt_mont_lazy_avx2`. Its head and tail multiply
16-bit lanes by precomputed Montgomery factors. The separate benchmark
helper `ntt_tail_avx2` widens lanes to 32 bits and uses ordinary roots.
The checks below keep these paths separate. The [inverse proof](#seven-stage-inverse-transform)
models the AVX2-only implementation in `ntt_inv_mont_final_avx2`.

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
AVX2 and AVX-512 tests compare the signed outputs after stages 4, 6 and 7
with a widened scalar Montgomery calculation. The AVX-512 suite uses 4,096
fixtures, including signed noise. Each final reduction helper is tested
separately over all 65,536 signed 16-bit inputs.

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

This covers 8,323,072 factor/input combinations.

### Seven-stage forward transform

`ForwardNTT.lean` lifts the per-lane checks to a polynomial with 256
coefficients initially in [0, 3328]. The two models use the same schedule.
One performs signed 16-bit operations and defers reduction. The scalar
reference uses ordinary roots and reduces after each sum and difference.
The model checks every pair against the four head loops and the three
tail schedules. The two outputs of a pair use the same inputs and root.

After `s` stages, each lazy coefficient lies in
`[-3328 * s, 3328 * (s + 1)]`. The induction starts with the canonical
input interval. Each product contributes at most 3328 in magnitude. The
proof checks that addition and subtraction are exact in 16 bits and
preserve the scalar residue at every step.

| Completed stages | Signed lower bound | Signed upper bound |
|---|---:|---:|
| 0 | 0 | 3,328 |
| 4 | −13,312 | 16,640 |
| 6 | −19,968 | 23,296 |
| 7 | −23,296 | 26,624 |

`Canonicalize.lean` models the signed high multiply by 20159, arithmetic
shift by ten, low multiply by 3329 and unsigned minimum of the residual
and its 16-bit difference from 3329. Subtraction wraps for residuals
below 3329. A residual of 3329 maps to zero. The proof checks all signed
16-bit inputs, including negative multiples of 3329. The theorem `forward_correct`
combines this fact with the stage invariant. For every canonical input
polynomial, each normalized output equals the scalar reference coefficient.

### In-place execution and buffer bounds

`InPlace.lean` models eight vectors of 16 pairs per stage. Each vector
reads the buffer left by earlier stores. The proof checks which
vector writes each output in the normal and reversed layouts. Both inputs
of a pair belong to the same vector, so neither has been overwritten when
it is read. The induction in `block_invariant` establishes that earlier
vectors contain the results of the current stage and later vectors still
contain the inputs. An invalid read or an ambiguous write yields no value.

`in_place_correct` combines all seven stages and the 16 consecutive
normalization updates. For every input polynomial in [0, 3328] it proves
that every output exists and equals the scalar model's result.

`ForwardFused.lean` models the product's three final stages in registers.
For both table orders, `wiring` checks the complete butterfly tree at
each output, including every root and the order of sums and differences.
`local_reads` shows that all source indices belong to the same 32-word
block. Stores to earlier blocks cannot change the inputs of later blocks.
`correct` connects the register schedule to `forward_correct` for every
canonical input.

`BufferSpans.lean` expands the staged accesses into byte offsets for a
live array of 256 two-byte elements. Each stage covers all 512 bytes
once in each direction. If the base address plus 512 is at most 2^64 in
mathematical integers, no byte address wraps. The fused tail uses the
distance-8 input spans (four 16-byte loads per block) and two contiguous
32-byte output stores per block. The shorter spans in the staged model
describe logical groups that now stay in registers.

### C schedules and load/store helpers

At distance `d`, scalar group `k` uses root `ZETA[128/d + k]` and reads
and writes `(2*d*k + i, 2*d*k + i + d)` for `0 <= i < d`. L3, L2 and L1
use distances 8, 4 and 2. Lean compares this schedule with explicit gather
offsets and table indices in physical lane order. It covers the normal and
reversed 16-lane product layouts and the eight-lane benchmark layout.

`scripts/check_ntt_tail_addresses.py` reads Clang's syntax trees and
checks the order of calls to the head, tail and normalization functions.
It compares 512 head pairs in each product layout and 384 tail pairs in
each of the three layouts with the corresponding Lean schedules. It
follows coefficient labels through the product shuffles and checks the
two output stores both with and without the last butterfly layer. The
normalization loop must load and store the same 16 coefficients per
iteration. Clang parses both product layouts. The runtime traces below
exercise GCC and Clang separately.

`scripts/check_ntt_helpers.py` compiles isolated wrappers for three pairs
of AVX2 load and store helpers at `-O3`. It tracks a distinct label for
each byte through the optimized LLVM IR. Each pointer must be accessed
once at the expected width, and the labels must arrive in lane order.
Checking loads and stores independently catches permutations that would
cancel in a round trip. The checker rejects unknown operations. Run it
alone with `python3 -B scripts/check_ntt_helpers.py`.

`scripts/verify_ntt_tail_trace.sh` runs the comparison independently of
the other proofs. Its instrumented C translation unit tags the 256 inputs
and identifies the effective scalar root from each actual product. Even
address tags survive the product's add and subtract operations by replacing
the operands with their half-sum and half-difference. The benchmark resets
the tags after each stage. Each compiler checks 384 product pairs and 384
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

## Seven-stage inverse transform

`InverseLanes.lean` follows the permutations, shuffles, unpacks and stores
of the first three levels in each 32-word block. A symbolic tree records
the input indices, the order of the operands, the choice of sum or product
and the root. The kernel checks the tree at every output against three
scalar layers before any arithmetic is chosen. For levels four through
six it checks the GCC schedule in two 128-word blocks and the Clang loops
over groups of 16 adjacent pairs.

`InverseNTT.lean` combines the lane results with the signed 16-bit
arithmetic. The reference iterates over distances 2, 4, 8, 16, 32, 64
and 128 with roots 127 down to 1. Each pair produces `a + b` and
`(b - a) × root` modulo 3329. The reference then scales both outputs by
3303, the inverse of 128 modulo 3329.

- Both implementations reduce sums at distances 8 and 64. GCC also
  reduces at distances 16 and 32. Each Barrett residual lies in [0, 3329],
  including the possible value 3329 for negative multiples. At most three
  successive additions or subtractions reach a magnitude of 26,632.
  `inverse_no_wrap` proves that the signed butterfly sums and differences
  are exact.
- The last stage folds the scale into two Montgomery factors. The
  sign correction and both scaled products are checked for all 65,536
  possible 16-bit inputs. `inverse_correct` proves that both schedules
  produce the canonical scalar result at every position for every
  256-coefficient input in [0, 3328].

### Fused additions and ciphertext encoding

[`InverseFinish.lean`](InverseFinish.lean) starts with the output of
`inverse_correct`. For canonical addends, the single-add path reaches
at most 6656 and needs one masked subtraction. The two-add path reaches
9984 and uses signed Barrett reduction, as does subtraction from a
canonical minuend. The model checks both sign corrections on all 65,536
words and proves that the additions and subtraction do not wrap.

For a 32-byte message, GCC adds the message contribution to the noise
first. Clang combines the scaled coefficient, noise and message before
two masked subtractions. The largest sum is 3328 + 3328 + 1665 = 8321.
The proofs check the GCC source bit indices and the Clang little-endian
word offsets and masks, including the sign bit. Both paths yield the same
scalar sum modulo 3329 at every coefficient.

[`CiphertextEncoding.lean`](CiphertextEncoding.lean) checks the vector
compression formulas against `floor((2^d x + 1664) / 3329) mod 2^d` for
every canonical coefficient. The byte models trace stores back through
the register permutations to their source coefficients.

- `inverse_encode10_correct` covers all 320 bytes of each u polynomial.
  Four 10-bit inputs form a 40-bit field. The shuffle and blend must
  select the right five bytes, including the final four-byte store in
  each 20-byte block.
- `inverse_encode4_correct` covers all 128 bytes of v. It checks the
  fused 32-word and separate 64-word layouts. The even coefficient
  supplies the low nibble of each byte.

Both theorems quantify over arbitrary canonical inverse inputs and noise
polynomials. The reference uses the scalar inverse, integer addition and
rounding, then concatenates the compressed values least significant bits
first. The origin of the input polynomials is outside these theorems.

### Connecting the inverse model to C

`scripts/verify_inverse_factors.py` instruments a temporary source copy
at the Montgomery multiply. It observes 1,024 pairs of HI/LO arguments
per compiler, including the two products per final butterfly. It checks
every occurrence against the expected root order before emitting 126
unscaled and two scaled factors to `InverseFactors.lean`. The Clang probe
links the external assembly constants. The GCC probe initializes its tables
at runtime. Regression tests include a changed block index, exchanged
scalar entries, a missing vector and an incorrect final factor.

`scripts/trace_inverse_ntt.lean` emits twelve input polynomials per
compiler with the expected signed words after level six and the canonical
outputs after level seven. `scripts/check_inverse_ntt.c` runs the original
C functions on these inputs and checks all 6,144 values per compiler.
The inputs cover zero, 3328, alternating extremes, a ramp, two endpoint
impulses and six polynomials with varying coefficients.
The same fixtures check another 9,216 words from single addition, double
addition and subtraction, plus 3,840 d10 bytes and 1,536 d4 bytes per
compiler. The all-ones message reaches the 8321 upper bound. Clang also
runs the shared d10 wrapper on four groups of three polynomials.

## Implicit rejection and scalar arithmetic

[`ImplicitRejection.lean`](ImplicitRejection.lean) checks 11 theorems in
the `Rejection` namespace on both driver paths. The comparison model folds
the OR of byte differences into a 32-bit word. Induction proves that it
is zero exactly when all input bytes agree. Bit-vector proofs establish
the mask and the byte selected from two candidate keys. For any lengths,
the two loops record precisely the comparison and selection indices in
order. ML-KEM-768 uses 1,088 and 32. Three additional scalar properties
within these 11 cover modular addition, subtraction and the contribution
of one message bit.

The model assumes fixed operator semantics and identity barriers. The
[security checklist](../../SECURITY.md) distinguishes this result from a
constant-time guarantee for a compiled KEM. The C tests cover equality,
a difference at each position, a fixed rejection key and buffer cleanup.

[`DecisionSchedule.lean`](DecisionSchedule.lean) adds ten theorems. The
two modeled loops produce values and execution events together. Each read
records a buffer and offset and returns the corresponding input byte. The
comparison and selection refine the existing value model. A two-execution
proof gives identical loop guards, reads, arithmetic operations and writes
for arbitrary inputs of the same lengths. The cost theorem assumes the full
event history determines cost. Two further properties within these ten
check packed key field extraction and equality of a supplied digest.

`scripts/trace_decision.lean` emits six public fixtures for 1,088-byte
ciphertexts and 32-byte secrets. `scripts/check_decision.c` compares the
C accumulator, mask and output bytes with Lean. The full driver uses Clang
and GCC. The ARM-only driver uses the selected compiler. These functional
comparisons do not establish the event sequence of compiled code.

## Proof inventory

The full driver compiles 23 proof modules and two generated factor modules
in a clean directory. It checks 150 theorem declarations for unfinished proofs.

| File | Main checks |
|---|---|
| `ImplicitRejection.lean` | Comparison, mask, key selection, fixed index sequences and scalar corrections |
| `DecisionSchedule.lean` | Two-execution decision schedule, functional refinement and key checks |
| `NEONSchedule.lean` | Vector lane order, scalar sites, coverage and in-place ownership |
| `NEONNTT.lean` | Signed products, reduction, forward and inverse stage invariants and final results |
| `NEONProducts.lean` | 32-bit reduction, narrowing and polynomial dot products |
| `NEONKeccak.lean` | Paired Keccak, SHAKE padding and per-lane output extraction |
| `ButterflyShipped.lean` | M1–M2. Factor count, distinct HI values, precomputation, scalar reduction and ordinary residue by `native_decide` |
| `ButterflyBounds.lean` | M3a. Signed range by `native_decide`, conditional add and subtract bounds by `bv_decide` |
| `LayerL1.lean` | M3b. Benchmark reciprocal reduction on 64 ordinary roots × 3,329 coefficients and lazy output bounds |
| `Wiring.lean` | M3c. Exact truncation below 65,536 for pointwise lane operations |
| `LayerModel.lean` | M3d. Lane locality of the eight-lane benchmark step |
| `Asym.lean` | M3e. AVX-512 odd-lane mask selection with the weighted product supplied as input |
| `Address.lean` | M3f. Distance-eight partition for L3 |
| `AddressLanes.lean` | M3g. Exact schedules, coverage, distinct operands, rejection of the old L1 mapping and exchanged roots |
| `Canonicalize.lean` | Signed Barrett residual range and final canonical residue for every 16-bit input |
| `ForwardNTT.lean` | Seven-stage bounds, exact sums and differences, schedule checks and final equality with the scalar model |
| `ForwardFused.lean` | Three-stage forward register permutations, block locality and final scalar equality in both AVX2 layouts |
| `InverseLanes.lean` | Fused 32-word wiring and compiler-specific schedules through level six |
| `InverseNTT.lean` | Both reduction schedules, signed bounds, final scaled products and equality with the scalar inverse model |
| `InverseFinish.lean` | Single and double addition, subtraction, message indices and both message addition schedules |
| `CiphertextEncoding.lean` | d4 and d10 compression, packing and byte equality after the inverse transform |
| `InPlace.lean` | In-place vector updates and final normalization agree with the scalar model in both product layouts |
| `BufferSpans.lean` | Byte coverage, contiguous access widths, disjointness and 64-bit address bounds |
| `AsmShape.lean` | M4b. Subsequence specification, prefix theorem, interleaving, symbol separation and shift examples |

## Verification boundary

The AVX2 seven-stage theorems assume canonical inputs. The in-place buffer
proof applies to the forward transform. The inverse and encoding models
assume valid buffers and the stated intrinsic semantics. Packed polynomial
products, message recovery, C pointer aliasing and AVX-512 are outside
the inverse and encoding proofs. The exhaustive
`native_decide` results trust Lean's native evaluation machinery. The table
parser, syntax tree checker, LLVM IR interpreter, C instrumentation,
compilers and disassembler are outside the Lean proofs. The byte model
assumes a valid buffer. It leaves C pointer provenance and alignment outside
its scope. The IR checks cover isolated Clang wrappers on little-endian
x86-64. The actual product may inline and optimize the same helpers
differently. Opcode matches show presence and order within one symbol.
Equivalence of the full binary to the model remains unproved.
