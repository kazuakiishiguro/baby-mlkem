# x86-64 SIMD product verification

The regular Linux x86-64 build uses [mlkem_decide_x86.S](../../mlkem_decide_x86.S)
for the final comparison and key selection in ML-KEM-768. It follows
[FIPS 203, Algorithm 18](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)
with both candidate keys available before the decision. The ciphertext
and its re-encryption each occupy 1,088 bytes. The function receives only
pointers and has no validity return value. The [rejection hash check](#compiled-shake256-caller)
covers both single-state Keccak variants. The [whole-product trace
check](Trace.md) has separate assumptions and covers all eight APIs.

## Reproduce the check

Use GNU binutils, Python 3, GCC or Clang, and Lean from the
[project pin](../../benchmarks/2026-12-13-simd-proof-pilot/lean-toolchain).

```sh
elan toolchain install "$(cat benchmarks/2026-12-13-simd-proof-pilot/lean-toolchain)"
make clean
make verify-x86-decision verify-x86-keccak verify-x86-path CC=clang ARCH_CFLAGS="-march=x86-64-v3"
make clean
make verify-x86-decision verify-x86-keccak verify-x86-path CC=gcc ARCH_CFLAGS="-march=x86-64-v4"
```

The checker reads the files without executing target code. On a CPU
supporting the selected extensions, also run `make test test-product` with
the same settings. The ordinary build needs no Lean installation. Direct
compilation of the C file without the Makefile retains the C fallback.

[check.py](check.py) extracts the entire symbol by its ELF section,
address and size. It requires a separate relocation-free section for
the function in both objects. In each linked executable it checks for
a direct decapsulation call as a regression test. The Lean predicate
requires the exact instruction bytes, including the INT3 after RET.
A compiler switch, different implementation or stale object producing
different bytes fails this check. The check covers five files.

| File | Role |
| --- | --- |
| `baby_mlkem768_product.o` | Regular eight-function product |
| `baby_mlkem768_benchmark.o` | Three-function size comparison |
| `product_testc` | Linked API and ACVP tests |
| `bench_productc` | Fixed-size API benchmark and corpus |
| `bench_checkedc` | Checked API benchmark and corpus |

## Comparison and key selection

[Decision.lean](Decision.lean) uses the same list of operations for
the byte encoder, state updates and observations. Its small model
assumes the specified instruction semantics in the
[Intel architecture manuals](https://www.intel.com/content/www/us/en/developer/articles/technical/intel-sdm.html).
AVX2 accumulates 34 vector XORs with OR. AVX-512 accumulates 17 and
combines the two 256-bit halves. VPTEST tests whether the result is
zero. SETE, zero extension, negation and broadcast turn that bit into a
mask. VPAND and VPANDN each read one 32-byte input. The leaf merges the
results and writes the output once.

| Theorem | Statement |
| --- | --- |
| `accepted_leaf` | Every accepted byte sequence encodes a program that returns the candidate key exactly on full equality and the fallback otherwise. For arbitrary data, the modeled PC, instruction bytes and memory operands agree given the same public base addresses and entry PC. |
| `accesses`, `block_partition` | The paired loads cover each ciphertext byte once, in order. They are followed by two key reads, an output write and RET's stack read. |
| `scrubbed` | The final modeled vector temporaries and EAX are zero. ZF is fixed. |
| `refines` | The result agrees with the older [bytewise model](../../benchmarks/2026-12-13-simd-proof-pilot/ImplicitRejection.lean). |

The check enforces the axiom lists of the first four theorems. The
additional refinement uses the older model's native bit-vector decision
tactic. The direct result in `accepted_leaf` is independent of that tactic.
The PC events group two adjacent register-only instruction pairs. Their
bytes, lengths and internal instruction boundaries are fixed. INT3 is
outside the architectural trace.

## Compiled SHAKE256 caller

[check_keccak.py](check_keccak.py) makes a temporary shared link of each
relocatable object to resolve private calls and tables. It also checks
all three final executables directly. The input to the caller is a separate
32-byte seed and 1,088-byte ciphertext.

[lift.py](lift.py) verifies full symbol coverage against the ELF bytes and
interprets the GNU objdump instructions of `shake256_mlkem768_rejection`.
Pointers have separate regions. Data words are symbolic. The interpreter
requires public loop counts and addresses, including stack realignment
for all System V entry residues modulo 64. It follows each actual loop
iteration. Each permutation must receive the previous result XORed with
the next input words or padding. The verifier checks the four output
words, a final 200-byte clear at the state base, and restoration of the
stack and saved registers. The modeled clear recognizes the local
`memset` wrapper or GCC's inline aligned clear for this specific length.
The platform `memset` contract is trusted.

[HashCheck.lean](HashCheck.lean) checks the recovered 225 input positions
against the independent layout and composes them with the checked
permutation. The `packed_caller` and `compact_caller` theorems give the
SHAKE256 model's first 32 bytes for arbitrary seed and ciphertext words.
The translation from machine code into these word operations is trusted.

## AVX2 Keccak-f[1600]

For `-march=x86-64-v3`, the interpreter follows the load, loop and store
instructions of `mlkem_keccakf1600_avx2`. It tracks 64-bit words through
unpacks, lane moves, shuffles, blends, spills and the final stores.
Only paired, complementary shifts on the same expression can become a
rotate. The checker resolves rotation counts and round constants from
read-only data. It checks the 25-word loop invariant, agreement of
replicated lanes, the same expressions for all 24 iterations, the exit
layout and preservation of RDI required by GCC's caller.

Lean parses the resulting postfix expressions and checks each output
against the scalar specification after normalizing XOR order. The
`checked_packed` theorem gives the full permutation for any input.
The specialized four-stream and eight-stream kernels remain outside
this functional proof.

## AVX-512VL Keccak-f[1600]

`make verify-x86-keccak` checks `mlkem_keccakf1600_avx512vl` from
[sha3_256_1184_avx512vl.S](../../sha3_256_1184_avx512vl.S) in the same five
files. CI runs both GCC and Clang with `-march=x86-64-v4`. The specialized
public-key hash uses a separate kernel.

[check_keccak.py](check_keccak.py) locates the 309-byte wrapper and the
981-byte private core at wrapper offset 0x380. An unrelated function
occupies the gap. The wrapper loads and stores 25 words and calls the
private core directly. The checker resolves its RIP-relative constant
table using the object relocation or the linked displacement. It zeroes
only the four displacement bytes and appends the referenced 192 bytes
from read-only data. The printed SHA-256 covers this normalized image.
In each executable the checker also requires three direct calls from
`shake256_mlkem768_rejection` for the first, middle and final blocks.

[Keccak.lean](Keccak.lean) checks the wrapper, loop setup, back edge and
return against fixed encodings, allowing GNU and LLVM assembler variants.
It decodes the 142 instructions in the loop body. Only unmasked 128-bit
register operations, one load of a round constant and one pointer increment
are accepted. Each register holds one state word in its low 64 bits.
No accepted instruction mixes the two lanes. Lean generates the 24 round
constants from [FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) and
checks the referenced bytes in little-endian order.

| Theorem | Statement for any accepted image |
| --- | --- |
| `checked_permutation` | For arbitrary input and scratch registers, the low words of XMM0–24 after 24 rounds equal the [scalar specification](../../benchmarks/2026-12-13-simd-proof-pilot/NEONKeccak.lean). Two executions agree on round numbers, instruction indices and relative constant-read offsets. |
| `checked_reads` | The loop reads one 64-bit constant at each offset 0, 8, …, 184 in order and stays within 192 bytes. |
| `checked_rejection` | A word-level model of the C caller using the checked permutation yields the first four words of the scalar SHAKE256 model on `z \|\| c`. |

The proof symbolically executes one round, normalizes XOR ordering and
compares all 25 expressions to the scalar round. Induction composes the
rounds. For the caller, `block_layout` checks all 225 state-word positions
against the concatenated message layout. The first block uses 32 bytes of
`z` and 104 bytes of ciphertext. Seven full blocks and a final 32 bytes
consume the rest of the ciphertext. The last block adds the SHAKE suffix
at byte 32 and the final bit at byte 135. The proof assumes little-endian
word loads and output serialization. All three theorem checks require
only `propext`, `Classical.choice` and `Quot.sound`.

## Scope

The trusted boundary includes the instruction encodings and their
interpretation, ELF tools and checker, Lean runtime evaluation, the System V
AMD64 ABI, stable disjoint buffers, a valid return address and fault-free
accesses. The model treats vector operations as fixed instructions.
Equal traces imply equal costs for any cost function of only those traces.
The proof does not establish hardware latency, speculative execution
behavior, power consumption or absence of all residual copies. The
entry fence and post-return padding are checked as bytes.

The comparison result stays secret. The Keccak functional proofs assume
the decoder and instruction semantics, including the fixed AVX-512VL
wrapper and loop control. These results cover the selected single-state
permutations and the fixed rejection hash. They do not establish functional
correctness of the other candidate derivation, decryption, re-encryption
or entire KEM. See [SECURITY.md](../../SECURITY.md) and the
[whole-product trace assumptions](Trace.md).
