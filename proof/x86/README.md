# AVX2 and AVX-512 implicit rejection

The regular Linux x86-64 build uses [mlkem_decide_x86.S](../../mlkem_decide_x86.S)
for the final comparison and key selection in ML-KEM-768. It follows
[FIPS 203, Algorithm 18](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)
with both candidate keys available before the decision. The ciphertext
and its re-encryption each occupy 1,088 bytes. The function receives only
pointers and has no validity return value.

## Reproduce the check

Use GNU binutils, Python 3, GCC or Clang, and Lean from the
[project pin](../../benchmarks/2026-12-13-simd-proof-pilot/lean-toolchain).

```sh
elan toolchain install "$(cat benchmarks/2026-12-13-simd-proof-pilot/lean-toolchain)"
make clean
make verify-x86-decision CC=clang ARCH_CFLAGS="-march=x86-64-v3"
make clean
make verify-x86-decision CC=gcc ARCH_CFLAGS="-march=x86-64-v4"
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
different bytes fails this check. The four files are as follows.

| File | Role |
| --- | --- |
| `baby_mlkem768_product.o` | Regular eight-function product |
| `baby_mlkem768_benchmark.o` | Three-function size comparison |
| `product_testc` | Linked API and ACVP tests |
| `bench_productc` | Linked speed and corpus benchmark |

## What Lean proves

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

## Scope

The trusted boundary includes the instruction encodings and their
interpretation, ELF tools and checker, Lean runtime evaluation, the System V
AMD64 ABI, stable disjoint buffers, a valid return address and fault-free
accesses. The model treats vector operations as fixed instructions.
Equal traces imply equal costs for any cost function of only those traces.
The proof does not establish hardware latency, speculative execution
behavior, power consumption or absence of all residual copies. The
entry fence and post-return padding are checked as bytes.

No part of this result assumes that the ciphertext comparison result is
public. The surrounding caller, SHAKE256 fallback derivation, decryption,
re-encryption, key generation and encapsulation remain outside this
machine-code theorem. See [SECURITY.md](../../SECURITY.md) for the other
controls and [local results](../../benchmarks/2026-12-30-hardening/README.md#x86-simd-decision)
for the cost of the change.
