# baby-mlkem

An ML-KEM-768 (FIPS 203) implementation written from scratch in one C
translation unit: `baby-mlkem.c`. No external libraries and no generated code.
The product artifact references only `memcpy` and `bcmp`, so it links into a
freestanding image with those two symbols.

The same source builds three ways, selected by the compiler flags:

| Profile | Flags | Notes |
| --- | --- | --- |
| scalar | no SIMD | readable reference path, portable |
| AVX2-only | `-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f` | runs on any AVX2 x86-64 |
| native | `-march=native` | AVX-512 (VL/BW/VBMI/VBMI2, optional VNNI) |

Other targets (RISC-V, AArch64) cross-compile from the same file; on any
non-x86 target the scalar reductions switch to a 40-bit reciprocal
automatically (see "Portability" below).

## Verified results (2026-12-04, this branch)

Speed and size against every comparator that builds in this environment. Speed
is the median of two runs of 600 iterations with the CPU pinned to core 0,
`bench_productc` (product artifact, caches disabled) against each comparator's
own normalized product benchmark. `local` is this implementation; lower is
better.

### Roundtrip speed

Each row is one paired run (local first) and the speedup is the comparator's
time divided by the local time.  The first seven were also measured in the
opposite order; the medians are in
`benchmarks/2026-12-04-full-gate/paired_two_orders.log` (Kyber 1.36x,
mlkem-native 1.57x, PQClean AVX2 1.83x, liboqs 1.72x, BoringSSL 2.44x,
OpenSSL 2.27x).

| Comparator | local (ns) | comparator (ns) | speedup |
| --- | ---: | ---: | ---: |
| Kyber reference (AVX2) | 11,689 | 15,980 | **1.37x** |
| mlkem-native | 11,715 | 18,538 | **1.58x** |
| PQClean (AVX2) | 11,695 | 22,058 | **1.89x** |
| PQClean (clean C, same build) | 11,695 | 113,259 | **9.68x** |
| liboqs | 11,780 | 20,326 | **1.73x** |
| BoringSSL | 11,692 | 29,017 | **2.48x** |
| OpenSSL | 11,688 | 26,575 | **2.27x** |
| libcrux (0.0.13) | 11,690 | 22,424 | **1.92x** |
| libjade | 11,748 | 21,144 | **1.80x** |
| Botan | 11,740 | 76,294 | **6.50x** |

Measured on 2026-12-04 (and on 2026-12-11 for libcrux, libjade and Botan),
600 iterations, one CPU pinned, after the constant-time decapsulation change.
Comparator revisions, the conditions and the raw logs are in
`benchmarks/2026-12-04-full-gate/`; the earlier table (which did not pay for the
unconditional rejection key) is kept there as the previous record.

Every comparator is slower than this implementation, by 1.37x to 9.68x, and that
already includes paying for the unconditional rejection key.  All ten gate
configurations (nine projects; Kyber is entered twice, once with the comparator's
own flags and once with ours) were rebuilt or measured here, three of them
needing explicit work: Botan's cache
audit is bypassed with `BOTAN_SKIP_CACHE_AUDIT=1` and its benchmark adapter was
updated to the current internal KEM-options API; libcrux is measured at 0.0.13
with the `unsafe_op_in_unsafe_fn` lint allowed; and libjade is measured from a
checkout of `formosa-libjade` at the commit the harness pins, whose committed
assembly, header and Jasmin source match the expected SHA-256 values.

The current record is `benchmarks/2026-12-04-full-gate/`; the previous
verification run, taken before the constant-time change, is in
`benchmarks/2026-12-03-world-fastest-verification/`.

### Primary object size

Primary object bytes of the normalized product (code + read-only data, no
unwind tables), measured with `scripts/measure_product_size.sh`. The comparator
numbers are from the 2026-11-18 refresh; this implementation's product is
re-measured on this branch and is 1,066 bytes *smaller* in the AVX2 profile than
when that table was taken (`45,032 -> 43,766`), so the margins below are
conservative.

| Comparator | AVX2-only | native |
| --- | ---: | ---: |
| **baby-mlkem** | **43,898** | **51,201** |
| mlkem-native | 51,325 | 51,244 |
| OpenSSL | 59,794 | 118,277 |
| Kyber reference | 62,970 | 61,032 |
| Kyber reference, fair flags | 63,373 | 61,371 |
| libjade | 61,331 | 61,331 |
| PQClean | 61,827 | 60,950 |
| liboqs | 81,352 | 70,228 |
| BoringSSL | 130,353 | 199,580 |
| libcrux | 142,302 | 137,086 |
| Botan | 172,308 | 204,536 |

So the artifact is the smallest of the set in both profiles: 43,898 bytes in
the AVX2 profile and 51,201 in the native one, i.e. 7,427 and 43 bytes smaller
than mlkem-native.  The constant-time decapsulation of 2026-12-04 still costs
about 1.1 KB of code, but moving its comparison and selection loops out of line
with `minsize` recovered it: the roundtrip is 0.5 % slower than before that
change, and the artifact is back under the previous size.

## Build and test

```sh
make clean && make test          # correctness vectors, native profile
make clean && make test ARCH_CFLAGS="-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f"
make clean && make test CC=gcc   # the scalar and AVX2 paths are compiler-agnostic
make check-ntt-roots             # NTT root tables match their generator
```

`make product` builds the three-entry-point artifact (`baby_mlkem768_product.o`)
and `make test-product` links and runs it. `make bench`, `make bench-ntt`,
`make bench-keccak` and `make bench-stages` build the cycle benchmarks.

Two build rules to know:

- **Start from `make clean`.** The object name does not encode `CC` or
  `ARCH_CFLAGS`, so changing either without cleaning reuses objects compiled for
  the previous configuration.
- **Profiles are selected by `ARCH_CFLAGS`, not by the compiler.** Tested here:
  clang 18 and gcc 13, x86-64 with `-mno-avx` (scalar), `-mavx2 -mbmi2
  -mpopcnt -mno-avx512f` (AVX2) and the default native build (AVX-512F/BW);
  the code also cross-compiles for `riscv64` and `aarch64`. The AVX2 profile
  needs `-march=x86-64-v3` or an explicit feature set; a bare `-mavx2` is not
  enough because the kernels use `-mbmi2`-level instructions in places.
  Freestanding links need `memcpy` in every configuration and `memset` for the
  clang AVX2 object; other toolchains can also emit `memcmp`.

## Using it

Build the artifact for the profile you ship:

```sh
make clean && make product       # native (AVX-512)
make clean && make product ARCH_CFLAGS="-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f"
```

(`make clean` matters between profiles: the object name does not encode the
compiler or the architecture flags.)

That writes `baby_mlkem768_product.o`, a relocatable object defining the three
functions below. What it leaves undefined, measured here: `memcpy` in every
configuration, and `memset` as well for the clang AVX2 build. It links into
ordinary applications directly, and into freestanding images that provide those.

```c
#include "baby_mlkem_api.h"

uint8_t ek[BABY_MLKEM768_PUBLIC_KEY_BYTES];       /* 1184 */
uint8_t dk[BABY_MLKEM768_SECRET_KEY_BYTES];       /* 2400 */
uint8_t ct[BABY_MLKEM768_CIPHERTEXT_BYTES];       /* 1088 */
uint8_t ss_enc[BABY_MLKEM768_SHARED_SECRET_BYTES];/* 32 */
uint8_t ss_dec[BABY_MLKEM768_SHARED_SECRET_BYTES];
uint8_t keypair_coins[BABY_MLKEM768_KEYPAIR_COINS_BYTES]; /* 64: d || z */
uint8_t encaps_coins[BABY_MLKEM768_ENCAPS_COINS_BYTES];   /* 32: m */

/* fill the coins from a CSPRNG first */
baby_mlkem768_keypair_derand(ek, dk, keypair_coins);
baby_mlkem768_encaps_derand(ct, ss_enc, ek, encaps_coins);
baby_mlkem768_decaps(ss_dec, ct, dk);             /* ss_dec == ss_enc */
```

All three functions return `void`. The only randomness is the caller's: 64 bytes
for a key pair and 32 for an encapsulation, so the same coins give the same
output — that is what the known-answer tests use. A ciphertext that does not
re-encrypt decapsulates to the FIPS 203 implicit-rejection value rather than
failing, so a mismatch is reported by comparing `ss_dec` with the expected
secret, not by an error code. Zeroise `dk`, the coins and the shared secret in
the caller when they are no longer needed.

Threading: the default build keeps the call scratch in plain statics and is
single-threaded.  Build with `-DMLKEM_THREAD_SAFE` to move that scratch to
thread-local storage; together with the internal caches that the product build
already compiles out, the artifact is then safe to call from several threads
(checked with ThreadSanitizer and by `scripts/verify_thread_safety.sh`).  The
cost is a larger artifact (about 4.4 KB in the native profile) and one
thread-local block per thread.  Freestanding builds (`__STDC_HOSTED__ == 0`)
cannot use thread-local storage, so `MLKEM_THREAD_SAFE` has no effect there and
the build stays single-threaded.

Decapsulation avoids branches on the secret.  The ciphertext check folds over
all 1,088 bytes with no early exit and the length difference is folded in as
well; the rejection key `J(z || c)` is computed unconditionally; and the two
candidate secrets are combined with a mask.  What that does *not* claim: the
compiler is free to turn the masked selection into a masked load (clang does, for
the native profile: a fixed stack slot, masked by the comparison result), and any
timing property beyond "no data-dependent branch and no data-dependent address"
would need to be established on the target's microarchitecture.  As evidence at
this level, `test_timing.c` (run by `scripts/verify_constant_time.sh`) compares
two rejected ciphertexts that differ in the first and in the last byte, and a
valid ciphertext against an invalid one: with 200,000 samples per class and the
slowest 10 % dropped, Welch's t is between -0.6 and -0.8 in the native and AVX2
profiles (five runs), i.e. no measurable difference at this sample size.  The
unconditional rejection key costs about 1.5 µs per decapsulation on a desktop
core (2.7 → 4.2 µs here); mlkem-native and the reference implementation pay the
same cost, so the comparison in this repository is like-for-like.

The implementation is one C file: copying `baby-mlkem.c`, `baby_mlkem_api.c`,
`baby_mlkem_api.h`, `keccakf1600_avx2.h`, `ntt_roots_generated.h` and the
`*.S` files substitutes for the object. `make test-product` links the object and
runs a roundtrip through exactly this interface; `test.c` holds the FIPS 203
vector and cross-path tests.

## Reproducible checks

Two checks produce byte-exact outputs that a downstream user can verify:

- **Cross-path corpus.** `scripts/verify_cross_path_corpus.sh` builds sixteen
  configurations (the three core profiles and the two vendored backends, each
  with clang and gcc) and compares the 381,228-byte corpus they emit.  The
  digest is pinned in the script and checked by CI:
  `e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67`.
  A different digest fails the job, and `EXPECTED_SHA256=...` overrides it for a
  deliberate change.
- **NIST ACVP vectors.** `acvp_mlkem768_vectors.h` records the SHA-256 of the two
  ACVP-Server files it was generated from and the test-case ids it uses
  (key generation 26 and 27, encapsulation 26 and 27, decapsulation 86 and 87).
  `scripts/generate_acvp_vectors.py` warns when regenerating from files with a
  different hash, so a changed vector source is a visible decision.

## Verification gates

`AGENT.md` defines what counts as evidence in this repository. The gates are:

```sh
make clean && make test
PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0 \
  ./scripts/verify_world_fastest.sh 600 2
PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0 \
  ./scripts/verify_world_fastest_strict.sh 600 2
```

`scripts/` builds each comparator from source at the revision recorded under
`benchmarks/`, normalizes it to the same product interface, and measures both
sides in alternating order.  `benchmarks/2026-12-04-full-gate/` holds the
current run, one log per comparator plus the two-order medians;
`benchmarks/2026-12-03-world-fastest-verification/` is the earlier run, before
the constant-time change.

Notes for reproducing in a restricted environment:

- the comparator checkouts default to `/tmp`; set `KYBER_DIR`, `PQCLEAN_DIR`,
  `LIBOQS_DIR`, `BORINGSSL_DIR`, `OPENSSL_DIR`, `BOTAN_DIR`,
  `MLKEM_NATIVE_DIR`, `LIBCRUX_BENCH_DIR` and `LIBJADE_DIST_ROOT` to a persistent
  directory if `/tmp` is volatile;
- libcrux needs a writable `CARGO_HOME` (the crates.io cache is written there);
- the comparator audit needs `ripgrep` on `PATH`.

## Portability

The scalar path is plain C99 and cross-compiles as-is. On targets without a fast
integer divider (RISC-V, AArch64) the reductions switch to

```
q = (x * ceil(2^40/Q)) >> 40,   r = x - q*Q
```

which is exactly `x mod Q` for `x < 346,084,868` — wider than either reduction
site needs (`x <= 3328^2` in the NTT butterfly, `x <= 6*3328^2` in basemul), so
the fixups disappear. The statement is machine-checked exhaustively in Lean 4
(`benchmarks/2026-12-03-nocompiler-feasibility/lean/MlkemReduce.lean`), and the
same directory records the study of proving machine-code rewrites with
NoCompiler.

## AVX2 forward NTT verification

The [SIMD pilot](benchmarks/2026-12-13-simd-proof-pilot/README.md) checks
the forward Montgomery multiply for all 127 product factors and 65,536 lane
inputs. For canonical inputs the in-place model proves that signed
operations stay in range and final outputs equal the scalar reference.
Checks cover all seven stages, buffer offsets and the byte order of the
load and store helpers in isolated Clang builds. Run
`./scripts/verify_simd_proofs.sh` on an AVX2 host
with the pinned Lean toolchain. A separate disassembly check records
instruction subsequences in the AVX2 product and the 32-bit benchmark.

## Performance work

The implementation is the result of measured A/B work: every optimization, and
every rejected one, is logged in `note.md` with its numbers, and the raw runs are
kept under `benchmarks/`. Recent changes:

- `perf: faster basemul for Fil-C and vectorised native decryption` — an AVX2
  basemul kernel with the scalar reduction schedule (three reductions per output
  pair) and a vectorized final NTT level for the native fused decrypt.
- `perf: exact reciprocal reduction for non-x86 scalar paths` — the reduction
  above.

## Repository layout

```
baby-mlkem.c              the core: Keccak, NTT, sampling, K-PKE, ML-KEM-768
baby_mlkem_api.{c,h}      product API
test.c, test_product.c    vector/cross-path and product tests
bench*.c                  cycle benchmarks
include/                  vendored comparator sources (PQClean, Kyber)
scripts/                  comparator builds, size/speed gates, statistics
benchmarks/               dated runs: reports, raw logs, A/B records
note.md                   engineering log (question, change, measurement, verdict)
AGENT.md                  acceptance rules
THIRD_PARTY_NOTICES.md    provenance of vendored code
```

## License

baby-mlkem is licensed under the Apache License, Version 2.0 (see `LICENSE`);
`NOTICE` carries the attribution, and `THIRD_PARTY_NOTICES.md` lists the
vendored comparator sources with their licenses.

## How to read the history

The commits are meant to be read in order; they are grouped so that each step is
self-contained:

1. **Core, in six parts** — randomness and Keccak, ring arithmetic and the NTT,
   CBD sampling and the matrix, compression and byte encodings, K-PKE, then
   ML-KEM-768 itself.
2. **Tests and API** — the FIPS 203 vectors and cross-path checks, then the
   three-function product API and its test.
3. **Benchmarks and gates** — the cycle benchmarks, the vendored comparators, the
   comparison harness with its size and speed gates, and the recorded evidence.
4. **Verification studies** — the NoCompiler assessment and its retry, the
   machine-code equivalence proofs in Lean, and the RV64/AArch64 measurements.
   `benchmarks/README.md` says which claim each directory supports.
5. **Hardening for release** — constant-time decapsulation, the `Compress_1`
   boundary fix, reentrancy, licence inventory, CI, and the final gate record.

Two tags mark older states: `benchmarks-full` is the tree before the benchmark
directories were trimmed, and `pre-history-cleanup` is the tip before the
history was reorganised in 2026-12-04.

The history was rewritten once (2026-12-04) to group the commits, so a clone
made before then needs `git fetch --all --tags && git reset --hard origin/main`;
`pre-history-cleanup` keeps the old tip reachable.

## Provenance

The comparator sources under `include/` are vendored from their upstream
projects; `THIRD_PARTY_NOTICES.md` lists them with their licenses. The
implementation itself is original, written against FIPS 203.
