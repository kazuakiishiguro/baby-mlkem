# Changelog

## 1.1.0 — 2027-01-01

- Kept the three fixed-size ML-KEM-768 entry points and added five
  functions to the [C API](baby_mlkem_api.h). Callers can validate
  encapsulation and decapsulation keys, use checked encapsulation and
  decapsulation, and clear their own buffers. Checked decapsulation
  preserves implicit rejection for correctly sized ciphertexts.
- Added Linux and macOS AArch64 support with NEON arithmetic, paired
  Keccak on SHA3-capable CPUs, interoperability checks and CI.
- Shortened the lifetime of secret intermediates, added barriers at
  selected API boundaries and expanded the [x86 checks](proof/x86/README.md)
  for implicit rejection, hashing, matrix sampling and cleanup. An optional
  [AArch64 build](proof/aarch64/README.md) verifies instruction and address
  traces under explicit assumptions. The implementation remains
  [experimental](SECURITY.md).
- Fused [forward NTT stages](benchmarks/2027-01-01-forward-ntt/README.md)
  on x86, sped up 12-bit encoding and reused the AVX2 workspace for
  public matrix sampling and hashing. Recorded [release measurements](benchmarks/2027-01-01-release/README.md)
  against v1.0.9 and eleven configurations from ten projects. Fixed-size
  AVX2 encapsulation still took 1.2–1.8% longer than in v1.0.9 on the
  measured host.
- The Clang x86-64 native product now requires `memset` alongside
  `memcpy` in freestanding builds. The AVX2 product already required both.
- Fixed `make clean` on hosts without AVX-512. It now removes stale
  AVX-512 product objects that could cause link errors after switching
  from Clang to GCC.

## 1.0.9 — 2026-12-24

- Added wolfSSL 5.9.6 to the speed comparisons, with source digest,
  ACVP and assembly dispatch checks. Updated the Botan, libjade,
  libcrux and mlkem-native builds.
- Reused benchmark binaries across alternating pairs, checked upstream
  revisions before reporting updates and compared roundtrip ratios before
  display rounding. Added offline regression tests to CI.
- Recorded the [v1.0.8 baseline](benchmarks/2026-12-21-speed/README.md)
  for eleven configurations. Included the AVX2 encapsulation loss against
  OpenSSL EVP and a separate comparison with serialized keys.
- Optimized AVX2 matrix sampling, polynomial products and the inverse NTT.
  [Direct measurements](benchmarks/2026-12-21-encapsulation/README.md)
  on a Threadripper 7980X show an 8.56% drop in median encapsulation time
  and 2,122 fewer bytes in the product object's code and read-only data.
  The public API is unchanged.
- Proved that the [seven-stage AVX2 inverse NTT model](benchmarks/2026-12-13-simd-proof-pilot/README.md#seven-stage-inverse-transform)
  agrees with the scalar inverse for canonical inputs under both compiler
  schedules. CI checks the signed stage-six and canonical stage-seven
  outputs against Lean and traces the Montgomery factors in GCC and Clang.
- Recorded a [44/44 AVX2 report](benchmarks/2026-12-24-release/README.md)
  and five longer OpenSSL comparisons. All five confidence intervals
  for encapsulation with a loaded EVP key included 1. Updated the libjade
  revision after verifying that its ML-KEM inputs were unchanged.

## 1.0.8 — 2026-12-20

- Corrected two gaps in the AVX2 verification model. The forward proofs now
  use the centered Montgomery factors from the generated tables, and L1
  pairs coefficients two positions apart. Earlier proofs used ordinary
  roots and the distance-eight L3 pairing.
- Added GCC and Clang checks for the runtime factors, full forward NTT and
  tail loads, twiddle assignment and stores. Tracing is enabled only in the
  test translation unit.
- CI now runs the Lean pilot with a pinned toolchain and saves the AVX2
  product and benchmark disassembly evidence separately by symbol.
- Proved signed bounds through all seven AVX2 forward stages and equality
  to the scalar model after canonicalization for canonical inputs. Added
  Clang syntax tree checks for the tail helper arguments and C tests for
  intermediate values and all signed 16-bit inputs to the final reduction.
- Proved that both AVX2 in-place schedules preserve the scalar result and
  cover the 512-byte buffer exactly. Extended the source checks to the
  head and final loops and checked the access widths and byte order of
  ten isolated load and store helpers in Clang LLVM IR.
- The public API is unchanged. In local builds with Clang and GCC, the
  AVX2 and native product objects were byte-for-byte identical to v1.0.7
  for each compiler and profile.

## 1.0.7 — 2026-12-17

- **Instruction-shape model.** `AsmShape.lean` records the shape the compiler
  emits for the Montgomery butterfly (`vpmullw`, two `vpmulhw`, `vpsubw`) and
  its basic properties, so the instruction-pattern job's target is a checked
  object.
- Documentation only; the library and the artifact are unchanged.

## 1.0.6 — 2026-12-17

- **Per-layer lane mapping proof.** `AddressLanes.lean` states the mapping of
  each of the three tail layers separately (their C pointers differ) and checks
  that each layer's 128 pairs cover the 256 coefficients exactly once and that
  no pair has equal operands.
- Documentation only; the library and the artifact are unchanged.

## 1.0.5 — 2026-12-17

- **Address partition proof.** `Address.lean` checks the tail layer's address
  mapping as a finite fact: the 128 pairs touch every one of the 256
  coefficients exactly once, the two operands of every pair are distinct, and
  the first operand is in the block's lower half while the second is in the
  upper half.
- **Pilot summary.** `benchmarks/2026-12-13-simd-proof-pilot/README.md` now
  tabulates the milestones, the theorems and how each is proved, the
  reproducing commands, and the boundary: the Lean list indices versus the
  pointer arithmetic, and the compiler's instruction selection, are checked
  against the build by the instruction-pattern job and by review.
- Documentation only; the library and the artifact are unchanged.

## 1.0.4 — 2026-12-15

- **AVX2/AVX-512 butterfly proofs** (`benchmarks/2026-12-13-simd-proof-pilot/`).
  For the shipped twiddles the 16-bit Montgomery butterfly is proved to compute
  the scalar Montgomery reduction (127 twiddles x 65,536 lane values), its
  output is proved to lie in `(-q, q)` and not to wrap when added, the lazy tail
  layer's 32-bit reduction is proved over its 64 twiddles and every coefficient,
  packing is proved exact below `2^16`, the layer is proved pointwise, the
  GCC AVX-512 asymmetric accumulator's mask is proved to select the odd lanes,
  and the twiddle precomputation relation is checked for all 1,951 lanes of the
  generated tables.  Two checks tie this to the build: an instruction-pattern
  job and the precomputation check, both in CI.
- **CI fixes.** The native matrix row passed an empty `ARCH_CFLAGS`, which
  overrode `-march=native` and built the generic x86-64 path (146 KB, no vector
  instructions) instead of the native one; it now passes `-march=native`.  The
  toolchain step no longer depends on a single apt mirror.
- **Reproducible checks.** The cross-path corpus digest is pinned in the script
  and enforced by CI (381,228 bytes, `e4d8f908...`), and the ACVP header records
  the SHA-256 of its source files and the test-case ids it uses.

## 1.0.3 — 2026-12-12

- libjade measured (1.80x), so every gate configuration now has a measurement on
  the same machine and method: nine projects, with Kyber entered twice.  The
  libjade checkout at the pinned commit carries the generated AVX2 assembly and
  its SHA-256 values match the ones the harness expects.
- The speed table is internally consistent: each row is one paired run and the
  speedup is the comparator's time divided by the local time; the two-order
  medians are recorded separately.
- Documentation only otherwise; the library and the measured artifact sizes are
  unchanged (43,898 B AVX2, 51,201 B native).

## 1.0.2 — 2026-12-11

- AddressSanitizer and UBSan run in CI (`scripts/verify_sanitizers.sh`), and the
  suite is clean under both.
- A libFuzzer harness for decapsulation (`fuzz_decaps.c`,
  `scripts/verify_fuzz.sh`) fuzzes the ciphertext bytes and the length, so the
  fixed-size fast path and the generic rejection path are both covered; CI runs
  it for 60 seconds on every push.
- The NIST ACVP ML-KEM-768 vectors are checked in
  (`acvp_mlkem768_vectors.h`, generated by `scripts/generate_acvp_vectors.py`):
  two key generation, two encapsulation and two decapsulation cases, the latter
  including implicit rejections.

## 1.0.1 — 2026-12-11

- Decapsulation timing statistics (`test_timing.c`,
  `scripts/verify_constant_time.sh`): Welch's t of -0.6 to -0.8 for the two
  comparisons it makes, i.e. no measurable timing difference at 200,000 samples
  per class.
- Interoperability test against vendored PQClean in both directions
  (`test_interop.c`, `scripts/verify_interop.sh`).
- Botan and libcrux measured (6.50x and 1.92x), so nine of the ten comparators
  are re-verified; only libjade remains, with the reason recorded.
- The constant-time comparison and selection moved out of line with `minsize`:
  the artifact is 51,201 B in the native profile and 43,898 B in the AVX2 one,
  both again below mlkem-native, at a roundtrip cost of 0.5 %.
- Nightly measurement workflow; migration note for the rewritten history.

## 1.0.0 — 2026-12-04

First public release.

- ML-KEM-768 (FIPS 203) in one C file, with a three-entry-point product API
  (`baby_mlkem768_keypair_derand`, `baby_mlkem768_encaps_derand`,
  `baby_mlkem768_decaps`).
- Profiles: x86-64 scalar, AVX2 and AVX-512; cross-compiled for `rv64gc` and
  `aarch64`.  Product artifact: 44,081 B (AVX2) and 52,204 B (native).
- Roundtrip is 1.36x to 2.44x faster than six rebuilt comparators (median of two
  paired runs in opposite orders); libcrux, libjade and Botan are not
  re-verified, with the reasons in `benchmarks/2026-12-04-full-gate/`.
- Constant-time decapsulation: no early exit in the ciphertext comparison, the
  rejection key is computed unconditionally, and the selection is a mask.
  `test_timing.c` reports Welch's t between -0.6 and -0.8 for the comparisons it
  makes.
- The reciprocal reduction and its machine code are checked in Lean 4
  (`benchmarks/2026-12-04-lean-machine-proof/`), and the message-recovery
  boundary is covered by an exhaustive test over all 3,329 coefficients.
- Threading: single-threaded by default; `-DMLKEM_THREAD_SAFE` makes concurrent
  calls safe (thread-local scratch, atomic one-time initialisation).
- CI: correctness vectors for clang/gcc in three profiles, the product link
  path, the cross-path corpus, concurrent calls, and a nightly measurement job.
