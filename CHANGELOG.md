# Changelog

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
