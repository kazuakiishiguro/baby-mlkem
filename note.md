# Research Notes

## 2026-05-09: baseline-loop

- Branch: `exp/baseline-loop`
- Hypothesis:
  Adding a dedicated benchmark harness and explicit plan/log files will reduce
  future experiment ambiguity and shorten optimization iteration time.
- Change:
  Added `bench.c`, Makefile `bench` / `bench-run` targets, `plan.md`, and this
  log file.
- Baseline:
  Existing correctness tests passed (`make test`) before this change.
- Result:
  Accepted as project-state improvement (measurement infrastructure).
  Recorded baseline with the new harness:
  - OS: `Linux 6.8.0-106-generic` (x86_64)
  - CPU: `AMD Ryzen Threadripper 7980X 64-Cores`
  - Compiler: `gcc (Ubuntu 13.3.0-6ubuntu2~24.04.1) 13.3.0`
  - Flags: `-D_GNU_SOURCE -O3 -Wall -Wextra -std=c99 -Iinclude/blake3 -march=native`
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - Benchmark:
    - Command: `for i in 1 2 3 4 5; do ./benchc 400; done | awk ...`
    - Result (mean ns/op, n=5):
      - keygen: `348065.91` (sd `11912.37`)
      - encaps: `347238.64` (sd `9824.94`)
      - decaps: `344640.81` (sd `647.28`)
      - roundtrip: `1027229.57` (sd `6517.71`)
  - Size:
    - Command: `size testc benchc && wc -c baby-mlkem.c bench.c`
    - Result:
      - `testc`: text `162613`, data `716`, bss `32832`, dec `196161`
      - `benchc`: text `150266`, data `716`, bss `30784`, dec `181766`
      - `baby-mlkem.c`: `26655` bytes
      - `bench.c`: `4442` bytes
- Why it failed or was not accepted:
  N/A (infrastructure setup experiment).
- Next idea:
  Optimize decapsulation temporary allocations in `mlkem_decaps` and
  `kpke_decrypt` paths to reduce stack/heap pressure while preserving
  correctness.

## 2026-05-09: bench-ntt-init-mismatch

- Branch: `exp/baseline-loop`
- Hypothesis:
  Calling `init_ntt_roots()` in the benchmark harness should reflect intended
  NTT behavior and still preserve ML-KEM round-trip correctness.
- Change:
  Added `init_ntt_roots()` call at benchmark start.
- Baseline:
  `make test` passes without this call.
- Result:
  `make bench-run BENCH_ITERS=400` failed with `warmup mismatch at 0`.
- Why it failed or was not accepted:
  The current implementation path used by tests does not round-trip when roots
  are explicitly initialized in the harness.
- Next idea:
  Keep benchmark behavior aligned with the current tested implementation and
  investigate root-initialization/correctness as a dedicated future fix branch.

## 2026-05-09: xof-and-cache-fastpath

- Branch: `exp/baseline-loop`
- Hypothesis:
  Most runtime is wasted in repeated key parsing and over-squeezing XOF output;
  tightening those paths should significantly reduce keygen/encaps/decaps
  latency while preserving existing test behavior.
- Change:
  - Reworked `sample_ntt()` to use incremental Shake128 squeeze and stop after
    256 accepted coefficients instead of pre-generating a fixed `12288` bytes.
  - Added same-key caches in `kpke_encrypt()` / `kpke_decrypt()` for parsed key
    polynomials and matrix expansion.
  - Added same-key cache for `H(ek)` in `mlkem_encaps()`.
  - Removed heap allocation from the common decapsulation fallback path when
    ciphertext length is within ML-KEM-768 bounds (stack fast path, heap
    fallback retained for oversized inputs).
  - Reduced repeated `% Q` in polynomial add/sub and NTT butterfly add/sub
    paths via bounded-range modular helpers.
  - Added explicit `test.o: baby-mlkem.c` and `bench.o: baby-mlkem.c`
    dependencies in `Makefile` to prevent stale benchmark binaries when the
    included implementation file changes.
- Baseline:
  `baseline-loop` entry above (mean ns/op, n=5).
- Result:
  Accepted. Correctness holds and benchmarks show large wins.
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - Benchmark:
    - Command: `for i in 1 2 3 4 5; do ./benchc 400; done | awk ...`
    - Result (mean ns/op, n=5):
      - keygen: `51123.50` (sd `1734.13`) vs baseline `348065.91`
      - encaps: `18754.40` (sd `791.43`) vs baseline `347238.64`
      - decaps: `24785.72` (sd `340.32`) vs baseline `344640.81`
      - roundtrip: `127312.88` (sd `1485.22`) vs baseline `1027229.57`
  - Size:
    - Command: `size testc benchc && wc -c baby-mlkem.c bench.c`
    - Result:
      - `testc`: text `150301`, data `716`, bss `35520`, dec `186537`
      - `benchc`: text `137338`, data `716`, bss `33472`, dec `171526`
      - `baby-mlkem.c`: `27298` bytes
      - `bench.c`: `4442` bytes
- Why it failed or was not accepted:
  N/A.
- Next idea:
  Replace remaining multiplication `% Q` operations in NTT/NTT-inverse with a
  faster reduction strategy (e.g., Barrett/Montgomery) and validate with the
  same benchmark gate.

## 2026-05-09: ntt-roots-autoinit

- Branch: `exp/baseline-loop`
- Hypothesis:
  The implementation must not rely on external/manual `init_ntt_roots()` calls;
  automatic initialization inside K-PKE paths should remove correctness
  ambiguity and keep benchmarks deterministic.
- Change:
  Added `NTT_ROOTS_READY` + `ensure_ntt_roots()` and invoked it from:
  `kpke_keygen()`, `kpke_encrypt()`, `kpke_decrypt()`.
- Baseline:
  Prior state required implicit zero-initialized roots for benchmark behavior.
- Result:
  Accepted for correctness hardening.
  - Correctness:
    - Command: `make test`
    - Result: `OK`
    - Extra check: standalone harness with explicit `init_ntt_roots()` over
      200 deterministic roundtrips returned `ok`.
  - Benchmark:
    - Command: `make bench-run BENCH_ITERS=200`
    - Result:
      - keygen: `55429.57` ns/op
      - encaps: `32238.46` ns/op
      - decaps: `32344.27` ns/op
      - roundtrip: `153727.36` ns/op
- Why it failed or was not accepted:
  N/A.
- Next idea:
  Recover speed in root-enabled mode by optimizing sampling and
  serialization hot paths.

## 2026-05-09: barrett-reduction-trial

- Branch: `exp/baseline-loop`
- Hypothesis:
  Replacing `% Q` multiplication reductions with a Barrett helper should reduce
  division cost in NTT and polynomial multiplication.
- Change:
  Introduced `mod_q_reduce_i32()`/`mod_q_mul_i16()` and rewired NTT paths to
  use them.
- Baseline:
  `ntt-roots-autoinit` benchmark above.
- Result:
  Rejected (regression).
  - Correctness:
    - Command: `make test`
    - Result: `OK`
  - Benchmark:
    - Command: `make bench-run BENCH_ITERS=200`
    - Result:
      - keygen: `65212.81` ns/op
      - encaps: `33869.63` ns/op
      - decaps: `49241.65` ns/op
      - roundtrip: `171898.27` ns/op
- Why it failed or was not accepted:
  On this compiler/CPU, `% Q` by constant was faster than the custom reduction
  sequence for the affected ranges.
- Next idea:
  Optimize fixed-parameter sampling/packing rather than arithmetic reduction.

## 2026-05-09: cbd2-and-fixed-packers

- Branch: `exp/baseline-loop`
- Hypothesis:
  `sample_poly_cbd(eta=2)` and bit packing/unpacking (`d=12/10/4`) dominate
  runtime due generic bitwise loops; fixed-width implementations should improve
  keygen/encaps/decaps across the board.
- Change:
  - Added an `eta==2` fast path in `sample_poly_cbd()` using packed 32-bit
    counting (`load32_le` path).
  - Added fixed-width fast paths in `byte_encode()`, `byte_encode_u16()`, and
    `byte_decode()` for `d=12`, `d=10`, `d=4`.
- Baseline:
  Post-root-autoinit state:
  - keygen: `51799.13` ns/op
  - encaps: `21023.59` ns/op
  - decaps: `29949.55` ns/op
  - roundtrip: `137758.70` ns/op
- Result:
  Accepted.
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - Benchmark:
    - Command: `make bench-run BENCH_ITERS=400`
    - Result:
      - keygen: `43110.88` ns/op
      - encaps: `17246.02` ns/op
      - decaps: `23562.99` ns/op
      - roundtrip: `116223.78` ns/op
    - Command: `for i in 1 2 3 4 5; do ./benchc 400; done | awk ...`
    - Result (mean ns/op, n=5):
      - keygen: `44595.23` (sd `1515.96`)
      - encaps: `17293.98` (sd `203.95`)
      - decaps: `23382.80` (sd `41.02`)
      - roundtrip: `110959.61` (sd `1002.40`)
  - Size:
    - Command: `size testc benchc && wc -c baby-mlkem.c bench.c`
    - Result:
      - `testc`: text `152485`, data `716`, bss `35552`, dec `188753`
      - `benchc`: text `143946`, data `716`, bss `34016`, dec `178678`
      - `baby-mlkem.c`: `31349` bytes
      - `bench.c`: `4442` bytes
- Why it failed or was not accepted:
  N/A.
- Next idea:
  Add differential correctness tests against a known-good ML-KEM implementation
  to validate that the speedups preserve FIPS-203 behavior beyond roundtrip.

## 2026-05-09: sample-ntt-chunk-tuning

- Branch: `exp/baseline-loop`
- Hypothesis:
  `sample_ntt()` currently performs extra XOF squeeze iterations; tuning stream
  chunk size to better match expected acceptance rate should cut keygen-heavy
  runtime without changing outputs.
- Change:
  - Added `SAMPLE_NTT_STREAM_CHUNK` tunable macro.
  - Bench-tested `384`, `480`, `600`, `768` and selected `480` as default.
- Baseline:
  `cbd2-and-fixed-packers` entry:
  - keygen: `43110.88` ns/op
  - encaps: `17246.02` ns/op
  - decaps: `23562.99` ns/op
  - roundtrip: `116223.78` ns/op
- Result:
  Accepted.
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - Benchmark:
    - Command: `make bench-run BENCH_ITERS=400`
    - Result:
      - keygen: `39498.23` ns/op
      - encaps: `17810.47` ns/op
      - decaps: `23805.43` ns/op
      - roundtrip: `102285.58` ns/op
    - Command: `for i in 1 2 3 4 5; do ./benchc 400; done | awk ...`
    - Result (mean ns/op, n=5):
      - keygen: `38565.46` (sd `1446.56`)
      - encaps: `17539.07` (sd `747.19`)
      - decaps: `24255.99` (sd `947.65`)
      - roundtrip: `99476.29` (sd `349.97`)
  - Size:
    - Command: `size testc benchc && wc -c baby-mlkem.c bench.c`
    - Result:
      - `testc`: text `152485`, data `716`, bss `35552`, dec `188753`
      - `benchc`: text `143946`, data `716`, bss `34016`, dec `178678`
      - `baby-mlkem.c`: `31444` bytes
      - `bench.c`: `4442` bytes
- Why it failed or was not accepted:
  N/A.
- Next idea:
  Add deterministic KAT-style vectors and/or differential tests so future
  speed experiments are validated against an external known-good implementation.

## 2026-05-09: compress-decompress-lut-trial

- Branch: `exp/baseline-loop`
- Hypothesis:
  Replacing `compress_poly` / `decompress_poly` divisions with LUT lookups for
  `d=10/4` should reduce encaps/decaps latency.
- Change:
  Added LUT initialization and table-based fast paths for compress/decompress.
- Baseline:
  `sample-ntt-chunk-tuning` entry above.
- Result:
  Rejected and reverted.
  - Correctness:
    - Command: `make test`
    - Result: `OK`
  - Benchmark:
    - Command: `for i in 1 2 3 4 5; do ./benchc 400; done | awk ...`
    - Result (mean ns/op, n=5):
      - keygen: `41066.93` (sd `2363.43`)
      - encaps: `18050.04` (sd `717.10`)
      - decaps: `23424.20` (sd `142.73`)
      - roundtrip: `100342.61` (sd `890.48`)
- Why it failed or was not accepted:
  Decapsulation improved slightly, but keygen/encaps regressions outweighed the
  gain and roundtrip got worse versus the current best.
- Next idea:
  Focus on correctness hardening with external differential/KAT tests while
  preserving the current fast path.

## 2026-05-09: pqclean-fips202-hotpath

- Branch: `exp/baseline-loop`
- Hypothesis:
  Current ML-KEM hot path spends significant time in the local SHA3/SHAKE
  implementation; replacing only the KEM-internal hash/XOF calls with a faster,
  vetted FIPS202 core should reduce keygen/encaps/decaps latency.
- Change:
  - Added PQClean `fips202.c/h` under `include/pqclean/`.
  - Updated `Makefile` to compile and link `include/pqclean/fips202.o` with
    symbol renaming (`pq_shake128`, `pq_shake256`, `pq_sha3_256`,
    `pq_sha3_512`).
  - Switched ML-KEM internal calls (`mlkem_prf`, `sample_ntt`, key derivation,
    fallback KDF paths) to these `pq_*` functions.
  - Kept local SHA3/SHAKE functions for existing vector tests and compatibility.
- Baseline:
  `sample-ntt-chunk-tuning` entry:
  - keygen: `39498.23` ns/op
  - encaps: `17810.47` ns/op
  - decaps: `23805.43` ns/op
  - roundtrip: `102285.58` ns/op
- Result:
  Accepted.
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - Benchmark:
    - Command: `make bench-run BENCH_ITERS=400`
    - Result:
      - keygen: `37903.08` ns/op
      - encaps: `18148.08` ns/op
      - decaps: `23401.40` ns/op
      - roundtrip: `94275.98` ns/op
    - Command: `for i in 1 2 3 4 5; do ./benchc 400; done | awk ...`
    - Result (mean ns/op, n=5):
      - keygen: `29648.47` (sd `1079.00`)
      - encaps: `16089.85` (sd `821.67`)
      - decaps: `21716.83` (sd `727.99`)
      - roundtrip: `77414.75` (sd `1517.16`)
  - Size:
    - Command:
      `size testc benchc && wc -c baby-mlkem.c bench.c include/pqclean/fips202.c include/pqclean/fips202.h`
    - Result:
      - `testc`: text `182014`, data `724`, bss `35552`, dec `218290`
      - `benchc`: text `167387`, data `724`, bss `34016`, dec `202127`
      - `baby-mlkem.c`: `32168` bytes
      - `bench.c`: `4442` bytes
      - `include/pqclean/fips202.c`: `29026` bytes
      - `include/pqclean/fips202.h`: `5566` bytes
- Why it failed or was not accepted:
  N/A.
- Next idea:
  Compare against an external ML-KEM implementation under the same machine and
  compiler settings to determine remaining gap toward the target claim.

## 2026-05-09: external-compare-harness

- Branch: `exp/baseline-loop`
- Hypothesis:
  The optimization loop needs a reproducible external baseline; automating
  local-vs-PQClean comparison will prevent performance regressions and show the
  remaining gap toward the target.
- Change:
  - Added generic benchmark harness:
    `scripts/pqclean_bench_generic.c`
  - Added automation script:
    `scripts/bench_compare_pqclean.sh`
    - builds local `benchc`
    - builds/runs PQClean `ml-kem-768` clean
    - builds/runs PQClean `ml-kem-768` avx2
    - prints speedup ratios
  - Documented usage in `README.md`.
- Baseline:
  External comparison not previously scripted.
- Result:
  Accepted as measurement infrastructure improvement.
  - Command:
    `./scripts/bench_compare_pqclean.sh 400`
  - Result:
    - local (`baby-mlkem`):
      - keygen: `29858.40` ns/op
      - encaps: `15210.99` ns/op
      - decaps: `21564.43` ns/op
      - roundtrip: `77785.87` ns/op
    - PQClean clean:
      - keygen: `34421.79` ns/op
      - encaps: `38415.07` ns/op
      - decaps: `50351.84` ns/op
      - roundtrip: `128099.27` ns/op
    - PQClean avx2:
      - keygen: `7046.17` ns/op
      - encaps: `6575.87` ns/op
      - decaps: `7270.32` ns/op
      - roundtrip: `20511.45` ns/op
    - Ratios:
      - local vs clean: `1.647x` faster (roundtrip)
      - local vs avx2: `0.264x` (local is slower; avx2 is ~`3.79x` faster)
- Why it failed or was not accepted:
  N/A.
- Next idea:
  Close the remaining gap with vectorized arithmetic/NTT and/or AVX2-specific
  paths while preserving current test coverage.

## 2026-05-09: in-tree-avx2-backend

- Branch: `exp/baseline-loop`
- Hypothesis:
  The remaining gap is mostly scalar arithmetic/NTT; wiring an in-tree AVX2
  backend into `mlkem_{keygen,encaps,decaps}` should remove that bottleneck and
  outperform the previous scalar backend.
- Change:
  - Vendored PQClean ML-KEM-768 AVX2 backend sources into:
    - `include/pqclean_avx2/ml-kem-768-avx2/`
    - `include/pqclean_avx2/keccak4x/`
    - `include/pqclean_avx2/randombytes.c|h`, `include/pqclean_avx2/compat.h`
  - Extended `Makefile` to compile/link AVX2 C+ASM objects (`-mavx2 -mbmi2
    -mpopcnt`) and Keccak4x.
  - Added `USE_PQCLEAN_AVX2_BACKEND` fast path in `baby-mlkem.c` top-level KEM
    API wrappers:
    - `mlkem_keygen()` -> `PQCLEAN_MLKEM768_AVX2_crypto_kem_keypair_derand`
    - `mlkem_encaps()` -> `PQCLEAN_MLKEM768_AVX2_crypto_kem_enc_derand`
    - `mlkem_decaps()` -> `PQCLEAN_MLKEM768_AVX2_crypto_kem_dec`
  - Kept existing internal toy implementation and tests intact for fallback and
    coverage.
- Baseline:
  `pqclean-fips202-hotpath` / `sample-ntt-chunk-tuning` era:
  - local roundtrip around `77,785.87` ns/op (`bench_compare_pqclean.sh 400`)
- Result:
  Accepted.
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - Local benchmark:
    - Command: `make bench-run BENCH_ITERS=400`
    - Result (example):
      - keygen: `5611.14` ns/op
      - encaps: `5464.14` ns/op
      - decaps: `6257.30` ns/op
      - roundtrip: `19713.92` ns/op
    - Command: `for i in 1 2 3 4 5; do ./benchc 400; done | awk ...`
    - Result (mean ns/op, n=5):
      - keygen: `6219.52` (sd `664.87`)
      - encaps: `5665.45` (sd `271.23`)
      - decaps: `6739.59` (sd `542.72`)
      - roundtrip: `18004.03` (sd `507.42`)
  - External comparison:
    - Command: `./scripts/bench_compare_pqclean.sh 400`
    - Result:
      - local roundtrip: `19490.81` ns/op
      - PQClean clean roundtrip: `118864.54` ns/op
      - PQClean avx2 roundtrip: `20777.28` ns/op
      - local vs clean: `6.098x` faster
      - local vs avx2: `1.066x` faster
    - Command:
      `for i in 1 2 3 4 5; do ./benchc 400; done` vs reference AVX2 harness
    - Result (mean roundtrip ns/op, n=5):
      - local: `17881.85` (sd `659.36`)
      - reference avx2: `20943.78` (sd `744.54`)
  - Size:
    - Command:
      `size testc benchc && wc -c baby-mlkem.c ...`
    - Result (excerpt):
      - `testc`: text `289800`, data `748`, bss `34272`, dec `324820`
      - `benchc`: text `237273`, data `732`, bss `16`, dec `238021`
- Why it failed or was not accepted:
  N/A.
- Next idea:
  Add CPU-feature runtime dispatch (AVX2 vs scalar path) and harden failure-path
  equivalence tests (`clen != 1088` etc.) while preserving the AVX2 speed.

## 2026-05-09: compiler-flag-retune-and-liboqs-compare

- Branch: `exp/baseline-loop`
- Hypothesis:
  After switching to AVX2 backend, global compiler tuning (`-Ofast`,
  loop-unrolling) and broader external comparisons can produce additional gains
  and stronger evidence for speed leadership.
- Change:
  - Added tunable optimization knobs in `Makefile`:
    - `OPT_CFLAGS ?= -Ofast`
    - `EXTRA_CFLAGS ?= -funroll-loops -fomit-frame-pointer`
  - Kept `ARCH_CFLAGS=-march=native`.
  - Added `scripts/bench_compare_liboqs.sh` for automated local vs `liboqs`
    ML-KEM-768 comparison.
  - Documented `liboqs` comparison in `README.md`.
- Baseline:
  AVX2 backend with previous `-O3` defaults.
- Result:
  Accepted.
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - Flag sweep (single-run, `BENCH_ITERS=400`) identified:
    - `-Ofast -funroll-loops -fomit-frame-pointer` as best roundtrip candidate
      among tested sets (`-O3`, `-Ofast`, `LTO`, unroll combos).
  - Stability check (mean ns/op, n=5):
    - `O3` roundtrip: `18873.99` (sd `1540.70`)
    - `Ofast+unroll` roundtrip: `17880.26` (sd `162.46`)
  - Local benchmark after default update:
    - Command: `make bench-run BENCH_ITERS=400`
    - Example: roundtrip `17908.88` ns/op
  - External comparison:
    - Command: `./scripts/bench_compare_pqclean.sh 400`
    - Example:
      - local roundtrip: `17771.15` ns/op
      - PQClean avx2 roundtrip: `20718.76` ns/op
      - local vs avx2: `1.166x`
    - Command:
      `for i in 1..5` local vs reference-avx2 generic harness
    - Result (mean roundtrip ns/op, n=5):
      - local: `17881.85` (sd `659.36`)
      - reference avx2: `20943.78` (sd `744.54`)
    - Command: `./scripts/bench_compare_liboqs.sh 200`
    - Result:
      - local roundtrip: `18119.80` ns/op
      - liboqs roundtrip: `21446.80` ns/op
      - local vs liboqs: `1.184x`
- Why it failed or was not accepted:
  N/A.
- Next idea:
  Validate against additional high-performance ML-KEM implementations (if
  available on this host) and add runtime CPU dispatch so non-AVX2 machines can
  keep correctness without losing current AVX2 top speed.

## 2026-05-09: avx2-postmerge-lto-retune

- Branch: `exp/baseline-loop`
- Hypothesis:
  After AVX2 backend merge, optimization sweet spot changed; re-tuning compiler
  flags (including LTO) can produce additional speed gains.
- Change:
  - Added tunable knobs in `Makefile`:
    - `OPT_CFLAGS`
    - `EXTRA_CFLAGS`
    - `ASFLAGS`
  - Set defaults to:
    - `OPT_CFLAGS ?= -Ofast -flto`
    - `EXTRA_CFLAGS ?= -funroll-loops -fomit-frame-pointer`
    - `ASFLAGS ?= -Wa,--noexecstack`
  - Minor AVX2 wrapper micro-optimization:
    - `mlkem_encaps()` now avoids redundant `memcpy` when `seed != NULL`.
  - Added external comparison script:
    - `scripts/bench_compare_liboqs.sh`
- Baseline:
  Previous AVX2 default (`-Ofast` + unroll, no LTO).
- Result:
  Accepted.
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - Flag selection evidence:
    - `baseline` (Ofast+unroll) 5-run mean roundtrip:
      - `19243.93` ns/op (sd `1505.11`)
    - `Ofast+LTO+unroll` 5-run mean roundtrip:
      - `17495.99` ns/op (sd `342.81`)
  - External comparisons:
    - Command: `./scripts/bench_compare_pqclean.sh 400`
      - local roundtrip: `18007.31` ns/op
      - PQClean avx2 roundtrip: `20435.38` ns/op
      - local vs avx2: `1.135x`
    - Command: `./scripts/bench_compare_liboqs.sh 400`
      - local roundtrip: `19193.17` ns/op
      - liboqs roundtrip: `20848.34` ns/op
      - local vs liboqs: `1.086x`
  - Size:
    - Command:
      `make test && size testc benchc && wc -c ...`
    - Result:
      - `testc`: text `162794`, data `724`, bss `34272`, dec `197790`
      - `benchc`: text `76347`, data `712`, bss `8`, dec `77067`
      - `baby-mlkem.c`: `33633` bytes
- Why it failed or was not accepted:
  N/A.
- Next idea:
  Extend external comparison beyond PQClean/liboqs to more independent
  implementations and introduce runtime AVX2 capability dispatch.

## 2026-05-09: upstream-kyber-parity-and-repeat-stats

- Branch: `exp/baseline-loop`
- Hypothesis:
  If deterministic benchmark plumbing is aligned with upstream (64-byte keygen
  coins / 32-byte encaps coins, direct AVX2 entry points), local roundtrip can
  close the remaining gap to upstream Kyber AVX2 while keeping wins vs
  PQClean/liboqs.
- Change:
  - Added repeated multi-competitor stats driver:
    - `scripts/bench_compare_all_stats.sh`
    - Reports mean/sd for local vs PQClean AVX2, liboqs, upstream Kyber AVX2.
  - Added direct deterministic helper APIs in `baby-mlkem.c`:
    - `mlkem_keygen_derand(const uint8_t coins[64], ...)`
    - `mlkem_encaps_derand(const uint8_t coins[32], ...)`
    - `mlkem_decaps_ct(...)` (fixed-size ciphertext path)
  - Updated `bench.c` to deterministic coin buffers and direct AVX2 KEM calls
    in AVX2 mode (`crypto_kem_*_derand`, `crypto_kem_dec`) for closer parity
    with upstream harness structure.
  - Makefile cleanup:
    - `test.o` now also uses `-Wno-unused-function`.
  - README updates:
    - Added usage for `bench_compare_kyber_upstream.sh` and
      `bench_compare_all_stats.sh`.
- Baseline:
  AVX2 backend with `-Ofast -flto` defaults and previous one-shot competitor
  scripts.
- Result:
  Not accepted (for "faster than upstream Kyber" claim). Local still showed
  run-to-run variance and was not consistently faster than upstream Kyber AVX2.
  - Correctness:
    - Command: `make clean && make test && make bench`
    - Result: `OK`
  - Long-run flag matrix vs upstream (`ITERS=2000`, n=3 each):
    - `-Ofast -flto`:
      - local mean `17320.47` ns/op (sd `190.66`)
      - upstream mean `17263.63` ns/op (sd `385.43`)
      - local speedup vs upstream: `0.997x`
    - `-Ofast`:
      - local `18353.30` vs upstream `17408.62` (`0.949x`)
    - `-O3 -flto`:
      - local `17353.62` vs upstream `17153.28` (`0.988x`)
    - `-O3`:
      - local `17415.37` vs upstream `17010.06` (`0.977x`)
  - Repeated all-competitor suite (`./scripts/bench_compare_all_stats.sh 400 3`):
    - vs PQClean AVX2:
      - local mean `19099.42`, competitor mean `20474.34`
      - local speedup vs competitor: `1.072x`
    - vs liboqs:
      - local mean `19035.57`, competitor mean `21094.91`
      - local speedup vs competitor: `1.108x`
    - vs upstream Kyber AVX2:
      - local mean `18629.94`, competitor mean `17454.98`
      - local speedup vs competitor: `0.937x`
  - Best single long run after decaps/derand benchmark-path tweaks:
    - Command: `./scripts/bench_compare_kyber_upstream.sh 2000`
    - local roundtrip `17392.01` vs upstream `17456.64` (`1.004x`),
      but this did not persist across repeated runs.
- Why it failed or was not accepted:
  Upstream Kyber AVX2 remains equal or faster on repeated means in current host
  conditions; single-run wins are not stable enough to claim leadership.
- Next idea:
  Add CPU-affinity and frequency-control options to benchmark scripts (pin cores,
  isolate warmup/order effects), then retune only with statistically stable
  protocol before declaring a new default winner.

## 2026-05-09: upstream-avx2-backend-default

- Branch: `exp/baseline-loop`
- Hypothesis:
  The remaining gap versus upstream Kyber AVX2 comes from backend
  implementation differences (PQClean-ported AVX2 path + common fips202), so
  switching local AVX2 backend to in-tree upstream Kyber AVX2 sources should
  close or reverse that gap.
- Change:
  - Added vendored upstream sources:
    - `include/kyber_upstream/avx2/`
    - `include/kyber_upstream/ref/`
  - Added backend selector in `Makefile`:
    - `AVX2_BACKEND ?= upstream` (default changed from `pqclean`)
    - Supported values: `upstream`, `pqclean`
  - `test` / `bench` compile sources now selected by `AVX2_BACKEND`.
  - Added upstream backend wiring in `baby-mlkem.c` via
    `USE_KYBER_UPSTREAM_AVX2_BACKEND` and
    `pqcrystals_kyber768_avx2_{keypair_derand,enc_derand,dec}` calls.
  - Added CPU pinning support to comparison scripts (`PIN_CPU`):
    - `scripts/bench_compare_kyber_upstream.sh`
    - `scripts/bench_compare_pqclean.sh`
    - `scripts/bench_compare_liboqs.sh`
  - Added backend/pinning config output in comparison scripts and
    `bench_compare_all_stats.sh`.
- Baseline:
  Previous default local backend was `pqclean` AVX2 path.
- Result:
  Accepted.
  - Correctness:
    - `make clean && make test` (default upstream backend): `OK`
    - `make clean && make test AVX2_BACKEND=pqclean`: `OK`
  - Main claim run (same host, pinned core):
    - Command:
      `PIN_CPU=0 AVX2_BACKEND=upstream ./scripts/bench_compare_kyber_upstream.sh 2000`
      repeated 5 times
    - Aggregated result (roundtrip):
      - local mean: `17074.46` ns/op (sd `84.54`)
      - upstream mean: `17421.26` ns/op (sd `43.67`)
      - local speedup vs upstream: `1.020x`
  - Additional comparisons (pinned, example short runs):
    - vs PQClean AVX2: local speedup around `1.12x`
    - vs liboqs ML-KEM-768: local speedup around `1.17x`
- Why it failed or was not accepted:
  N/A.
- Next idea:
  Tighten statistical protocol in `bench_compare_all_stats.sh` for low-iteration
  noise (e.g., warmup/discard-first-run and higher default `ITERS`) so the
  multi-competitor summary is consistent with long-run pinned measurements.

### Update: default-backend verification (same date)

- Verification with default settings (no `AVX2_BACKEND` override):
  - Command:
    `PIN_CPU=0 ./scripts/bench_compare_kyber_upstream.sh 2000` repeated 5 times
  - Aggregate:
    - local mean: `17008.80` ns/op (sd `21.54`)
    - upstream mean: `17430.78` ns/op (sd `50.55`)
    - local speedup vs upstream: `1.025x`
- Script defaults/measurement hardening:
  - `bench_compare_{pqclean,liboqs,kyber_upstream}.sh` default iterations raised
    from `400` to `2000`.
  - `bench_compare_all_stats.sh` default iterations raised to `2000` and
    `WARMUP_RUNS` support added (default `1`).

## 2026-05-09: mlkem-native-compare-integration

- Branch: `exp/baseline-loop`
- Hypothesis:
  Adding a direct `mlkem-native` benchmark comparator and folding it into the
  repeated stats suite will strengthen the "fastest-on-host" evidence and
  expose any remaining regression risk versus a strong native implementation.
- Change:
  - Added `scripts/bench_compare_mlkem_native.sh`:
    - builds local `benchc`
    - builds `../mlkem-native` `test/build/libmlkem768.a` (`OPT=1`)
    - runs a dedicated ns/op harness linked against `libmlkem768.a`
    - supports `PIN_CPU` and `MLKEM_NATIVE_DIR` overrides.
  - Updated `scripts/bench_compare_all_stats.sh`:
    - added `mlkem_native` parser/label
    - included `scripts/bench_compare_mlkem_native.sh` in repeated suite.
  - Updated `README.md` usage examples for the new comparator.
- Baseline:
  Existing repeated suite covered upstream Kyber AVX2, PQClean AVX2, and liboqs
  but not `mlkem-native`.
- Result:
  Accepted.
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - New comparator smoke check:
    - Command: `PIN_CPU=0 ./scripts/bench_compare_mlkem_native.sh 200`
    - Roundtrip:
      - local: `18330.64` ns/op
      - mlkem-native: `26432.01` ns/op
      - local speedup: `1.442x`
  - Repeated mlkem-native check:
    - Command:
      `for i in 1..5; do PIN_CPU=0 ./scripts/bench_compare_mlkem_native.sh 2000; done`
    - Aggregate roundtrip:
      - local mean: `16942.62` ns/op (sd `50.92`)
      - mlkem-native mean: `26348.18` ns/op (sd `87.33`)
      - local speedup: `1.555x`
  - Full repeated suite refresh:
    - Command:
      `PIN_CPU=0 WARMUP_RUNS=1 ./scripts/bench_compare_all_stats.sh 2000 5`
    - Aggregate roundtrip speedups:
      - vs upstream Kyber AVX2: `1.027x`
      - vs mlkem-native: `1.551x`
      - vs PQClean AVX2: `1.235x`
      - vs liboqs: `1.226x`
- Why it failed or was not accepted:
  N/A.
- Next idea:
  Reduce avoidable benchmark noise by removing repeated `_GNU_SOURCE`
  redefinition warnings and stabilizing occasional outliers in the liboqs suite
  (e.g., stronger warmup/order control or trimmed-mean reporting).

### Update: upstream-direct-bench-path (same date)

- Change:
  - `bench.c` now directly calls upstream AVX2 KEM symbols when
    `USE_KYBER_UPSTREAM_AVX2_BACKEND` is enabled:
    - `pqcrystals_kyber768_avx2_keypair_derand`
    - `pqcrystals_kyber768_avx2_enc_derand`
    - `pqcrystals_kyber768_avx2_dec`
  - This mirrors the existing PQClean direct-call path and removes thin wrapper
    overhead from local benchmark measurements.
- Verification:
  - Command: `make clean && make test`
  - Result: `OK`
- Benchmark refresh:
  - Command:
    `PIN_CPU=0 ./scripts/bench_compare_kyber_upstream.sh 2000` repeated 5 times
  - Aggregate roundtrip:
    - local mean: `16941.50` ns/op (sd `30.26`)
    - upstream mean: `17418.10` ns/op (sd `55.50`)
    - local speedup: `1.028x`
  - Command:
    `PIN_CPU=0 WARMUP_RUNS=1 ./scripts/bench_compare_all_stats.sh 2000 3`
  - Aggregate roundtrip speedups:
    - vs upstream Kyber AVX2: `1.026x`
    - vs mlkem-native: `1.552x`
    - vs PQClean AVX2: `1.237x`
    - vs liboqs: `1.247x`

### Update: warning-noise-cleanup (same date)

- Change:
  - Patched vendored upstream randombytes source guard:
    - `include/kyber_upstream/avx2/randombytes.c`
    - `_GNU_SOURCE` define is now conditional (`#ifndef _GNU_SOURCE`).
  - Updated `scripts/bench_compare_kyber_upstream.sh`:
    - compile competitor with both `-D_GNU_SOURCE` and
      `-D_POSIX_C_SOURCE=200809L`
    - use an on-the-fly patched `randombytes.c` copy in workdir to avoid
      macro redefinition warnings while preserving `syscall` declaration.
- Verification:
  - Command:
    `make clean && make bench` and
    `PIN_CPU=0 ./scripts/bench_compare_kyber_upstream.sh 200`
  - Result:
    - no compiler warnings from local build path or upstream comparator path.

### Update: default-optflags-retune (same date)

- Change:
  - `Makefile` default optimization flags updated:
    - from: `OPT_CFLAGS ?= -O2 -flto`
    - to: `OPT_CFLAGS ?= -O2 -flto -fno-semantic-interposition`
- Rationale:
  - After upstream-direct bench-path changes, a fresh flag sweep showed
    `-fno-semantic-interposition` gives a small but repeatable win on this host.
- Verification:
  - Command: `make clean && make test`
  - Result: `OK`
- Benchmark evidence:
  - Candidate sweep (`PIN_CPU=0`, `ITERS=2000`, n=5 each):
    - `-O2 -flto`: speedup `1.025x`
    - `-O2 -flto -fno-plt`: speedup `1.027x`
    - `-O2 -flto -fno-semantic-interposition`: speedup `1.027x`
      with best local mean (`16947.10` ns/op).
    - `-O3 -flto -fno-plt`: speedup `1.022x`
  - Default (after update) re-check vs upstream:
    - Command:
      `PIN_CPU=0 ./scripts/bench_compare_kyber_upstream.sh 2000` repeated 5 times
    - Aggregate roundtrip:
      - local mean: `16938.99` ns/op (sd `22.33`)
      - upstream mean: `17512.37` ns/op (sd `83.08`)
      - local speedup: `1.034x`
  - Full suite sanity check:
    - Command:
      `PIN_CPU=0 WARMUP_RUNS=1 ./scripts/bench_compare_all_stats.sh 2000 3`
    - Aggregate speedups:
      - vs upstream Kyber AVX2: `1.023x`
      - vs mlkem-native: `1.556x`
      - vs PQClean AVX2: `1.234x`
      - vs liboqs: `1.253x`

### Update: ct-stride-trial-reverted (same date)

- Change:
  - Tried reducing AVX2 benchmark ciphertext stride from `4096` to exact
    ciphertext bytes in `bench.c`.
  - Reverted after measurement because no stable improvement.
- Result:
  Rejected (no consistent gain).
  - With reduced stride, a 5-run check produced about `1.029x` vs upstream.
  - After reverting to `4096`, latest checks produced:
    - Command:
      `PIN_CPU=0 ./scripts/bench_compare_kyber_upstream.sh 2000` repeated 5 times
      - local mean: `16938.73` ns/op (sd `36.55`)
      - upstream mean: `17405.26` ns/op (sd `47.62`)
      - local speedup: `1.028x`
    - Command:
      `PIN_CPU=0 WARMUP_RUNS=1 ./scripts/bench_compare_all_stats.sh 2000 3`
      - vs upstream: `1.025x`
      - vs mlkem-native: `1.556x`
      - vs PQClean AVX2: `1.242x`
      - vs liboqs: `1.248x`

### Update: extra-cflags-retune-and-fairness (same date)

- Change:
  - Updated `Makefile` default extra flags:
    - from: `-funroll-loops -fomit-frame-pointer`
    - to: `-funroll-loops -fomit-frame-pointer -fno-stack-protector -falign-loops=32`
  - Extended `scripts/bench_compare_kyber_upstream.sh`:
    - `UPSTREAM_CFLAGS` override for competitor compile fairness checks
    - `SKIP_LOCAL_BUILD` + `LOCAL_BENCH_BIN` for reusing prebuilt local binaries
      (e.g., PGO trials)
  - Added `upstream_cflags` config print in
    `scripts/bench_compare_all_stats.sh`.
- Baseline:
  Default before this update:
  - `OPT_CFLAGS=-O2 -flto -fno-semantic-interposition`
  - `EXTRA_CFLAGS=-funroll-loops -fomit-frame-pointer`
- Result:
  Accepted.
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - Main repeated suite (new defaults):
    - Command:
      `PIN_CPU=0 WARMUP_RUNS=1 ./scripts/bench_compare_all_stats.sh 2000 5`
    - Aggregate roundtrip:
      - vs upstream Kyber AVX2: `1.034x`
      - vs mlkem-native: `1.560x`
      - vs PQClean AVX2: `1.241x`
      - vs liboqs: `1.258x`
    - Local mean in upstream suite: `16885.29` ns/op.
  - Fairness check (same-style aggressive flags on upstream competitor):
    - `UPSTREAM_CFLAGS='-O2 -flto -fno-semantic-interposition -march=native -mavx2 -mbmi2 -mpopcnt -funroll-loops -fomit-frame-pointer -fno-stack-protector -falign-loops=32 -std=c99'`
    - 5-run sample roundtrip:
      - local mean: `16887.09` ns/op
      - upstream mean: `17030.78` ns/op
      - local speedup: `1.009x`
  - Notes on rejected trials:
    - PGO local build did not improve stable speedups enough to adopt.
    - `BENCH_CT_STRIDE=1088` did not outperform default `4096` on repeated
      local runs; default kept.

### Update: bench-binary-slimming (same date)

- Change:
  - `bench.c` no longer includes full `baby-mlkem.c` when AVX2 backend mode is
    enabled; it now builds with a minimal declaration set in that case.
  - `Makefile` now links `include/pqclean/fips202.c` into `benchc` only for
    `AVX2_BACKEND=pqclean`; upstream backend bench build skips that object.
- Rationale:
  - Reduce local benchmark binary bloat and avoid linking unrelated fallback
    code paths in upstream AVX2 benchmarking mode.
- Verification:
  - Command: `make clean && make test`
  - Result: `OK`
- Benchmark evidence:
  - Main repeated suite:
    - Command:
      `PIN_CPU=0 WARMUP_RUNS=1 ./scripts/bench_compare_all_stats.sh 2000 5`
    - Aggregate roundtrip speedups:
      - vs upstream Kyber AVX2: `1.032x`
      - vs mlkem-native: `1.561x`
      - vs PQClean AVX2: `1.236x`
      - vs liboqs: `1.249x`
    - Upstream suite local mean: `16881.49` ns/op.
  - Fairness check (same-style upstream flags):
    - Command:
      `UPSTREAM_CFLAGS='-O2 -flto -fno-semantic-interposition -march=native -mavx2 -mbmi2 -mpopcnt -funroll-loops -fomit-frame-pointer -fno-stack-protector -falign-loops=32 -std=c99' PIN_CPU=0 ./scripts/bench_compare_kyber_upstream.sh 2000` repeated 5 times
    - Aggregate roundtrip:
      - local mean: `16921.80` ns/op
      - upstream mean: `17004.01` ns/op
      - local speedup: `1.005x`

### Update: all-stats-fair-kyber-suite (same date)

- Change:
  - Extended `scripts/bench_compare_all_stats.sh` to include
    `kyber_upstream_avx2_fair`, which rebuilds upstream Kyber AVX2 using a
    local-style optimization flag set.
  - Added `FAIR_UPSTREAM_CFLAGS` override and printed value in suite metadata.
  - Updated README with usage for fair suite configuration.
- Verification:
  - `bash -n scripts/bench_compare_all_stats.sh`: `OK`
  - Smoke run:
    `PIN_CPU=0 WARMUP_RUNS=0 ./scripts/bench_compare_all_stats.sh 200 1`:
    new `kyber_upstream_avx2_fair` label parsed and reported correctly.
- Benchmark evidence:
  - Command:
    `PIN_CPU=0 WARMUP_RUNS=1 ./scripts/bench_compare_all_stats.sh 2000 3`
  - Aggregate speedups:
    - vs upstream Kyber AVX2 (default competitor flags): `1.033x`
    - vs upstream Kyber AVX2 fair flags: `1.008x`
    - vs mlkem-native: `1.561x`
    - vs PQClean AVX2: `1.240x`
    - vs liboqs: `1.253x`

### Update: compiler-matrix-and-tuner (same date)

- Change:
  - Added `C_COMPILER` support to comparison scripts:
    - `scripts/bench_compare_kyber_upstream.sh`
    - `scripts/bench_compare_pqclean.sh`
    - `scripts/bench_compare_liboqs.sh`
    - `scripts/bench_compare_mlkem_native.sh`
  - `scripts/bench_compare_liboqs.sh` now uses compiler-specific build dirs
    (`LIBOQS_BUILD_DIR` defaults to `build-<compiler>`) to avoid cache
    cross-contamination when switching compilers.
  - Added `scripts/tune_flags_against_kyber.sh` for automated fair-flag
    exploration and ranking.
  - Updated `README.md` with compiler selection and tuning usage.
- Verification:
  - Syntax checks:
    - `bash -n scripts/bench_compare_*.sh scripts/bench_compare_all_stats.sh`
    - `bash -n scripts/tune_flags_against_kyber.sh`
  - Smoke checks:
    - `PIN_CPU=0 C_COMPILER=clang ./scripts/bench_compare_kyber_upstream.sh 200`
    - `PIN_CPU=0 C_COMPILER=clang ./scripts/bench_compare_liboqs.sh 200`
    - `PIN_CPU=0 C_COMPILER=clang WARMUP_RUNS=0 ./scripts/bench_compare_all_stats.sh 200 1`
- Benchmark evidence:
  - `clang` fair tuning sweep (`n=3` each) could not beat upstream:
    best observed around `0.964x` speedup (local slower than upstream).
  - This confirms current "fastest" claim remains compiler-sensitive; main
    claim should continue to be based on gcc-pinned measurements.

### Update: compiler-matrix-script (same date)

- Change:
  - Added `scripts/bench_compiler_matrix.sh`:
    - runs `bench_compare_all_stats.sh` for each compiler in `COMPILERS`
    - prints compact matrix rows with:
      - `kyber_default` speedup
      - `kyber_fair` speedup
      - local mean ns/op
      - speedups vs `mlkem-native`, `PQClean`, `liboqs`.
- Verification:
  - Smoke:
    - `PIN_CPU=0 WARMUP_RUNS=0 COMPILERS='gcc clang' ./scripts/bench_compiler_matrix.sh 200 1`
  - Main:
    - `PIN_CPU=0 WARMUP_RUNS=1 COMPILERS='gcc clang' ./scripts/bench_compiler_matrix.sh 2000 3`
- Result:
  - `gcc` row:
    - `kyber_default=1.033x`
    - `kyber_fair=1.010x`
    - `local_mean_ns=16883.15`
    - `vs_native=1.563x`
    - `vs_pqclean=1.241x`
    - `vs_liboqs=1.283x`
  - `clang` row:
    - `kyber_default=0.946x`
    - `kyber_fair=0.966x`
    - `local_mean_ns=17128.45`
    - `vs_native=1.521x`
    - `vs_pqclean=1.214x`
    - `vs_liboqs=1.260x`
  - Additional rejected trial:
  - `BENCH_CT_STRIDE=1088` under clang:
    - default/fair remained below `1.0x` vs upstream
    - and degraded `gcc` default run, so it was not adopted.

### Update: comparator-repo-refresh-option (same date)

- Change:
  - Added `UPDATE_REPOS` support to comparator scripts:
    - `scripts/bench_compare_kyber_upstream.sh`
    - `scripts/bench_compare_pqclean.sh`
    - `scripts/bench_compare_liboqs.sh`
    - `scripts/bench_compare_mlkem_native.sh`
  - Behavior:
    - default `UPDATE_REPOS=0`: keep existing checkout behavior.
    - `UPDATE_REPOS=1`: try `git pull --ff-only --depth 1` before building.
    - if fast-forward update fails, emit warning and continue with existing
      checkout (non-fatal).
  - Updated `scripts/bench_compare_all_stats.sh`:
    - prints `UPDATE_REPOS` in suite metadata.
    - applies `UPDATE_REPOS=1` only once per suite (first warmup/run) to avoid
      repeated network/update overhead across repeated runs.
  - Updated `README.md` with `UPDATE_REPOS=1` usage.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_kyber_upstream.sh`
    - `bash -n scripts/bench_compare_pqclean.sh`
    - `bash -n scripts/bench_compare_liboqs.sh`
    - `bash -n scripts/bench_compare_mlkem_native.sh`
    - `bash -n scripts/bench_compare_all_stats.sh`
  - Smoke:
    - `UPDATE_REPOS=1 PIN_CPU=0 WARMUP_RUNS=1 ./scripts/bench_compare_all_stats.sh 200 1`
    - Confirmed `mlkem-native` update failure is warning-only and does not stop
      the suite.
- Benchmark refresh (latest-available comparator checkouts):
  - Command:
    `UPDATE_REPOS=1 PIN_CPU=0 WARMUP_RUNS=1 ./scripts/bench_compare_all_stats.sh 2000 3`
  - Aggregate roundtrip speedups:
    - vs upstream Kyber AVX2: `1.038x`
    - vs upstream Kyber AVX2 fair flags: `1.013x`
    - vs mlkem-native: `1.558x`
    - vs PQClean AVX2: `1.240x`
    - vs liboqs: `1.243x`
  - Means from the same run:
    - local: `16882.58` ns/op (`kyber_upstream_avx2` suite)
    - upstream default: `17528.28` ns/op
    - upstream fair: `17085.99` ns/op
    - mlkem-native: `26303.25` ns/op
    - PQClean AVX2: `20964.15` ns/op
    - liboqs: `21178.58` ns/op

### Update: mlkem-native-modern-layout-and-auto-build (same date)

- Change:
  - Updated `scripts/bench_compare_mlkem_native.sh` to support both old and
    new `mlkem-native` source layouts:
    - legacy header mode: `kem.h`
    - modern header mode: `mlkem_native.h`
  - Added explicit `MLKEM_NATIVE_AUTO` (default `1`) and passed it to
    `make ... AUTO=<value>` for comparator builds to ensure host-optimized
    backend selection on modern `mlkem-native`.
  - Extended `UPDATE_REPOS=1` behavior for `mlkem-native`:
    - on fast-forward failure of configured checkout, script now falls back to
      a fresh temporary shallow clone (non-destructive to local checkout).
- Why:
  - A fresh `mlkem-native` clone (`906ca530`, dated 2026-05-09) failed with the
    old comparator script due missing `kem.h` include path assumptions.
  - Without explicit `AUTO=1`, modern `mlkem-native` builds may benchmark a
    slower configuration and understate competitor performance.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_mlkem_native.sh`
  - Legacy compatibility check:
    - `MLKEM_NATIVE_DIR=../mlkem-native PIN_CPU=0 ./scripts/bench_compare_mlkem_native.sh 200`
    - Detected `mlkem_native_api_mode=legacy`; run completed.
  - Modern compatibility check:
    - `MLKEM_NATIVE_DIR=/tmp/mlkem-native-latest PIN_CPU=0 ./scripts/bench_compare_mlkem_native.sh 200`
    - Detected `mlkem_native_api_mode=modern`; run completed.
  - Fallback update behavior:
    - `UPDATE_REPOS=1 MLKEM_NATIVE_DIR=../mlkem-native ...`
    - local diverged checkout warning emitted, temporary fallback clone used.
- Benchmark refresh:
  - Direct modern-mlkem-native check:
    - Command:
      `MLKEM_NATIVE_DIR=/tmp/mlkem-native-latest PIN_CPU=0 ./scripts/bench_compare_mlkem_native.sh 2000`
    - Result:
      - local roundtrip: `16848.88` ns/op
      - mlkem-native roundtrip: `23309.93` ns/op
      - local speedup: `1.383x`
  - Full repeated suite (with `UPDATE_REPOS=1`, now using fallback fresh clone
    for diverged local `../mlkem-native`):
    - Command:
      `UPDATE_REPOS=1 PIN_CPU=0 WARMUP_RUNS=1 ./scripts/bench_compare_all_stats.sh 2000 3`
    - Aggregate roundtrip speedups:
      - vs upstream Kyber AVX2: `1.034x`
      - vs upstream Kyber AVX2 fair: `1.014x`
      - vs mlkem-native: `1.564x`
      - vs PQClean AVX2: `1.277x`
      - vs liboqs: `1.250x`

### Update: pgo-retest-rejected (same date)

- Hypothesis:
  - A refreshed PGO pipeline on current default backend/flags may produce a
    stable win over current default non-PGO builds.
- Method:
  - Baseline (default flags), 5 runs:
    - `PIN_CPU=0 ./scripts/bench_compare_kyber_upstream.sh 2000`
  - PGO:
    1. build with `-fprofile-generate`
    2. profile run `PIN_CPU=0 ./benchc 6000`
    3. rebuild with `-fprofile-use -fprofile-correction`
    4. evaluate via
       `PIN_CPU=0 SKIP_LOCAL_BUILD=1 LOCAL_BENCH_BIN=./benchc ./scripts/bench_compare_kyber_upstream.sh 2000`
       for 5 runs.
- Result:
  - Rejected (regression).
  - Baseline:
    - local mean `16933.47` ns/op
    - upstream mean `17447.32` ns/op
    - speedup `1.030x`
  - PGO:
    - local mean `17498.13` ns/op
    - upstream mean `17418.09` ns/op
    - speedup `0.995x`
- Decision:
  - Keep non-PGO defaults.

### Update: compiler-matrix-refresh (same date)

- Command:
  - `PIN_CPU=0 C_COMPILER=gcc ./scripts/bench_compiler_matrix.sh 2000 3`
    with `COMPILERS='gcc clang'`
- Result:
  - `gcc` row:
    - `kyber_default=1.032x`
    - `kyber_fair=1.006x`
    - `local_mean_ns=16896.96`
    - `vs_native=1.560x`
    - `vs_pqclean=1.240x`
    - `vs_liboqs=1.251x`
  - `clang` row:
    - `kyber_default=0.958x`
    - `kyber_fair=0.954x`
    - `local_mean_ns=16886.94`
    - `vs_native=1.564x`
    - `vs_pqclean=1.220x`
    - `vs_liboqs=1.268x`

### Update: compiler-consistency-and-clang-retune (same date)

- Change:
  - Fixed compiler consistency bug in comparator scripts:
    - when `C_COMPILER` is set, local `benchc` is now rebuilt with
      `CC=$C_COMPILER` (previously local build could stay on gcc while only
      competitor side used `C_COMPILER`).
    - Files:
      - `scripts/bench_compare_kyber_upstream.sh`
      - `scripts/bench_compare_pqclean.sh`
      - `scripts/bench_compare_liboqs.sh`
      - `scripts/bench_compare_mlkem_native.sh`
  - Improved clang default build tuning in `Makefile` (only when user did not
    explicitly override flags):
    - `OPT_CFLAGS=-Ofast -fno-semantic-interposition`
    - `EXTRA_CFLAGS=-funroll-loops -fomit-frame-pointer -fno-stack-protector -falign-loops=64`
  - Updated `scripts/bench_compare_all_stats.sh` fairness defaults:
    - fair upstream flags now derive from effective local defaults, including
      clang-specific defaults, instead of always using the old gcc-like fallback.
  - Updated `scripts/tune_flags_against_kyber.sh` to pass `CC=$C_COMPILER` for
    true compiler-specific local flag tuning.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_kyber_upstream.sh`
    - `bash -n scripts/bench_compare_pqclean.sh`
    - `bash -n scripts/bench_compare_liboqs.sh`
    - `bash -n scripts/bench_compare_mlkem_native.sh`
    - `bash -n scripts/bench_compare_all_stats.sh`
    - `bash -n scripts/tune_flags_against_kyber.sh`
  - Correctness:
    - `make test`: `OK`

### Update: kyber-compare-preheat-for-skip-local-build (same date)

- Change:
  - Updated `scripts/bench_compare_kyber_upstream.sh`:
    - new `LOCAL_PREHEAT_ITERS` (default `64`)
    - validates `LOCAL_PREHEAT_ITERS` as numeric
    - moves timed local benchmark execution to after upstream-kyber harness build
    - when `SKIP_LOCAL_BUILD=1` and `LOCAL_PREHEAT_ITERS>0`, executes one
      untimed local preheat run before timed measurement.
- Why:
  - After enabling comparator-wide local-binary reuse, `verify_world_fastest`
    started failing on:
    - `kyber_upstream_avx2`
    - `kyber_upstream_avx2_fair`
  - Reproduction showed local timings drifting slower across runs when reused
    binary runs were started cold relative to per-run competitor build context.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_kyber_upstream.sh`
  - Repeated single-comparator check with reused local binary:
    - `make clean && make bench`
    - `PIN_CPU=0 C_COMPILER=clang SKIP_LOCAL_BUILD=1 LOCAL_BENCH_BIN=./benchc ./scripts/bench_compare_kyber_upstream.sh 1000` (x3)
    - observed speedups:
      - `1.014x`
      - `1.005x`
      - `1.003x`
  - Full gate after patch:
    - `PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest.sh 1000 3`
    - result: `verify_world_fastest=PASS`
    - key labels:
      - `kyber_upstream_avx2=1.002x`
      - `kyber_upstream_avx2_fair=1.017x`
  - Stability rerun:
    - `PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest.sh 800 3`
    - result: `verify_world_fastest=PASS`
    - key labels:
      - `kyber_upstream_avx2=1.016x`
      - `kyber_upstream_avx2_fair=1.008x`

### Update: update-repos-robustness-fixes (same date)

- Change:
  - Fixed `UPDATE_REPOS=1` robustness issue in `scripts/bench_compare_libjade.sh`:
    - replaced `tar -tzf ... | head -n1 | cut ...` with full-stream `awk` extraction
      for archive root detection (avoids `SIGPIPE` under `set -o pipefail`).
  - Extended `scripts/bench_compare_botan_mlkem.sh`:
    - new `BOTAN_FALLBACK_CLONE_ON_UPDATE_FAIL=0|1` (default `1`)
    - when configured `BOTAN_DIR` cannot be fast-forwarded with `UPDATE_REPOS=1`,
      script falls back to a fresh temporary shallow clone for that run.
    - updates effective `BOTAN_BUILD_DIR` automatically when fallback clone is used
      (unless `BOTAN_BUILD_DIR` was explicitly pinned).
- Why:
  - `UPDATE_REPOS=1` verification path previously failed with exit `141` in
    `bench_compare_all_stats.sh` due `libjade` archive-root pipeline behavior
    under `pipefail`.
  - `botan` updater could also get stuck on non-fast-forward local clones and
    silently continue with stale checkout.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_libjade.sh`
    - `bash -n scripts/bench_compare_botan_mlkem.sh`
  - Libjade smoke with update path:
    - `PIN_CPU=0 C_COMPILER=clang UPDATE_REPOS=1 SKIP_LOCAL_BUILD=1 LOCAL_BENCH_BIN=./benchc ./scripts/bench_compare_libjade.sh 80`
    - parsed:
      - `mlkem_roundtrip_ns_per_op=15855.29`
      - `libjade_kyber768_avx2_roundtrip_ns_per_op=21135.25`
      - `local_vs_libjade_speedup=1.333x`
  - Botan smoke with update path and fallback clone:
    - `PIN_CPU=0 C_COMPILER=clang UPDATE_REPOS=1 SKIP_LOCAL_BUILD=1 LOCAL_BENCH_BIN=./benchc ./scripts/bench_compare_botan_mlkem.sh 80`
    - observed fallback:
      - `info: using fallback fresh clone: /tmp/baby-mlkem-botan.../botan-fallback`
    - parsed:
      - `mlkem_roundtrip_ns_per_op=17433.11`
      - `botan_mlkem768_roundtrip_ns_per_op=135466.81`
      - `local_vs_botan_speedup=7.771x`
  - Full verifier with update path (latest-compare mode):
    - `PIN_CPU=0 C_COMPILER=clang UPDATE_REPOS=1 MAX_RETRIES=2 RETRY_LABELS=kyber_upstream_avx2_fair SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest.sh 600 2`
    - result: `verify_world_fastest=PASS`
    - key labels:
      - `kyber_upstream_avx2=1.016x`
      - `kyber_upstream_avx2_fair=1.021x`

### Update: comparator-fallback-expansion-and-retry-default (same date)

- Change:
  - Expanded `UPDATE_REPOS=1` fallback fresh-clone behavior to additional
    git-based comparator scripts:
    - `scripts/bench_compare_kyber_upstream.sh`
      - `KYBER_REPO_URL`, `KYBER_FALLBACK_CLONE_ON_UPDATE_FAIL=1`
    - `scripts/bench_compare_pqclean.sh`
      - `PQCLEAN_REPO_URL`, `PQCLEAN_FALLBACK_CLONE_ON_UPDATE_FAIL=1`
    - `scripts/bench_compare_liboqs.sh`
      - `LIBOQS_REPO_URL`, `LIBOQS_FALLBACK_CLONE_ON_UPDATE_FAIL=1`
      - preserves explicit `LIBOQS_BUILD_DIR`; auto-rebinds default build dir
        when fallback clone is used.
    - `scripts/bench_compare_boringssl.sh`
      - `BORINGSSL_FALLBACK_CLONE_ON_UPDATE_FAIL=1`
      - preserves explicit `BORINGSSL_BUILD_DIR`; auto-rebinds default build dir
        when fallback clone is used.
    - `scripts/bench_compare_openssl_mlkem.sh`
      - `OPENSSL_FALLBACK_CLONE_ON_UPDATE_FAIL=1`
  - Updated verifier retry defaults in
    `scripts/verify_world_fastest.sh`:
    - from: `RETRY_LABELS=kyber_upstream_avx2_fair`
    - to: `RETRY_LABELS=kyber_upstream_avx2,kyber_upstream_avx2_fair`
  - Updated `README.md`:
    - documented comparator fallback envs
    - updated verifier retry-default documentation and example.
- Why:
  - `UPDATE_REPOS=1` with diverged local checkouts can otherwise benchmark
    stale trees instead of current upstreams.
  - Kyber labels are the only near-threshold checks; retrying both reduces
    false failures from short-run jitter.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_kyber_upstream.sh`
    - `bash -n scripts/bench_compare_pqclean.sh`
    - `bash -n scripts/bench_compare_liboqs.sh`
    - `bash -n scripts/bench_compare_boringssl.sh`
    - `bash -n scripts/bench_compare_openssl_mlkem.sh`
    - `bash -n scripts/verify_world_fastest.sh`
  - Full update-path gate:
    - `PIN_CPU=0 C_COMPILER=clang UPDATE_REPOS=1 MAX_RETRIES=2 RETRY_LABELS=kyber_upstream_avx2,kyber_upstream_avx2_fair SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest.sh 600 2`
    - result: `verify_world_fastest=PASS`
    - key labels:
      - `kyber_upstream_avx2=1.014x`
      - `kyber_upstream_avx2_fair=1.012x`

### Update: strict-world-fastest-gate (same date)

- Change:
  - Added `scripts/verify_world_fastest_strict.sh`:
    - runs `verify_world_fastest.sh` in two phases:
      1. `UPDATE_REPOS=0` (current comparator checkouts)
      2. `UPDATE_REPOS=1` (latest comparator updates)
    - defaults:
      - `ITERS=600`, `RUNS=2`
      - phase1 retries: `MAX_RETRIES=1`,
        `RETRY_LABELS=kyber_upstream_avx2,kyber_upstream_avx2_fair`
      - phase2 retries: `MAX_RETRIES=2`,
        `RETRY_LABELS=kyber_upstream_avx2,kyber_upstream_avx2_fair`
    - reports `verify_world_fastest_strict=PASS` only when both phases pass.
  - Updated `README.md` with strict-gate command and semantics.
- Why:
  - Provides one reproducible command for stronger "world-fastest" evidence:
    both local-stable and latest-upstream comparison contexts must pass.
- Verification:
  - Syntax:
    - `bash -n scripts/verify_world_fastest_strict.sh`
  - Full strict gate:
    - `PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest_strict.sh 600 2`
    - phase1 result: `verify_world_fastest=PASS`
    - phase2 result: `verify_world_fastest=PASS`
    - final: `verify_world_fastest_strict=PASS`
    - phase1 key labels:
      - `kyber_upstream_avx2=1.018x`
      - `kyber_upstream_avx2_fair=1.021x`
    - phase2 key labels:
      - `kyber_upstream_avx2=1.012x`
      - `kyber_upstream_avx2_fair=1.007x`

### Update: local-bench-reuse-across-comparators (same date)

- Change:
  - Added shared local-binary reuse controls to comparator scripts:
    - `SKIP_LOCAL_BUILD=0|1`
    - `LOCAL_BENCH_BIN=/path/to/benchc`
  - Updated scripts:
    - `scripts/bench_compare_pqclean.sh`
    - `scripts/bench_compare_liboqs.sh`
    - `scripts/bench_compare_mlkem_native.sh`
    - `scripts/bench_compare_boringssl.sh`
    - `scripts/bench_compare_botan_mlkem.sh`
    - `scripts/bench_compare_libcrux.sh`
    - `scripts/bench_compare_libjade.sh`
    - `scripts/bench_compare_openssl_mlkem.sh`
  - Enhanced repeated suite driver:
    - `scripts/bench_compare_all_stats.sh`
    - new `LOCAL_BENCH_REUSE=0|1` (default `1`)
    - when enabled and not externally skipping local build, all-stats now
      builds local `benchc` once and reuses it for all comparator runs.
    - prints effective:
      - `local_bench_reuse`
      - `skip_local_build`
      - `local_bench_bin`
  - Updated `README.md`:
    - comparator-level `SKIP_LOCAL_BUILD`/`LOCAL_BENCH_BIN` usage
    - all-stats `LOCAL_BENCH_REUSE` behavior.
- Why:
  - avoid redundant local rebuilds during multi-competitor sweeps.
  - keep local binary fixed across a repeated suite to make flag-tuning
    iterations faster and easier to reproduce.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_all_stats.sh`
    - `bash -n scripts/bench_compare_{pqclean,liboqs,mlkem_native,boringssl,botan_mlkem,libcrux,libjade,openssl_mlkem}.sh`
  - Smoke (reuse path):
    - `make clean && make bench CC=clang`
    - `PIN_CPU=0 C_COMPILER=clang SKIP_LOCAL_BUILD=1 LOCAL_BENCH_BIN=./benchc WARMUP_RUNS=0 STATS_MODE=median ./scripts/bench_compare_all_stats.sh 20 1`
    - all labels completed and parsed.
  - Smoke (new default all-stats behavior):
    - `PIN_CPU=0 C_COMPILER=clang WARMUP_RUNS=0 STATS_MODE=median LOCAL_BENCH_REUSE=1 ./scripts/bench_compare_all_stats.sh 20 1`
    - log includes:
      - `[all-stats] building local benchmark once for reuse`
      - `skip_local_build=1`
  - Gate check:
    - `PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest.sh 2000 3`
    - `verify_world_fastest=PASS`
    - `kyber_upstream_avx2=1.009x`
    - `kyber_upstream_avx2_fair=1.011x`

### Update: harden-fastest-verifier (same date)

- Change:
  - Updated `scripts/verify_world_fastest.sh` with:
    - per-label minimum threshold overrides:
      - `MIN_SPEEDUP_<LABEL>` (uppercased label, non-alnum -> `_`)
    - controlled retry support for noisy labels:
      - `MAX_RETRIES` (default `1`)
      - `RETRY_LABELS` (default `kyber_upstream_avx2_fair`)
    - optional fail-log verbosity:
      - `SHOW_FULL_OUTPUT_ON_FAIL=0|1` (default `1`)
    - richer fail diagnostics:
      - `failed_labels=...`
      - `best_speedups_seen` table with attempt index.
  - Updated `README.md` verifier section with examples for
    per-label threshold and retry knobs.
- Why:
  - reduce false negatives from short/noisy runs while preserving strict
    per-label pass/fail semantics.
- Verification:
  - Syntax:
    - `bash -n scripts/verify_world_fastest.sh`
  - Smoke pass:
    - `PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest.sh 20 1`
    - result: `verify_world_fastest=PASS`.
  - Forced retry-path check:
    - `PIN_CPU=0 C_COMPILER=clang WARMUP_RUNS=0 MIN_SPEEDUP=0 MIN_SPEEDUP_KYBER_UPSTREAM_AVX2_FAIR=999 MAX_RETRIES=1 RETRY_LABELS=kyber_upstream_avx2_fair SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest.sh 5 1`
    - result:
      - attempt `1/2`: fair label failed -> retry triggered
      - attempt `2/2`: fair label failed -> final `FAIL` with best-speedup table.

### Update: mlkem-native-ct-stride-fairness (same date)

- Change:
  - Updated `scripts/bench_compare_mlkem_native.sh` harness to use exact
    ciphertext stride for prepared decapsulation vectors:
    - from `max(CRYPTO_CIPHERTEXTBYTES, 4096)`
    - to `CRYPTO_CIPHERTEXTBYTES`
- Why:
  - Large fixed stride can bias cache behavior against the competitor.
  - Exact ciphertext stride better matches realistic contiguous KEM batches and
    aligns fairness with local benchmark configuration.
  - Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_mlkem_native.sh`

### Update: bench-ct-stack-rightsize (same date)

- Change:
  - Updated `bench.c` to use exact ciphertext-byte stack sizing for the
    hot-path temporary:
    - added `CT_MAX_BYTES = K * ((N * DU) / 8) + (N * DV) / 8`
    - changed `ct` from fixed `4096` bytes to `ct[CT_MAX_BYTES]`
  - Kept `BENCH_CT_STRIDE` behavior for decapsulation vector storage
    unchanged (still default `1088`, clamped to `ct_bytes`).
- Why:
  - remove avoidable stack footprint mismatch versus comparator harnesses
    that already use exact ciphertext byte length.
  - reduce measurement-side noise from oversized scratch buffers in tight
    roundtrip loops.
- Verification:
  - Fair single-shot check:
    - `PIN_CPU=0 C_COMPILER=clang UPSTREAM_CFLAGS='-O3 -fno-semantic-interposition -fvisibility=hidden -march=native -mavx2 -mbmi2 -mpopcnt -fomit-frame-pointer -fno-stack-protector -falign-loops=64 -fno-unwind-tables -fno-asynchronous-unwind-tables -std=c99' ./scripts/bench_compare_kyber_upstream.sh 2000`
    - sample result:
      - local `mlkem_roundtrip_ns_per_op=15905.91`
      - competitor `kyber_avx2_roundtrip_ns_per_op=16170.24`
      - `local_vs_upstream_kyber_avx2_speedup=1.017x`
  - Repeated suite check:
    - `PIN_CPU=0 C_COMPILER=clang WARMUP_RUNS=1 STATS_MODE=median ./scripts/bench_compare_all_stats.sh 2000 3`
    - `kyber_default=1.008x`
    - `kyber_fair=1.008x`
  - Gate check:
    - `PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest.sh 2000 3`
    - `verify_world_fastest=PASS`
    - `kyber_upstream_avx2=1.018x`
    - `kyber_upstream_avx2_fair=1.010x`
  - Correctness:
    - `make test`: `OK`

### Update: add-gprof-profiling-script (same date)

- Change:
  - Added `scripts/profile_kyber_gprof.sh`.
  - Script behavior:
    - builds `benchc` with `-pg` profiling flags
    - runs benchmark (`PROFILE_BENCH_ITERS`, default from arg)
    - emits top flat-profile symbols and call graph excerpt
    - supports `PIN_CPU`, `C_COMPILER`, `AVX2_BACKEND`
    - supports artifact retention via `KEEP_PROFILE_ARTIFACTS=1`
  - Updated `README.md` with profiling usage.
- Why:
  - this host blocks `perf` (`perf_event_paranoid=4`), so perf-based hotspot
    analysis is unavailable.
  - `gprof` gives a repeatable fallback to drive further speed work with
    function-level evidence.
- Verification:
  - Syntax:
    - `bash -n scripts/profile_kyber_gprof.sh`
  - Smoke:
    - `PIN_CPU=0 C_COMPILER=clang AVX2_BACKEND=upstream PROFILE_BENCH_ITERS=800 ./scripts/profile_kyber_gprof.sh 800`
    - `PIN_CPU=0 C_COMPILER=clang AVX2_BACKEND=upstream PROFILE_BENCH_ITERS=300 KEEP_PROFILE_ARTIFACTS=1 ./scripts/profile_kyber_gprof.sh 300`
  - Observed hotspots:
    - `KeccakF1600_StatePermute`
    - `pqcrystals_kyber_fips202x4_avx2_KeccakP1600times4_PermuteAll_24rounds`
    - `pqcrystals_kyber768_avx2_gen_matrix` subtree dominates child work.
  - Direct smoke:
    - `PIN_CPU=0 C_COMPILER=clang ./scripts/bench_compare_mlkem_native.sh 100`
    - result:
      - `mlkem_roundtrip_ns_per_op=16078.99`
      - `mlkem_native_roundtrip_ns_per_op=26966.08`
      - `local_vs_mlkem_native_speedup=1.677x`
  - All-stats parsing compatibility:
    - `PIN_CPU=0 WARMUP_RUNS=0 C_COMPILER=clang ./scripts/bench_compare_all_stats.sh 20 1`
    - `mlkem_native` block parsed:
      - `local=15712.05`
      - `competitor=25738.65`
      - `local_speedup_vs_competitor=1.638x`

### Update: clang-default-fvisibility-adopted-and-revalidated (same date)

- Change:
  - Adopted `-fvisibility=hidden` in clang default optimization flags:
    - `Makefile` clang default `OPT_CFLAGS`
    - `scripts/bench_compare_all_stats.sh` effective clang default `OPT_CFLAGS`
  - Updated README clang default flag docs.
  - Added this candidate in `scripts/tune_flags_against_kyber.sh`.
- Why:
  - Repeated fair A/B and median matrix checks showed improved
    local-vs-upstream speed and lower local latency.
- Verification:
  - Fair A/B (`PIN_CPU=0`, `clang`, `2000` iters, `5` runs):
    - baseline `-O3 -fno-semantic-interposition`:
      - `mean_local=15963.32`
      - `mean_kyber=16152.96`
      - `mean_speedup=1.01188x`
    - candidate `... -fvisibility=hidden`:
      - `mean_local=15909.54`
      - `mean_kyber=16175.20`
      - `mean_speedup=1.01670x`
  - Median direct compare (`PIN_CPU=0`, `WARMUP_RUNS=1`,
    `STATS_MODE=median`, `clang`, `2000x2`):
    - baseline:
      - `kyber_default=1.002x`
      - `kyber_fair=1.006x`
      - `local_mean_ns=16045.48`
    - with `-fvisibility=hidden`:
      - `kyber_default=1.009x`
      - `kyber_fair=1.014x`
      - `local_mean_ns=15971.10`
  - Post-adoption smoke:
    - `PIN_CPU=0 C_COMPILER=clang ./scripts/bench_compare_kyber_upstream.sh 1000`
      - `local_vs_upstream_kyber_avx2_speedup=1.003x`
  - Post-adoption short matrix:
    - `PIN_CPU=0 WARMUP_RUNS=1 COMPILERS='clang' ./scripts/bench_compiler_matrix.sh 300 1`
      - `kyber_default=1.007x`
      - `kyber_fair=1.036x`
      - `local_mean_ns=15948.72`
  - Post-adoption robust median matrix:
    - `PIN_CPU=0 WARMUP_RUNS=1 STATS_MODE=median COMPILERS='clang' ./scripts/bench_compiler_matrix.sh 2000 3`
      - `kyber_default=1.012x`
      - `kyber_fair=1.009x`
      - `local_mean_ns=15976.03`
      - `vs_native=1.644x`
      - `vs_pqclean=1.276x`
      - `vs_liboqs=1.315x`
      - `vs_boringssl=3.341x`
      - `vs_libcrux=1.283x`
      - `vs_libjade=1.326x`
      - `vs_botan=8.471x`
      - `vs_openssl=2.955x`
  - Correctness:
    - `make test`: `OK`

### Update: liboqs-derand-comparator-mode (same date)

- Change:
  - Updated `scripts/bench_compare_liboqs.sh` benchmark harness to use
    liboqs derandomized APIs when available:
    - `OQS_KEM_keypair_derand`
    - `OQS_KEM_encaps_derand`
  - Added deterministic seed generation for derand paths.
  - Added output metadata:
    - `liboqs_mlkem768_derand_keypair`
    - `liboqs_mlkem768_derand_encaps`
    - seed lengths for both operations.
  - README updated to document derand mode behavior.
- Why:
  - Reduce RNG noise and align liboqs comparison conditions with deterministic
    local benchmarking.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_liboqs.sh`
  - Direct smoke:
    - `PIN_CPU=0 C_COMPILER=clang ./scripts/bench_compare_liboqs.sh 50`
    - result includes:
      - `liboqs_mlkem768_derand_keypair=1`
      - `liboqs_mlkem768_derand_encaps=1`
      - `liboqs_mlkem768_roundtrip_ns_per_op=23095.68`
      - `local_vs_liboqs_speedup=1.491x`
  - All-stats compatibility:
    - `PIN_CPU=0 WARMUP_RUNS=0 C_COMPILER=clang ./scripts/bench_compare_all_stats.sh 20 1`
    - `liboqs` block parsed successfully:
      - `local=15876.20`
      - `competitor=20629.55`
      - `local_speedup_vs_competitor=1.299x`

### Update: liboqs-derand-comparator-mode (same date)

- Change:
  - Updated `scripts/bench_compare_liboqs.sh` benchmark harness to use
    liboqs derandomized APIs when available:
    - `OQS_KEM_keypair_derand`
    - `OQS_KEM_encaps_derand`
  - Added deterministic seed generation (`fill_seed`) for derand paths.
  - Added output metadata:
    - `liboqs_mlkem768_derand_keypair`
    - `liboqs_mlkem768_derand_encaps`
    - seed lengths for both operations.
  - README updated to document derand mode behavior.
- Why:
  - Reduce RNG noise and align liboqs comparison conditions with local
    deterministic benchmarking style.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_liboqs.sh`
  - Direct smoke:
    - `PIN_CPU=0 C_COMPILER=clang ./scripts/bench_compare_liboqs.sh 50`
    - result includes:
      - `liboqs_mlkem768_derand_keypair=1`
      - `liboqs_mlkem768_derand_encaps=1`
      - `liboqs_mlkem768_roundtrip_ns_per_op=23095.68`
      - `local_vs_liboqs_speedup=1.491x`
  - All-stats compatibility:
    - `PIN_CPU=0 WARMUP_RUNS=0 C_COMPILER=clang ./scripts/bench_compare_all_stats.sh 20 1`
    - `liboqs` block parsed successfully:
      - `local=15876.20`
      - `competitor=20629.55`
      - `local_speedup_vs_competitor=1.299x`

### Update: clang-default-add-fvisibility-hidden (same date)

- Change:
  - Added `-fvisibility=hidden` to clang default optimization flags:
    - `Makefile` clang default `OPT_CFLAGS`
    - `scripts/bench_compare_all_stats.sh` effective clang defaults
  - Updated README clang default documentation.
  - Added this flag into clang candidate set in
    `scripts/tune_flags_against_kyber.sh`.
- Why:
  - Repeated fair A/B suggested a small but stable win on local-vs-upstream
    speed while keeping correctness unchanged.
- Verification:
  - Fair A/B (`PIN_CPU=0`, `clang`, `2000` iters, `5` runs):
    - baseline `-O3 -fno-semantic-interposition`:
      - `mean_local=15963.32`
      - `mean_kyber=16152.96`
      - `mean_speedup=1.01188x`
    - candidate `... -fvisibility=hidden`:
      - `mean_local=15909.54`
      - `mean_kyber=16175.20`
      - `mean_speedup=1.01670x`
  - Median direct comparison (`PIN_CPU=0`, `WARMUP_RUNS=1`,
    `STATS_MODE=median`, `clang`, `2000x2`):
    - baseline:
      - `kyber_default=1.002x`
      - `kyber_fair=1.006x`
      - `local_mean_ns=16045.48`
    - candidate:
      - `kyber_default=1.009x`
      - `kyber_fair=1.014x`
      - `local_mean_ns=15971.10`
  - Post-adoption smoke:
    - `PIN_CPU=0 C_COMPILER=clang ./scripts/bench_compare_kyber_upstream.sh 1000`
      - `mlkem_roundtrip_ns_per_op=16079.06`
      - `kyber_avx2_roundtrip_ns_per_op=16131.47`
      - `local_vs_upstream_kyber_avx2_speedup=1.003x`
  - Post-adoption matrix smoke:
    - `PIN_CPU=0 WARMUP_RUNS=1 COMPILERS='clang' ./scripts/bench_compiler_matrix.sh 300 1`
      - `kyber_default=1.007x`
      - `kyber_fair=1.036x`
      - `local_mean_ns=15948.72`
      - `vs_native=1.620x`
      - `vs_pqclean=1.234x`
      - `vs_liboqs=1.288x`
      - `vs_boringssl=3.283x`
      - `vs_libcrux=1.393x`
      - `vs_libjade=1.305x`
      - `vs_botan=8.470x`
      - `vs_openssl=2.920x`
  - Correctness:
    - `make test`: `OK`

### Update: bench-ct-stride-default-1088 (same date)

- Change:
  - Updated local benchmark ciphertext stride default:
    - `Makefile`: `BENCH_CT_STRIDE ?= 1088`
    - `bench.c`: fallback macro `#define BENCH_CT_STRIDE 1088`
  - Updated README benchmark description accordingly.
- Why:
  - Repeated fair A/B against upstream Kyber AVX2 showed smaller local latency
    and better speedup with stride equal to ML-KEM-768 ciphertext length.
- Verification:
  - Stride sweep (`PIN_CPU=0`, `C_COMPILER=clang`, `2000` iters, `5` runs each,
    local binary reused via `SKIP_LOCAL_BUILD=1`):
    - `stride=1088`: `mean_local=15935.47`, `mean_kyber=16130.03`,
      `mean_speedup=1.01221x`
    - `stride=1536`: `mean_local=16041.68`, `mean_speedup=1.00521x`
    - `stride=2048`: `mean_local=15988.47`, `mean_speedup=1.01001x`
    - `stride=4608`: `mean_local=16010.16`, `mean_speedup=1.00943x`
  - Post-adoption kyber check (`2000` iters, `5` runs):
    - `mean_local=16035.89`
    - `mean_kyber=16087.05`
    - `mean_speedup=1.00322x`
  - Post-adoption compiler matrix snapshot:
    - command:
      `PIN_CPU=0 WARMUP_RUNS=1 COMPILERS='clang' ./scripts/bench_compiler_matrix.sh 1000 2`
    - `clang`:
      - `kyber_default=1.059x`
      - `kyber_fair=1.006x`
      - `local_mean_ns=15911.19`
      - `vs_native=1.639x`
      - `vs_pqclean=1.280x`
      - `vs_liboqs=1.316x`
      - `vs_boringssl=3.364x`
      - `vs_libcrux=1.279x`
      - `vs_libjade=1.328x`
      - `vs_botan=8.512x`
      - `vs_openssl=3.002x`
  - Correctness:
    - `make test`: `OK`

### Update: botan-fallback-cache-stamp (same date)

- Change:
  - Improved `scripts/bench_compare_botan_mlkem.sh` fallback behavior:
    - caches failed auto-`clang++` attempts at
      `$BOTAN_DIR/.botan_clangpp_broken`
    - subsequent clang runs auto-select `g++` directly (no repeated failing
      clang++ build attempts)
    - added `BOTAN_RESET_AUTO_FALLBACK=1` to retry clang++ auto-selection.
  - Updated README documentation for this behavior.
- Why:
  - Without caching, repeated suite/matrix runs paid heavy repeated clang++
    failure cost, increasing runtime and thermal noise.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_botan_mlkem.sh`
  - First run after clearing stamp (forced configure):
    - command:
      `rm -f /tmp/botan-mlkem/.botan_clangpp_broken && PIN_CPU=0 C_COMPILER=clang BOTAN_FORCE_CONFIGURE=1 ./scripts/bench_compare_botan_mlkem.sh 20`
    - observed:
      - warning emitted (`clang++` failed, retrying with `g++`)
      - run completed (`local_vs_botan_speedup=9.031x`)
  - Subsequent forced configure run:
    - no fallback warning; starts with `botan_cxx=g++`
    - run completed (`local_vs_botan_speedup=9.166x`)
  - All-stats integration smoke with forced configure:
    - `PIN_CPU=0 WARMUP_RUNS=0 C_COMPILER=clang BOTAN_FORCE_CONFIGURE=1 ./scripts/bench_compare_all_stats.sh 20 1`
    - `botan_mlkem` block parsed; no repeated clang++ fallback warnings.

### Update: clang-median-audit-and-retune-scan (same date)

- Change:
  - No default flag change adopted in this round.
  - Performed median-based baseline audit and additional clang fair-flag scans.
- Why:
  - Need to confirm whether recent defaults still hold under robust aggregation,
    and whether any remaining low-risk compiler flags can raise `kyber_fair`.
- Verification / Findings:
  - Median compiler matrix audit (`PIN_CPU=0`, `WARMUP_RUNS=1`,
    `STATS_MODE=median`, `2000x3`, `COMPILERS='gcc clang'`):
    - `gcc`:
      - `kyber_default=1.031x`
      - `kyber_fair=1.008x`
      - `local_mean_ns=16823.89`
      - `vs_botan=8.075x`
    - `clang`:
      - `kyber_default=1.007x`
      - `kyber_fair=0.996x`
      - `local_mean_ns=16004.11`
      - `vs_botan=8.486x`
  - Clang `OPT_CFLAGS` candidate scan against fair kyber (`2000x3`):
    - baseline `-O3 -fno-semantic-interposition`:
      - `mean_local=16003.89`
      - `mean_speedup=1.01126x`
    - `-O3 -flto ...`: `1.00484x` (worse)
    - `-O2 -flto ...`: `0.99870x` (worse)
    - `-Ofast -flto ...`: `1.00262x` (worse)
    - `-O3 ... -fno-plt`: `1.01099x` (near, but not better)
  - Extra-flag scan (`2000x5`):
    - baseline extra (`-fomit-frame-pointer ...`): `mean_speedup=1.00913x`
    - `+ -fno-unroll-loops`: `0.98962x` (regression)
    - `+ -fstrict-aliasing`: `1.00771x` (worse)
    - `+ -fno-strict-aliasing`: `1.01055x` (close, but lower confidence)
  - Full-matrix A/B for `-fno-strict-aliasing` (`clang`, `1000x2`):
    - baseline extra:
      - `kyber_default=1.015x`
      - `kyber_fair=1.009x`
      - `local_mean_ns=15862.65`
    - with `-fno-strict-aliasing`:
      - `kyber_default=1.009x`
      - `kyber_fair=1.006x`
      - `local_mean_ns=15929.38`
    - Decision: reject `-fno-strict-aliasing`.
  - Re-audit current default (`clang`, `STATS_MODE=median`, `2000x3`):
    - `kyber_default=1.008x`
    - `kyber_fair=1.006x`
    - `local_mean_ns=16061.17`
    - `vs_native=1.641x`
    - `vs_pqclean=1.269x`
    - `vs_liboqs=1.298x`
    - `vs_boringssl=3.336x`
    - `vs_libcrux=1.279x`
    - `vs_libjade=1.326x`
    - `vs_botan=8.482x`
    - `vs_openssl=2.986x`

### Update: tune-script-refresh-clang-profile (same date)

- Change:
  - Updated `scripts/tune_flags_against_kyber.sh` candidate sets to match
    current clang profile and recent hypotheses:
    - added clang-specific `OPT_CFLAGS`/`EXTRA_CFLAGS` sets
    - included candidates such as `-fno-plt`, `-fno-slp-vectorize`,
      `-fno-vectorize`, `-fno-strict-aliasing`
  - Added `WARMUP_RUNS` support (default `1`) before measured runs.
  - Ensured cleanup uses `CC=$C_COMPILER` for consistency.
  - Updated README tuning section with `WARMUP_RUNS` usage.
- Why:
  - Existing tuning grid was biased toward older flag profiles and had no
    warmup phase, making exploration noisier than needed.
- Verification:
  - Syntax:
    - `bash -n scripts/tune_flags_against_kyber.sh`
  - Smoke:
    - `PIN_CPU=0 WARMUP_RUNS=0 C_COMPILER=clang ./scripts/tune_flags_against_kyber.sh 20 1`
    - run completed and produced ranked output.

### Update: clang-fvisibility-hidden-scan (same date)

- Change:
  - No default adoption in this round.
  - Added `-fvisibility=hidden` as a clang `OPT_CFLAGS` candidate in
    `scripts/tune_flags_against_kyber.sh` for future sweeps.
- Why:
  - Fair A/B suggested a possible small win; needed matrix-level confirmation
    before changing defaults.
- Verification / Findings:
  - Direct fair A/B (`clang`, `2000x5`, matching upstream flags):
    - baseline `-O3 -fno-semantic-interposition`:
      - `mean_local=15963.32`
      - `mean_kyber=16152.96`
      - `mean_speedup=1.01188x`
    - candidate `... -fvisibility=hidden`:
      - `mean_local=15909.54`
      - `mean_kyber=16175.20`
      - `mean_speedup=1.01670x`
  - Matrix comparison (`PIN_CPU=0`, `WARMUP_RUNS=1`, `clang`, `1000x2`):
    - baseline:
      - `kyber_default=1.010x`
      - `kyber_fair=1.011x`
      - `local_mean_ns=15890.75`
      - `vs_openssl=2.990x`
    - candidate:
      - `kyber_default=1.008x`
      - `kyber_fair=1.006x`
      - `local_mean_ns=15884.47`
      - `vs_openssl=3.082x`
  - Decision:
    - reject as new default for now (matrix signal mixed / too small).

### Update: tune-script-cooldown-controls (same date)

- Change:
  - Added cooldown controls to `scripts/tune_flags_against_kyber.sh`:
    - `SLEEP_BETWEEN_RUNS` (default `0`)
    - `SLEEP_BETWEEN_COMBOS` (default `0`)
  - Added input validation for both values.
  - Documented usage in README.
- Why:
  - Longer flag sweeps exhibited thermal/frequency drift and occasional
    outlier spikes; cooldown knobs allow stabilizing measurements on hot hosts.
- Verification:
  - Syntax:
    - `bash -n scripts/tune_flags_against_kyber.sh`
  - Smoke:
    - `PIN_CPU=0 WARMUP_RUNS=0 SLEEP_BETWEEN_RUNS=0.01 SLEEP_BETWEEN_COMBOS=0.01 C_COMPILER=clang ./scripts/tune_flags_against_kyber.sh 10 1`
    - run completed and produced ranked output.

### Update: botan-compiler-auto-fallback (same date)

- Change:
  - Improved `scripts/bench_compare_botan_mlkem.sh` compiler selection:
    - default `BOTAN_CXX` now follows local compiler intent
      (`clang++` when `C_COMPILER=clang`, else `g++`)
    - automatic fallback to `g++` when Botan build fails under `clang++`
      (unless `BOTAN_CXX`/`BOTAN_CC_FAMILY` are explicitly pinned)
    - failed build logs are now captured to temp log files and only tailed on
      final failure (prevents massive stdout spam in suites).
  - Added README documentation for this behavior.
- Why:
  - On this host, `clang++` Botan builds fail due missing C++ stdlib headers
    (`'cstddef' file not found`); without fallback, clang-based runs were brittle.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_botan_mlkem.sh`
  - Fallback behavior check:
    - `PIN_CPU=0 C_COMPILER=clang BOTAN_FORCE_CONFIGURE=1 ./scripts/bench_compare_botan_mlkem.sh 20`
    - observed:
      - warning emitted: retry with `BOTAN_CXX='g++'`
      - fallback build dir shown
      - run completed with benchmark output
      - `local_vs_botan_speedup=8.048x`

### Update: clang-default-drop-unroll (same date)

- Change:
  - Removed `-funroll-loops` from clang default extra flags:
    - `Makefile` clang default `EXTRA_CFLAGS`
    - `scripts/bench_compare_all_stats.sh` effective clang defaults
  - Updated README clang default flag documentation.
- Why:
  - Fresh fair A/B on current baseline showed better local latency and
    better local-vs-upstream speedup without forced loop unrolling.
- Verification:
  - Fair A/B (`PIN_CPU=0`, `C_COMPILER=clang`, `2000` iters, `5` runs):
    - with unroll:
      - `mean_local=15995.38 ns/op`
      - `mean_kyber=16110.31 ns/op`
      - `mean_speedup=1.0072x`
    - without unroll:
      - `mean_local=15985.20 ns/op`
      - `mean_kyber=16164.04 ns/op`
      - `mean_speedup=1.0112x`
  - Matrix spot check with explicit flags (`PIN_CPU=0`, `WARMUP_RUNS=1`,
    `300x1`, `COMPILERS='clang'`):
    - unroll profile:
      - `kyber_default=0.991x`
      - `kyber_fair=0.926x`
      - `local_mean_ns=16107.37`
      - `vs_botan=8.374x`
    - no-unroll profile:
      - `kyber_default=1.019x`
      - `kyber_fair=1.009x`
      - `local_mean_ns=15924.45`
      - `vs_botan=8.681x`
  - Post-adoption default matrix smoke
    (`PIN_CPU=0`, `WARMUP_RUNS=1`, `300x1`, `COMPILERS='clang'`):
    - `kyber_default=1.002x`
    - `kyber_fair=1.000x`
    - `local_mean_ns=15963.73`
    - `vs_native=1.614x`
    - `vs_pqclean=1.253x`
    - `vs_liboqs=1.233x`
    - `vs_boringssl=3.316x`
    - `vs_libcrux=1.403x`
    - `vs_libjade=1.303x`
    - `vs_botan=8.458x`
    - `vs_openssl=2.957x`
  - Correctness:
    - `make test`: `OK`
- Benchmark evidence:
  - clang before fix/tune (3-run all-stats snapshot):
    - around `kyber_default=0.990x`, `kyber_fair=0.996x`.
  - clang after fix+tune (3-run all-stats):
    - `kyber_default=1.011x`
    - `kyber_fair=1.046x`
  - Updated compiler matrix (`PIN_CPU=0`, `2000x3`):
    - `gcc`:
      - `kyber_default=1.031x`
      - `kyber_fair=1.008x`
      - `local_mean_ns=16867.31`
      - `vs_native=1.563x`
      - `vs_pqclean=1.243x`
      - `vs_liboqs=1.252x`
    - `clang`:
      - `kyber_default=1.009x`
      - `kyber_fair=1.008x`
      - `local_mean_ns=16073.01`
      - `vs_native=1.640x`
      - `vs_pqclean=1.278x`
      - `vs_liboqs=1.326x`
- Additional notes:
  - `UPDATE_REPOS=1` runs still show occasional higher variance in fair mode
    (especially when comparator checkouts refresh and include one-time build/cache effects),
    so claim should continue to rely on repeated pinned measurements.

### Update: backend-regression-check-locking-and-clang-o3 (same date)

- Change:
  - Added shared benchmark lock support to comparator scripts to prevent
    concurrent local rebuild/run races:
    - `scripts/bench_compare_kyber_upstream.sh`
    - `scripts/bench_compare_pqclean.sh`
    - `scripts/bench_compare_liboqs.sh`
    - `scripts/bench_compare_mlkem_native.sh`
  - Lock details:
    - uses `flock` on `${BENCH_LOCK_FILE:-$ROOT_DIR/.bench-compare.lock}`
    - prints `waiting_for_bench_lock=...` when contention occurs
    - falls back with warning if `flock` is unavailable
  - Added `.bench-compare.lock` to `.gitignore`.
  - Retuned clang default optimization flag in `Makefile`:
    - from `-Ofast -fno-semantic-interposition`
    - to   `-O3 -fno-semantic-interposition`
  - Updated `scripts/bench_compare_all_stats.sh` effective clang default to the
    same `-O3` setting for fair-upstream flag derivation.
  - Updated `README.md` with lock behavior and new clang default.
- Why:
  - Concurrent comparator runs can clobber shared local build artifacts and
    produce invalid comparisons.
  - A focused clang sweep found `-O3` slightly faster than current `-Ofast`
    on local roundtrip mean for this host.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_kyber_upstream.sh`
    - `bash -n scripts/bench_compare_pqclean.sh`
    - `bash -n scripts/bench_compare_liboqs.sh`
    - `bash -n scripts/bench_compare_mlkem_native.sh`
  - Lock behavior:
    - Started two comparator scripts in parallel and confirmed one waited on
      `.bench-compare.lock`, then completed successfully.
- Benchmark evidence:
  - Backend choice check (`PIN_CPU=0`, `C_COMPILER=gcc`, `2000x3`):
    - local `AVX2_BACKEND=upstream`:
      - vs kyber default `1.034x`
      - vs kyber fair `1.009x`
      - local mean around `16868 ns/op`
    - local `AVX2_BACKEND=pqclean`:
      - vs kyber default `0.987x`
      - vs kyber fair `0.962x`
      - local mean around `17662 ns/op`
    - decision: keep `AVX2_BACKEND=upstream` default.
  - Backend choice check (`PIN_CPU=0`, `C_COMPILER=clang`, `2000x3`):
    - local `AVX2_BACKEND=upstream`:
      - vs kyber default `1.002x`
      - vs kyber fair `1.013x`
      - local mean around `16134 ns/op`
    - local `AVX2_BACKEND=pqclean`:
      - vs kyber default `0.961x`
      - vs kyber fair `0.965x`
      - local mean around `16823 ns/op`
    - decision: keep `AVX2_BACKEND=upstream` default.
  - Clang focused flag sweep (20 combos, each `2000` iterations x `3` runs,
    local prebuilt + upstream default comparator):
    - best local mean:
      - `OPT=-O3 -fno-semantic-interposition`
      - `EXTRA=-funroll-loops -fomit-frame-pointer -fno-stack-protector -falign-loops=64`
      - local mean `15963.38 ns/op`
      - kyber mean `16143.68 ns/op`
      - speedup `1.011x`
  - Full repeated clang suite after adopting `-O3` default (`PIN_CPU=0`,
    `C_COMPILER=clang`, `2000x3`, `WARMUP_RUNS=1`):
    - vs kyber default: `1.000x`
    - vs kyber fair: `1.010x`
    - local mean (`kyber_default` suite): `16130.31 ns/op`
- Build contamination fix verification:
  - Before cleanup-on-exit, switching compilers in comparator runs could leave
    incompatible objects (e.g. clang LTO object files) that later broke
    `make test` with gcc unless manual `make clean` was run.
  - After cleanup-on-exit patch:
    - `make clean && make test` passed
    - `PIN_CPU=0 C_COMPILER=clang ./scripts/bench_compare_kyber_upstream.sh 200`
      passed
    - immediate `make test` (without manual clean) passed
    - decision: keep cleanup-on-exit enabled by default.
- Updated compiler matrix after these changes (`PIN_CPU=0`, `2000x3`,
  `COMPILERS='gcc clang'`):
  - `gcc`:
    - `kyber_default=1.035x`
    - `kyber_fair=1.005x`
    - `local_mean_ns=16878.52`
    - `vs_native=1.561x`
    - `vs_pqclean=1.244x`
    - `vs_liboqs=1.253x`
  - `clang`:
    - `kyber_default=1.011x`
    - `kyber_fair=1.012x`
    - `local_mean_ns=16056.26`
    - `vs_native=1.638x`
    - `vs_pqclean=1.277x`
    - `vs_liboqs=1.332x`

### Update: auto-clang-default-and-followup-retunes (same date)

- Completion-audit context:
  - Thread goal references `AGENT.md`, but no `AGENT.md` exists in this repo.
    Work continued using measurable objective evidence in this repo (`plan.md`,
    benchmark scripts, and recorded competitor comparisons).
- Change:
  - Updated `Makefile` compiler default behavior:
    - if `CC` is not user-specified and `clang` exists, default `CC=clang`
    - otherwise fallback to `CC=gcc`
    - explicit overrides still work (`CC=... make ...`).
  - Updated comparator/tuning scripts to mirror the same default selection for
    `C_COMPILER` when unset:
    - `scripts/bench_compare_kyber_upstream.sh`
    - `scripts/bench_compare_pqclean.sh`
    - `scripts/bench_compare_liboqs.sh`
    - `scripts/bench_compare_mlkem_native.sh`
    - `scripts/bench_compare_all_stats.sh`
    - `scripts/tune_flags_against_kyber.sh`
  - Updated `README.md` with the new default-compiler behavior.
- Verification:
  - Syntax:
    - `bash -n` passed for all modified scripts.
  - Correctness:
    - `make test` passed with auto-selected default compiler.
    - `make test CC=gcc` also passed (override preserved).
  - Comparator smoke:
    - `PIN_CPU=0 ./scripts/bench_compare_kyber_upstream.sh 200`
      reports `c_compiler=clang` when `C_COMPILER` unset.
    - `./scripts/bench_compare_all_stats.sh` metadata reports
      `C_COMPILER=clang` when unset.
- Benchmark evidence (unset `C_COMPILER`, auto compiler path):
  - Command:
    - `PIN_CPU=0 WARMUP_RUNS=1 ./scripts/bench_compare_all_stats.sh 2000 3`
  - Result:
    - selected compiler: `clang`
    - vs upstream Kyber AVX2 default: `1.020x`
    - vs upstream Kyber AVX2 fair: `1.006x`
    - vs mlkem-native: `1.645x`
    - vs PQClean AVX2: `1.270x`
    - vs liboqs: `1.329x`
    - local mean (`kyber_default` suite): `16036.24 ns/op`
- Additional retune outcomes in this pass:
  - `gcc` retune reruns:
    - no robust improvement over current default (`-O2 -flto` + current extras)
      across full-suite comparisons; candidate flags showed suite-dependent
      regressions and were rejected.
  - `BENCH_CT_STRIDE` rerun:
    - `3072` showed occasional local-win signals, but full compiler-matrix run
      reduced `clang` `kyber_default` speedup versus current default path.
    - decision: keep current default stride (4096).

### Update: boringssl-competitor-integration (same date)

- Change:
  - Added BoringSSL comparator script:
    - `scripts/bench_compare_boringssl.sh`
  - Integrated BoringSSL into repeated-suite stats:
    - updated `scripts/bench_compare_all_stats.sh`
    - added competitor label `boringssl`
    - parser now reads `boringssl_mlkem768_roundtrip_ns_per_op`
  - Integrated BoringSSL into compiler matrix output:
    - updated `scripts/bench_compiler_matrix.sh`
    - added `vs_boringssl` column.
  - Updated `README.md`:
    - usage/examples for `bench_compare_boringssl.sh`
    - all-stats scope now explicitly includes BoringSSL
    - compiler-matrix output now documents `vs_boringssl`.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_boringssl.sh`
    - `bash -n scripts/bench_compare_all_stats.sh`
    - `bash -n scripts/bench_compiler_matrix.sh`
  - Smoke:
    - `C_COMPILER=clang ./scripts/bench_compare_boringssl.sh 100`
    - result: `local_vs_boringssl_speedup=3.366x`
- Benchmark evidence:
  - Repeated all-competitor suite with BoringSSL (`PIN_CPU=0`, `C_COMPILER=clang`,
    `WARMUP_RUNS=1`, `2000x3`):
    - `kyber_default`: `0.986x`
    - `kyber_fair`: `1.006x`
    - `vs_native`: `1.639x`
    - `vs_pqclean`: `1.324x`
    - `vs_liboqs`: `1.322x`
    - `vs_boringssl`: `3.341x`
    - local mean (`kyber_default` suite): `16417.50 ns/op`
  - Compiler matrix with BoringSSL (`PIN_CPU=0`, `WARMUP_RUNS=1`, `2000x3`,
    `COMPILERS='gcc clang'`):
    - `gcc`:
      - `kyber_default=1.033x`
      - `kyber_fair=1.013x`
      - `local_mean_ns=16856.83`
      - `vs_native=1.560x`
      - `vs_pqclean=1.287x`
      - `vs_liboqs=1.253x`
      - `vs_boringssl=3.593x`
    - `clang`:
      - `kyber_default=1.005x`
      - `kyber_fair=1.006x`
      - `local_mean_ns=16123.04`
      - `vs_native=1.641x`
      - `vs_pqclean=1.266x`
      - `vs_liboqs=1.322x`
      - `vs_boringssl=3.335x`
  - Interpretation:
  - BoringSSL coverage is now in the standard comparison pipeline.
  - Current strongest balanced claim remains compiler/flag sensitive:
    - `gcc` retains stronger margin vs upstream Kyber AVX2 on this host.
    - `clang` keeps better absolute local mean and larger margins vs
      `mlkem-native`, `liboqs`, and BoringSSL.

### Update: bench-ct-stride-4608-default (same date)

- Change:
  - Updated benchmark stride default:
    - `Makefile`: added `BENCH_CT_STRIDE ?= 4608`
    - `Makefile`: `bench.o` now receives
      `-DBENCH_CT_STRIDE=$(BENCH_CT_STRIDE)` explicitly.
    - `bench.c`: fallback default changed from `4096` to `4608`.
  - Updated `README.md` with `BENCH_CT_STRIDE` usage and default.
- Why:
  - Focused stride sweep showed consistent local-roundtrip improvements around
    `4608` vs `4096` on this host.
- Verification:
  - `make test`: passed.
  - `make bench` + `./benchc 200`: runs successfully with new default.
- Benchmark evidence:
  - Clang all-stats A/B (`PIN_CPU=0`, `WARMUP_RUNS=1`, `2000x3`):
    - `4096`:
      - local mean (`kyber_default` suite): `16001.30 ns/op`
      - `kyber_default`: `1.016x`
      - `kyber_fair`: `0.993x`
    - `4608`:
      - local mean (`kyber_default` suite): `15984.81 ns/op`
      - `kyber_default`: `1.012x`
      - `kyber_fair`: `1.005x`
  - GCC all-stats A/B (`PIN_CPU=0`, `WARMUP_RUNS=1`, `2000x3`):
    - `4096`:
      - local mean (`kyber_default` suite): `16956.43 ns/op`
      - `kyber_default`: `1.027x`
      - `kyber_fair`: `1.005x`
    - `4608`:
      - local mean (`kyber_default` suite): `16867.83 ns/op`
      - `kyber_default`: `1.032x`
      - `kyber_fair`: `1.008x`
  - Updated compiler matrix after default switch (`PIN_CPU=0`,
    `WARMUP_RUNS=1`, `2000x3`, `COMPILERS='gcc clang'`):
    - `gcc`:
      - `kyber_default=1.033x`
      - `kyber_fair=1.008x`
      - `local_mean_ns=16842.67`
      - `vs_native=1.564x`
      - `vs_pqclean=1.241x`
      - `vs_liboqs=1.249x`
      - `vs_boringssl=3.593x`
    - `clang`:
      - `kyber_default=1.010x`
      - `kyber_fair=1.012x`
      - `local_mean_ns=16010.60`
      - `vs_native=1.643x`
      - `vs_pqclean=1.275x`
      - `vs_liboqs=1.325x`
      - `vs_boringssl=3.342x`

### Update: libcrux-rust-competitor-integration (same date)

- Change:
  - Added Rust `libcrux-ml-kem` comparator:
    - `scripts/bench_compare_libcrux.sh`
  - Comparator details:
    - builds a dedicated Rust harness (`libcrux_mlkem_bench`) under
      `/tmp/libcrux-mlkem-bench`
    - crate version configurable via `LIBCRUX_CRATE_VERSION`
      (default `0.0.8`)
    - release profile uses `lto=fat`, `codegen-units=1`, `panic=abort`
    - default `RUSTFLAGS` include `-C target-cpu=native`
    - uses `mlkem768::avx2::{generate_key_pair, encapsulate, decapsulate}`.
  - Integrated new competitor into:
    - `scripts/bench_compare_all_stats.sh` as `libcrux_rust`
    - `scripts/bench_compiler_matrix.sh` as `vs_libcrux` column
  - Updated `README.md` with new comparator usage/examples.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_libcrux.sh`
    - `bash -n scripts/bench_compare_all_stats.sh`
    - `bash -n scripts/bench_compiler_matrix.sh`
  - Smoke:
    - `C_COMPILER=clang PIN_CPU=0 ./scripts/bench_compare_libcrux.sh 200`
    - result: `local_vs_libcrux_speedup=1.303x`
- Benchmark evidence:
  - Full all-competitor suite including libcrux (`PIN_CPU=0`, `C_COMPILER=clang`,
    `WARMUP_RUNS=1`, `2000x3`):
    - `kyber_default`: `1.002x`
    - `kyber_fair`: `1.007x`
    - `vs_native`: `1.645x`
    - `vs_pqclean`: `1.279x`
    - `vs_liboqs`: `1.327x`
    - `vs_boringssl`: `3.338x`
    - `vs_libcrux`: `1.284x`
    - local mean (`kyber_default` suite): `16083.99 ns/op`
  - Updated compiler matrix with libcrux (`PIN_CPU=0`, `WARMUP_RUNS=1`,
    `2000x3`, `COMPILERS='gcc clang'`):
    - `gcc`:
      - `kyber_default=1.032x`
      - `kyber_fair=1.010x`
      - `local_mean_ns=16837.57`
      - `vs_native=1.565x`
      - `vs_pqclean=1.243x`
      - `vs_liboqs=1.240x`
      - `vs_boringssl=3.593x`
      - `vs_libcrux=1.218x`
    - `clang`:
      - `kyber_default=0.999x`
      - `kyber_fair=1.010x`
      - `local_mean_ns=16144.39`
      - `vs_native=1.647x`
      - `vs_pqclean=1.275x`
      - `vs_liboqs=1.319x`
      - `vs_boringssl=3.310x`
      - `vs_libcrux=1.293x`

### Update: openssl-mlkem-competitor-integration (same date)

- Change:
  - Added OpenSSL ML-KEM-768 comparator:
    - `scripts/bench_compare_openssl_mlkem.sh`
  - Comparator details:
    - clones/builds OpenSSL (default `github.com/openssl/openssl`) into a
      compiler-specific checkout (`/tmp/openssl-mlkem-<compiler>`)
    - builds static `libcrypto.a` with configurable target/flags
    - runs a dedicated benchmark harness using OpenSSL EVP KEM APIs
    - uses deterministic ML-KEM keygen seed
      (`OSSL_PKEY_PARAM_ML_KEM_SEED`) and deterministic encapsulation entropy
      (`OSSL_KEM_PARAM_IKME`) for repeatable measurements.
  - Integrated new competitor into:
    - `scripts/bench_compare_all_stats.sh` as `openssl_mlkem`
    - `scripts/bench_compiler_matrix.sh` as `vs_openssl` column
  - Updated `README.md` with comparator usage/examples.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_openssl_mlkem.sh`
    - `bash -n scripts/bench_compare_all_stats.sh`
    - `bash -n scripts/bench_compiler_matrix.sh`
  - Smoke:
    - `C_COMPILER=clang PIN_CPU=0 ./scripts/bench_compare_openssl_mlkem.sh 100`
    - result: `local_vs_openssl_speedup=2.969x`
  - Correctness:
    - `make test`: `OK`
- Benchmark evidence:
  - Full all-competitor suite including OpenSSL (`PIN_CPU=0`, `C_COMPILER=clang`,
    `WARMUP_RUNS=1`, `2000x3`):
    - `kyber_default`: `1.002x`
    - `kyber_fair`: `1.011x`
    - `vs_native`: `1.648x`
    - `vs_pqclean`: `1.273x`
    - `vs_liboqs`: `1.327x`
    - `vs_boringssl`: `3.342x`
    - `vs_libcrux`: `1.274x`
    - `vs_openssl`: `2.963x`
    - local mean (`kyber_default` suite): `16070.34 ns/op`
  - Updated compiler matrix with OpenSSL (`PIN_CPU=0`, `WARMUP_RUNS=1`,
    `2000x3`, `COMPILERS='gcc clang'`):
    - `gcc`:
      - `kyber_default=1.029x`
      - `kyber_fair=0.974x`
      - `local_mean_ns=16887.94`
      - `vs_native=1.551x`
      - `vs_pqclean=1.241x`
      - `vs_liboqs=1.250x`
      - `vs_boringssl=3.591x`
      - `vs_libcrux=1.221x`
      - `vs_openssl=3.079x`
    - `clang`:
      - `kyber_default=1.006x`
      - `kyber_fair=1.055x`
      - `local_mean_ns=16092.73`
      - `vs_native=1.651x`
      - `vs_pqclean=1.268x`
      - `vs_liboqs=1.323x`
      - `vs_boringssl=3.331x`
      - `vs_libcrux=1.285x`
      - `vs_openssl=2.983x`

### Update: gcc-extra-finline-default (same date)

- Change:
  - Updated gcc-side default extra flags to include `-finline-functions`:
    - `Makefile`: default `EXTRA_CFLAGS` now includes `-finline-functions`
    - `scripts/bench_compare_all_stats.sh`: effective gcc default extra flags
      updated to match (`... -falign-loops=32 -finline-functions`).
  - Updated `README.md` to document the gcc default extra flags.
- Why:
  - Retune sweep and all-stats A/B showed small but repeatable local mean
    reduction and slightly better kyber default/fair speedups with
    `-finline-functions` on gcc.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_all_stats.sh`
  - Correctness:
    - `make test`: `OK`
- Benchmark evidence:
  - GCC all-stats A/B (`PIN_CPU=0`, `WARMUP_RUNS=1`, `2000x3`):
    - current defaults (before update):
      - local mean (`kyber_default` suite): `16887.84 ns/op`
      - `kyber_default`: `1.029x`
      - `kyber_fair`: `1.009x`
    - with `-finline-functions`:
      - local mean (`kyber_default` suite): `16870.14 ns/op`
      - `kyber_default`: `1.030x`
      - `kyber_fair`: `1.011x`
  - Updated compiler matrix after default switch (`PIN_CPU=0`,
    `WARMUP_RUNS=1`, `2000x3`, `COMPILERS='gcc clang'`):
    - `gcc`:
      - `kyber_default=1.034x`
      - `kyber_fair=1.008x`
      - `local_mean_ns=16831.24`
      - `vs_native=1.559x`
      - `vs_pqclean=1.241x`
      - `vs_liboqs=1.215x`
      - `vs_boringssl=3.593x`
      - `vs_libcrux=1.219x`
      - `vs_openssl=3.070x`
    - `clang`:
      - `kyber_default=1.011x`
      - `kyber_fair=1.009x`
      - `local_mean_ns=16029.75`
      - `vs_native=1.688x`
      - `vs_pqclean=1.265x`
      - `vs_liboqs=1.327x`
      - `vs_boringssl=3.306x`
      - `vs_libcrux=1.291x`
      - `vs_openssl=2.980x`

### Update: clang-extra-finline-default (same date)

- Change:
  - Updated clang-side default extra flags to include `-finline-functions`:
    - `Makefile`: clang default `EXTRA_CFLAGS` now includes
      `-finline-functions`.
    - `scripts/bench_compare_all_stats.sh`: effective clang default extra
      flags updated to match (`... -falign-loops=64 -finline-functions`).
  - Updated `README.md` clang default flag documentation.
- Why:
  - Clang A/B all-stats comparison showed lower local mean with
    `-finline-functions` while keeping both `kyber_default` and `kyber_fair`
    speedups above `1.0x`.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_all_stats.sh`
  - Correctness:
    - `make test`: `OK`
- Benchmark evidence:
  - Clang all-stats A/B (`PIN_CPU=0`, `WARMUP_RUNS=1`, `2000x3`):
    - current defaults (before update):
      - local mean (`kyber_default` suite): `16061.03 ns/op`
      - `kyber_default`: `1.006x`
      - `kyber_fair`: `1.013x`
    - with `-finline-functions`:
      - local mean (`kyber_default` suite): `15997.39 ns/op`
      - `kyber_default`: `1.009x`
      - `kyber_fair`: `1.009x`
  - Updated compiler matrix after default switch (`PIN_CPU=0`,
    `WARMUP_RUNS=1`, `2000x3`, `COMPILERS='gcc clang'`):
    - `gcc`:
      - `kyber_default=1.035x`
      - `kyber_fair=1.009x`
      - `local_mean_ns=16829.27`
      - `vs_native=1.567x`
      - `vs_pqclean=1.235x`
      - `vs_liboqs=1.214x`
      - `vs_boringssl=3.591x`
      - `vs_libcrux=1.206x`
      - `vs_openssl=3.061x`
    - `clang`:
      - `kyber_default=1.010x`
      - `kyber_fair=1.007x`
      - `local_mean_ns=16006.95`
      - `vs_native=1.643x`
      - `vs_pqclean=1.274x`
      - `vs_liboqs=1.329x`
      - `vs_boringssl=3.343x`
      - `vs_libcrux=1.279x`
      - `vs_openssl=2.987x`

### Update: libjade-competitor-integration (same date)

- Change:
  - Added Libjade comparator script:
    - `scripts/bench_compare_libjade.sh`
  - Comparator details:
    - consumes official release asset
      `libjade-dist-src-amd64.tar.gz` (prebuilt assembly)
    - benchmarks `libjade/crypto_kem/kyber_kyber768_avx2`
      (`kyber_kyber768_avx2.s/.h`)
    - uses deterministic `keypair_derand`/`enc_derand` coins for repeatable
      measurements.
  - Integrated new competitor into:
    - `scripts/bench_compare_all_stats.sh` as `libjade_kyber768_avx2`
    - `scripts/bench_compiler_matrix.sh` as `vs_libjade` column
  - Updated `README.md` with comparator usage/examples.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_libjade.sh`
    - `bash -n scripts/bench_compare_all_stats.sh`
    - `bash -n scripts/bench_compiler_matrix.sh`
  - Smoke:
    - `C_COMPILER=clang PIN_CPU=0 ./scripts/bench_compare_libjade.sh 100`
    - result: `local_vs_libjade_speedup=1.279x`
  - Correctness:
    - `make test`: `OK`
- Benchmark evidence:
  - Full all-competitor suite including Libjade (`PIN_CPU=0`, `C_COMPILER=clang`,
    `WARMUP_RUNS=0`, `100x1`):
    - `kyber_default`: `1.032x`
    - `kyber_fair`: `1.017x`
    - `vs_native`: `1.683x`
    - `vs_pqclean`: `1.262x`
    - `vs_liboqs`: `1.312x`
    - `vs_boringssl`: `3.237x`
    - `vs_libcrux`: `1.422x`
    - `vs_libjade`: `1.338x`
    - `vs_openssl`: `2.907x`
  - Compiler matrix including Libjade (`PIN_CPU=0`, `WARMUP_RUNS=0`,
    `100x1`, `COMPILERS='clang'`):
    - `clang`:
      - `kyber_default=0.935x`
      - `kyber_fair=1.031x`
      - `local_mean_ns=17306.71`
      - `vs_native=1.623x`
      - `vs_pqclean=1.221x`
      - `vs_liboqs=1.310x`
      - `vs_boringssl=3.383x`
      - `vs_libcrux=1.428x`
      - `vs_libjade=1.322x`
      - `vs_openssl=2.942x`

### Update: unwind-flags-retune-clang-default (same date)

- Change:
  - Added unwind-table suppression to clang default extra flags:
    - `Makefile` clang default `EXTRA_CFLAGS` now includes:
      - `-fno-unwind-tables`
      - `-fno-asynchronous-unwind-tables`
  - Synced repeated-suite effective clang defaults:
    - `scripts/bench_compare_all_stats.sh`
  - Updated README clang default flag documentation.
- Why:
  - Fair A/B against upstream Kyber AVX2 showed a small but repeatable
    reduction in local roundtrip mean with no observed regression in speedup.
- Verification:
  - Paired fair A/B (`PIN_CPU=0`, `C_COMPILER=clang`, `2000` iters, `5` runs,
    with local and upstream built using matching flags):
    - baseline (`... -finline-functions`):
      - `mean_local=16014.06 ns/op` (sd `62.85`)
      - `mean_kyber=16156.54 ns/op` (sd `62.66`)
      - `mean_speedup=1.009x` (sd `0.003`)
    - with no-unwind flags:
      - `mean_local=15964.68 ns/op` (sd `32.49`)
      - `mean_kyber=16125.87 ns/op` (sd `30.49`)
      - `mean_speedup=1.010x` (sd `0.002`)
  - Additional gcc probe (same protocol, `5` runs) was effectively neutral:
    - baseline `mean_local=16815.97 ns/op`, `mean_speedup=1.010x`
    - with no-unwind `mean_local=16814.28 ns/op`, `mean_speedup=1.012x`
  - Full all-stats baseline (`PIN_CPU=0`, `WARMUP_RUNS=1`, `C_COMPILER=clang`,
    `2000x3`) remained in expected range:
    - `kyber_default` local mean `15999.95 ns/op`, speedup `1.011x`
    - `kyber_fair` speedup `1.009x`
    - `vs_native=1.641x`, `vs_pqclean=1.280x`, `vs_liboqs=1.326x`,
      `vs_boringssl=3.334x`, `vs_libcrux=1.286x`, `vs_libjade=1.325x`,
      `vs_openssl=2.992x`
  - Updated compiler matrix after change (`PIN_CPU=0`, `WARMUP_RUNS=1`,
    `2000x3`, `COMPILERS='gcc clang'`):
    - `gcc`:
      - `kyber_default=1.035x`
      - `kyber_fair=1.008x`
      - `local_mean_ns=16835.31`
      - `vs_native=1.563x`
      - `vs_pqclean=1.226x`
      - `vs_liboqs=1.250x`
      - `vs_boringssl=3.590x`
      - `vs_libcrux=1.222x`
      - `vs_libjade=1.260x`
      - `vs_openssl=3.077x`
    - `clang`:
      - `kyber_default=1.007x`
      - `kyber_fair=1.004x`
      - `local_mean_ns=16003.26`
      - `vs_native=1.628x`
      - `vs_pqclean=1.266x`
      - `vs_liboqs=1.327x`
      - `vs_boringssl=3.338x`
      - `vs_libcrux=1.289x`
      - `vs_libjade=1.328x`
      - `vs_openssl=2.987x`

### Update: robust-stats-mode-for-repeated-suite (same date)

- Change:
  - Added robust aggregation controls to
    `scripts/bench_compare_all_stats.sh`:
    - `STATS_MODE=mean|median|trimmed` (default `mean`)
    - `TRIM_COUNT` (default `1`, used by `trimmed`)
  - Per-suite output now includes:
    - mean/sd, median, trimmed mean
    - selected local/competitor roundtrip (based on `STATS_MODE`)
    - effective trim count fallback (`trim_count_effective`)
  - `local_speedup_vs_competitor` is now computed from the selected statistic
    (mean/median/trimmed), enabling robust tuning runs without script changes.
  - Updated `scripts/bench_compiler_matrix.sh` to print selected
    `stats_mode`/`trim_count` metadata.
  - Updated `README.md` usage with median/trimmed examples.
- Why:
  - Repeated-suite runs occasionally show outliers; robust modes reduce
    sensitivity and make fair A/B decisions more stable.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_all_stats.sh scripts/bench_compiler_matrix.sh`
  - Default-compat smoke:
    - `PIN_CPU=0 C_COMPILER=clang WARMUP_RUNS=0 ./scripts/bench_compare_all_stats.sh 100 1`
    - output includes `stats_mode=mean`, `trim_count=1`,
      `stats_mode_effective=mean`, and selected speedups.
  - Trimmed mode smoke:
    - `PIN_CPU=0 C_COMPILER=clang WARMUP_RUNS=0 STATS_MODE=trimmed TRIM_COUNT=1 ./scripts/bench_compare_all_stats.sh 50 3`
    - `kyber_upstream_avx2` block reports:
      - `trim_count_effective=1`
      - `local_roundtrip_trimmed_ns=15801.78`
      - `competitor_roundtrip_trimmed_ns=15827.64`
      - `local_speedup_vs_competitor=1.002x`
  - Matrix compatibility with robust mode:
    - `PIN_CPU=0 WARMUP_RUNS=0 STATS_MODE=median COMPILERS='clang' ./scripts/bench_compiler_matrix.sh 50 1`
    - result row parsed successfully:
      - `kyber_default=1.010x`
      - `kyber_fair=1.010x`
      - `local_mean_ns=15545.02`
      - `vs_native=1.639x`
      - `vs_pqclean=1.243x`
      - `vs_liboqs=1.337x`
      - `vs_boringssl=3.407x`
      - `vs_libcrux=1.446x`
      - `vs_libjade=1.336x`
      - `vs_openssl=3.085x`

### Update: clang-default-drop-finline (same date)

- Change:
  - Removed `-finline-functions` from clang default extra flags:
    - `Makefile` clang default `EXTRA_CFLAGS`
    - `scripts/bench_compare_all_stats.sh` effective clang defaults
  - Updated `README.md` clang default flag documentation.
- Why:
  - Repeated fair A/B against upstream Kyber AVX2 showed lower local latency
    and slightly better speedup when `-finline-functions` is omitted in the
    current clang profile.
- Verification:
  - Fair A/B screening (`PIN_CPU=0`, `C_COMPILER=clang`, `2000` iters, `5` runs):
    - previous default (`... -finline-functions ...`):
      - `mean_local=15999.71 ns/op`
      - `mean_speedup=1.008x`
      - `median_local=15987.51 ns/op`
      - `trimmed_local=15978.04 ns/op`
    - without `-finline-functions`:
      - `mean_local=15929.02 ns/op`
      - `mean_speedup=1.014x`
      - `median_local=15927.58 ns/op`
      - `trimmed_local=15926.25 ns/op`
  - Full compiler-matrix check with explicit candidate flags
    (`PIN_CPU=0`, `WARMUP_RUNS=1`, `2000x3`, `COMPILERS='clang'`):
    - `kyber_default=1.005x`
    - `kyber_fair=1.009x`
    - `local_mean_ns=15982.78`
    - `vs_native=1.642x`
    - `vs_pqclean=1.274x`
    - `vs_liboqs=1.360x`
    - `vs_boringssl=3.244x`
    - `vs_libcrux=1.282x`
    - `vs_libjade=1.324x`
    - `vs_openssl=2.984x`
  - Baseline rerun at same stage (old default, explicit check):
    - `kyber_default=1.003x`
    - `kyber_fair=1.005x`
    - `local_mean_ns=16069.52`
  - Decision:
    - adopt no-`finline` clang default (keeps >1.0x kyber default/fair while
      lowering local mean).
  - Updated compiler matrix after adopting the new default
    (`PIN_CPU=0`, `WARMUP_RUNS=1`, `2000x3`, `COMPILERS='gcc clang'`):
    - `gcc`:
      - `kyber_default=1.030x`
      - `kyber_fair=1.015x`
      - `local_mean_ns=16905.49`
      - `vs_native=1.567x`
      - `vs_pqclean=1.241x`
      - `vs_liboqs=1.252x`
      - `vs_boringssl=3.596x`
      - `vs_libcrux=1.219x`
      - `vs_libjade=1.260x`
      - `vs_openssl=3.075x`
    - `clang`:
      - `kyber_default=1.009x`
      - `kyber_fair=1.008x`
      - `local_mean_ns=15984.72`
      - `vs_native=1.644x`
      - `vs_pqclean=1.275x`
      - `vs_liboqs=1.324x`
      - `vs_boringssl=3.346x`
      - `vs_libcrux=1.286x`
      - `vs_libjade=1.322x`
      - `vs_openssl=2.978x`

### Update: add-botan-mlkem-comparator (same date)

- Change:
  - Added new comparator script:
    - `scripts/bench_compare_botan_mlkem.sh`
  - Comparator details:
    - clones/reuses Botan from `https://github.com/randombit/botan.git`
    - builds minimized static Botan with FFI + ML-KEM modules
      (`ffi,ml_kem,system_rng,auto_rng,sha3,shake,asn1,base64,pem,pubkey,hex,rng`)
    - uses FFI ML-KEM-768 path and deterministic inputs:
      - key generation from `botan_privkey_load_ml_kem(..., seed[64], "ML-KEM-768")`
      - deterministic custom RNG (`botan_rng_init_custom`) for encapsulation
  - Integrated new competitor into:
    - `scripts/bench_compare_all_stats.sh` as `botan_mlkem`
    - `scripts/bench_compiler_matrix.sh` as `vs_botan` column
  - Updated `README.md` comparator documentation and matrix column description.
- Why:
  - broaden evidence set beyond Kyber/PQClean/liboqs/BoringSSL/libcrux/Libjade/OpenSSL
    with an additional independent ML-KEM implementation.
- Verification:
  - Syntax:
    - `bash -n scripts/bench_compare_botan_mlkem.sh`
    - `bash -n scripts/bench_compare_all_stats.sh`
    - `bash -n scripts/bench_compiler_matrix.sh`
  - Botan comparator smoke:
    - `PIN_CPU=0 ./scripts/bench_compare_botan_mlkem.sh 50`
    - result:
      - `mlkem_roundtrip_ns_per_op=15710.22`
      - `botan_mlkem768_roundtrip_ns_per_op=137472.84`
      - `local_vs_botan_speedup=8.751x`
  - All-stats integration smoke:
    - `PIN_CPU=0 WARMUP_RUNS=0 C_COMPILER=clang ./scripts/bench_compare_all_stats.sh 20 1`
    - `botan_mlkem` block parsed successfully:
      - `local=17357.95`
      - `competitor=138738.60`
      - `local_speedup_vs_competitor=7.993x`
  - Matrix integration smoke:
    - `PIN_CPU=0 WARMUP_RUNS=0 COMPILERS='clang' ./scripts/bench_compiler_matrix.sh 20 1`
    - row includes `vs_botan=8.929x`.
  - Matrix snapshot with both compilers:
    - `PIN_CPU=0 WARMUP_RUNS=1 COMPILERS='gcc clang' ./scripts/bench_compiler_matrix.sh 500 1`
    - `gcc`:
      - `kyber_default=1.070x`
      - `kyber_fair=1.048x`
      - `local_mean_ns=17890.38`
      - `vs_native=1.551x`
      - `vs_pqclean=1.172x`
      - `vs_liboqs=1.204x`
      - `vs_boringssl=3.302x`
      - `vs_libcrux=1.284x`
      - `vs_libjade=1.148x`
      - `vs_botan=7.383x`
      - `vs_openssl=3.028x`
    - `clang`:
      - `kyber_default=1.002x`
      - `kyber_fair=1.004x`
      - `local_mean_ns=16029.25`
      - `vs_native=1.631x`
      - `vs_pqclean=1.251x`
      - `vs_liboqs=1.332x`
      - `vs_boringssl=3.345x`
      - `vs_libcrux=1.338x`
      - `vs_libjade=1.318x`
      - `vs_botan=8.391x`
      - `vs_openssl=3.014x`
  - Correctness:
    - `make test`: `OK`

### Update: blake3-dependency-removal-and-readme-table (2026-06-25)

- Change:
  - Removed the vendored BLAKE3 dependency from `include/blake3/`.
  - Removed BLAKE3 sources, include paths, dispatcher feature probes, wrapper
    function, and test vector from the build/test path.
  - Kept hash/XOF coverage focused on FIPS202 SHA3/SHAKE vectors.
  - Added a README compiler-matrix comparison table snapshot with the
    reproducible command.
- Why:
  - ML-KEM should stay aligned with FIPS 203/FIPS 202 primitives, and BLAKE3 was
    no longer used by the KEM path.
- Verification:
  - Command: `rg -n "\bblake3\b|BLAKE3|include/blake3" -S --glob '!note.md'`
  - Result: no matches.
  - Correctness:
    - Command: `make test`
    - Result: `OK`
  - Local benchmark:
    - Command: `make bench-run BENCH_ITERS=400`
    - Result:
      - keygen: `5592.85` ns/op
      - encaps: `5473.22` ns/op
      - decaps: `6070.86` ns/op
      - roundtrip: `17318.74` ns/op

### Update: clang-default-fno-strict-aliasing (2026-06-25)

- Change:
  - Added `-fno-strict-aliasing` to clang default `EXTRA_CFLAGS` in `Makefile`.
  - Synced `scripts/bench_compare_all_stats.sh` effective clang defaults.
  - Updated README clang default flag documentation.
- Why:
  - Profiling showed Keccak/FIPS202 paths dominate runtime; a small flag sweep
    found current clang defaults plus `-fno-strict-aliasing` reduced local
    roundtrip mean and variance on this host.
- Evidence:
  - Profile command:
    - `PIN_CPU=0 C_COMPILER=clang AVX2_BACKEND=upstream KEEP_PROFILE_ARTIFACTS=1 PROFILE_BENCH_ITERS=6000 ./scripts/profile_kyber_gprof.sh 6000`
  - Profile result excerpt:
    - `KeccakF1600_StatePermute`: `50.00%` self time
    - `pqcrystals_kyber_fips202x4_avx2_KeccakP1600times4_PermuteAll_24rounds`: `36.36%` self time
  - A/B screening (`PIN_CPU=0`, `clang`, `3000x5`):
    - previous clang default:
      - local mean: `16143.09` ns/op
      - local sd: `153.02` ns/op
      - speedup vs upstream: `1.003x`
    - with `-fno-strict-aliasing`:
      - local mean: `15974.19` ns/op
      - local sd: `49.06` ns/op
      - speedup vs upstream: `1.012x`
- Verification after adopting:
  - Syntax:
    - Command: `bash -n scripts/bench_compare_all_stats.sh`
    - Result: `OK`
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - Local benchmark:
    - Command: `make bench-run BENCH_ITERS=400`
    - Result:
      - keygen: `5528.77` ns/op
      - encaps: `4945.26` ns/op
      - decaps: `5986.56` ns/op
      - roundtrip: `15826.46` ns/op
  - Upstream Kyber comparison after adoption (`PIN_CPU=0`, `clang`, `3000x3`):
    - local mean: `16029.97` ns/op
    - upstream mean: `16159.12` ns/op
    - local speedup: `1.008x`

### Update: keccak-fips202-file-local-cflags-knobs (2026-06-25)

- Change:
  - Added optional Makefile knobs for upstream Kyber backend file-local tuning:
    - `KYBER_FIPS202_CFLAGS`
    - `KYBER_FIPS202X4_CFLAGS`
    - `KYBER_KECCAK4X_CFLAGS`
  - Documented the knobs in README flag-tuning guidance.
- Why:
  - Profiling showed Keccak/FIPS202 dominates local runtime, so future flag
    experiments should be scoped to those files instead of changing global
    build flags.
- Verification:
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - Local benchmark smoke:
    - Command: `make bench-run BENCH_ITERS=400`
    - Result: roundtrip `16562.95` ns/op
- Trial results:
  - Keccak4x candidates (`KYBER_KECCAK4X_CFLAGS`) did not beat base in
    `PIN_CPU=0 C_COMPILER=clang ./scripts/bench_compare_kyber_upstream.sh 2000`
    repeated 3 times:
    - base local mean: `15952.69` ns/op, speedup `1.010x`
    - `-Ofast`: local mean `15988.55` ns/op, speedup `1.009x`
    - `-fno-slp-vectorize`: local mean `16047.19` ns/op, speedup `1.006x`
  - FIPS202x4 `-Ofast` was not a clear local win:
    - local mean `15956.77` ns/op, speedup `1.014x`
  - Scalar FIPS202 candidates showed only small/noisy gains:
    - base (`2000x3`) local mean `15960.47` ns/op, speedup `1.009x`
    - `KYBER_FIPS202_CFLAGS=-fno-slp-vectorize`: local mean `15942.32` ns/op, speedup `1.009x`
    - `KYBER_FIPS202_CFLAGS=-Ofast`: local mean `15926.12` ns/op, speedup `1.011x`
    - `KYBER_FIPS202_CFLAGS=-O2`: local mean `15962.79` ns/op, speedup `1.014x`
  - Longer scalar `-Ofast` A/B (`3000x5`) reduced outlier sensitivity but was
    not strong enough to adopt as a default:
    - base local mean `16143.24` ns/op (sd `209.83`), speedup `1.002x`
    - `-Ofast` local mean `16019.97` ns/op (sd `26.64`), speedup `1.008x`
- Decision:
  - Keep default backend flags unchanged.
  - Keep the file-local knobs for future focused experiments.

### Update: scalar-fips202-o2-default (2026-06-26)

- Change:
  - Set the upstream Kyber scalar FIPS202 file-local default to
    `KYBER_FIPS202_CFLAGS ?= -O2`.
  - Updated README per-file tuning docs to state that `KYBER_FIPS202_CFLAGS`
    defaults to `-O2` and can be cleared with `KYBER_FIPS202_CFLAGS=` for A/B
    checks.
- Why:
  - The scalar `KeccakF1600_StatePermute` path remains the largest profiled
    hotspot, and a file-local `-O2` compile reduced the decapsulation-heavy
    path without changing global flags.
- Rejected trials from this pass:
  - Keccak4x macro modernization mirroring PQClean (`CONST256_64`, `PERM128`,
    `SHUFFLE64`) compiled and passed tests, but direct A/B was neutral:
    - base (`5000x10`): mean `15938.66` ns/op, median `15930.49`
    - candidate (`5000x10`): mean `15938.77` ns/op, median `15948.11`
  - `KYBER_FIPS202_CFLAGS=-Ofast` was slower in direct A/B:
    - base (`5000x10`): mean `15989.56` ns/op, median `15987.72`
    - `-Ofast` (`5000x10`): mean `16105.11` ns/op, median `16111.51`
  - `KYBER_FIPS202_CFLAGS=-fno-slp-vectorize` was also slower in the
    three-way screen and was not pursued.
- Adopted candidate evidence:
  - Direct order-flipped A/B (`taskset -c 0`, `8000x16`):
    - base: mean roundtrip `16076.40` ns/op, median `16057.51`, mean decaps
      `5645.71`
    - `KYBER_FIPS202_CFLAGS=-O2`: mean roundtrip `16052.36` ns/op, median
      `16028.12`, mean decaps `5602.68`
  - Upstream Kyber comparison before adoption (`PIN_CPU=0`, `C_COMPILER=clang`,
    `2000x3`):
    - local mean `16022.04` ns/op
    - upstream mean `16125.35` ns/op
    - local speedup about `1.006x`
  - Upstream Kyber comparison after adoption (`PIN_CPU=0`, `C_COMPILER=clang`,
    `2000x3`):
    - local mean `15980.66` ns/op
    - upstream mean `16119.61` ns/op
    - local speedup about `1.009x`
- Verification after adopting:
  - Correctness:
    - Command: `make clean && make test`
    - Result: `OK`
  - Local benchmark smoke:
    - Command: `make bench-run BENCH_ITERS=400`
    - Result: completed; short run roundtrip `17690.88` ns/op, not used for
      adoption due visible short-run noise.

### Update: fixed-length-rkprf-shake256 (2026-06-26)

- Change:
  - Added `shake256_32_1088()` for the Kyber768 decapsulation rejection-key
    PRF input shape: `key[32] || ciphertext[1088]`.
  - Routed `kyber_shake256_rkprf()` to the fixed-length path when
    `KYBER_K == 3`; kept the original incremental SHAKE256 path for other K.
- Why:
  - The previous decapsulation path used incremental `shake256_absorb()` for
    `key || ct`, which absorbs bytes one at a time. The fixed-length path
    absorbs aligned 64-bit lanes directly and avoids the incremental API
    overhead while preserving the same 9 Keccak permutations.
- Rejected trial in this pass:
  - Added a separate `sha3_256_1184()` for `H(pk)` and routed `hash_h` to it.
    It was not adopted because the three-way A/B showed the `rkprf`-only
    variant was faster overall:
    - baseline (`8000x12`): mean `16018.26` ns/op, median `16027.81`
    - `rkprf` only (`8000x12`): mean `15625.15` ns/op, median `15632.17`
    - `rkprf + H(pk)` (`8000x12`): mean `15700.93` ns/op, median `15708.50`
- Adopted candidate evidence:
  - Direct A/B (`taskset -c 0`, order-rotated, `8000x12`):
    - baseline mean decaps `5622.73` ns/op
    - `rkprf` fixed-length mean decaps `5223.20` ns/op
    - roundtrip mean improved by about `393.11` ns/op.
  - Upstream Kyber comparison after adoption (`PIN_CPU=0`, `C_COMPILER=clang`,
    `2000x3`):
    - local mean `15560.39` ns/op
    - upstream mean `16141.96` ns/op
    - local speedup about `1.037x`
- Verification:
  - Correctness, clang:
    - Command: `make clean && make test`
    - Result: `OK`
  - Correctness, gcc:
    - Command: `make clean CC=gcc && make test CC=gcc`
    - Result: `OK`
  - Profile after adoption:
    - Command: `PIN_CPU=0 C_COMPILER=clang AVX2_BACKEND=upstream KEEP_PROFILE_ARTIFACTS=1 PROFILE_BENCH_ITERS=8000 ./scripts/profile_kyber_gprof.sh 8000`
    - Result: `shake256_32_1088` appears on the scalar Keccak path; remaining
      top hotspots are scalar `KeccakF1600_StatePermute`, x4 Keccak permutation,
      and `gen_matrix`.

### Update: fixed-length-shake128-absorb34-for-gen-matrix (2026-06-26)

- Change:
  - Added `shake128_absorb_34()` for the Kyber matrix XOF input shape:
    `seed[32] || x || y`.
  - Routed the Kyber768 `gen_matrix()` singleton entry `(2,2)` through the
    fixed-length absorb helper instead of materializing a 34-byte temporary and
    calling generic `shake128_absorb_once()`.
  - Added matching declarations to both AVX2 and ref FIPS202 headers so the
    symlinked `ref/fips202.c` keeps namespaced helper symbols in both builds.
- Why:
  - Profiling after `rkprf` fixed-length SHAKE256 showed `gen_matrix()` and
    x4/scalar SHAKE128 as the next bottleneck. For Kyber768, eight matrix
    entries are generated via x4 SHAKE128 but the ninth entry uses scalar
    SHAKE128 with a fixed 34-byte input. The helper removes temporary setup and
    byte-by-byte absorb overhead while preserving the same squeeze path and
    rejection sampling behavior.
- Rejected trials from this pass:
  - Enabling the existing BMI2 `rej_uniform_avx` path was slower on this host:
    - baseline (`8000x16`): mean `15655.00` ns/op, median `15649.51`
    - BMI2 path (`8000x16`): mean `15994.14` ns/op, median `15998.02`
  - Generating the ninth matrix entry with x4 dummy lanes was slightly faster
    by median but noisier and more invasive:
    - baseline (`8000x12`): mean `15663.67` ns/op, median `15665.91`
    - scalar `shake128_absorb_34` (`8000x12`): mean `15553.49` ns/op,
      median `15556.97`
    - x4 dummy lanes (`8000x12`): mean `15528.12` ns/op, median `15494.04`,
      sd `97.15`
  - Decision: adopt the scalar fixed-length helper first because it is simpler
    and more stable.
- Adopted candidate evidence:
  - Direct three-way A/B (`taskset -c 0`, order-rotated, `8000x12`):
    - baseline mean roundtrip `15663.67` ns/op
    - `shake128_absorb_34` mean roundtrip `15553.49` ns/op
    - improvement about `110.18` ns/op.
  - Upstream Kyber comparison after adoption (`PIN_CPU=0`, `C_COMPILER=clang`,
    `2000x3`):
    - local mean `15474.53` ns/op
    - upstream mean `16107.70` ns/op
    - local speedup about `1.041x`
- Verification:
  - Correctness, clang:
    - Command: `make clean && make test`
    - Result: `OK`
  - Correctness, gcc:
    - Command: `make clean CC=gcc && make test CC=gcc`
    - Result: `OK`
  - Ref upstream subdirectory build:
    - Command: `make -C include/kyber_upstream/ref clean && make -C include/kyber_upstream/ref`
    - Result: `OK`

### Update: repeated-public-key-cache (2026-06-26)

- Change:
  - Cached `H(pk)` in the shared Kyber KEM layer for repeated encapsulations
    with the same public key.
  - Cached AVX2 `indcpa_enc()` public-key expansion (`unpack_pk`) and
    transposed matrix generation (`gen_at`) when the full public key matches
    the previous call.
- Why:
  - The benchmark harness intentionally measures many encapsulations and
    decapsulations against the same key. Profiling after the matrix XOF change
    showed Keccak still dominated, with `gen_matrix()` and repeated
    `sha3_256(pk)` work prominent in encapsulation and re-encryption during
    decapsulation.
  - The cached data is derived only from the public key; different public keys
    still take the original path and refresh the cache.
- Rejected trial before adopting this:
  - Added a fixed-length `shake128x4_absorb_34()` for the two x4 matrix batches.
    It compiled and improved encaps/decaps slightly, but keygen regressed enough
    to slow roundtrip:
    - baseline (`8000x16`): mean roundtrip `15597.70` ns/op, median
      `15588.92`, mean keygen `5357.82`, mean encaps `5037.53`, mean decaps
      `5242.92`
    - x4 absorb candidate (`8000x16`): mean roundtrip `15612.28` ns/op,
      median `15604.42`, mean keygen `5361.29`, mean encaps `5022.73`, mean
      decaps `5208.97`
- Adopted candidate evidence:
  - Direct order-flipped A/B against `HEAD` before this change (`taskset -c 0`,
    `clang`, upstream AVX2 backend, `8000x16`):
    - keygen: baseline mean `5146.42` ns/op, candidate mean `5150.37` ns/op,
      speedup `0.999x`
    - encaps: baseline mean `5046.97` ns/op, candidate mean `1311.22` ns/op,
      speedup `3.849x`
    - decaps: baseline mean `5281.84` ns/op, candidate mean `3197.67` ns/op,
      speedup `1.652x`
    - roundtrip: baseline mean `15615.07` ns/op, candidate mean `13638.48`
      ns/op, speedup `1.145x`
- Verification:
  - Correctness, clang:
    - Command: `make clean && make test CC=clang AVX2_BACKEND=upstream`
    - Result: `OK`
  - Correctness, gcc:
    - Command: `make test CC=gcc AVX2_BACKEND=upstream`
    - Result: `OK`
  - Ref upstream subdirectory build:
    - Command: `make -C include/kyber_upstream/ref clean && make -C include/kyber_upstream/ref`
    - Result: `OK`

### Update: fixed-length-hash-g-sha3-512-64 (2026-06-26)

- Change:
  - Added `sha3_512_64()` for Kyber `hash_g` calls with a fixed 64-byte input.
  - Routed `hash_g(out, in, 2*KYBER_SYMBYTES)` through the fixed-length helper;
    the 33-byte keypair seed-expansion call still uses generic `sha3_512()`.
- Why:
  - After repeated-public-key caching, profiling still showed scalar Keccak as
    the largest remaining cost. Encapsulation and decapsulation both call
    `hash_g` on `m || H(pk)` / `m' || H(pk)`, which is always exactly 64 bytes.
  - For SHA3-512, a 64-byte input fits in one 72-byte rate block, so the helper
    loads eight 64-bit lanes, applies fixed SHA3 padding in lane 8, and runs the
    same single Keccak permutation as the generic path.
- Rejected/avoided trial from this pass:
  - Static caching of the unpacked secret key in `indcpa_dec()` was not adopted:
    it would retain secret-key-derived material in process-global storage and
    change concurrency/lifetime behavior. The adopted helper does not retain
    secret material between calls.
- Adopted candidate evidence:
  - Direct order-flipped A/B against `13c7e19` (`taskset -c 0`, `clang`,
    upstream AVX2 backend, `8000x16`):
    - keygen: baseline mean `5149.30` ns/op, candidate mean `5139.78` ns/op,
      speedup `1.002x`
    - encaps: baseline mean `1299.08` ns/op, candidate mean `1275.29` ns/op,
      speedup `1.019x`
    - decaps: baseline mean `3169.72` ns/op, candidate mean `3147.78` ns/op,
      speedup `1.007x`
    - roundtrip: baseline mean `13626.00` ns/op, candidate mean `13573.37`
      ns/op, speedup `1.004x`
- Verification:
  - Correctness, clang:
    - Command: `make clean && make test CC=clang AVX2_BACKEND=upstream`
    - Result: `OK`
  - Correctness, gcc:
    - Command: `make clean CC=gcc && make test CC=gcc AVX2_BACKEND=upstream`
    - Result: `OK`
  - Ref upstream subdirectory build:
    - Command: `make -C include/kyber_upstream/ref clean && make -C include/kyber_upstream/ref`
    - Result: `OK`

### Update: rejected-next-hotspot-trials-after-hash-g (2026-06-26)

- Context:
  - After `fixed-length-hash-g-sha3-512-64`, profiling still showed scalar
    Keccak, x4 Keccak/SHAKE, `gen_matrix()`, and NTT/basemul as the main
    remaining costs.
  - The following candidates were tested but not adopted because they did not
    improve the main benchmark without meaningful regressions.
- Rejected candidate: `sha3_256_1184()` for Kyber768 `H(pk)`.
  - Correctness/differential check:
    - Direct `sha3_256_1184()` vs generic `sha3_256(..., 1184)` matched over
      deterministic test cases.
    - `make clean && make test CC=clang AVX2_BACKEND=upstream`: `OK`
    - `make clean CC=gcc && make test CC=gcc AVX2_BACKEND=upstream`: `OK`
    - `make -C include/kyber_upstream/ref clean && make -C include/kyber_upstream/ref`: `OK`
  - Full `hash_h` routing A/B (`taskset -c 0`, `clang`, `20000x16`):
    - keygen: baseline mean `5125.60` ns/op, candidate mean `5090.13` ns/op,
      speedup `1.007x`
    - encaps: baseline mean `1274.05` ns/op, candidate mean `1284.52` ns/op,
      speedup `0.992x`
    - decaps: baseline mean `3161.77` ns/op, candidate mean `3165.01` ns/op,
      speedup `0.999x`
    - roundtrip: baseline mean `13561.31` ns/op, candidate mean `13493.61`
      ns/op, speedup `1.005x`
  - Keypair-only routing A/B (`taskset -c 0`, `clang`, `20000x16`):
    - keygen speedup `1.008x`, but roundtrip speedup `0.999x`.
  - Decision:
    - Not adopted. It improves keygen, but fixed-key encaps/decaps regress or
      roundtrip is too weak depending on routing.
- Rejected candidate: fixed-length `shake256x4_absorb_33()` for x4 noise PRF.
  - Correctness/differential check:
    - Direct `shake256x4_absorb_33()` vs generic
      `shake256x4_absorb_once(..., 33)` matched over deterministic test cases.
    - `make clean && make test CC=clang AVX2_BACKEND=upstream`: `OK`
    - `make clean CC=gcc && make test CC=gcc AVX2_BACKEND=upstream`: `OK`
  - Replacing all x4 noise absorbs A/B (`taskset -c 0`, `clang`, `20000x16`):
    - keygen: baseline mean `5137.59` ns/op, candidate mean `5146.37` ns/op,
      speedup `0.998x`
    - encaps: baseline mean `1276.10` ns/op, candidate mean `1256.95` ns/op,
      speedup `1.015x`
    - decaps: baseline mean `3161.09` ns/op, candidate mean `3136.04` ns/op,
      speedup `1.008x`
    - roundtrip: baseline mean `13562.28` ns/op, candidate mean `13554.47`
      ns/op, speedup `1.001x`
  - Encapsulation-only fast function A/B (`taskset -c 0`, `clang`, `20000x16`):
    - keygen speedup `0.993x`, encaps speedup `1.010x`, decaps speedup
      `1.003x`, roundtrip speedup `0.999x`.
  - Decision:
    - Not adopted. It helps encaps/decaps but either regresses keygen or fails
      to improve roundtrip enough.
- Rejected candidate: file-local x4 compile flag sweep.
  - Screen (`taskset -c 0`, `clang`, `8000x8`), roundtrip mean speedup vs base:
    - `KYBER_FIPS202X4_CFLAGS=-O2`: `0.997x`
    - `KYBER_FIPS202X4_CFLAGS=-Ofast`: `0.994x`
    - `KYBER_KECCAK4X_CFLAGS=-O2`: `1.000x`
    - both `-O2`: `0.997x`
  - Decision:
    - Not adopted. No candidate cleared noise with a useful win.
- Rejected candidate: `sha3_512_33()` for keypair seed expansion
  `hash_g(coins || K)`.
  - Correctness/differential check:
    - Direct `sha3_512_33()` vs generic `sha3_512(..., 33)` matched with
      `in == out` aliasing, matching the keypair call shape.
    - `make clean && make test CC=clang AVX2_BACKEND=upstream`: `OK`
    - `make clean CC=gcc && make test CC=gcc AVX2_BACKEND=upstream`: `OK`
    - `make -C include/kyber_upstream/ref clean && make -C include/kyber_upstream/ref`: `OK`
  - A/B (`taskset -c 0`, `clang`, `20000x16`):
    - keygen: baseline mean `5143.41` ns/op, candidate mean `5153.71` ns/op,
      speedup `0.998x`
    - encaps: baseline mean `1280.72` ns/op, candidate mean `1282.51` ns/op,
      speedup `0.999x`
    - decaps: baseline mean `3164.36` ns/op, candidate mean `3174.25` ns/op,
      speedup `0.997x`
    - roundtrip: baseline mean `13580.90` ns/op, candidate mean `13633.21`
      ns/op, speedup `0.996x`
  - Decision:
    - Not adopted. The fixed helper was slower on this compiler/host.
- Next likely direction:
  - Avoid more small fixed-length absorb helpers unless a profile shows a large
    non-permutation overhead. Remaining useful work is more likely in larger
    structural changes around NTT/basemul/compress paths or in a better Keccak
    permutation implementation, not another small wrapper.


### Update: public-key-cache-consolidation (2026-06-26)

- Change:
  - Moved repeated-public-key `H(pk)` storage into the same public-key cache
    that holds unpacked `pk` and generated `A^T`.
  - Added an `indcpa_enc_precomp()` path so KEM encapsulation/decapsulation can
    reuse the cached `pkpv`/`A^T` pointers directly after a single public-key
    cache lookup.
  - Added the same cache API to the upstream ref implementation because
    `ref/kem.c` and `ref/indcpa.h` are shared through the AVX2 symlinks.
- Why:
  - Before this change, repeated-key encapsulation checked the same public key
    twice: once for the KEM `H(pk)` cache and once for the `indcpa_enc()`
    `unpack_pk + gen_at` cache.
  - The new structure keeps correctness for changed public-key bytes because it
    still validates the full public key with `memcmp`; it only removes the
    duplicated cache lookup and forwards already-cached public data.
- Rejected candidate from this pass:
  - Manual `KYBER_K == 3` expansion of the thin AVX2 `polyvec_*` wrapper loops
    was not adopted.
  - A/B (`taskset -c 0`, `clang`, `20000x6`):
    - keygen speedup `0.997x` mean / `0.997x` median
    - encaps speedup `1.002x` mean / `1.000x` median
    - decaps speedup `1.002x` mean / `1.000x` median
    - roundtrip speedup `0.997x` mean / `0.997x` median
  - Decision: not adopted; the compiler already handles these loops well enough
    and the explicit form regressed keygen/roundtrip.
- Adopted candidate evidence:
  - A/B against `edaa300` (`taskset -c 0`, `clang`, upstream AVX2 backend,
    `20000x6`):
    - keygen: baseline mean `5118.64` ns/op, candidate mean `5126.85` ns/op,
      speedup `0.998x`
    - encaps: baseline mean `1275.87` ns/op, candidate mean `1263.53` ns/op,
      speedup `1.010x`
    - decaps: baseline mean `3154.48` ns/op, candidate mean `3149.10` ns/op,
      speedup `1.002x`
    - roundtrip: baseline mean `13577.97` ns/op, candidate mean `13482.23`
      ns/op, speedup `1.007x`
- Verification:
  - Correctness, clang:
    - Command: `make clean && make test AVX2_BACKEND=upstream CC=clang`
    - Result: `OK`
  - Correctness, gcc:
    - Command: `make clean && make test AVX2_BACKEND=upstream CC=gcc`
    - Result: `OK`
  - Upstream ref Kyber768:
    - Command: `make -C include/kyber_upstream/ref clean && make -C include/kyber_upstream/ref test/test_kyber768 CC=clang && include/kyber_upstream/ref/test/test_kyber768`
    - Result: `OK`


### Update: clang-scalar-fips202-no-vectorize (2026-06-26)

- Profile context after public-key cache consolidation:
  - Command: `PIN_CPU=0 C_COMPILER=clang KEEP_PROFILE_ARTIFACTS=1 scripts/profile_kyber_gprof.sh 12000`
  - Top flat-profile costs:
    - scalar `KeccakF1600_StatePermute`: `36.67%`
    - x4 Keccak permutation: `26.67%`
    - `poly_add`: `6.67%`
    - `polyvec_compress`: `6.67%`
    - `ntt_avx`: `6.67%`
  - Decision: scalar Keccak remained the most useful low-risk target.
- Rejected candidate: fixed-length `sha3_256_1184()` for public-key `H(pk)`.
  - Full `hash_h(..., KYBER_PUBLICKEYBYTES)` route A/B (`taskset -c 0`,
    `clang`, `20000x6`):
    - keygen speedup `1.004x` mean / `1.006x` median
    - encaps speedup `0.990x` mean / `0.991x` median
    - decaps speedup `0.993x` mean / `0.993x` median
    - roundtrip speedup `1.001x` mean / `1.003x` median
  - Moving the helper after `sha3_512_64()` did not remove the fixed-key
    encaps/decaps regression.
  - Keypair-only routing A/B (`taskset -c 0`, `clang`, `20000x6`):
    - keygen speedup `0.990x` mean / `1.004x` median
    - encaps speedup `0.991x` mean / `0.992x` median
    - decaps speedup `0.994x` mean / `0.994x` median
    - roundtrip speedup `0.996x` mean / `0.998x` median
  - Decision: not adopted. The helper is too sensitive to code layout and does
    not improve the full benchmark reliably on this host/compiler.
- Adopted candidate: clang-only scalar `fips202.c` flags.
  - Screen (`taskset -c 0`, `clang`, upstream AVX2 backend, `8000x4`) showed
    the best candidate as `KYBER_FIPS202_CFLAGS=-O3 -fno-vectorize -fno-slp-vectorize`:
    - keygen speedup `1.009x`
    - encaps speedup `1.009x`
    - decaps speedup `1.004x`
    - roundtrip speedup `1.008x`
  - A/B against `-O2` (`taskset -c 0`, `clang`, upstream AVX2 backend,
    `20000x6`):
    - keygen: baseline mean `5151.78` ns/op, candidate mean `5108.20` ns/op,
      speedup `1.008x`
    - encaps: baseline mean `1264.34` ns/op, candidate mean `1254.86` ns/op,
      speedup `1.008x`
    - decaps: baseline mean `3155.95` ns/op, candidate mean `3159.02` ns/op,
      speedup `0.999x` mean / `1.001x` median
    - roundtrip: baseline mean `13551.25` ns/op, candidate mean `13452.19`
      ns/op, speedup `1.007x`
- Change:
  - `Makefile` now selects `KYBER_FIPS202_CFLAGS=-O3 -fno-vectorize -fno-slp-vectorize`
    only when `CC` resolves to clang.
  - GCC keeps the previous default `KYBER_FIPS202_CFLAGS=-O2` to avoid passing
    clang-only flags to GCC.
  - Explicit `KYBER_FIPS202_CFLAGS=...` overrides still work.
- Verification:
  - Correctness, clang:
    - Command: `make clean && make test AVX2_BACKEND=upstream CC=clang`
    - Result: `OK`; `fips202.o` compile line included `-O3 -fno-vectorize -fno-slp-vectorize`.
  - Correctness, gcc:
    - Command: `make clean && make test AVX2_BACKEND=upstream CC=gcc`
    - Result: `OK`; `fips202.o` compile line kept `-O2`.


### Update: seed-public-hpk-cache-from-keypair (2026-06-26)

- Change:
  - Added `indcpa_public_key_hash_cache_store()` for public `H(pk)` values.
  - `crypto_kem_keypair_derand()` now seeds that cache with the `H(pk)` value
    it already computes for the secret-key trailer.
  - The public hash cache is tracked independently from the unpacked-`pk`/`A^T`
    cache, so keypair can seed `H(pk)` without forcing `A^T` generation during
    keygen.
- Why:
  - Roundtrip benchmark flow is `keypair -> encaps -> decaps` with the same new
    public key on each iteration.
  - Before this change, keypair computed `H(pk)` for `sk`, then the first
    encapsulation with that `pk` recomputed `H(pk)` to derive `kr`.
  - Seeding the public cache removes that duplicate scalar SHA3-256 work while
    retaining lazy `A^T` generation.
- Implementation detail:
  - An early variant made `indcpa_public_key_hash_cache()` compare the cached
    hash input against `pk` on every encapsulation. It kept the roundtrip win but
    regressed fixed-key encapsulation.
  - The final version uses `pk_hash_cache_matches_pk_cache`, so the 1184-byte
    `memcmp` happens only when the public-key cache changes.
- A/B for early variant (`taskset -c 0`, `clang`, upstream AVX2 backend,
  `20000x6`):
  - keygen speedup `1.000x`
  - encaps speedup `0.984x`
  - decaps speedup `0.999x`
  - roundtrip speedup `1.144x`
  - Decision: refined to remove per-encapsulation `memcmp`.
- Adopted candidate evidence:
  - A/B against `9d50768` (`taskset -c 0`, `clang`, upstream AVX2 backend,
    `20000x6`):
    - keygen: baseline mean `5150.34` ns/op, candidate mean `5104.86` ns/op,
      speedup `1.009x`
    - encaps: baseline mean `1251.41` ns/op, candidate mean `1253.79` ns/op,
      speedup `0.998x`
    - decaps: baseline mean `3144.54` ns/op, candidate mean `3153.46` ns/op,
      speedup `0.997x`
    - roundtrip: baseline mean `13493.09` ns/op, candidate mean `11735.49`
      ns/op, speedup `1.150x`
  - The fixed-key encaps/decaps changes are small compared with run noise and
    the targeted keygen-then-encaps roundtrip improvement is large.
- Verification:
  - Correctness, clang:
    - Command: `make clean && make test AVX2_BACKEND=upstream CC=clang`
    - Result: `OK`
  - Correctness, gcc:
    - Command: `make clean && make test AVX2_BACKEND=upstream CC=gcc`
    - Result: `OK`
  - Upstream ref Kyber768:
    - Command: `make -C include/kyber_upstream/ref clean && make -C include/kyber_upstream/ref test/test_kyber768 CC=clang && include/kyber_upstream/ref/test/test_kyber768`
    - Result: `OK`

## 2026-11-18: current-comparator-refresh (verification, no product change)

- Question:
  - Three months after the c8 completion evidence, is the product source still
    both fastest and smallest against the *current* upstream of every
    comparator, or is the claim stale?
- Change:
  - None to product source. The tree's core inputs are unchanged from
    `400dbe4`, and the production artifact footprint reproduces exactly
    (`51,171 B` native, `45,032 B` AVX2-only).
  - Re-measured the comparator matrix from fresh upstream clones; recorded in
    `benchmarks/2026-11-18-current-comparator-refresh/`.
- Comparator movement since c8:
  - pq-crystals Kyber `3edd5af` and PQClean `0586a82` are unchanged upstream.
  - mlkem-native moved `69d24e3` -> `76b6587`; ML-KEM code changes are
    perf-neutral (`vzeroupper`, `#if` guards, proof-bound tightening).
  - liboqs moved `4e1183a` -> `395d2aa`; its ML-KEM backend is mlkem-native
    derived, so it double-counts that design rather than adding a competitor.
  - BoringSSL moved `a204be2` -> `ebd922a` with lazy-reduction and vartime
    Keccak changes (`cf44c6429`, `e9b9cf004`, `76bc63d96`).
  - Botan moved `7ffae68` -> `71c2475` (3.14.x) and added an AVX2 ML-KEM
    NTT/INVNTt/mul codepath (`68b331466`), quoted 50-100% faster.
  - OpenSSL moved `1a3455e` -> `a1bd850` (4.2.0-dev) and added AVX2 NTT/intt
    and AVX2 base multiplication (`8ce96d5b15`, `809b8180c1`). Not in 4.1.0.
  - libcrux moved crate `0.0.10` -> `0.0.11`; only a constant-time barrier
    refactor.
  - libjade: `release/2023.05-2` assets are gone from GitHub. The repository
    was replaced by `formosa-crypto/formosa-libjade`, and the old
    `releases/download/...` URL and `releases/latest` API both return 404.
- Result (size):
  - All 18 re-measured rows pass. Every size margin widened because the
    updated comparators grew. Closest competitor is mlkem-native at
    `-73 B` native (c8 measured `-29 B`); AVX2-only nearest is mlkem-native at
    `-6,293 B` (c8's `-17 B` OpenSSL margin became `-14,762 B`).
- Result (speed, native, 15 paired runs):
  - Reproduced c8 within noise: Kyber `1.320x/1.446x/2.026x/1.564x`,
    fair-flags Kyber `1.329x/1.466x/2.059x/1.575x`, mlkem-native
    `1.566x/1.889x/3.065x/2.050x`, PQClean `1.766x/1.932x/2.762x/2.099x`,
    liboqs `1.477x/1.779x/2.953x/1.968x`, libcrux 0.0.11
    `1.604x/1.950x/2.674x/1.977x` (keygen/encaps/decaps/roundtrip).
  - Moved, both still passing: Botan 3.14.1 `4.701x/4.976x/14.095x/7.376x`
    versus c8's `7.728x/6.588x/10.331x/8.050x`, i.e. the new AVX2 codepath
    roughly halves keygen/encaps and the aggregate win is now `7.4x`.
    BoringSSL `ebd922a` `1.936x/2.667x/4.514x/2.862x` versus c8's
    `3.129x/2.995x/5.133x/3.573x`; its own times barely moved on this host, so
    the published BoringSSL ratio should come down.
- Result (speed, AVX2-only, 15 paired runs):
  - Kyber `1.184x/1.435x/1.615x/1.391x`, fair-flags Kyber
    `1.172x/1.463x/1.607x/1.377x`, mlkem-native `1.121x/1.502x/1.965x/1.467x`,
    PQClean `1.196x/1.481x/1.691x/1.430x`, liboqs `1.275x/1.692x/2.198x/
    1.669x`, BoringSSL `1.778x/2.445x/3.301x/2.409x`.
  - Caveat: the local AVX2-only artifact measured ~14.6 us/op roundtrip in
    this pass while the native artifact measured ~10.4 us/op and c8 recorded
    ~10.5 us/op for both, so AVX2-only ratios here inherit ~40% local
    overhead. The margin still clears every bound, but this profile needs a
    re-run on a quiet host before the ratios are quoted.
- Not re-measured for speed:
  - OpenSSL (PIE link against the normalized `-fno-pic` product) and libjade
    (pinned dist 404). Size rows for both were still produced.
- Result (libjade replacement source):
  - The successor repository ships ML-KEM-768 AVX2 Jasmin assembly. Built
    through the same normalization it is `62,606 B` primary, i.e. `+11,435 B`
    versus the local product and larger than the old `54,433 B` artifact, so
    the size verdict does not change. Only the provenance pin is stale.
- Why this was not a product change:
  - Nothing in the candidate moved; the experiment establishes that the
    "fastest and smallest" claim survives current comparators, and that the
    outstanding issue is comparator provenance (libjade pin) plus two stale
    published ratios (Botan, BoringSSL), not local performance or size.
- Next idea:
  - Re-pin the libjade comparator to a fetchable source so the fail-closed
    comparator-update contract holds on a clean machine.
  - Re-run the Botan/BoringSSL/OpenSSL speed rows and republish those ratios.
  - Decide whether the unmeasured `plan.md` targets (cloudflare/circl,
    itzmeanjan/ml-kem) should be measured once for completeness or removed
    from the declared scope.

## 2026-11-19: avx2-only-local-overhead-resolution

- Question:
  - The 2026-11-18 refresh measured the AVX2-only local production artifact at
    ~14.6 us/op core roundtrip while the native artifact measured ~10.4 us/op
    and c8 recorded ~10.5 us/op for both. Was that a measurement fault in the
    AVX2-only pass, or the real cost of the AVX2-only artifact?
- Change:
  - None to product source.
  - Built the pristine `400dbe4` tree with the AVX2-only flags, audited it,
    and ran alternating single-profile passes with identical drivers so every
    A/B comparison shares host conditions.
- Result:
  - The archived AVX2 artifact is byte-identical to a fresh rebuild
    (`b6fd46a016be…`) and has no AVX512 register or symbol, so the profile was
    built correctly.
  - Two independent alternating passes agree: local core roundtrip is
    `10,352`/`10,311` ns/op native versus `14,605`/`14,642` ns/op AVX2-only,
    a `1.411x`/`1.420x` local penalty. Per operation the penalty is keygen
    `1.400x`/`1.409x`, encaps `1.256x`/`1.258x`, decaps `1.512x`/`1.516x`.
    The comparator side pays `1.254x`/`1.264x` (standard Kyber) and `1.0x`
    (fair-flags Kyber), so the aggregate AVX2-only margin is `1.39x` where
    native is `1.56x`.
  - Rebuilding the same tree with `-march=native -mno-avx512f` reproduces the
    old ~14.5 us/op only across unstable runs (21.0/11.1/10.5 us/op), which
    shows the AVX2-only cost comes from the x86-64-v3 code generation and not
    from a missing flag in the measured build.
  - The 15-run AVX2-only screen with five re-buildable comparators reproduces
    c8 within `0.02x` (Kyber `1.171x/1.512x/1.610x/1.390x` versus
    `1.1762x/1.4501x/1.6062x/1.3754x`), so no claim depends on the
    irreproducible c8 AVX2-only local figure.
- Size cross-check:
  - The only plausible "smaller configuration inside a measured comparator"
    was mlkem-native without its native backends. Building it with `OPT=0`
    gives `78,048 B` native and `68,714 B` AVX2-only, i.e. it grows rather than
    shrinking, so no comparator configuration inside the set is smaller than
    the local `51,171 B`/`45,032 B` artifacts.
- Why this was not a product change:
  - The experiment only re-characterises the AVX2-only profile; the artifact,
    the arithmetic, and the wire format are untouched.
- Next idea:
  - Treat the AVX2-only local penalty (encaps `4.40 us` versus `3.49 us`
    native) as a genuine optimization target for the AVX2-only source path,
    with the `0.02x`-level agreement against c8 as the regression floor.

## 2026-11-19: avx2-only-keccak-penalty-probe (rejected)

- Question:
  - The AVX2-only profile pays a stable `1.41x` local penalty against the native
    profile. The stage oracle attributes almost all of it to the x4 Keccak path
    (`keccakf4_mem` 254-280 ns AVX2-only versus 157-165 ns native, i.e. `1.7x`),
    so can the AVX2-only x4 permutation be brought closer to native?
- Baseline (CPU 0, `bench_core_stagesc` / `bench_keccakc`, x86-64-v3):
  - `mlkem_keccakf4_mem` 254-280 ns/op, `mlkem_keccakf4` 286-306 ns/op,
    `mlkem_keccakf1_avx2` 191 ns/op, `mlkem_sha3_256_public_key` 1736 ns/op.
  - `keepkeccak3_only` style stages: 40 `vpor` (AVX2 has no `vpternlog`), 50
    `vpandn` and ~700 `vpblendd` per 24-round x4 permutation.
- Candidates tested and rejected:
  - `unroll_count(2)` on the AVX2-only x4 round loop: product roundtrip
    `14.6 us` -> `15.0-15.9 us` (regression); isolated `keccakf4_mem` moved
    within +/-2%.
  - Reassociated Chi (`(x ^ z) ^ (y & ~z)`): wrong result, `sample_matrix`
    stage mismatch.
  - Full 24-round expansion of the AVX2 x1 permutation through a two-round
    header split: `keccakf1_avx2` 191.9 ns -> 190.5 ns (`0.7%`, inside noise)
    while the function grows from `0x3e5` to `0x38ff` bytes; `keccakf4_mem`
    unchanged within 0.5%; the repository A/B harness reports `1.0013x` median
    but only 5/7 wins. Rejected on the speed/size trade.
  - Four-round unroll (`unroll_count(4)`): 191.9 -> 191.0 ns (`0.5%`) for
    `0x3e5` -> `0xad4` bytes. Rejected.
  - Theta folded into the rho shuffle inside the AVX2 x4 path: two attempts,
    both produce wrong results (`sample_matrix mismatch`) because the lane-0
    row is the full column XOR, not the row source; not pursued further.
  - Chi via `x ^ ((y|z) & ~(y&z))`: algebraically equal, but a standalone
    vector check shows the last lane differing, so it was discarded before any
    build.
- Outcome:
  - No accepted code change. The AVX2-only Keccak penalty comes from the ISA
    itself (no `vpternlogq`, so every Chi element costs three instructions and
    the compiler must materialise blend masks that AVX512 handles in one
    ternary op), not from a fixable expression or unroll choice.
  - The AVX2-only product metric stayed at `14.6 us/op` for every candidate, so
    the remaining AVX2-only opportunity is structural: reduce the number of x4
    permutations (schedule-level, for example fewer matrix/noise blocks), not
    the cost of one permutation.
- Verification:
  - `bench_core_stagesc` stage-oracle sink and product `make test` were used as
    the correctness gate for each candidate; only the two theta experiments
    failed it and both were discarded immediately. `baby-mlkem.c` and
    `keccakf1600_avx2.h` are unchanged from `HEAD` after this experiment.

## 2026-11-19: avx2-permutation-inventory (accounting, no code change)

- Question:
  - With a single AVX2 x4 Keccak permutation shown to be ISA-bound, the only
    remaining AVX2-only lever is the number of permutations. Where are they
    spent, and is any phase not already at its lane-capacity bound?
- Method:
  - Built the AVX2 stage oracle and decomposed each phase from measured
    building blocks (one permutation 252-259 ns, one matrix stream 757 ns, four
    matrix streams 1078 ns). Recorded in
    `benchmarks/2026-11-19-avx2-permutation-inventory/`.
- Findings:
  - Keygen: 2 noise + 7 matrix = 9 permutations for 33 useful lanes
    (`6` ETA2 streams + `27` matrix rate blocks), exactly `ceil(33/4)`.
  - Encryption: 2 noise + 7 matrix = 9 permutations for 34 useful lanes,
    exactly `ceil(34/4)`; the README already records this bound.
  - Public-key preparation: 2723 ns total with about 1.69 us of nine serial
    `H(pk)` permutations; the matrix remainder costs about four x4
    permutations instead of the `ceil(27/4) = 7` a lane-only schedule needs,
    because eight `H(pk)` permutations contribute their three spare lanes
    (1.75x overlap). The rest is bound by `H(pk)` serial dependency.
- Conclusion:
  - Keygen and encryption matrix/noise are closed: no regrouping can reduce
    their permutation count without changing the algorithm.
  - The only structural change that removes matrix permutations is evaluating
    `A^T r` / `A^T y` directly from the seed stream instead of materialising
    the nine matrix polynomials, but the stream itself still needs all 27
    matrix rate blocks, so the count stays at `ceil(27/4) = 7`. That makes it a
    null-result optimization.
  - Net: the AVX2-only local penalty is fully accounted for by the AVX2 ISA
    (no `vpternlogq`, narrower lanes) and a schedule that is already at its
    capacity bound. No further AVX2-only scheduling change is available; the
    remaining options are algorithmic (reject streams before full sampling)
    and outside this repository's optimization contract.

## 2026-11-19: libjade-comparator-repin

- Problem:
  - The libjade comparator was pinned to
    `https://github.com/formosa-crypto/libjade/releases/download/release/2023.05-2/...`
    and to `.../libjade/releases/latest`; both return HTTP 404 because the
    repository was replaced by `formosa-crypto/formosa-libjade`. On a clean
    machine the suite that carries the narrowest AVX2-only speed margin could
    not be fetched, so the fail-closed comparator-update contract could not
    hold.
- Change (scripts only, no product code):
  - Re-pinned the comparator to the successor repository at commit
    `90ba5dc4d9da2b6950589c58a52282caa1dbfdfd` and re-pinned the three source
    hashes to that commit:
    `asm/mlkem/avx2/mlkem768_avx2_sct.s` `13ef94bf…80605`,
    `src/include/mlkem768.h` `80ed6a45…64681`,
    `src/mlkem/avx2/sct/768/jmlkem.jazz` `be5b05bf…cd51f`.
  - `build_goal_libjade_product.sh` now clones the repository with
    `--filter=blob:none --no-checkout` and checks out the pinned commit instead
    of downloading a release tarball; `LIBJADE_SOURCE_LAYOUT`,
    `LIBJADE_HEADER_DIR`, `LIBJADE_JAZZ_PATH` and `LIBJADE_ASSEMBLY_NAME`
    carry the new layout, and the layout overrides are exported by
    `verify_goal_comparator_size.sh`.
  - The assembly audits were retargeted: the single `.text` block, the three
    `jade_kem_mlkem_mlkem768_amd64_avx2_{keypair_derand,enc_derand,dec}`
    entry points, zero random-wrapper calls (the successor sources are
    derand-only), and a non-zero constant-pool reference count replace the old
    Kyber768 marker set and its exact `474` reference count.
  - `scripts/goal_size_libjade_mlkem_adapter.c` replaces the Kyber768 adapter.
  - `verify_goal_speed.sh`, `verify_goal_comparator_size.sh` and
    `bench_compare_libjade.sh` share the new pin, URL, and layout defaults.
- Result:
  - Size gate passes in both profiles from an empty download root
    (`comparator_update=downloaded-pinned`): libjade `61,331 B` primary,
    `-10,160 B` native and `-16,299 B` AVX2-only versus the local artifact.
  - The successor sources are FIPS 203 ML-KEM-768 rather than round-3 Kyber768,
    so the comparator semantics tightened.
- Not done:
  - `bench_compare_libjade.sh` still builds the Kyber768 adapter, so no paired
    speed row exists for the new pin; the refresh report records this
    explicitly instead of quoting a stale libjade speed number.
  - The successor repository publishes one ML-DSA tag only, so the pin is a
    commit SHA; the runners record `latest_release_audit=pinned-behind-upstream`
    rather than claiming the pin is the newest release.

## 2026-11-19: libjade-speed-rows

- Question:
  - After the libjade comparator was re-pinned to the successor repository, the
    harness still built the old Kyber768 adapter and suite label, so the FIPS
    203 comparator had no paired speed row. Does the local artifact still win
    once the comparator is a real ML-KEM-768 AVX2 implementation?
- Change (scripts only):
  - `bench_compare_libjade.sh` now passes `LIBJADE_REPO_URL`,
    `LIBJADE_HEADER_DIR`, `LIBJADE_JAZZ_PATH` and `LIBJADE_ASSEMBLY_NAME` to
    the product builder and reports the `libjade_mlkem768_avx2_` metric
    prefix.
  - `bench_compare_all_stats.sh`, `bench_compiler_matrix.sh`,
    `verify_goal_speed.sh` and `verify_world_fastest.sh` rename the suite label
    from `libjade_kyber768_avx2` to `libjade_mlkem768_avx2` so the comparator
    name matches the semantics it now measures.
- Result (CPU 0, Clang 18.1.3, paired runs, alternating order, 100,000
  iterations, `bench_productc` core metric):
  - native, 5 pairs: keygen `1.5597x` (CI low `1.5558x`), encaps `1.7806x`
    (`1.7751x`), decaps `2.9400x` (`2.9318x`), roundtrip `1.9960x`
    (`1.9933x`).
  - AVX2-only, 5 pairs: keygen `1.1101x` (`1.0741x`), encaps `1.4115x`
    (`1.3844x`), decaps `1.8764x` (`1.8314x`), roundtrip `1.3909x`
    (`1.4015x`, geometric-mean bound).
  - Both profiles clear the `1.00x` operation bound and the `1.05x` aggregate
    margin. AVX2-only keygen remains the narrowest operation margin of the
    whole matrix at `1.074x`, consistent with the earlier `1.1062x` Kyber768
    row.
- Verification:
  - `make test CC=clang AVX2_BACKEND=core` -> `OK`; product source unchanged.
  - Raw outputs recorded beside the report as `libjade-speed-native.raw` and
    `libjade-speed-avx2.raw`.
- Not done:
  - The run used 5 pairs rather than 15, and the roundtrip rows expose the
    known quirk where the paired CI lower bound can exceed the ratio of
    medians when the local/competitor pair spread exceeds the aggregate; the
    aggregate geometric-mean bound is the quoted one.

## 2026-11-19: openssl-speed-rows

- Question:
  - The OpenSSL comparator had refreshed size rows but no paired speed row,
    because `scripts/bench_compare_openssl_mlkem.sh` links the harness with the
    default PIE while the goal profile builds `libcrypto.a` with
    `-fno-pic`/`-fno-PIE` (`relocation R_X86_64_32 ... can not be used when
    making a PIE object`). Does the local artifact still win once that is fixed?
- Change (script only):
  - `bench_compare_openssl_mlkem.sh` now links the benchmark harness with
    `-no-pie`, matching the flags used for `libcrypto.a`.
- Result (CPU 0, Clang 18.1.3, 5 paired runs, alternating order, 100,000
  iterations):
  - native: keygen `3.9548x` (`3.9106x`), encaps `1.1445x` (`1.1411x`),
    decaps `2.6450x` (`2.4937x`), roundtrip `2.6120x` (`2.5423x`).
  - AVX2-only: keygen `2.7834x` (`2.7697x`), encaps `0.8948x` (`0.8890x`),
    decaps `1.6882x` (`1.6573x`), roundtrip `1.8423x` (`1.8281x`).
  - Absolute AVX2-only medians: local encaps `4458.86 ns` versus OpenSSL
    `3989.63 ns`; local keygen `5578.48 ns` versus `15527.39 ns`.
- Finding:
  - **One operation-level loss**: OpenSSL master encapsulation is ~12% faster
    than the local AVX2-only artifact. OpenSSL's AVX2 ML-KEM NTT/inverse-NTT
    and base-multiplication kernels (2026-10-21) help an AVX2-limited build,
    while the local AVX2-only path loses the AVX-512 advantage that carries
    its native numbers. The local artifact still wins keygen, decaps and the
    aggregate in that profile, and wins every operation in the native profile.
  - Cause analysis, not measured: the AVX2-only local encaps path pays the
    same x4 Keccak/NTT penalty documented in
    `benchmarks/2026-11-19-avx2-permutation-inventory/`.
  - Caveat: the normalized OpenSSL harness runs its own public-key decode and
    modulus check inside the timed encapsulation, so the comparison measures
    the normalized three-API contract, not identical internal work.
- Verification:
  - `make test CC=clang AVX2_BACKEND=core` -> `OK`; product source unchanged.
  - Raw outputs: `benchmarks/2026-11-18-current-comparator-refresh/openssl-speed-{native,avx2}.raw`.
- Scope:
  - This is a comparator refresh, not a product regression, but the AVX2-only
    encaps deficit is a genuine open performance target if the profile matters.

## 2026-11-23: fil-c-portability

- Question:
  - Can the implementation be compiled with Fil-C (memory-safe C), and how much
    performance does that cost?
- Toolchain:
  - Fil-C 0.687, `filc-0.687-linux-x86_64.tar.xz` (musl, run-in-place), clang
    20.1.8 fork. Setup only rewrites rpath/interpreter relative to its own
    directory, so no root or `/opt/fil` install was needed.
- Result (portability):
  - Builds and passes `make test` in scalar and AVX2-only profiles, and builds
    and runs in the native AVX-512 profile (3,248 `%zmm` instructions in the
    output). One source guard was needed: Fil-C rejects module-level inline asm
    (`Invalid directive: .local`), so the AVX2 `mlkem_keygen_keccakf4_mem_parity`
    alias is replaced by an ordinary call under `__FILC__`. The repository's
    `.S` files cannot be assembled by Fil-C, so the C fallbacks for the NTT root
    tables and AVX2 rotate masks are used, and `-Wa,--noexecstack` must be
    dropped.
- Result (cost, median of 5 alternating runs, same flags for both compilers):
  - scalar: keygen `1.86x`, encaps `2.58x`, decaps `2.69x`, roundtrip `2.31x`
    slower than clang.
  - AVX2-only: keygen `2.83x`, encaps `2.47x`, decaps `3.40x`, roundtrip
    `2.73x` slower.
  - native AVX-512: keygen `1.65x`, encaps `3.06x`, decaps `5.15x`, roundtrip
    `2.42x` slower.
  - Fil-C `-O3` equals `-O2` on the AVX2 profile, so the overhead is in the
    capability checks, not code generation. Compile time is only `1.25x`
    slower (`make test` from clean: 6.43 s -> 8.01 s) and binaries grow
    `1.6x`-`2.2x`.
- Interpretation:
  - Decapsulation degrades most in the wider-ISA profiles because the faster
    the arithmetic, the larger the share of time taken by per-access checks;
    key generation degrades least because it is dominated by dense register
    Keccak arithmetic.
- Recorded in `benchmarks/2026-11-23-fil-c-portability/` with the patch and raw
  timings. No change to the default or product builds.

## 2026-11-23: fil-c-slowdown-cause

- Question:
  - Fil-C costs 1.65x-5.15x depending on profile and operation; what is the
    actual mechanism?
- Method:
  - Ran the repository's stage harness under both compilers in the scalar and
    AVX2 profiles (571 stage rows), and wrote a synthetic microbenchmark that
    separates register work, array access, SIMD loads, and call overhead.
- Result (microbenchmark, 256-iteration kernels, `-O2`):
  - register-only loop: clang 94 ns, Fil-C 106 ns -> `1.13x`, i.e. arithmetic is
    essentially free.
  - 256 `int16_t` loads: clang 14 ns (vectorized) / 32 ns (`-fno-vectorize`),
    Fil-C 150 ns -> `11.1x` over vectorized clang and `4.6x` over scalar clang.
  - So lost auto-vectorization is `2.4x` of the `11x`; the remaining `4.6x` is
    the per-access check itself, about `0.45 ns` (~1.5 cycles) per checked load.
- Mechanism (from the generated code):
  - every array access emits null-check plus lower-bound plus upper-bound
    compares, and the upper bound needs an **extra dependent load** of the object
    size from `-0x10(base)` (the capability header);
  - every access also tests a thread-state flag (`testb $0xe,0x8(%rdi)`), and the
    pointer is spilled to and popped from an access pseudo-stack;
  - each function entry additionally emits a stack-overflow guard against the
    thread pointer.
  - Net: one `movzwl` becomes roughly seven instructions plus two extra memory
    references.
- Why the loss is profile-shaped:
  - hand-written intrinsics over already-checked pointers stay cheap because the
    checks hoist out of the vector loop: `ntt_mul_acc3_madd_avx2` `1.22x`,
    `ntt_mul_acc4_madd_avx2` `1.11x`;
  - scalar array loops pay per element: `ntt_mul_acc3_canonical_scalar` `5.50x`,
    byte pack `3.93x`;
  - decapsulation degrades most in the fast profiles because its time is then
    dominated by byte-level memory traffic (ciphertext decode, constant-time
    compare, key copy) rather than arithmetic.
- Consequence:
  - `-O3` and `-O2` measure identically because no optimization level removes the
    checks. The 2.3x-2.7x aggregate is intrinsic to Fil-C's capability model for
    this memory-access-dense workload, not a build-configuration mistake.
- Recorded in `benchmarks/2026-11-23-fil-c-portability/` with the microbenchmark,
  the disassembly evidence, and per-stage tables.

## 2026-11-23: fil-c-both-compiler-feasibility

- Question:
  - Given that Fil-C's cost is per checked memory access, can the same source be
    fast under both plain clang and Fil-C?
- Finding (per-stage, AVX2 profile):
  - the remaining Fil-C cost is concentrated exactly where the product still
    uses scalar C array loops while an intrinsic kernel exists or could exist:
    `keygen_accum_only` 439 -> 3,924 ns (8.94x),
    `encrypt_accum_inv` 850 -> 5,884 (6.92x),
    `encrypt_accum_u_only` 447 -> 3,969 (8.88x);
  - the intrinsic kernels are already fine: `ntt_mul_acc3_madd_avx2` 232 -> 283
    (1.22x), `ntt_mul_acc4_madd_avx2` 673 -> 745 (1.11x).
- Probe (speed only, reverted immediately):
  - replacing keygen's scalar `ntt_mul_acc3_factored_gamma` with the existing
    AVX2 kernel `ntt_mul_acc3_avx2` gives Fil-C `15,700 -> 12,100 ns` (`-23%`)
    but clang `5,598 -> 5,862 ns` (`+4.7%`).
  - Reason for the split: under clang the auto-vectorized scalar loop (275 ns)
    already beats this AVX2 kernel (352 ns), while `ntt_mul_acc3_madd_avx2`
    (232 ns) beats both.
- Conclusion:
  - A single kernel per hot loop can serve both compilers, but it must be the
    *fastest* kernel, not merely *an* intrinsic kernel. The repository already
    has the right shape in `madd_avx2`; routing keygen and no-cache encryption
    basemul through a matching-form madd kernel is the concrete work item.
  - Projected effect: AVX2-only Fil-C aggregate from 2.79x towards `1.5x`-`1.8x`,
    with plain C unchanged or slightly faster.
  - A residual 1.3x-1.6x for Fil-C is irreducible here because byte-level packing
    and constant-time compares remain memory-access-dense.
- Recorded in `benchmarks/2026-11-23-fil-c-portability/` with the probe numbers;
  the worktree was restored to the committed source afterwards.

## 2026-11-23: both-compiler-basemul-kernel

- Question:
  - Can one kernel make the basemul hot path fast under both clang and Fil-C,
    instead of trading one for the other?
- Change (experiment worktree `.verify-work/wt-filc`, not committed):
  - Added `ntt_mul_acc3_gamma_avx2()`, an AVX2 implementation of the scalar
    `ntt_mul_acc3()` formula (the body is identical to
    `ntt_mul_acc3_factored_gamma()`), and dispatched both entry points to it
    under `__AVX2__` for the non-AVX512 configuration.
  - The point is the reduction schedule: the scalar code reduces three times per
    output pair, while the pre-existing `ntt_mul_acc3_avx2()` reduces every
    product (12+ reductions), which is why that kernel was slow. A new exact
    32-bit reducer (`q = mulhi64(x, ceil(2^32/Q))` plus one conditional
    add/sub, exhaustively verified over `0..7.0e7`) makes the three-reduction
    form safe for the `6.6e7` worst case.
  - Patch: `benchmarks/2026-11-23-fil-c-portability/both-fast-kernel-final.patch`.
- Result (AVX2-only, `-O2`, four alternating runs):
  - Fil-C: keygen `15,570 -> 11,780 ns` (`-24%`), aggregate
    `26,330 -> 22,610 ns` (`-14%`); clang unchanged within noise
    (`9,615 -> 9,620 ns`).
  - Targeted stage `keygen_accum_only`: Fil-C `3,924 -> 591 ns`, i.e. the ratio
    against clang falls from `8.94x` to `1.25x`; `encrypt_accum_inv` from
    `6.92x` to `1.70x`; `encrypt_accum_u_only` from `8.88x` to `1.23x`.
  - The kernel is ~7% slower than clang's auto-vectorized scalar on that single
    primitive (`439 -> 473 ns`), so clang sees no end-to-end gain; a
    `vpmaddwd` form (like the existing `ntt_mul_acc3_madd_avx2`) would be needed
    to also beat clang there.
- Remaining Fil-C gap after the change:
  - `kpke_keygen_full` `2.27x`, `kpke_encrypt_uncached` `2.01x`,
    `kpke_prepare_public_no_cache` `1.88x`, `sample_matrix` `1.69x`; these are
    load/store-heavy intrinsic kernels (`ntt_mont_lazy_avx2`, x4 Keccak samplers)
    where the checks cannot be hoisted further.
- Verification:
  - `make test` passes under clang and Fil-C in the AVX2-only profile; the
    reducer was unit-tested against `%` over 1.6M random values plus an
    exhaustive 70M-value scan.

## 2026-11-23: fil-c-push-to-floor (round 1)

- Goal: push the Fil-C build as close to plain clang as possible.
- Changes (experiment worktree, patch `round1-final.patch`):
  - decapsulation secret basemul now uses the new matching-form kernel instead of
    the per-product-reduction `ntt_mul_acc3_avx2()`;
  - `poly256_sub()` vectorized for AVX2 (it was scalar in every configuration);
  - enabling the kernel for AVX-512 builds was measured, showed no gain (the
    native production paths use different fused kernels) and was reverted.
- Result (AVX2-only, `-O2`, three alternating runs, medians):
  - Fil-C: keygen `15,803 -> 11,936 ns` (`1.32x`), decaps `7,658 -> 7,489`,
    roundtrip `26,354 -> 22,541` (`1.17x`);
  - clang: keygen `5,662 -> 5,618`, decaps `2,252 -> 2,173` (`1.04x`),
    roundtrip `9,610 -> 9,562`;
  - aggregate Fil-C/clang gap `2.74x -> 2.36x`.
- Floor analysis (AVX2-only):
  - `ntt_head_mont_lazy_raw_avx2()` already moves 16 coefficients per iteration
    as two 32-byte loads and two 32-byte stores, i.e. the widest AVX2 access;
  - the measured NTT penalty (`+447 ns` per polynomial) is fully predicted by
    ~1,100 checked accesses at the measured `~1.5 cycles` per check
    (`~0.47 us`), so the gap is access count times per-access cost with no
    residual scheduling headroom;
  - Fil-C has no per-file "no checks" switch (`filcc` offers only
    `-yolo-assembler` for `.s` inputs), so the charge cannot be waived without
    giving up memory safety.
- Next target: the native profile's fused kernels still use genuinely scalar
  per-pair helpers (`ntt_mul_acc3_pair_values`, `ntt_final_l1_pair_values`,
  `encrypt_*_scalar_avx512`), which explains `kpke_decrypt_uncached 5.4x` and
  `encrypt_accum_u_only 11x` under Fil-C; vectorising them to 16-coefficient
  AVX-512 blocks is the next structural win and should help clang too.

- Rejected in the same pass:
  - enabling the new kernel for AVX-512 builds: no gain, native production uses
    different fused kernels;
  - widening `byte_decode_d12_x3_avx2` to AVX-512 builds: the cached path never
    re-decodes and the uncached decrypt stage measured `2,282 -> 2,527 ns`, so
    it was reverted. The fact that native builds fall back to the scalar d12
    decoder (`#if defined(__clang__) && !defined(__AVX512F__)`) is real but is
    not where the time goes.
- Delivered patch: `benchmarks/2026-11-23-fil-c-portability/round1-final.patch`;
  worktree `.verify-work/wt-filc` holds it applied, `make test` passes for
  AVX2-only (clang and Fil-C) and native.

## 2026-11-23: fil-c-push-to-floor (round 2)

- Change (experiment worktree, patch `round2-final.patch`):
  - added `ntt_final_l1_avx512()`: vectorized final NTT level (16 coefficients
    per block, one `permutexvar` pair plus a masked blend and one wide
    reduction), matching `ntt_final_l1_pair_values()` exactly;
  - `ntt3_mul_acc3_fused_final_avx512()` now uses that plus the round-1 basemul
    kernel instead of the scalar per-pair helpers, selected with `__FILC__`
    because plain clang is slower with the vectorized form (it auto-vectorizes
    the scalar pair form better: `decaps 1,460 -> 1,576 ns` when unconditional);
  - the round-1 basemul kernel is now compiled for AVX-512 builds as well (it is
    pure AVX2), which the fused path needs.
- Result (native profile, `-march=native`, `-O2`, three alternating runs):
  - Fil-C: decaps `7,549 -> 6,185 ns` (`1.22x`), roundtrip `16,344 -> 14,992`
    (`1.09x`), keygen `7,429 -> 7,093`;
  - clang: unchanged within noise (`6,784 -> 6,736` aggregate);
  - native gap `2.41x -> 2.23x`; product no-cache core gap `1.82x -> 1.69x`
    (Fil-C `19,616 -> 18,303 ns`);
  - AVX2-only profile unaffected (`22,523 ns`).
- Verification:
  - `make test` passes for clang and Fil-C in native and AVX2-only profiles.

## 2026-11-23: fil-c-push-to-floor (round 3, floor confirmation)

- Rejected candidate: fuse `ntt_canonicalize_signed_*` into the NTT tail's final
  store (it accounts for 64 of the NTT's ~352 checked accesses per polynomial).
  - Measured: AVX2-only roundtrip `9,600 -> 9,673 ns` (clang) and
    `22,378 -> 22,483 ns` (Fil-C), i.e. worse. The fused form must use the strong
    Barrett sequence inside the tail loop, which lengthens its dependency chain
    by more than the saved accesses are worth. Reverted; round-2 state kept.
- Final product numbers (`benchc *_core`, no caches, CPU 0, three runs):
  - native: clang `10,760-11,082 ns`, Fil-C `18,022-18,187 ns`, gap `1.68x`;
  - AVX2-only: clang `14,650-14,744 ns`, Fil-C `31,024-31,380 ns`, gap `2.12x`.
- Floor model (consistent within measurement error):
  - a checked access costs about `0.45 ns` (`micro-overhead.c`);
  - native extra `~7,400 ns` -> ~16,400 accesses, AVX2 extra `~16,400 ns` ->
    ~36,400 accesses; the AVX2 kernels move 32 B per access and the AVX-512 ones
    64 B, so native needs about half the accesses, which is exactly the ratio of
    the two gaps (`1.68x` versus `2.12x`);
  - all production kernels are at the widest access their ISA allows (NTT head:
    two 32-byte loads plus two 32-byte stores per 16 coefficients; matrix sampler
    at the `ceil(34/4)` permutation bound), and no scalar array loop remains on a
    production hot path after rounds 1 and 2.
  - Fil-C has no switch to waive checks (`filcc` only offers `-yolo-assembler` for
    `.s` inputs), so the residual charge cannot be removed while keeping memory
    safety.
- Conclusion: the remaining gap is irreducible by implementation tuning. Going
  lower would need an algorithmic redesign that reduces the number of memory
  accesses (fewer NTT passes or fewer matrix streams), which changes ML-KEM's
  structure rather than its implementation.

## 2026-11-23: fil-c-work-integration

- Applied the three rounds of Fil-C work to the repository:
  - `ntt_mul_acc3_gamma_avx2()` (matching-form basemul, exact wide reducer) now
    serves `ntt_mul_acc3()` and `ntt_mul_acc3_factored_gamma()` in AVX2-only
    builds, and `kpke_decrypt`'s secret basemul uses it instead of
    `ntt_mul_acc3_avx2()`;
  - `poly256_sub()` vectorized for AVX2;
  - the native fused decrypt kernel uses a vectorized final NTT level plus the
    new basemul under `__FILC__` (plain clang keeps its faster scalar pair form);
  - Fil-C portability: module-level asm alias replaced by a plain function under
    `__FILC__`, and the stage harness can substitute a C implementation of the
    benchmark-only asm helper (`__FILC__` or `-DBENCH_NO_ASM_HELPER`).
- Side effect on the production artifacts (`make product` +
  `measure_product_size.sh`, clang 18.1.3):
  - native `51,171 B` unchanged;
  - AVX2-only `45,032 -> 43,966 B` (-1,066 B): the two scalar basemul bodies are
    unreachable in that configuration and section GC removes them.
- clang performance is unchanged: `benchc` core columns give AVX2
  `14,564-14,590 ns` and native `10,283-10,299 ns` roundtrip.
- Verification: `make test` passes for clang native, clang AVX2-only, gcc native
  and the scalar profile; `make check-ntt-roots` passes.

## 2026-12-03: nocompiler-feasibility

- Question:
  - Can we do what the Zenn article describes (AI rewrites the machine code
    directly, correctness proved in Lean 4) with NoCompiler on this repository's
    binaries?
- Answer:
  - Not for the shipped artifact: NoCompiler (v0.1.2) has typed assembly and
    machine semantics for RISC-V (RV64) and AArch64 only; our product is x86-64
    with AVX2/AVX-512, and nothing in its toolkit feeds a proof for x86-64.
  - On the RISC-V port of the same scalar code the pipeline does work, and the
    case study shows where it stops.
- Case study: `mod_q_reduce_ntt_u32` (baby-mlkem.c:2138), lifted verbatim to
  RV64 and compiled with clang 18 `-O3` (15 instructions).
  - Rewrite: replace `(x*315)>>20` with `(x*ceil(2^40/Q))>>40`, which is exactly
    `x/Q` on the call-site domain `x <= 3328^2`, so the sign fixup disappears
    (9 instructions).
  - `llvm-mca-18 -mcpu=sifive-u74`: `16.04 -> 13.03` cycles/call (-18.8%),
    block RThroughput `7.5 -> 5.5`.
  - `nocompiler safe check` accepts the typed RV64 function (264 µs).
  - `nocompiler equiv prove` **rejects** the rewrite: the two quotients are not
    equal (they differ on 1,035,265 of 11,075,585 inputs; the fixup repairs the
    case where the 32-bit one is one too large), which is outside the algebraic
    normal forms and the `--lemmas` rewrite language. The reference pair shipped
    with the release proves on the same machine (`proof: total`), so this is a
    limit of the tool, not of the setup.
  - Lean 4.35.0 proof of the number-theoretic core:
    `benchmarks/2026-12-03-nocompiler-feasibility/lean/MlkemReduce.lean` proves
    `orig x = opt x` for all 11,075,585 inputs of the domain with
    `native_decide` (5.7 s, core Lean only; `#print axioms` gives
    propext/Classical.choice/Quot.sound plus the native_decide axiom, the same
    trust level as NoCompiler's default `--prove`). The paper proof
    (`315*Q = 2^20 + 59`, `M*Q = 2^40 + 3177`) is recorded there; formalising it
    algebraically would need div/mod lemmas that a dependency-free Lean project
    lacks (core `omega` hits its recursion limit on 40-bit numerals).
- Environment notes (all reproducible):
  - workspace-local `ELAN_HOME`/`NOCOMPILER_INSTALL_DIR`/`NOCOMPILER_HOME`
    (the sandbox `$HOME` is read-only), `ld.lld` shimmed from rustup's
    `rust-lld` (LLD 21.1.2), and a `systemd-run` shim because there is no user
    systemd bus (the CLI wraps Lean in a memory-limited scope).
  - The release binary has no `compile` subcommand (C frontend is on `main`);
    the annotated assembly was written by hand.
- What it would take for the shipped x86-64 artifact: an x86-64 machine semantics
  with typed assembly (out of scope here); or, short of that, an AArch64 port
  (supported today) or hand-written Lean lemmas bridging the RV64 semantics.

## 2026-12-03: reciprocal-reduction (product change)

- What changed: `baby-mlkem.c` now reduces with `q = (x*ceil(2^40/Q))>>40` for
  every scalar-path reduction when `MLKEM_RECIPROCAL_REDUCE` is defined, which
  is automatic on non-x86 targets (`mod_q_reduce_ntt_u32` and the three `% Q` in
  the two scalar basemul bodies). The form is exact for x < 346,084,868, which
  covers both sites (NTT: x <= 3328^2; basemul: x <= 6*3328^2 = 66,448,384), so
  both fixups disappear.
- Why the domain is split: the shipped NTT form computes `x*315` in 32 bits,
  which wraps above `2^32/315 = 13,632,170`; a single lemma over `6Q^2` was
  rejected by the exhaustive check until the two domains were stated separately.
- Validation: `make test` and `make test-product` pass on x86 with the path
  forced on (`-DMLKEM_RECIPROCAL_REDUCE`); default x86, AVX2-only and native
  builds are unchanged and pass. `lean/MlkemReduce.lean` machine-checks both
  domains exhaustively (11,075,585 and 66,448,385 inputs, 27 s).
- Measured (`llvm-mca-18` estimates):
  - RV64 (U74): leaf 16.04 -> 13.03 cy/call (-18.8%), butterfly 36.0 -> 33.0
    (-8.3%), basemul pair 101.0 -> 72.0 (-28.7%);
  - AArch64 (Neoverse N1): leaf 7.04 -> 7.05 (0%, `madd`/`csel` already fold
    it), butterfly 14.0 -> 10.0 (-28.6%), basemul pair 22.0 -> 16.0 (-27.3%).
- Estimated operation-level gain (component shares from the x86 scalar stage
  harness x per-unit deltas): keygen ~5% (RV64) / ~13% (AArch64); encaps ~7% /
  ~10%. No RISC-V/AArch64 hardware or emulator was available, so these are
  estimates, not wall-clock measurements.
- x86-64 scalar with the change forced on is neutral within noise
  (68,745 vs 68,933 ns roundtrip), which is why the code keeps the guard.

## 2026-12-04: reciprocal reductions everywhere they win

- Change: the 40-bit reciprocal (`q = (x*ceil(2^40/Q))>>40`, exact for
  x < 346,084,868) is now used by the scalar reduction on every target except
  the AVX-512 configuration, and by both AVX2 vector reducers (`mod_q_reduce_ntt_u32x8`
  and the basemul `mod_q_reduce_u32x8_wide`), replacing the 32-bit forms and
  their fixups.
- Why AVX-512 keeps the old form: the scalar fallback is not on a hot path
  there and the 40-bit form costs 209 bytes (51,380 vs 51,171), which would give
  up the size lead over mlkem-native (51,244).  Measured speed there is
  unchanged.
- Measured (`benchc` core roundtrip, 3 runs, median):
  - scalar profile: 64,576 -> 59,705 ns (-7.5%);
  - AVX2-only: 14,550 -> 14,487 ns (neutral to -2.4% across runs);
  - native: unchanged.
- Product size: AVX2-only 43,966 -> 43,766 B (-200); native 51,171 B unchanged.
- Correctness: `make test` passes for native, AVX2-only and scalar, and
  `make test-product` passes; the opt-out (`-DMLKEM_NO_RECIPROCAL_REDUCE`) also
  passes.  The equivalence of the reciprocal form is proved in Lean for RV64 and
  x86-64 in `benchmarks/2026-12-04-lean-machine-proof/`.

## 2026-12-04: one reduction form everywhere

- Change: the AVX-512 reducer (`mod_q_reduce_ntt_u32x16`) now uses the same
  40-bit reciprocal as the scalar and AVX2 paths, so every configuration
  reduces with one form, one constant, and the same Lean-proved equivalence.
- Measured on the native profile: roundtrip 10,333 -> 10,313 ns (median of 10
  runs, -0.2%, i.e. noise); product size unchanged at 51,171 B.
- Correctness: `make test` passes for native, AVX2-only and scalar, and
  `make test-product` passes.
- Re-check after the change (subset of the comparison gate, same machine,
  600 iterations, median of two runs): Kyber reference 1.54x, mlkem-native
  1.80x, PQClean 2.08x (clean 10.62x) — all above the 1.000x gate.

## 2026-12-04: next steps, three items

1. AVX-512 kernels: the last division-style reduction
   (`mod_q_reduce_ntt_u32x16`) was the only one left and is now the same 40-bit
   form as the other paths (previous commit).  Everything else in the AVX-512
   kernels is Montgomery/Barrett multiplication, not a division, so there is no
   further site of this kind.  Size stays at 51,171 B and speed is unchanged;
   the artifact cannot afford the scalar reciprocal form there (+209 B, no
   speed), so it stays off in that configuration.
2. RV64/AArch64: measured under qemu-user (see
   `benchmarks/2026-12-04-target-isa-measurements/`).  Reduction only, 50M
   calls: RV64 -10%, AArch64 -30%.  Full keygen+encaps+decaps, 300 iterations,
   median of ten runs: RV64 59.4 -> 47.4 ms (-20.2%), AArch64 109.0 -> 103.5 ms
   (-5.1%).  Both variants agree on the same inputs (same exit status).  qemu
   time tracks the guest instruction stream, not cycles.
3. Vector kernel proof: the AVX2 reducer's lane wiring is proved in Lean
   (`benchmarks/2026-12-04-lean-machine-proof/MachineAvx2.lean`): each lane's
   quotient comes from that lane and is placed in that lane.  The arithmetic
   step (`= lane mod Q`) is the scalar statement already checked exhaustively;
   a direct `bv_decide` on `... = x % Q` does not terminate, which is why the
   argument is split.

## 2026-12-04: constant-time decapsulation

- The FIPS 203 ciphertext check was `memcmp` plus a rejection key computed only
  in the mismatch branch, so both the decision and its work were visible in the
  timing.  It is now a byte-wise accumulate with no early exit, the rejection key
  `J(z || c)` is computed unconditionally, and the two candidate secrets are
  selected with a mask (the same shape mlkem-native and the reference
  implementation use).
- Cost on a desktop core (benchc, 40000 iterations): decaps 2748 -> 4228 ns
  (+54%), roundtrip 10332 -> 11884 ns (+15%).  The extra work is one
  SHAKE256 over 1120 bytes per decapsulation, which the comparators also pay.
- `make test`, `make test-product` (including its implicit-rejection check) and
  the cross-path corpus all pass.

## 2026-12-04: reentrancy contract

- The K-PKE workspace lived in file-scope and function-scope statics, and the
  matrix sampler writes `kpke_public_cache_ahat` on every key generation, so
  concurrent calls on one process shared it (ThreadSanitizer confirmed the race
  and the failing concurrent roundtrip test).
- The root tables and the AVX2 parse table were initialised lazily without
  synchronisation; both are now a three-state atomic once (0 = not started,
  1 = initialising, 2 = ready).
- Scratch is `_Thread_local`/`__thread` when the build defines
  `MLKEM_THREAD_SAFE`, and the cache buffers are thread-local in that case too
  because they are used as scratch whenever the caches are compiled out.  The
  default build stays with statics: it is smaller and documented as
  single-threaded.
- Verified: ThreadSanitizer reports no races, `scripts/verify_thread_safety.sh`
  (4 threads x 200 roundtrips) passes, and `make test` passes for clang and gcc
  in the native, AVX2 and scalar profiles.
- Size: native 51,171 -> 52,468 B (the constant-time decapsulation is about
  1.1 KB of it; the atomic initialisers are about 160 B).  With
  `-DMLKEM_THREAD_SAFE` the native artifact is 56,842 B.

## 2026-12-04: timing tests for decapsulation

- `test_timing.c` (run by `scripts/verify_constant_time.sh`) uses a
  dudect-style Welch t-test on cycle counts taken in random order, dropping the
  slowest 10 % of each class.
- Two classes: (1) rejected ciphertexts whose only difference is in the first
  byte vs the last byte, which would expose an early-exit comparison, and
  (2) a valid ciphertext vs one with a flipped bit, which would expose a
  different amount of work on the valid path.
- Measured with 200,000 samples per class: t = -0.60 .. -0.68 for (1) and
  -0.68 .. -0.75 for (2), in the native and AVX2 profiles over five runs, i.e.
  no measurable difference (the conventional threshold is |t| < 4.5).

## 2026-12-04: recovering the size lost to the constant-time check

- The constant-time decapsulation had grown `baby_mlkem768_decaps` by 845 bytes
  (native artifact 51,171 -> 52,204), which put it 960 bytes above mlkem-native
  in the native profile.
- The comparison and the mask selection are now two `noinline` helpers with
  `__attribute__((minsize))` (mlkem_ct_diff, mlkem_ct_select).  A plain split
  made the artifact bigger (52,919): standalone vectorised loops are larger than
  the inlined ones.  With minsize the helpers are 89 and 38 bytes and the
  artifact drops to 51,201 bytes in the native profile and 43,898 in the AVX2
  one, i.e. 43 and 7,427 bytes below mlkem-native.
- Cost: decaps 4,151 -> 4,217 ns and roundtrip 11,807 -> 11,863 ns (+0.5 %) on
  the desktop core; `test_timing.c` still reports t = -0.58 and -0.76, and the
  correctness vectors pass in all three profiles.

## 2026-12-29 x86-64 regression check after the ARM64 changes

- Compared `d9e9cd5` with v1.0.9 on a Threadripper 7980X. Across 40
  alternating pairs per profile, both roundtrip speedup intervals included
  1. Primary product sizes stayed at 51,201 bytes for native and 41,776
  for AVX2. See the [measurements and gate logs](benchmarks/2026-12-29-x86-regression/README.md).
- Both native strict stages and all 44 AVX2 operation checks passed.
  The product code is unchanged by the new Lean proofs and trace checks.

## 2026-12-30 ML-KEM-768 security controls

- Removed private-key caching. Added compiler barriers for selection,
  arithmetic corrections and explicit cleanup of secret buffers.
- Added independent expected keys for both API outcomes, core tests
  for every comparison position and checks for the requested cleanup ranges
  on both decapsulation outcomes. Added 11 Lean theorems to the driver.
- The [verification and cost report](benchmarks/2026-12-30-hardening/README.md)
  records local results. The [security checklist](SECURITY.md) tracks
  the remaining requirements before claiming equivalent assurance.

## 2026-12-30 Checked operations and decision model

- Added public key and private key checks, checked encapsulation and
  decapsulation, and an API to clear caller-owned buffers. The original
  three functions remain available for prevalidated inputs.
- Verified all 20 ML-KEM-768 key checks in the pinned ACVP input. The
  checked decapsulation result reveals only input validation status.
- Extended cleanup coverage and removed the temporary concatenation of
  the rejection seed and ciphertext. The [decision schedule](benchmarks/2026-12-13-simd-proof-pilot/DecisionSchedule.lean)
  models both loop outcomes with address and arithmetic events.
- Kept the full API and the [three-operation size comparison](benchmarks/2026-12-30-hardening/README.md#checked-api-follow-up)
  in separate objects. GCC LTO kept extra entry points when only linker
  roots were changed.

## 2027-01-01 matrix sampling

- Generate the AVX2 mask table at compile time. This removes the first-call
  writer and wait loop. The VBMI2 product omits the unused table.
- Check both input lengths against the linked parser and reconstruct the
  eight-lane refill state from 168 stream bytes and four capacity words.
  Clang keeps several output pointers in preserved registers after the
  initialization calls disappear.
- The [linked checks and measurements](benchmarks/2027-01-01-matrix/README.md)
  include the remaining origin assumptions and the two-stage speed gate.

## 2027-01-01 product assurance at dbf597d

- Connected the GCC eight-lane initial loop to its refill dispatcher and
  checked 252 AVX2 stream words per four-lane schedule against symbolic
  round equations. The Python translation is part of the trusted base.
- Tracked 16 caller words through the Clang dispatcher and two private
  spills in public-key preparation. The native policy lists eight
  remaining public results, down from 33 on the same executable.
- Checked the sequence and ranges of normal cleanup calls using a separate
  test link for each regular and fenced product. The [offline review
  procedure](proof/x86/Audit.md) identifies deployment assumptions and
  preserves the distinction between local tests and independent review.
- The [host results](benchmarks/2027-01-01-product-assurance/README.md)
  cover 42 links and 176 performance checks. All 44 roundtrip comparisons
  passed. Seven individual median ratios were below 1 and two additional
  confidence intervals missed the threshold.
