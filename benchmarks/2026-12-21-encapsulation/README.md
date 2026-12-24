# AVX2 encapsulation, 2026-12-21

On one AMD Ryzen Threadripper 7980X, the median time for an ML-KEM-768
encapsulation fell **8.56%** from 4,354.74 ns to 3,982.07 ns. The current
product was faster in all 40 pairs against `v1.0.8` (`af6661b`). Both builds
consume a serialized public key on each call with internal caches disabled.
The public API and the bytes returned to the caller are unchanged.

## Direct comparison

[Raw pairs and statistics](before-after.log) use Clang 18.1.3 with
`-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f` on CPU 0.
Each pair ran both executables in alternating order for 3,000 iterations
each. Four warmup pairs preceded the 40 measured pairs.

| Operation | v1.0.8 median (ns) | Current median (ns) | Time saved | Paired speedup (95% CI) | Wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| Key generation | 5,452.14 | 5,427.05 | 0.46% | 1.0224x (1.0062–1.0432) | 38/40 |
| Encapsulation | 4,354.74 | 3,982.07 | 8.56% | 1.1237x (1.1002–1.1546) | 40/40 |
| Decapsulation | 6,019.77 | 5,638.95 | 6.33% | 1.1033x (1.0759–1.1368) | 39/40 |
| Roundtrip | 16,179.73 | 15,400.76 | 4.81% | 1.0807x (1.0550–1.1118) | 39/40 |

Time saved uses the two medians. Speedup uses the geometric mean of
the individual before/after ratios, with 20,000 paired bootstrap resamples.
The raw rows list current/v1.0.8 times, with `local` denoting the current
build. The harness includes deterministic seed generation in the timed
encapsulation loop. It reuses the same input key for that loop and makes
a fresh key for every roundtrip.

## Comparison with other implementations

The [eleven-configuration report](avx2.log) uses the same source revisions,
flags and timing procedure as the [baseline](../2026-12-21-speed/README.md).
The local product won all 220 roundtrip pairs and passed 43 of 44 checks.
The closest roundtrip result was libjade at 1.2873x (95% CI 1.2784–1.2957).
The only failed check was OpenSSL EVP encapsulation. The standard suite
keeps an `EVP_PKEY` loaded across calls and creates a context per operation.

| Encapsulation workload | Pairs × iterations | Local median (ns) | OpenSSL median (ns) | Paired speedup (95% CI) | Local wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Loaded EVP key, full suite](avx2.log) | 20 × 600 | 4,082.41 | 4,085.53 | 0.9993x (0.9837–1.0142) | 10/20 |
| [Loaded EVP key, extended run](openssl-long.log) | 40 × 3,000 | 3,993.55 | 4,025.22 | 1.0099x (0.9909–1.0345) | 28/40 |
| [Serialized keys, extended run](openssl-wire.log) | 40 × 3,000 | 3,968.59 | 13,675.77 | 3.4366x (3.4169–3.4510) | 40/40 |

Both loaded-key confidence intervals span 1. Neither run establishes a
winner. The serialized-key test includes OpenSSL key import and cleanup
on every call. Both extended runs are separate from the full suite.
The OpenSSL executables match the digests in the [earlier comparison](../2026-12-21-speed/openssl-avx2.log).
The native benchmark executable also matched the [native baseline](../2026-12-21-speed/native.log)
byte for byte, so the native results in the main table are reused.

## Implementation and checks

- Matrix sampling computes four write offsets from independent mask
  populations. The matrix transpose skips the lane reserved for the public
  key hash. Rejection decisions depend on the public matrix seed.
- The four polynomial products share three Montgomery-domain factors.
  A packed reduction handles both coefficients of each pair. Tests compare
  the products with the scalar formula over all 3,329 right-hand residues
  per lane, including a public-key fixture with 12-bit values of 4,095.
- The first three inverse NTT levels run in 32-coefficient blocks. Deferring
  sum reductions for up to three levels keeps magnitudes at most
  `8 × 3329 = 26632`. Tests cover all signed 16-bit Barrett inputs and check
  the inverse against a scalar forward transform on boundary and random data.
  At the time of this run, the Lean pilot covered the forward transform.
  The [subsequent inverse proof](../2026-12-13-simd-proof-pilot/README.md#seven-stage-inverse-transform)
  covers the standalone inverse model. The packed products remain outside it.

Clang and GCC passed `make test` and `make test-product` in scalar, AVX2 and
native builds. The 16-way corpus matched the pinned 381,228-byte output.
AVX2 also passed bidirectional PQClean interoperability with both compilers,
the thread test, Clang ASan/UBSan, the forward assembly checks and the Lean
pilot. The before/after script checks corpus equality before timing.

## Object size

Code plus read-only data in the Clang AVX2 product fell by 2,122 bytes.
The size reports use `scripts/measure_product_size.sh`.

| Product | Code | Read-only data | Total bytes |
| --- | ---: | ---: | ---: |
| [v1.0.8 AVX2](size-before.txt) | 38,624 | 5,274 | 43,898 |
| [Current AVX2](size-avx2.txt) | 36,420 | 5,356 | 41,776 |
| [Current native](size-native.txt) | 42,499 | 8,702 | 51,201 |

## Reproduce

Run [compare.sh](compare.sh) from the repository root in a checkout with
the `v1.0.8` tag. It builds the two versions in temporary directories.

```bash
./benchmarks/2026-12-21-encapsulation/compare.sh
```

For the other comparisons, use Bash in a disposable checkout. See the
[baseline setup](../2026-12-21-speed/README.md#repeat-with-the-recorded-sources)
for dependencies and source pins.

```bash
set -eo pipefail
w=$(mktemp -d)
./benchmarks/2026-12-21-speed/prepare.sh "$w"
source "$w/paths.sh"
export LIBJADE_RELEASE_TAG="$(git -C "$LIBJADE_DIST_ROOT" rev-parse HEAD)"
source scripts/goal_speed_profile.sh
goal_speed_configure_profile avx2 clang
export PIN_CPU=0 C_COMPILER=clang UPDATE_REPOS=0 WOLFSSL_BUILD_JOBS=48
make clean
make bench-product product-size CC=clang
export SKIP_LOCAL_BUILD=1 WARMUP_RUNS=4 STATS_MODE=median
./scripts/bench_compare_all_stats.sh 600 20 > "$w/reports/avx2.log"
BENCH_SUITES=openssl_mlkem ./scripts/bench_compare_all_stats.sh 3000 40 > "$w/reports/openssl-long.log"
BENCH_SUITES=openssl_mlkem_wire ./scripts/bench_compare_all_stats.sh 3000 40 > "$w/reports/openssl-wire.log"
```

Check each archived report independently. The first two commands invoking
the checker return status 1 for `openssl_mlkem.encaps`. The last returns 0.

```bash
b=benchmarks/2026-12-21-encapsulation
source scripts/benchmark_suites.sh
python3 -B scripts/verify_goal_speed_report.py "$b/avx2.log" --expected-suites "$DEFAULT_BENCH_SUITES"
python3 -B scripts/verify_goal_speed_report.py "$b/openssl-long.log" --expected-suites openssl_mlkem
python3 -B scripts/verify_goal_speed_report.py "$b/openssl-wire.log" --expected-suites openssl_mlkem_wire
```
