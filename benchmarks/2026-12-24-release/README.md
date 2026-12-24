# ML-KEM-768 release measurements, 2026-12-24

The [AVX2 comparison](avx2.log) passed **44 of 44 checks** on one AMD Ryzen
Threadripper 7980X. The product won all **220 roundtrip pairs** across eleven
configurations from ten projects. Its smallest geometric mean speedup for
a roundtrip was 1.2792x against libjade (95% interval 1.2731–1.2852).

The product source was `c34f31c`. The release adds proofs, tests, benchmark
metadata and documentation to that revision. The AVX2 product benchmark
has the same SHA-256 as in the [December 21 direct comparison](../2026-12-21-encapsulation/before-after.log).
That comparison measured an 8.56% drop in median encapsulation time from
v1.0.8. The [main table](../../README.md#verified-results) combines this
new AVX2 report with the [December 21 native report](../2026-12-21-speed/native.log).

## OpenSSL encapsulation

The shorter full suite favored baby-mlkem. **Five separate longer runs did
not establish a repeatable advantage over a loaded OpenSSL key.** The local
median was lower each time, but each 95% interval included 1. Across the
five runs, baby-mlkem won 147 of 200 encapsulation pairs. The table keeps
each session separate. An unusually slow sample can affect a geometric
mean more than a median.

| Run | Pairs × iterations | Local median (ns) | OpenSSL median (ns) | Paired speedup (95% interval) | Local wins |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Dec 22, loaded key](openssl-2026-12-22.log) | 40 × 3,000 | 3,988.51 | 4,019.70 | 1.0102x (1.0051–1.0168) | 33/40 |
| [Dec 24, repeat 1](openssl-1.log) | 40 × 3,000 | 3,991.70 | 4,028.74 | 1.0000x (0.9791–1.0154) | 29/40 |
| [Repeat 2](openssl-2.log) | 40 × 3,000 | 3,994.32 | 4,055.42 | 0.9960x (0.9736–1.0112) | 32/40 |
| [Repeat 3](openssl-3.log) | 40 × 3,000 | 3,996.38 | 4,024.73 | 1.0311x (0.9999–1.0756) | 28/40 |
| [Repeat 4](openssl-4.log) | 40 × 3,000 | 3,996.08 | 4,044.87 | 0.9984x (0.9776–1.0122) | 29/40 |
| [Repeat 5](openssl-5.log) | 40 × 3,000 | 3,994.98 | 4,043.46 | 1.0059x (0.9684–1.0477) | 29/40 |
| [Dec 24, full suite](avx2.log) | 20 × 600 | 3,987.73 | 4,067.90 | 1.0140x (1.0019–1.0236) | 18/20 |

All rows use the same OpenSSL revision (`9f08dad1`) and matching binary
digests. The EVP benchmark reuses the loaded key and constructs an operation
context for each call. The local product takes a serialized key with caches
disabled. The [December 22 log](openssl-2026-12-22.log) also includes a
separate serialized-key comparison. Charging OpenSSL for import and cleanup
on each call gave 3,963.82 ns locally and 13,754.78 ns for OpenSSL, a paired
speedup of 3.4699x (3.4574–3.4884). The serialized-key samples do not enter
the eleven-configuration result.

## Method and verification

All AVX2 runs use the [same pinned sources and methodology](../2026-12-21-speed/README.md#scope-and-method)
on Linux with Clang 18.1.3 and CPU 0. Each invocation starts with four warmup
pairs and alternates execution order. The five invocations ran sequentially
on the same machine before the full suite. Each rebuilt OpenSSL. The logs
record time per operation in local/comparator order. The intervals use
20,000 paired bootstrap samples of the geometric mean of comparator/local
ratios. The checker separately reports the ratio of medians. No samples
were dropped. Paths to the local executable are relative.

The first two checks below pass. Each of the last five returns status 1
for `openssl_mlkem.encaps` because its lower confidence bound is below 1.
Run from the repository root in Bash.

```bash
b=benchmarks/2026-12-24-release
source scripts/benchmark_suites.sh
check_report() {
  python3 -B scripts/verify_goal_speed_report.py "$b/$1.log" --expected-suites "$2"
}
check_report avx2 "$DEFAULT_BENCH_SUITES"
check_report openssl-2026-12-22 openssl_mlkem,openssl_mlkem_wire
for n in 1 2 3 4 5; do
  check_report "openssl-$n" openssl_mlkem || echo "See the reported failure for run $n"
done
```

### Repeat the AVX2 runs

Use a disposable checkout and the [baseline dependencies](../2026-12-21-speed/README.md#repeat-with-the-recorded-sources).
The libjade revision below is pinned to the December 21 comparison. Its
assembly, header and Jasmin source have the same SHA-256 digests as the
December 24 upstream revision.

```bash
set -eo pipefail
w=$(mktemp -d)
./benchmarks/2026-12-21-speed/prepare.sh "$w"
source "$w/paths.sh"
source scripts/goal_speed_profile.sh
source scripts/benchmark_suites.sh
goal_speed_configure_profile avx2 clang
export LIBJADE_RELEASE_TAG="$(git -C "$LIBJADE_DIST_ROOT" rev-parse HEAD)"
export PIN_CPU=0 C_COMPILER=clang UPDATE_REPOS=0 WOLFSSL_BUILD_JOBS=48 OPENSSL_BUILD_JOBS=64
export SKIP_LOCAL_BUILD=1 WARMUP_RUNS=4 STATS_MODE=median
make clean
make bench-product test test-product CC=clang
for n in 1 2 3 4 5; do
  BENCH_SUITES=openssl_mlkem ./scripts/bench_compare_all_stats.sh 3000 40 > "$w/reports/openssl-$n.log"
done
BENCH_SUITES="$DEFAULT_BENCH_SUITES" ./scripts/bench_compare_all_stats.sh 600 20 > "$w/reports/avx2.log"
```

## Native release checks

The [strict check](native-strict.log) passed all eleven roundtrip comparisons
in each stage with one warmup and two alternating pairs of 600 iterations.
The [standard stage](native-standard.log) used the tracking branches from
the December 24 checkouts and the [December 21 Cargo lockfile](../2026-12-21-speed/Cargo.lock).
The [upstream stage](native-upstream.log) refreshed the sources and produced
the [updated lockfile](Cargo.lock). The smallest ratio of medians in the
upstream stage was 1.323045x against Kyber with matched flags.
These short checks are independent of the 20-pair reports in the main table.

An initial invocation stopped during the OpenSSL build after a checkout
change. After cleaning the generated build files, the complete two-stage
run passed on the first attempt in each stage. No partial results were
combined with it. To repeat against current sources, use a fresh checkout
with clean tracking branches and follow the [native gate instructions](../../README.md#verification-gates).
The release used `PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0 ./scripts/verify_world_fastest_strict.sh 600 2`.

## Correctness

The [Lean and C log](simd-proofs.log) records checks for 77 theorems,
the inverse factor traces and both compiler comparisons. See the
[proof scope and commands](../2026-12-13-simd-proof-pilot/README.md).
The 16-build corpus matched the repository's pinned digest. The benchmark
driver tests and AVX2 disassembly checks passed.
