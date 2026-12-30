# x86-64 regression check, 2026-12-29

The ARM64 changes through `d9e9cd5` showed no measurable roundtrip slowdown
against v1.0.9 (`344454f`) on this AMD Ryzen Threadripper 7980X. Both
roundtrip confidence intervals include 1. The measurements apply to this
host and compiler.

## Direct comparison

[All 80 pairs](direct.csv) and [paired statistics](direct.log) use Linux,
Clang 18.1.3, CPU 0 and the cache-disabled product. For each profile, four
warmup pairs preceded 40 measured pairs of 3,000 iterations per loop.
The first measured pair started with `d9e9cd5` (called `main` in the CSV).
The order alternated thereafter. Each speedup is the geometric mean of
v1.0.9 time divided by main time within each pair. The 95% intervals use
20,000 paired bootstrap resamples. All samples were retained.

| Profile | Operation | v1.0.9 median (ns) | Main median (ns) | Speedup (95% CI) |
| --- | --- | ---: | ---: | ---: |
| Native | Key generation | 3,915.95 | 3,918.62 | 0.9952x (0.9772–1.0119) |
| Native | Encapsulation | 3,476.48 | 3,469.45 | 0.9989x (0.9852–1.0121) |
| Native | Decapsulation | 4,206.90 | 4,187.64 | 1.0054x (0.9966–1.0141) |
| Native | Roundtrip | 11,778.42 | 11,766.03 | 1.0040x (0.9936–1.0172) |
| AVX2 | Key generation | 5,444.18 | 5,435.94 | 0.9996x (0.9923–1.0067) |
| AVX2 | Encapsulation | 3,997.34 | 3,989.18 | 1.0049x (1.0005–1.0100) |
| AVX2 | Decapsulation | 5,646.95 | 5,641.26 | 1.0021x (0.9928–1.0106) |
| AVX2 | Roundtrip | 15,448.64 | 15,406.02 | 1.0019x (0.9952–1.0073) |

The small AVX2 encapsulation difference is one of eight comparisons in a
single session. Only stack offsets differed in the benchmark executables'
`.text` sections (three bytes in native and six in AVX2). Treat the
encapsulation result as a single observation. Code plus read-only data
stayed at 51,201 bytes for native and 41,776 for AVX2. All four executables
emitted the same 381,228-byte corpus with SHA-256
`e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67`.

| Product benchmark | SHA-256 |
| --- | --- |
| v1.0.9 native | `4696ef41a082a78be33565cd73e3162f01eb6b943fd3636d3a44956db79e7e88` |
| Main native | `0d694493d0f4a39b6974c519a8ea9e0df26ff1bb07ab4811f32af8c046383c79` |
| v1.0.9 AVX2 | `4cf95acf3d8ed20d1d68bc4109f0c104888791c62836fbb96aa24469ba3227ae` |
| Main AVX2 | `6f0992752708cf90d805f3ec67a085d013150c02ba1c91fac85c814e166fca62` |

To repeat, build `make clean && make bench-product CC=clang` in separate
checkouts of each revision. Set `ARCH_CFLAGS=-march=native` or
`ARCH_CFLAGS="-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f"`
before building. Run `taskset -c 0 ./bench_productc 3000` in each checkout
in the order above and record the four `_core_ns_per_op` fields.

Recompute the statistics from the recorded pairs in Bash at the repository root.

```bash
set -eo pipefail
b=benchmarks/2026-12-29-x86-regression
w=$(mktemp -d)
for profile in native avx2; do
  col=4
  for op in keygen encaps decaps roundtrip; do
    awk -F, -v p="$profile" -v c="$col" '$1==p {print $c}' "$b/direct.csv" > "$w/main"
    awk -F, -v p="$profile" -v c="$col" '$1==p {print $(c+4)}' "$b/direct.csv" > "$w/base"
    python3 -B scripts/paired_benchmark_stats.py --metric "${profile}_$op" \
      --local "$w/main" --competitor "$w/base" --expected-runs 40
    col=$((col+1))
  done
done > "$w/direct.log"
cmp "$w/direct.log" "$b/direct.log"
```

## External comparisons

The [native gate log](gates.log) records the source identifiers, timings
(local/comparator in ns) and summaries for all four passes. Each used
one warmup and two alternating pairs of 600 iterations per configuration.
The standard run used the [December 21 pins](../2026-12-21-speed/revisions.txt).
The latest run used clean tracking branches and refreshed the
[Cargo lockfile](Cargo.lock). The strict check repeated both stages on
those tracking branches. All eleven configurations passed in each run.
The smallest ratio of roundtrip medians was 1.334774x against Kyber
AVX2 in the latest run. Use the [native gate commands](../../README.md#verification-gates)
to repeat with current sources.

The separate [AVX2 report](avx2.log) used the
[December 24 method](../2026-12-24-release/README.md#repeat-the-avx2-runs)
with four warmup pairs and 20 measured pairs of 600 iterations. It passed
44 of 44 checks and won all 220 roundtrip pairs. The closest roundtrip
comparison was libjade at 1.2856x (95% CI 1.2754–1.2943). OpenSSL EVP
encapsulation with a loaded key was 1.0297x (1.0163–1.0429) in this run.
The [earlier longer runs](../2026-12-24-release/README.md#openssl-encapsulation)
leave the repeatability of that advantage open.

```bash
source scripts/benchmark_suites.sh
python3 -B scripts/verify_goal_speed_report.py benchmarks/2026-12-29-x86-regression/avx2.log \
  --expected-suites "$DEFAULT_BENCH_SUITES"
```

## Correctness and proof scope

Clang and GCC passed `make test test-product` for native and AVX2 builds
of `d9e9cd5`. The [Lean and C verification log](simd-proofs.log) includes
the [extended inverse model](../2026-12-13-simd-proof-pilot/README.md#fused-additions-and-ciphertext-encoding)
and the per-compiler output checks. Reproduce with `./scripts/verify_simd_proofs.sh`
from the checkout containing the new proofs. The measured C implementation
is unchanged by these checks.
