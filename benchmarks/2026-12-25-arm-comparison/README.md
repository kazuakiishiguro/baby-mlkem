# ML-KEM-768 on Apple Silicon, 2026-12-25

In two runs on this Mac, baby-mlkem had a shorter median roundtrip than
liboqs and a longer one than mlkem-native and PQClean. Against mlkem-native, the
largest gap in individual operations was encapsulation. The
median difference was 2.26 µs in the first run and 2.19 µs on the repeat.
These operation timings identify a place to profile. They do not isolate
the cost of any single internal function.

## Roundtrip results

The [first run](pairs.csv) and [repeat](repeat.csv) each contain 60
measured pairs. Times below are medians in nanoseconds. Speedup is the
geometric mean of the 20 paired ratios of comparator time to baby-mlkem
time. Values above 1 favor baby-mlkem. The 95% intervals come from 20,000
paired bootstrap resamples. A win means baby-mlkem took less time in a pair.

| Run | Library | baby-mlkem | Library time | Speedup | 95% interval | Wins |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| First | mlkem-native | 26,546.5 | 22,910.5 | 0.8708× | 0.8618–0.8839 | 0/20 |
| First | liboqs | 26,605.5 | 41,696 | 1.5034× | 1.4007–1.5982 | 19/20 |
| First | PQClean | 26,515.5 | 25,825.5 | 0.9607× | 0.9373–0.9798 | 1/20 |
| Repeat | mlkem-native | 26,407 | 23,011 | 0.8368× | 0.7542–0.8918 | 1/20 |
| Repeat | liboqs | 26,465 | 41,243 | 1.5589× | 1.5512–1.5663 | 20/20 |
| Repeat | PQClean | 26,647 | 25,974 | 0.9763× | 0.9697–0.9831 | 1/20 |

The repeat against mlkem-native includes a 69,730 ns local sample in
pair 4. This contributes to the wider interval for that comparison.

## Individual operations

The table shows median times in ns for baby-mlkem and the paired
implementation. All three libraries used their AArch64 arithmetic backends.

| Run | Library | Local keygen | Other keygen | Local encaps | Other encaps | Local decaps | Other decaps |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| First | mlkem-native | 7,377.5 | 6,773 | 9,190 | 6,934.5 | 10,540.5 | 8,832.5 |
| First | liboqs | 7,478.5 | 12,866.5 | 9,223.5 | 12,911.5 | 10,624 | 15,390.5 |
| First | PQClean | 7,395.5 | 7,115 | 9,146.5 | 7,709.5 | 10,580.5 | 10,600 |
| Repeat | mlkem-native | 7,387 | 6,771.5 | 9,146.5 | 6,955.5 | 10,550 | 8,910 |
| Repeat | liboqs | 7,357 | 12,690.5 | 9,161 | 12,794.5 | 10,506 | 15,367 |
| Repeat | PQClean | 7,362.5 | 7,117 | 9,137.5 | 7,725.5 | 10,459.5 | 10,648 |

## Method

Both runs used the ML-KEM-768 implementation at `fee4ffc` on one arm64
Mac with macOS 15.7.9 and Apple Clang 17.0.0. The compiler selected
`apple-m1` for `-mcpu=native` and advertised NEON and SHA3. Each run
rebuilt all four implementations. The CPU was unpinned. All samples,
including outliers, are included. These measurements describe
this machine and these builds only.

Each executable linked the same `bench.c` object built with
`USE_GOAL_SIZE_ADAPTER_API`. Deterministic adapters take serialized keys
and explicit input bytes. The product API was compiled directly from
`baby_mlkem_api.c` with internal caches disabled. All builds used
`-O3 -mcpu=native`. This shared harness differs from the
[earlier Apple Silicon run](../2026-12-25-apple-arm64/README.md) in both
the adapter and the timed seed schedule.

The [source pins](../2026-12-21-speed/revisions.txt) match the earlier
x86-64 comparison. Builds ran outside the source checkouts.

| Library | Revision | Configuration verified on this host |
| --- | --- | --- |
| mlkem-native | `0f69241` | Native arithmetic and FIPS 202 backends, AArch64 NTT and Armv8.4-A Keccak x1 and x2 assembly |
| liboqs | `1208bb3` | Static ML-KEM-768 native build, AArch64 NTT, OpenSSL disabled, XKCP plain64 and serial times4 Keccak |
| PQClean | `0586a82` | ML-KEM-768 AArch64 implementation, assembly NTT and inverse NTT, two-way Keccak from `common/keccak2x` |

Before timing, all implementations produced the same 381,228-byte corpus
for 64 fixtures, including the implicit rejection secrets. Its SHA-256 was
`e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67`.
The separate interop check passed all 64 cases per library. It compares
serialized keys, ciphertexts and secrets, decapsulates across implementations
in both directions and checks implicit rejection after a one-bit change.

For each comparison, four warmup pairs preceded 20 measured pairs of
1,000 iterations per timed loop. The local executable ran first in odd
pairs and second in even pairs. Each process also performed 16 checked
warmup exchanges. The CSVs record `mlkem_*_core_ns_per_op`. Roundtrips
time key generation, encapsulation, decapsulation and a shared-secret
check together. The loop includes deterministic seed filling. Each
individual operation has its own timing loop, so its median need not add
up with the others to the roundtrip median.

## Reproduction

Use Bash, Git, Apple Clang, CMake and Python 3.9 or later on Apple Silicon.
Run the commands from the repository root. Each invocation of the benchmark
prints its own output directory under `.verify-work` with build logs,
binaries, corpus files, warmup and measured outputs, and `pairs.csv`.

```bash
bash scripts/fetch_arm_comparators.sh
bash scripts/bench_arm64.sh
bash scripts/bench_arm64.sh
```

Recompute the tables directly from the saved measurements on any host
with Python 3.9 or later.

```bash
for csv in benchmarks/2026-12-25-arm-comparison/{pairs,repeat}.csv; do
  python3 -B scripts/report_arm64.py "$csv"
done
```

## Executable digests

Rebuilding produced identical SHA-256 digests across the two runs.

| Binary | SHA-256 |
| --- | --- |
| baby-mlkem | `b7cae9297569815ca9a38e67b4ff775ea608169e5479fd9c39b3e2acea4d57c0` |
| mlkem-native | `237359063038e1b802a3977c18fe52db086a6d5fd23a5e3ab0482673d1bf566b` |
| liboqs | `2c72c958415554dde711b48722e876a2299727a0a545659ab621633f46cef97b` |
| PQClean | `8e10b3effedbd9573d850857c395f71d30bda4ae44554c3c10ddb37adf6c0f12` |
