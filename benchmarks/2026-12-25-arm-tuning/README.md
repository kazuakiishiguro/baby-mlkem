# ARM64 ML-KEM-768 tuning on Apple Silicon, 2026-12-25

The optimized product reduced median roundtrip time by **21.1%** in two
direct comparisons with `0fcb340`. All 160 measured batches averaged under
22 µs per roundtrip. Each of the 120 paired comparisons with external
libraries favored baby-mlkem on this host. Encapsulation alone took
essentially the same time as mlkem-native, within 1 ns in both runs.

## Roundtrip measurements

The [first run](pairs.csv) and [repeat](repeat.csv) each include 20
alternating pairs per comparator after four warmup pairs. Both executables
perform 1,000 iterations per timed loop. The two time columns are medians
in ns. Speedup is the geometric mean of comparator time divided by local
time for each pair. The 95% intervals use 20,000 paired bootstrap resamples.
A win is a pair with a shorter local roundtrip.

| Run | Comparator | Optimized | Other | Speedup | 95% interval | Wins |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| First | mlkem-native | 21,068.0 | 23,294.0 | 1.1055× | 1.1020–1.1089 | 20/20 |
| First | liboqs | 21,093.5 | 41,729.0 | 1.9766× | 1.9674–1.9852 | 20/20 |
| First | PQClean | 21,039.5 | 25,975.0 | 1.2311× | 1.2265–1.2354 | 20/20 |
| First | 0fcb340 | 21,047.0 | 26,662.0 | 1.2693× | 1.2662–1.2736 | 20/20 |
| Repeat | mlkem-native | 21,059.5 | 23,205.0 | 1.0990× | 1.0951–1.1025 | 20/20 |
| Repeat | liboqs | 21,052.5 | 41,796.0 | 1.9849× | 1.9739–1.9977 | 20/20 |
| Repeat | PQClean | 21,025.5 | 25,974.5 | 1.2362× | 1.2346–1.2381 | 20/20 |
| Repeat | 0fcb340 | 21,044.0 | 26,658.5 | 1.2658× | 1.2628–1.2683 | 20/20 |

## Comparison with the previous product

These are the medians in ns from the pairs against `0fcb340` only.
The harness measures each operation and the roundtrip in separate loops.

| Run | Product | Keygen | Encaps | Decaps | Roundtrip |
| --- | --- | ---: | ---: | ---: | ---: |
| First | 0fcb340 | 7,466.5 | 9,282 | 10,581 | 26,662 |
| First | Optimized | 6,506.5 | 7,046.5 | 8,159 | 21,047 |
| Repeat | 0fcb340 | 7,462.5 | 9,285.5 | 10,577.5 | 26,658.5 |
| Repeat | Optimized | 6,502 | 7,039 | 8,159 | 21,044 |

## Implementation and checks

The native build uses the SHA3 instructions for both single and paired
Keccak permutations. Each pair of matrix entries produces three 168-byte
blocks per lane before the first parse, since two blocks provide at most
224 of the required 256 coefficients. The parser consumes 24 bytes per
step with overlapping loads and compacts accepted lanes using a 4 KiB
read-only table indexed by public matrix data. NEON also packs and
unpacks 12-bit keys and 10-bit and 4-bit ciphertext coefficients.

In uncached encapsulation, the last three matrix streams run alongside
the nine blocks of H(ek). In fixed-length uncached decapsulation, the same
schedule computes J(z || c) regardless of the ciphertext comparison.
Extra blocks for a matrix entry run separately. The hash lane always
absorbs nine blocks. Five new [Lean theorems](../2026-12-13-simd-proof-pilot/README.md#aarch64-neon)
check the schedule, block sizes, padding and independence of the two
lanes in the model. They assume the ARM instruction semantics.

The scalar, Armv8-A NEON and native profiles passed the six ACVP cases
and product tests. Their 381,228-byte deterministic corpora matched the
baseline and the three external comparators, including implicit rejection.
The SHA-256 was
`e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67`.
Interoperability passed for 64 cases each with mlkem-native, liboqs,
PQClean and the Homebrew OpenSSL 3 and 4 builds. Native ASan and UBSan
and the four-thread test with 100 roundtrips per thread passed locally.

## Reproduction

The machine ran macOS 15.7.9 on arm64 with Apple Clang 17.0.0 and
`-O3 -mcpu=native` targeting `apple-m1`. Both runs used the same
[build configurations and methodology](../2026-12-25-arm-comparison/README.md#method)
as the original comparison. The optional baseline argument builds the
earlier product sources in a temporary directory with the same compiler,
cache policy, adapter and benchmark object as the optimized version.
The checkout remains unchanged. The host was unpinned and all samples
were retained. This comparison covers one host and three pinned ARM
implementations. The x86-64 release gates are separate.

From the repository root with Bash, Git, Apple Clang, CMake, Python 3.9+
and the pinned Lean toolchain installed, run the following commands.

```bash
make clean && make -j3 test test-product
./scripts/verify_simd_proofs.sh --neon-only
bash scripts/fetch_arm_comparators.sh
bash scripts/bench_arm64.sh --baseline 0fcb340
bash scripts/bench_arm64.sh --baseline 0fcb340
```

Recompute the statistics from the archived measurements with Python.

```bash
for csv in benchmarks/2026-12-25-arm-tuning/{pairs,repeat}.csv; do
  python3 -B scripts/report_arm64.py "$csv"
done
```

Both builds produced the same optimized executable SHA-256
`d5a2b32161fa9a80dd7e8ff59e3ae04a58cca188defbfaa9cb9d3cf09fa5d877`.
The baseline built in the comparison directory had SHA-256
`446fa5c333dc02e5aa82fae65f215ed358575de380ace658a6bf5ba79530810d`.
The three external binaries matched the
[previous executable digests](../2026-12-25-arm-comparison/README.md#executable-digests).
