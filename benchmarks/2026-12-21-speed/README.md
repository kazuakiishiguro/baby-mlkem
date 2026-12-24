# ML-KEM-768 speed measurements, 2026-12-21

The product code is from `v1.0.8` (`af6661b`). Use the scripts in the
revision containing this record. On one AMD Ryzen Threadripper 7980X,
baby-mlkem had the lower roundtrip time in all 220 pairs per profile.
The [encapsulation follow-up](../2026-12-21-encapsulation/README.md)
repeats the AVX2 measurements after the optimization. The native executable
remained byte-identical.

| Report | Roundtrip pairs won | Passing checks | Closest roundtrip competitor |
| --- | ---: | ---: | --- |
| [Native](native.log) | 220/220 | 44/44 | Kyber AVX2, 1.3500x (95% CI 1.3376–1.3633) |
| [AVX2](avx2.log) | 220/220 | 43/44 | libjade, 1.2224x (95% CI 1.2135–1.2311) |

The [short gates](gates.log) passed for all eleven configurations on the
first attempt in each stage. They check the native roundtrip only.
The longer AVX2 report **fails** the individual encapsulation check against
OpenSSL EVP. The median was 4,341.98 ns locally and 4,077.55 ns for OpenSSL.
All 20 pairs favored OpenSSL. The geometric mean ratio was 0.9347x
(95% CI 0.9218–0.9461). In AVX2 key generation against libjade the local
product won 17/20 pairs and passed the statistical check.

### OpenSSL encapsulation with a loaded key and a serialized key

The [AVX2 follow-up](openssl-avx2.log) ran both OpenSSL interfaces at
`9f08dad1`. The local executable and the default OpenSSL executable have
the same SHA-256 digests as in the original AVX2 report.

| OpenSSL input | Local median | OpenSSL median | Paired speedup (95% CI) | Local wins |
| --- | ---: | ---: | ---: | ---: |
| Loaded `EVP_PKEY` | 4,339.85 ns | 4,078.37 ns | 0.9412x (0.9276–0.9561) | 2/20 |
| Serialized public key | 4,341.68 ns | 13,846.98 ns | 3.1857x (3.1457–3.2290) | 20/20 |

The optional `openssl_mlkem_wire` suite includes public key import and
cleanup on every call using the [existing adapter](../../scripts/goal_size_openssl_adapter.c).
The two timings cover different API workloads. The standard comparison
continues to use the faster loaded-key path. The follow-up contributes
no samples to either eleven-configuration report.

## Scope and method

- Linux 6.8.0-124-generic, x86-64, one process at a time pinned to logical
  CPU 0. Both profiles ran on the same host. The native product uses
  `-march=native` with AVX-512. The AVX2 product uses `-march=x86-64-v3`
  and `-mno-avx512f`. Its disassembly contained no EVEX instructions.
- Clang 18.1.3, Rust 1.91.1 for libcrux, GCC 13.3.0 for wolfSSL with Intel
  assembly. The separate wolfSSL smoke test checks six ACVP cases, invalid
  ciphertext handling and the actual assembly path for all three operations.
  The timed executable has no dispatch instrumentation.
- The local benchmark links the product with internal caches disabled.
  A roundtrip generates a fresh key, encapsulates, decapsulates a valid
  ciphertext and checks the shared secret. The harness supplies deterministic
  inputs. These are single-request measurements. TLS, system randomness,
  multithread throughput and other processors are outside this comparison.
- The interfaces have different costs. For separate encapsulation and
  decapsulation timings, OpenSSL uses a loaded `EVP_PKEY` and creates an
  operation context for each call. The local product takes serialized keys.
  Botan and wolfSSL rebuild key objects from those bytes per call. Kyber
  uses two sets of compiler flags. The PQClean row uses its AVX2 path.
- Each configuration reuses the same two binaries for four warmup pairs and
  20 measured pairs. The first pair starts with baby-mlkem. Order alternates
  independently during warmup and measurement. Raw `run=` rows record
  local/comparator nanoseconds per operation over 600 iterations, regardless
  of order. Executable digests identify the builds used during this run.
- The [main table](../../README.md#verified-results) uses the geometric mean
  of comparator/local ratios. The percentile intervals use 20,000 paired
  bootstrap resamples per operation with deterministic seeds in
  [paired_benchmark_stats.py](../../scripts/paired_benchmark_stats.py).
  The intervals describe variation on this host.
- The short gates use one warmup and two measured pairs, requiring a ratio
  of medians of at least 1 before display rounding. The long report checker
  requires at least 1.05 for roundtrip with the lower confidence bound above
  1. Individual operations require a ratio and lower bound of at least 1.
  No threshold was relaxed for the AVX2 result.

## Check the archived reports

Run these commands in Bash from the repository root. The second check
returns status 1 and names `openssl_mlkem.encaps`.

```bash
b=benchmarks/2026-12-21-speed
source scripts/benchmark_suites.sh
python3 -B scripts/verify_goal_speed_report.py "$b/native.log" --expected-suites "$DEFAULT_BENCH_SUITES"
python3 -B scripts/verify_goal_speed_report.py "$b/avx2.log" --expected-suites "$DEFAULT_BENCH_SUITES"
```

## Repeat with the recorded sources

Use a disposable build tree. The setup script clones the eight Git projects
in [revisions.txt](revisions.txt) and installs the [Cargo lockfile](Cargo.lock)
for libcrux 0.0.13. The wolfSSL script downloads `v5.9.6-stable` and checks
its SHA-256. Set `WOLFSSL_ARCHIVE` to use a local copy of the same GitHub
source tarball. The builders need Bash, Git, curl, Python 3, CMake, Make,
Perl, Autotools, libtool, ripgrep, GNU binutils, taskset, GCC, Clang with
C++ headers, Rust and Cargo with a writable cache.

```bash
set -eo pipefail
b=benchmarks/2026-12-21-speed
w=$(mktemp -d)
"$b/prepare.sh" "$w"
source "$w/paths.sh"
export LIBJADE_RELEASE_TAG="$(git -C "$LIBJADE_DIST_ROOT" rev-parse HEAD)"
export PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0 WOLFSSL_BUILD_JOBS=48
make clean && make test
make test-product
./scripts/verify_world_fastest.sh 600 2
WARMUP_RUNS=4 STATS_MODE=median ./scripts/bench_compare_all_stats.sh 600 20 > "$w/reports/native.log"
(
  source scripts/goal_speed_profile.sh
  goal_speed_configure_profile avx2 clang
  make clean
  make bench-product CC=clang
  export SKIP_LOCAL_BUILD=1 WARMUP_RUNS=4 STATS_MODE=median
  ./scripts/bench_compare_all_stats.sh 600 20 > "$w/reports/avx2.log"
  BENCH_SUITES=openssl_mlkem,openssl_mlkem_wire \
    ./scripts/bench_compare_all_stats.sh 600 20 > "$w/reports/openssl-avx2.log"
)
```

## Refresh against upstream

These commands use live sources and may change the checkouts and dependency
lock. Use clean tracking branches when the recorded commits have moved off
the upstream tips. An upstream change to a pinned source may require a new
review of its version and checksums.

```bash
unset LIBJADE_RELEASE_TAG
UPDATE_REPOS=1 MAX_RETRIES=2 RETRY_LABELS=kyber_upstream_avx2,kyber_upstream_avx2_fair \
  ./scripts/verify_world_fastest.sh 600 2
./scripts/verify_world_fastest_strict.sh 600 2
```

The [gate log](gates.log) includes the driver summaries, source identifiers
and raw timing pairs. The strict check ran twice, including once after
adding the upstream HEAD check for Botan. The initial standard run preceded
the Cargo refresh.
The archived lockfile corresponds to the subsequent upstream, strict and
long comparisons. The long runs kept those checkouts fixed with
`UPDATE_REPOS=0`. An `unchecked` upstream marker in those reports indicates
that no new network lookup occurred. The libjade assembly, header and Jasmin
source hashes are verified in both modes. Temporary path names have been
omitted from the gate summaries and the local executable path in the long
reports is relative to the repository root.
