# ML-KEM-768 on the hardened x86-64 product, 2027-01-01

**All 44 roundtrip comparisons passed on one Threadripper 7980X.**
The fixed-size API won 440 of 440 measured pairs. With key validation
on every call it won 437 of 440 pairs. The smallest checked speedup was
1.0952× over libjade on AVX2. Its 95% interval was 1.0232–1.1395×.
Native checked roundtrips were 1.9588× as fast as OpenSSL EVP and
2.1637× as fast as BoringSSL here.

| Raw data | Median local roundtrip across 220 runs | Roundtrip wins | Passed checks across all operations |
| --- | ---: | ---: | ---: |
| [Native fixed](native-core.log) | 12.24 µs | 220/220 | 44/44 |
| [AVX2 fixed](avx2-core.log) | 15.84 µs | 220/220 | 43/44 |
| [Native checked](native-checked.log) | 13.65 µs | 219/220 | 42/44 |
| [AVX2 checked](avx2-checked.log) | 17.90 µs | 218/220 | 36/44 |

## Roundtrip speedups

Each cell shows the geometric mean of paired comparator/local timings
and its 95% interval. The ten projects contributed eleven configurations.

| Comparator | Native fixed | AVX2 fixed | Native checked | AVX2 checked |
| --- | ---: | ---: | ---: | ---: |
| Kyber AVX2 | 1.3139× (1.2961–1.3306) | 1.2710× (1.2562–1.2869) | 1.1552× (1.1344–1.1749) | 1.1598× (1.1470–1.1748) |
| Kyber AVX2, matched flags | 1.3330× (1.3159–1.3457) | 1.2790× (1.2674–1.2901) | 1.1797× (1.1733–1.1857) | 1.1504× (1.1403–1.1603) |
| mlkem-native | 1.3663× (1.3533–1.3786) | 1.3176× (1.3099–1.3234) | 1.2014× (1.1204–1.2691) | 1.1833× (1.1677–1.1999) |
| PQClean AVX2 | 1.7970× (1.7583–1.8520) | 1.3224× (1.3139–1.3309) | 1.6011× (1.5830–1.6207) | 1.1560× (1.1089–1.1943) |
| liboqs | 1.6701× (1.6387–1.7016) | 1.5276× (1.5159–1.5394) | 1.5049× (1.4706–1.5342) | 1.3789× (1.3639–1.3926) |
| BoringSSL | 2.4186× (2.4063–2.4296) | 2.2143× (2.2007–2.2253) | 2.1637× (2.1450–2.1799) | 1.9919× (1.9795–2.0083) |
| libcrux 0.0.13 | 1.8447× (1.8049–1.8909) | 1.6859× (1.6751–1.6955) | 1.6443× (1.6346–1.6525) | 1.5614× (1.4906–1.6688) |
| libjade AVX2 | 1.6360× (1.6198–1.6532) | 1.2599× (1.2498–1.2724) | 1.4781× (1.4729–1.4834) | 1.0952× (1.0232–1.1395) |
| Botan | 3.8927× (3.7679–4.0107) | 2.8403× (2.8230–2.8593) | 3.4972× (3.4557–3.5321) | 2.5672× (2.5225–2.6192) |
| OpenSSL EVP | 2.1926× (2.1836–2.2008) | 1.6767× (1.6631–1.6887) | 1.9588× (1.9509–1.9666) | 1.4918× (1.4842–1.4979) |
| wolfSSL 5.9.6 | 1.8741× (1.8582–1.8895) | 1.3586× (1.3417–1.3753) | 1.7119× (1.6882–1.7376) | 1.2334× (1.2135–1.2531) |

## Operations that missed the gate

The overall result depends on workload. Eight individual comparisons
favored the other library with the whole interval below 1. Three intervals
included 1. The checked driver invokes the same key generator as the
fixed-size driver. Its AVX2 key-generation result against mlkem-native
shows the variability of separate sessions. The table includes all misses.

| Session | Comparator | Operation | Local median (ns) | Other median (ns) | Speedup (95% interval) |
| --- | --- | --- | ---: | ---: | ---: |
| [avx2-core](avx2-core.log) | OpenSSL EVP | encaps | 4134.72 | 3945.64 | 0.9561× (0.9480–0.9645) |
| [native-checked](native-checked.log) | Kyber AVX2 | decaps | 6329.26 | 6038.82 | 0.9583× (0.9422–0.9745) |
| [native-checked](native-checked.log) | Kyber AVX2, matched flags | decaps | 6320.12 | 6178.80 | 0.9772× (0.9684–0.9839) |
| [avx2-checked](avx2-checked.log) | Kyber AVX2 | decaps | 7456.56 | 7070.89 | 0.9559× (0.9451–0.9680) |
| [avx2-checked](avx2-checked.log) | Kyber AVX2, matched flags | decaps | 7695.20 | 7240.47 | 0.9414× (0.9272–0.9555) |
| [avx2-checked](avx2-checked.log) | mlkem-native | keygen | 6070.74 | 6455.53 | 0.9950× (0.9160–1.0641) |
| [avx2-checked](avx2-checked.log) | PQClean AVX2 | decaps | 8191.11 | 7947.49 | 0.9737× (0.9511–0.9956) |
| [avx2-checked](avx2-checked.log) | libjade AVX2 | decaps | 7610.49 | 8128.08 | 1.0488× (0.9906–1.0871) |
| [avx2-checked](avx2-checked.log) | OpenSSL EVP | encaps | 4593.27 | 4233.40 | 0.9216× (0.9158–0.9263) |
| [avx2-checked](avx2-checked.log) | OpenSSL EVP | decaps | 8204.48 | 7990.91 | 0.9663× (0.9550–0.9748) |
| [avx2-checked](avx2-checked.log) | wolfSSL 5.9.6 | decaps | 7723.16 | 7744.34 | 1.0106× (0.9908–1.0304) |

## AVX2 encapsulation and key import

The main comparison includes OpenSSL EVP with a loaded key. In a separate
repeat using the same AVX2 libcrypto archive for both policies, the
loaded-key median still favored OpenSSL. Both repeat intervals included 1.
When both sides took serialized keys on every call, OpenSSL also had to
import and release a key each time. The change in speedup reflects that
API cost. It cannot be attributed solely to the ML-KEM arithmetic.

| Local driver | OpenSSL input | Local median (ns) | OpenSSL median (ns) | Speedup (95% interval) |
| --- | --- | ---: | ---: | ---: |
| [Fixed](openssl-core.log) | Loaded | 4,253.64 | 4,049.29 | 0.9502× (0.9049–1.0032) |
| [Fixed](openssl-core.log) | Serialized | 4,333.58 | 14,600.04 | 3.2068× (3.0118–3.3526) |
| [Checked](openssl-checked.log) | Loaded | 4,367.85 | 4,040.83 | 0.9557× (0.9201–1.0106) |
| [Checked](openssl-checked.log) | Serialized | 4,314.24 | 14,009.11 | 3.2335× (3.2059–3.2607) |

Each repeat used 30 alternating pairs of 3,000 iterations after four
warmups. These supplemental results are excluded from the main table.
To repeat, set `OPENSSL_INSTALL_PREFIX` to the AVX2 installation with
`lib/libcrypto.a` and `include/openssl`. Run the AVX2 commands below with
`BENCH_SUITES=openssl_mlkem,openssl_mlkem_wire` and arguments `3000 30`.

## What was measured

One roundtrip generates a fresh key pair, encapsulates, decapsulates and
checks that both shared secrets match. Each local driver links the same
eight-function product within a profile. Internal caches are disabled.
The fixed-size driver takes validated inputs. The checked driver additionally
checks the encapsulation key, decapsulation key and input lengths on every
call. Both use the same key generator and deterministic test inputs.
Neither measures operating-system random generation.

The product sources are from `fe34a62`. The new test and benchmark drivers
are in this changeset. [Native](native-proof.log) and [AVX2](avx2-proof.log)
logs give the object and executable SHA-256 values. The fixed-size native
executable is byte-identical to the regular Clang native executable in the
[December hardening run](../2026-12-30-hardening/fenced.sha256).

The host was one AMD Ryzen Threadripper 7980X running Linux, with CPU 0
selected for timing. Clang 18.1.3 built the local product. The native
profile uses AVX-512 here. AVX2 uses the repository's x86-64-v3 flags with
AVX-512 disabled. The logs include compiler flags and comparator-specific
settings. wolfSSL used GCC 13.3.0 and libcrux used Rust 1.91.1.

Each main comparison uses four discarded warmup pairs, then 20 pairs with 1,200
iterations per timed loop, alternating which executable runs first.
Every measured pair is retained. Ratios above 1 favor baby-mlkem.
The intervals are individual 95% paired bootstrap intervals for geometric
mean speedups, using 20,000 resamples. They describe variation in this
session only. Each API has its own paired session. The comparator executable
hashes match across API policies within each profile.

Kyber appears with two compiler configurations. Drivers can differ in seed
counters, key import, allocation, validation and serialization costs.
In particular, OpenSSL EVP reuses an imported key for individual operations
and generates a key for each full roundtrip. Local calls take serialized
keys. The results describe these specific workloads and library revisions.

## Defensive implementation review

Three parallel reviews covered the API contract, proof and CI coverage,
and benchmark comparability. For each profile, both drivers linked the
same product object built from `fe34a62`.

- [Product tests](../../test_product.c) start every error case with
  nonzero output bytes. They check null pointers, short and long inputs,
  clearing of the other output when one is null, and guard bytes around
  partial clears. [Interoperability tests](../../scripts/test_openssl_interop.c)
  compare both APIs to OpenSSL on deterministic keys, ciphertexts and
  secrets, including the rejection secret.
- The input checks follow [FIPS 203 §§7.2–7.3](https://nvlpubs.nist.gov/nistpubs/fips/NIST.FIPS.203.pdf#page=45).
  The stored public-key hash check covers only part of the private key.
  It cannot authenticate the entire key. Callers must protect key integrity,
  supply fresh randomness and serialize calls unless using thread-local storage.
  A correctly sized ciphertext with a checked key returns success even
  on implicit rejection.
- [Functional checks](checks.log) include native, AVX2 and scalar Clang and
  GCC builds, 64 OpenSSL cases per build, bidirectional PQClean checks,
  four-thread smoke tests with thread-local storage and the SIMD proof driver.
  Both measured builds also passed 64 cases against the AVX2 OpenSSL
  archive from the supplemental comparison.
  The [sanitizer runs](sanitizers.log) covered scalar C with both compilers.
  [All 22 corpus outputs](corpus.log) matched the pinned 381,228 bytes.
- The [machine-code checks](../../proof/x86/README.md) now include both
  benchmarks. The API test and both timed links passed the regular trace
  checks. Both separately fenced benchmarks also reproduced the corpus.
  The timed products are the regular builds. The [trace proof](../../proof/x86/Trace.md)
  assumed 42 public results for native and 29 for the AVX2 comparison
  flags per regular link at `fe34a62`. The decision and rejection hash checks have
  narrower scopes. See [SECURITY.md](../../SECURITY.md) for the limits on
  timing, speculative execution, memory clearing and end-to-end correctness.
- The [report checker](../../scripts/verify_goal_speed_report.py) recomputes
  paired statistics, checks the execution order, rejects missing or
  duplicate measurements and compares local executable digests with the
  supplied reference. The comparison driver reads the effective local
  optimization flags from Make, including loop alignment.

## Recheck the evidence

Run `bash benchmarks/2027-01-01-checked-api/check.sh` from the repository
to reproduce the [176 operation checks](verify.log).
It checks both compiler profiles, compares each local digest with the
corresponding proof log and compares competitor digests across APIs.
The default gate requires a roundtrip ratio of medians of at least 1.05
and a lower interval bound above 1. Each individual operation needs a ratio
and lower bound of at least 1. The checker uses unrounded values. Expect
exit status 1 for the individual misses listed above. A malformed report,
digest mismatch or failure to reproduce a statistic returns 2.

The [short strict run](strict.log) passed both stages without retries.
It used two pairs of 600 iterations with one warmup and checked roundtrip
medians only. The [standard](strict-standard.log) and [upstream](strict-upstream.log)
reports record each stage. The second stage checked upstream revisions,
the pinned libjade inputs, the latest libcrux version and wolfSSL release.
The four longer sessions then reused these [source revisions](revisions.txt)
and the [updated Rust lockfile](Cargo.lock) with updates disabled.
Temporary paths in the strict and proof logs are abbreviated.

## Separate workspace check

The [matrix sampling changes](../2027-01-01-matrix/README.md) in `a6955b5`
changed the product during measurement. A [short native run](workspace-standard.log)
with the updated `baby-mlkem.c` (SHA-256
`68538aec0fe2656e5488de06ef82b1b13a66c50acee160b25b4d8712b98cf7ab`)
passed all eleven fixed-size roundtrip comparisons using the same native
comparator binaries. This run used two pairs of 600 iterations and one
warmup. The [native](workspace-native.log) and [AVX2](workspace-avx2.log)
checks include the product tests, OpenSSL interoperability and x86 checks.
The updated regular links have 33 public result assumptions for native and
26 for AVX2. The 22 builds reproduced the same [corpus](corpus.log).
The tables above use the earlier product at `fe34a62` throughout.

## Repeat the measurements

Use a disposable checkout containing this benchmark driver. To reproduce
the measured revision if the implementation has since changed, restore
its product sources in that disposable checkout from `fe34a62`. Use the
[comparison dependencies](../2026-12-21-speed/README.md#repeat-with-the-recorded-sources)
and [pinned Lean version](../2026-12-13-simd-proof-pilot/lean-toolchain).
Run the following in Bash from the repository root.

```bash
set -eo pipefail
b=benchmarks/2027-01-01-checked-api
w=$(mktemp -d)
mkdir "$w/src"
cp benchmarks/2026-12-21-speed/prepare.sh "$b/revisions.txt" "$b/Cargo.lock" "$w/"
bash "$w/prepare.sh" "$w/src"
source "$w/src/paths.sh"
source scripts/goal_speed_profile.sh
export C_COMPILER=clang CC=clang PIN_CPU=0 UPDATE_REPOS=0
export WOLFSSL_BUILD_JOBS=48 OPENSSL_BUILD_JOBS=64 BUILD_JOBS=48
export WARMUP_RUNS=4 STATS_MODE=median SKIP_LOCAL_BUILD=1 BOOTSTRAP_SAMPLES=20000
for api in core checked; do
  for profile in native avx2; do (
    goal_speed_configure_profile "$profile" clang
    make clean && make test
    make test-product bench-product bench-checked product-size
    make verify-x86-decision verify-x86-keccak verify-x86-path test-x86-fenced
    sha256sum bench_productc bench_checkedc baby_mlkem768_product.o
    export LOCAL_BENCH_BIN=./bench_productc
    if [[ $api == checked ]]; then export LOCAL_BENCH_BIN=./bench_checkedc; fi
    export LOCAL_ROUNDTRIP_METRIC="mlkem_roundtrip_${api}_ns_per_op"
    ./scripts/bench_compare_all_stats.sh 1200 20 > "$w/$profile-$api.log"
  ); done
done
```

The archived long reports also include the profile, compiler versions,
host, UTC start time and the AVX-512 audit marker before the driver output.
The AVX2 object passed checks for the absence of ZMM registers, mask
registers and AVX-512 symbols. Use the [strict command](../../README.md#verification-gates)
with fresh tracking branches to repeat the short comparison against current
upstream sources.
