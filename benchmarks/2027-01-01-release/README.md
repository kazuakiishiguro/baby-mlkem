# ML-KEM-768 release measurements, 2027-01-01

The measured source is `1091efc6e37bf7d2dba54ff7f1acb1b5eebab616`.
These results cover one AMD Ryzen Threadripper 7980X running Linux
6.8.0-163-generic with Clang 18.1.3. The native builds enable AVX-512.
The AVX2 builds use the [comparison profile](../../scripts/goal_speed_profile.sh)
with AVX-512 disabled. The product objects have internal caches disabled.

## Fixed-size API against v1.0.9

The [driver](compare.sh) builds v1.0.9, the [forward NTT update](../2027-01-01-forward-ntt/README.md)
at `7223118` and the release. The fixed-size benchmark harness objects
are identical within each profile. The v1.0.9 API test object linked
and ran against both updated products. All six binaries emitted the
same 381,228 bytes with SHA-256
`e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67`.

Each comparison starts with four warmup pairs followed by 30 alternating
pairs of 3,000 iterations on each of logical CPUs 0 and 6. Each timed
roundtrip includes key generation, encapsulation and decapsulation in
one loop. The [raw timings](pairs.csv) and [summary](pairs.txt)
include all operations. A speedup above one favors the release.
Intervals use 20,000 bootstrap resamples of paired ratios.

| Profile | CPU | Reference | Encapsulation speedup (95% CI) | Roundtrip speedup (95% CI) |
| --- | ---: | --- | ---: | ---: |
| AVX2 | 0 | v1.0.9 | 0.9821× (0.9735–0.9896) | 0.9928× (0.9850–0.9991) |
| AVX2 | 6 | v1.0.9 | 0.9880× (0.9827–0.9947) | 1.0008× (0.9962–1.0054) |
| Native | 0 | v1.0.9 | 0.9859× (0.9794–0.9921) | 1.0016× (0.9973–1.0054) |
| Native | 6 | v1.0.9 | 0.9887× (0.9777–0.9987) | 1.0076× (1.0036–1.0117) |
| AVX2 | 0 | `7223118` | 1.0205× (1.0121–1.0291) | 1.0078× (1.0013–1.0164) |
| AVX2 | 6 | `7223118` | 1.0228× (1.0180–1.0283) | 1.0035× (0.9998–1.0072) |

Relative to `7223118`, the final AVX2 change reduced encapsulation time
by 2.0–2.2%. Relative to v1.0.9, encapsulation still took 1.2–1.8%
longer on AVX2 and 1.1–1.4% longer on native. The AVX2 roundtrip took
0.7% longer on CPU 0. On CPU 6 its interval included parity. These time
changes use the reciprocals of the paired geometric mean speedups.

An [earlier run](concurrent.txt) overlapped with QEMU tests and
report verification. On CPU 0 its AVX2 encapsulation median exceeded
6 µs. The [original pairs](concurrent.csv) are recorded separately.

## Comparisons with ten projects

Each row includes eleven configurations with four warmups and 20
alternating pairs of 1,200 iterations per configuration. The two Kyber
builds use different compiler flags. See the [input policies](../2027-01-01-checked-api/README.md)
for differences in key import and validation. The speedup range is the
range of paired geometric means across the eleven configurations.
Other work, including tests and builds, ran on the same host.

| Raw data | CPU | Roundtrip pairs won | Speedup range | Checks passed |
| --- | ---: | ---: | ---: | ---: |
| [Native fixed-size](native-core.log) | 0 | 220/220 | 1.3662–4.0487× | 44/44 |
| [Native checked](native-checked.log) | 0 | 220/220 | 1.2272–3.5429× | 43/44 |
| [AVX2 fixed-size](avx2-core.log) | 6 | 218/220 | 1.2780–2.8756× | 43/44 |
| [AVX2 checked](avx2-checked.log) | 6 | 216/220 | 1.1025–2.5969× | 38/44 |

All 44 roundtrip comparisons passed. The smallest paired geometric
mean speedup was 1.1025× against Kyber with matched flags on checked
AVX2 (95% interval 1.0546–1.1453×). Each roundtrip requires a ratio of
medians of at least 1.05 and a lower 95% endpoint above 1. Individual
operations require both values to reach 1 before rounding.

Of the [176 total checks](results.txt), 168 passed. The eight misses
include two where the median favored this product but the interval
extended below 1.

| Profile | API | Comparator | Operation | Ratio of medians | Lower 95% endpoint |
| --- | --- | --- | --- | ---: | ---: |
| Native | Checked | Kyber upstream | Decapsulation | 1.0117 | 0.9944 |
| AVX2 | Fixed-size | OpenSSL | Encapsulation | 0.9640 | 0.9586 |
| AVX2 | Checked | Kyber upstream | Decapsulation | 0.9449 | 0.9615 |
| AVX2 | Checked | Kyber matched flags | Decapsulation | 0.8873 | 0.8962 |
| AVX2 | Checked | PQClean | Decapsulation | 0.9964 | 0.9855 |
| AVX2 | Checked | OpenSSL | Encapsulation | 0.9459 | 0.8782 |
| AVX2 | Checked | OpenSSL | Decapsulation | 0.9800 | 0.9481 |
| AVX2 | Checked | wolfSSL | Decapsulation | 1.0234 | 0.9948 |

The separate [standard](standard.log), [latest](latest.log) and
[two-stage strict](strict.log) gates passed all eleven labels on
CPU 0 with 600 iterations and two runs per stage. These gates use
native fixed-size roundtrips and a 1.000× threshold.

## Correctness and scope

The [AVX2](avx2-proof.log) and [native](native-proof.log) logs record
product and benchmark hashes, linked checks and cleanup counts. The
native measurements preceded the final AVX2 change. Rebuilding with
that change produced byte-identical native product and benchmark files.

The nine four-lane permutations for the public key hash and matrix
now reuse a 960-byte workspace. A single wipe replaces 18 per call.
The [linked test](../../proof/x86/test_cleanup.c) exercises both
encapsulation APIs, so it observes 166 clear events across nine calls,
down from 200. Secret-bearing permutations retain their per-call wipes.
The source test compares the combined operation against a separate hash
and nine matrix entries for each of 256 inputs.

The [validation summary](validation.log) records nine x86-64 builds
and three AArch64 builds under QEMU. All twelve emitted the same corpus.
The cross builds used GCC with `-march=armv8-a` for scalar and NEON,
adding `-DMLKEM_DISABLE_NEON` for scalar, and `-march=armv8.2-a+sha3`
for SHA3. QEMU provided functional checks only.

Both x86 profiles passed bidirectional interoperability tests against
PQClean. The default and AVX2 source tests passed with AddressSanitizer
and UBSan. The default fuzzing job ran for 61 seconds. The Lean checks,
NTT instruction checks and four-thread smoke test also passed.

The [security checklist](../../SECURITY.md) describes the limits of
these checks. The results apply to the recorded binaries and host.
They establish neither hardware timing independence nor FIPS validation.

## Reproduction

Run these commands from the repository root at the release revision.
Rebuilding requires the v1.0.9 tag and the history through `7223118`.

```sh
d=benchmarks/2027-01-01-release
bash "$d/check.sh" --reproduce
bash "$d/compare.sh" > /tmp/baby-release-pairs.csv
python3 -B "$d/summary.py" /tmp/baby-release-pairs.csv
```

Running `check.sh` without arguments applies the performance thresholds
and exits with status 1 for the eight misses. The reproduction mode
checks the recorded decisions and paired statistics. See the
[comparison procedure](../2027-01-01-product-assurance/README.md#reproduction)
for the longer eleven-configuration runs. Use the CPU pins above.
