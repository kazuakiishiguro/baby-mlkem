# Cost of ML-KEM-768 security changes

The [security checklist](../../SECURITY.md) describes the controls and the
limits of the evidence. This run compares the product built at `d9e9cd5`
with the product after the changes. The workload is the ordinary successful
roundtrip. It measures throughput and provides no side-channel guarantee.

| Profile | Before median (ns) | After median (ns) | Change | Before code + read-only (bytes) | After (bytes) |
| --- | ---: | ---: | ---: | ---: | ---: |
| Native | 11,822.07 | 12,105.68 | +2.40% | 51,201 | 53,080 |
| AVX2 | 15,477.08 | 15,800.13 | +2.09% | 41,776 | 42,708 |

Writable data stayed at 18,004 bytes for native and 26,596 for AVX2. Both
objects now require `memcpy` and `memset`. The native build previously
required only `memcpy`. External performance gates were last measured
[before these changes](../2026-12-29-x86-regression/README.md).

## Method

On Linux x86-64, AMD Ryzen Threadripper 7980X, Clang 18.1.3, use separate
directories for the two builds. For each profile, run the following in
both directories, setting the architecture flags to `-march=native` or
`-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f`.

```sh
make clean
make bench-product CC=clang ARCH_CFLAGS="$flags"
./scripts/measure_product_size.sh
nm -u baby_mlkem768_product.o
taskset -c 0 ./bench_productc 3000
```

Alternate which binary runs first in each pair, starting with the earlier
build. Discard four warmup pairs and retain the next 20 pairs per profile.
[All 40 pairs](roundtrip.csv) give `mlkem_roundtrip_core_ns_per_op`. The
change is 100 times the ratio of after and before medians minus 100.
This single-host observation can vary with CPU load and compiler version.

| Benchmark executable | SHA-256 |
| --- | --- |
| Native before | `0d694493d0f4a39b6974c519a8ea9e0df26ff1bb07ab4811f32af8c046383c79` |
| Native after | `f948da461a25eaa40873fcfb2b23e39802ed71bff84281db1ab35cf38074b064` |
| AVX2 before | `6f0992752708cf90d805f3ec67a085d013150c02ba1c91fac85c814e166fca62` |
| AVX2 after | `929fed58663c1e315b22a7e1a4a73519b332dddfc8a71997419551c17d997917` |

## Local checks

- Clang and GCC passed the core and linked product tests for native, AVX2
  and scalar x86-64. The 16 corpus builds reproduced the pinned digest.
- AArch64 GCC under QEMU passed scalar, NEON and SHA3 tests, including the
  linked product and the corpus. These checks exercise functional behavior.
- OpenSSL interoperability passed 64 cases per x86-64 product profile
  tested with Clang, native and AVX2.
- The scalar Clang sanitizer suite, NTT root check, AVX2 instruction
  pattern check and four-thread roundtrips with Clang and GCC passed.
- The verification driver checked 140 declarations across 22 proof
  modules, including the 11 new rejection and arithmetic theorems.

## Checked API follow-up

The measurements above end at `9689b73`. The subsequent checked API adds
five public functions. The sizes below include code and read-only data
on the same host. Build `make clean` followed by
`make product baby_mlkem768_benchmark.o` with the compiler and flags for
each profile. Run `scripts/measure_product_size.sh` on each object.

| Compiler | Profile | Full product, 8 functions (bytes) | Comparison, 3 functions (bytes) |
| --- | --- | ---: | ---: |
| Clang 18 | Native | 54,201 | 53,104 |
| Clang 18 | AVX2 | 43,587 | 42,777 |
| GCC 13 | Native | 62,034 | 61,618 |
| GCC 13 | AVX2 | 53,677 | 51,376 |

`baby_mlkem768_product.o` is the full API. The size comparison builds
`baby_mlkem768_benchmark.o` from a separate translation unit with the
additional exports disabled. Both artifacts emitted the pinned 381,228-byte
corpus in all four configurations. Each full build passed 64 OpenSSL
interoperability cases. These measurements do not update the speed results
or external rankings.

The linked tests include ACVP key checks 126–145, all 768 coefficient
positions, digest and length checks, output clearing and implicit rejection.
They passed on the three x86-64 profiles with GCC and Clang and on the
three AArch64 profiles with GCC under QEMU. Both local sanitizer suites
passed. The Lean driver checked 150 theorem declarations in 23 modules
and matched the new decision fixtures with both C compilers. See the
[security checklist](../../SECURITY.md) for the proof assumptions.

## x86 SIMD decision

The [decision leaf](../../proof/x86/README.md) is part of the ordinary
eight-function product. Both builds below include the checked API and
the same API boundary fences. The baseline uses the C comparison and
selection helpers. The change combines the fixed-size comparison and
selection in a single SIMD function and derives the rejection key before
the comparison.

On the Threadripper 7980X with Ubuntu Clang 18.1.3, the median times
were as follows. Times are nanoseconds per operation, rounded to the
nearest nanosecond. Changes use the unrounded medians. Size is code plus
read-only data in the eight-function object.

| Profile | Pairs | Decapsulation before → after | Change | Roundtrip before → after | Change | Bytes before → after |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| AVX2 comparison flags | 20 | 6,395 → 5,775 | −9.70% | 16,421 → 15,783 | −3.89% | 43,612 → 44,276 |
| Native AVX-512 | 20 | 4,392 → 4,336 | −1.27% | 12,111 → 12,081 | −0.25% | 54,229 → 54,350 |
| x86-64-v3 | 40 | 6,377 → 5,746 | −9.90% | 16,356 → 15,742 | −3.75% | 44,164 → 44,828 |
| x86-64-v4 | 40 | 4,506 → 4,408 | −2.17% | 12,415 → 12,321 | −0.76% | 51,756 → 51,872 |

The [raw pairs](decision.csv) and [executable digests](decision.sha256)
cover every measured pair. Each session starts with four discarded
warmup pairs, then alternates baseline first and changed build first
for 20 pairs. The v3 and v4 rows pool two sessions each. CPU 0 ran
3,000 iterations per invocation. The columns use the core decapsulation
and roundtrip metrics. Native roundtrips improved in 13 of 20 pairs.
Treat small changes as inconclusive. These throughput results on one
host establish neither timing independence nor a new external ranking.

To reproduce the binaries from the current tree, use the commands below
with each of the four flag sets. The empty Make variable disables only
the new decision leaf. The rebuilt baseline matched the original
pre-change executable digest for v3, v4 and native.

```sh
flags="-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f"
# Other profiles use -march=native, -march=x86-64-v3 or -march=x86-64-v4.
make clean
make bench-product product-size CC=clang ARCH_CFLAGS="$flags" X86_DECISION_PROFILE=
cp bench_productc before
make clean
make bench-product product-size verify-x86-decision CC=clang ARCH_CFLAGS="$flags"
cp bench_productc after
taskset -c 0 ./before 3000
taskset -c 0 ./after 3000
```

Both compilers (Clang 18.1.3 and GCC 13.3.0) passed the v3 and v4
machine-code checks, all 8,704 single-bit input changes and equality,
the linked product tests and 64 OpenSSL interoperability cases per
build. The cross-path corpus still matched in all 16 configurations.

## AVX-512VL single-state Keccak

The [permutation check](../../proof/x86/README.md#avx-512vl-keccak-f1600)
passed for the v4 product, size comparison object and both executables
with each compiler. The normalized image includes the wrapper, the
called core and its 192 bytes of round constants. Its digest was identical
across all four files for a given assembler.

| Compiler | Normalized Keccak SHA-256 |
| --- | --- |
| Clang 18.1.3 | `d3de95394750cf31803b2a358b2ee8f492fe9e01b5a7b815b8b2404de2997b11` |
| GCC 13.3.0 | `6750ae1ecf7d1f539521c7f3f3c26c07fadfc99b6bd6f019a7a0fda4cb51caf3` |

Rebuilding the same four files for both compilers on v3 and v4 gave
unchanged file digests relative to `5e78589` in all 16 comparisons.
The Clang v4 benchmark checked by Lean matches the measured
[`after-v4` executable](decision.sha256). This proof update adds no
instructions to the benchmark or product.

## x86 product trace and fence cost

The [whole-product checker](../../proof/x86/Trace.md) checked the
eight-function object in both linked executables. GCC 13.3.0 and Clang
18.1.3 passed the v3 and v4 [rejection hash checks](../../proof/x86/README.md#compiled-shake256-caller)
for all four regular artifacts per build. The regular object and
executable digests remain unchanged from `5e78589`. The separately
fenced products passed the API tests and matched the 381,228-byte corpus.

Each pair of counts lists the regular and fenced values in that order.
Instruction counts exclude padding inserted between product sections
by the final linker. A public postcondition is an assumption about the
indicated register result of a load or call. This table records the
original checker at `d7b2a50`, including frame restores.
Each build produced the same counts in the API test and benchmark links.

| Build | Product instructions | Public postconditions | Transfers | LFENCE instructions |
| --- | ---: | ---: | ---: | ---: |
| Clang v3 | 6,928 / 7,413 | 49 / 49 | 297 / 297 | 11 / 455 |
| Clang v4 | 7,207 / 7,685 | 65 / 65 | 314 / 314 | 12 / 487 |
| GCC v3 | 9,147 / 9,868 | 124 / 124 | 492 / 492 | 13 / 784 |
| GCC v4 | 10,262 / 10,725 | 98 / 97 | 465 / 462 | 13 / 741 |
| Clang native | 7,524 / 7,962 | 81 / 81 | 294 / 294 | 12 / 448 |

The [100 pairs](fenced.csv) and [executable hashes](fenced.sha256) use
the Threadripper 7980X, CPU 0, 3,000 iterations per invocation, four
discarded warmup pairs and 20 alternating pairs per configuration.
The table gives median core roundtrip nanoseconds. Each row measures
the complete build configuration. The fenced GCC build also disables LTO.

| Build | Regular | Fenced | Change |
| --- | ---: | ---: | ---: |
| Clang v3 | 15,710 | 36,882 | +134.77% |
| Clang v4 | 12,236 | 28,281 | +131.12% |
| GCC v3 | 16,433 | 41,965 | +155.37% |
| GCC v4 | 12,423 | 29,022 | +133.61% |
| Clang native | 12,022 | 27,317 | +127.24% |

To repeat a row, run `make clean`, then `make verify-x86-path test-x86-fenced`
with matching `CC` and `ARCH_CFLAGS`. Run `taskset -c 0 ./bench_productc 3000`
and the corresponding `bench_productc` under the printed fenced evidence
directory. These measurements quantify throughput on one host. Hardware
timing independence and comparative rankings require separate evidence.

### Stack tracking in the x86 trace checker

The [v2 checker](../../proof/x86/Trace.md#local-stack-words) at `da2b06d` distinguishes
the stack pointer computed by `leave` from the saved frame pointer and
tracks selected local words through the linked code. Each pair below gives
the regular and fenced counts per executable. The old and new checks used
the same 20 executables. Entry requirements were identical. Every remaining
public result was already present at the same instruction in the old report.

| Build | Original public results | Remaining public results | Derived stack words | Removed `leave` sites |
| --- | ---: | ---: | ---: | ---: |
| Clang v3 | 49 / 49 | 46 / 46 | 3 / 3 | 0 / 0 |
| Clang v4 | 65 / 65 | 61 / 61 | 3 / 3 | 1 / 1 |
| GCC v3 | 124 / 124 | 120 / 120 | 0 / 0 | 4 / 4 |
| GCC v4 | 98 / 97 | 92 / 92 | 0 / 0 | 6 / 5 |
| Clang native | 81 / 81 | 68 / 68 | 12 / 12 | 1 / 1 |

Clang native supplied four immediate push/pop pairs and eight matrix
pointer reloads. The latter depend on the output bounds and private
frames of two matrix helpers at eight call sites per link. Each
`*.policy` report lists these separately as `frame-contract` entries.
The remaining public result counts exclude those bounds assumptions.
All ten [benchmark hashes](fenced.sha256) matched. This update changed
the verification tools only and uses the original timing measurements.

### Matrix parser returns and output bounds

The [v3 certificate](../../proof/x86/Trace.md#matrix-parser-results) derives
the matrix parser results from its completed executions. The counts below
are per executable and match across the API test, benchmark, regular and
fenced links. A parser call can have a checked result even if its caller
does not use that result for a modeled observation.

| Build | v2 public results | v3 public results | Checked parser calls | Removed call assumptions | Calls checked for output bounds |
| --- | ---: | ---: | ---: | ---: | ---: |
| Clang v3 | 46 | 37 | 9 | 9 | 0 |
| Clang v4 | 61 | 50 | 13 | 11 | 0 |
| GCC v3 | 120 | 113 | 9 | 7 | 0 |
| GCC v4 | 92 | 85 | 8 | 7 | 0 |
| Clang native | 68 | 55 | 13 | 11 | 9 |

Clang native also discharged two comparisons of counters saved on the
stack. Its `bounded-call` records cover one stream producer and eight
parser calls. The other builds had no stack words whose derivation used
these checks. The output checks run in the Python translator. Lean
checks return agreement and register and stack dependencies.

All 20 links passed with unchanged entry requirements. Every remaining
public result matched a v2 obligation at the same instruction. The ten
[benchmark digests](fenced.sha256) matched the original measurements.

### Linked constants and matrix inputs

On January 1, 2027 the [matrix input checks](../../proof/x86/Trace.md#read-only-constants-and-matrix-inputs)
passed for the same 20 linked executables. Their SHA-256 digests and
public entry requirements were unchanged. Each removed public result
corresponded to a recorded read-only operand. Counts are per executable
and match in the regular and fenced test and benchmark links.

| Build | Before binding | Remaining public results | Read-only operands | Seed addresses traced | Eight-lane producers | Initial parser calls traced |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Clang v3 | 37 | 29 | 8 | 0 | 0 | 0 |
| Clang v4 | 50 | 39 | 11 | 2 | 1 | 0 |
| GCC v3 | 113 | 110 | 3 | 0 | 0 | 0 |
| GCC v4 | 85 | 83 | 2 | 2 | 1 | 0 |
| Clang native | 55 | 42 | 13 | 2 | 1 | 8 |

The Clang znver4 verification build reproduced the native links on this
host. The producer writes 4,032 bytes of stream data. Each of the
eight initial parser calls receives a 504-byte buffer. The same
parser has additional callers, so the global trace policy still lists
its public input loads. The v3 schedules use different matrix kernels.
This verification update adds no new timing measurements.
