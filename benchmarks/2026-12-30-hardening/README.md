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
