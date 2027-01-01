# baby-mlkem

An ML-KEM-768 (FIPS 203) implementation written from scratch. The default
core in `baby-mlkem.c` needs no external cryptographic library.
The current x86-64 Clang product builds require `memcpy` and `memset`
for both AVX-512 and AVX2 in a freestanding image.

**Experimental.** Read the [security checklist](SECURITY.md) before use.
Use the [checked API](#using-it) for externally supplied keys. The
default builds have no whole-binary constant-time guarantee. A separate
[AArch64 profile](proof/aarch64/README.md) checks instruction and address
traces under explicit assumptions. Physical side channels remain out of scope.

Compiler flags select the implementation at build time.

| Profile | Flags | Notes |
| --- | --- | --- |
| scalar | no AVX2 and `-DMLKEM_DISABLE_NEON` on AArch64 | portable C reference path |
| AArch64 NEON | `-march=armv8-a` | vector NTT, polynomial products, sampling and wire encoding |
| AArch64 native | `-mcpu=native` (default on Linux and macOS) | adds single-stream and paired Keccak on SHA3-capable targets |
| AVX2-only | `-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f` | runs on any AVX2 x86-64 |
| x86-64 native | `-march=native` | AVX-512 (VL/BW/VBMI/VBMI2, optional VNNI) |

Use `-march=armv8-a` for an AArch64 binary that must run without the SHA3
extension. There is no runtime CPU dispatch. RISC-V uses the scalar path.

## Verified results

### v1.1.0 on x86-64 (2027-01-01)

On one AMD Ryzen Threadripper 7980X, all 44 roundtrip comparisons
passed across eleven configurations from ten projects. Each comparison
used 20 alternating pairs of 1,200 iterations. The table gives the
range of paired geometric mean speedups and counts individual pairs won.

| Input policy | Native (AVX-512) | AVX2 | Roundtrip pairs won |
| --- | ---: | ---: | ---: |
| Prevalidated keys | 1.37–4.05× | 1.28–2.88× | 438/440 |
| Checked on every call | 1.23–3.54× | 1.10–2.60× | 436/440 |

In total, **168 of 176 checks passed**. The eight misses were in
encapsulation or decapsulation. Against v1.0.9, fixed-size encapsulation
took 1.2–1.8% longer on AVX2 and 1.1–1.4% longer on native. Roundtrip
times were within 0.8% on both logical CPUs tested. The [release report](benchmarks/2027-01-01-release/README.md)
lists each miss and includes the raw measurements.
The [forward NTT study](benchmarks/2027-01-01-forward-ntt/README.md)
measures the transform and 12-bit encoding separately.

### Earlier checked and fixed-size API results at `dbf597d` (2027-01-01)

On one AMD Ryzen Threadripper 7980X, the product at `dbf597d` completed
ML-KEM-768 roundtrips faster than all eleven configurations from ten
projects, including when validating keys on each call. Each comparison
uses 20 alternating pairs of 1,200 iterations. The table shows the range
of paired geometric mean speedups across configurations.

| Input policy | Native (AVX-512) | AVX2 | Roundtrip pairs won |
| --- | ---: | ---: | ---: |
| Prevalidated keys | 1.30–3.94× | 1.25–2.84× | 440/440 |
| Checked on every call | 1.20–3.53× | 1.13–2.54× | 440/440 |

The smallest paired geometric mean speedup was **1.1252×** against
libjade with AVX2 and per-call validation (95% interval 1.1191–1.1305).
Nine individual operation checks missed their thresholds. See the
[raw pairs, all nine misses and linked proof coverage](benchmarks/2027-01-01-product-assurance/README.md)
and the [prior measurement](benchmarks/2027-01-01-checked-api/README.md).
These measurements establish throughput on the recorded host. They
cannot rank the security of the implementations.

### Security changes (2026-12-30)

The Linux x86-64 AVX2 and AVX-512 products now use a
[SIMD comparison and key selection function](proof/x86/README.md).
`make verify-x86-decision` checks its machine code against Lean in the
product and benchmarks. See the [paired speed and size results](benchmarks/2026-12-30-hardening/README.md#x86-simd-decision).

`make verify-x86-keccak` checks the [compiled rejection hash](proof/x86/README.md#compiled-shake256-caller)
and the AVX2 or AVX-512VL single-state Keccak permutation. On Linux
x86-64, `make verify-x86-path` checks the [register and control-flow
model](proof/x86/Trace.md) for all eight functions in the API test and both
benchmark executables.
It relies on explicit assumptions about public memory and call results.
An optional `make test-x86-fenced` build adds direct-edge barriers at a
[measured cost](benchmarks/2026-12-30-hardening/README.md#x86-product-trace-and-fence-cost).

The regular x86 and AArch64 builds add speculation barriers at selected
API boundaries. See the [additional Clang hardening flags](SECURITY.md#speculation-barriers-and-machine-code)
for Linux x86-64-v3. The optional Linux AArch64 object uses the same eight
functions with a separate assembler implementation and a Lean trace check.
The December comparisons below predate these changes.

The current build adds checked encapsulation and decapsulation, key
validation and caller-controlled buffer clearing. The new [Lean model](benchmarks/2026-12-13-simd-proof-pilot/README.md#implicit-rejection-and-scalar-arithmetic)
proves identical branch and address observations for the two decision
loops under the stated assumptions. See [validation results](benchmarks/2026-12-30-hardening/README.md#checked-api-follow-up).

The [hardening check](benchmarks/2026-12-30-hardening/README.md) measured
a 2.40% increase in median native roundtrip time and 2.09% for AVX2 on
one Threadripper 7980X at `9689b73`, before the checked API was added.
The earlier rankings and margins apply to the recorded revisions.

### x86-64 regression check (2026-12-29)

In a [direct comparison with v1.0.9](benchmarks/2026-12-29-x86-regression/README.md),
the roundtrip speedup intervals included 1 for both native and AVX2 on
the Threadripper 7980X. Code plus read-only data stayed at 51,201 and
41,776 bytes respectively. Both stages of the native strict check passed.
The AVX2 run passed all 44 operation checks against the pinned sources.

### Apple Silicon (2026-12-25)

On one arm64 Mac, the native product reduced median roundtrip time from
**26.66 µs to 21.05 µs** in a direct comparison with `0fcb340`. A second
build measured **21.04 µs**. Both runs used 20 alternating pairs per
comparison, 1,000 iterations per timed loop and disabled internal caches.
The [ARM64 tuning report](benchmarks/2026-12-25-arm-tuning/README.md)
includes all 160 measured pairs and the exact build settings.

| Implementation | First run (µs) | Repeat (µs) |
| --- | ---: | ---: |
| baby-mlkem, paired with mlkem-native | 21.07 | 21.06 |
| mlkem-native | 23.29 | 23.21 |
| PQClean | 25.98 | 25.97 |
| liboqs with built-in SHA3 | 41.73 | 41.80 |

The [initial ARM64 report](benchmarks/2026-12-25-apple-arm64/README.md)
compares the earlier scalar, NEON and native paths with OpenSSL. The
[first native library comparison](benchmarks/2026-12-25-arm-comparison/README.md)
records the measurements that guided the optimization.

### x86-64 ML-KEM-768 roundtrip speed (2026-12-24)

On one AMD Ryzen Threadripper 7980X, baby-mlkem completed the roundtrip
faster in all **220 native pairs and 220 AVX2 pairs**. The comparison covers
ten projects and eleven configurations. Kyber appears twice with different
compiler flags. The local product uses Clang 18.1.3 with internal caches
disabled. Each roundtrip generates a key, encapsulates, decapsulates and
checks the shared secret.

Times are medians in nanoseconds for the native build. Speedups are geometric
means of paired comparator/local times with 95% bootstrap intervals. Each
configuration had four warmups and 20 alternating pairs of 600 iterations
on CPU 0. The AVX2 profile ran on the same processor.

| Comparator | Native local (ns) | Native comparator (ns) | Native speedup (95% CI) | AVX2 speedup (95% CI) |
| --- | ---: | ---: | ---: | ---: |
| Kyber AVX2 | 11,829 | 15,972 | 1.3500x (1.3376–1.3633) | 1.3188x (1.2979–1.3389) |
| Kyber AVX2, matched flags | 11,756 | 16,110 | 1.3561x (1.3359–1.3770) | 1.2933x (1.2668–1.3204) |
| mlkem-native | 11,851 | 18,581 | 1.5725x (1.5556–1.5892) | 1.3813x (1.3665–1.3956) |
| PQClean AVX2 | 11,868 | 21,715 | 1.8228x (1.8003–1.8444) | 1.3303x (1.3110–1.3470) |
| liboqs | 12,114 | 20,361 | 1.6790x (1.6481–1.7069) | 1.5600x (1.5403–1.5790) |
| BoringSSL | 11,760 | 29,103 | 2.4562x (2.4272–2.4785) | 2.3068x (2.2447–2.3788) |
| libcrux 0.0.13 | 11,760 | 22,118 | 1.8776x (1.8646–1.8956) | 1.7033x (1.6852–1.7204) |
| libjade AVX2 | 11,767 | 19,768 | 1.6647x (1.6385–1.6843) | 1.2792x (1.2731–1.2852) |
| Botan | 12,062 | 48,027 | 3.9988x (3.9294–4.0696) | 2.9217x (2.8962–2.9492) |
| OpenSSL EVP | 11,790 | 26,849 | 2.2684x (2.2423–2.2963) | 1.7577x (1.7383–1.7810) |
| wolfSSL 5.9.6 | 11,805 | 23,067 | 1.9417x (1.9280–1.9562) | 1.3616x (1.3351–1.3852) |

Both the [December 21 native report](benchmarks/2026-12-21-speed/README.md)
and the [December 24 AVX2 report](benchmarks/2026-12-24-release/README.md)
passed all 44 checks. The native executable was byte-identical after the
AVX2 changes. In a [direct comparison with v1.0.8](benchmarks/2026-12-21-encapsulation/README.md),
median AVX2 encapsulation time fell **8.56%** from 4,355 to 3,982 ns.

**AVX2 encapsulation with a loaded OpenSSL key remains inconclusive.**
The eleven-configuration run favored baby-mlkem by 1.0140x (95% CI
1.0019–1.0236). In [five longer runs](benchmarks/2026-12-24-release/README.md#openssl-encapsulation),
the local product won 147 of 200 pairs, but every interval included 1.
When both APIs took serialized keys in a separate run, the local product
took 3,964 ns versus 13,755 ns for OpenSSL. These results apply to this
host and workload. They do not establish a worldwide ranking.

### Primary object size before the security changes

The size comparison uses code and read-only data from the normalized
product object, excluding unwind tables. Comparator sizes come from the
[2026-11-18 measurements](benchmarks/2026-11-18-current-comparator-refresh/).
The [local sizes](benchmarks/2026-12-21-encapsulation/README.md#object-size)
were measured again on December 21. This table excludes wolfSSL.

| Comparator | AVX2-only | native |
| --- | ---: | ---: |
| **baby-mlkem** | **41,776** | **51,201** |
| mlkem-native | 51,325 | 51,244 |
| OpenSSL | 59,794 | 118,277 |
| Kyber reference | 62,970 | 61,032 |
| Kyber reference, fair flags | 63,373 | 61,371 |
| libjade | 61,331 | 61,331 |
| PQClean | 61,827 | 60,950 |
| liboqs | 81,352 | 70,228 |
| BoringSSL | 130,353 | 199,580 |
| libcrux | 142,302 | 137,086 |
| Botan | 172,308 | 204,536 |

The [checked API follow-up](benchmarks/2026-12-30-hardening/README.md#checked-api-follow-up)
reports the full product and the three-operation comparison separately.
Rebuild the external projects before drawing a new size comparison.

## Build and test

```sh
make clean && make test          # correctness vectors, native profile
make clean && make test test-product ARCH_CFLAGS="-march=armv8-a"  # AArch64
make clean && make test test-product ARCH_CFLAGS="-march=armv8-a -DMLKEM_DISABLE_NEON"
make clean && make test ARCH_CFLAGS="-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f"
make clean && make test CC=gcc   # the scalar and AVX2 paths are compiler-agnostic
make check-ntt-roots             # NTT root tables match their generator
```

`make product` builds the eight-entry-point artifact (`baby_mlkem768_product.o`)
and `make test-product` links and runs it. `make bench-product bench-checked`
builds two drivers against that same object. Run `./bench_productc 1200`
for the fixed-size API and `./bench_checkedc 1200` to include input validation
on every encapsulation and decapsulation. Both use deterministic test inputs.
`make bench`, `make bench-ntt`,
`make bench-keccak` and `make bench-stages` build the cycle benchmarks.

On Linux, `make test-aarch64-checked` builds and tests the optional
`baby_mlkem768_aarch64_checked.o` with Lean 4.37.0. It uses a native
AArch64 compiler or a cross toolchain and QEMU. Link exactly one product
object. See the [build requirements and proof scope](proof/aarch64/README.md).

On Apple Silicon, run the following from the repository root. The optional
OpenSSL test uses an installed static library with ML-KEM support.

```sh
make clean && make test test-product bench-product
./bench_productc 1000
make test-openssl OPENSSL_INSTALL_PREFIX="$(brew --prefix openssl@3)"
```

Two build rules to know:

- **Start from `make clean`.** The object name does not encode `CC` or
  `ARCH_CFLAGS`, so changing either without cleaning reuses objects compiled for
  the previous configuration.
- **Profiles are selected by `ARCH_CFLAGS`, not by the compiler.** Tested here:
  clang 18 and gcc 13, x86-64 with `-mno-avx` (scalar), `-mavx2 -mbmi2
  -mpopcnt -mno-avx512f` (AVX2) and the default native build (AVX-512F/BW);
  the code also cross-compiles for `riscv64` and `aarch64`. The AVX2 profile
  needs `-march=x86-64-v3` or an explicit feature set; a bare `-mavx2` is not
  enough because the kernels use `-mbmi2`-level instructions in places.
  Check undefined symbols with `nm -u baby_mlkem768_product.o` before
  linking a freestanding image.

## Using it

Build the artifact for the profile you ship:

```sh
make clean && make product       # native CPU
make clean && make product ARCH_CFLAGS="-march=x86-64-v3 -mavx2 -mbmi2 -mpopcnt -mno-avx512f"
```

(`make clean` matters between profiles: the object name does not encode the
compiler or the architecture flags.)

The relocatable object `baby_mlkem768_product.o` exports the functions in
[`baby_mlkem_api.h`](baby_mlkem_api.h). Use distinct buffers with the exact
output sizes in that header. The following example assumes fresh CSPRNG
coins, 64 bytes for key generation and 32 for encapsulation.

```c
#include "baby_mlkem_api.h"

int example(uint8_t keypair_coins[64], uint8_t encaps_coins[32]) {
  uint8_t ek[1184], dk[2400], ct[1088], ss_enc[32], ss_dec[32];
  baby_mlkem768_keypair_derand(ek, dk, keypair_coins);
  baby_mlkem768_clear(keypair_coins, 64);

  int ok = baby_mlkem768_encaps_derand_checked(
      ct, ss_enc, ek, sizeof(ek), encaps_coins, 32);
  baby_mlkem768_clear(encaps_coins, 32);
  if (ok) {
    ok = baby_mlkem768_decaps_checked(ss_dec, ct, sizeof(ct), dk, sizeof(dk));
  }
  baby_mlkem768_clear(dk, sizeof(dk));
  /* Use the secrets in the protocol only when ok is 1. */
  baby_mlkem768_clear(ss_enc, sizeof(ss_enc));
  baby_mlkem768_clear(ss_dec, sizeof(ss_dec));
  return ok;
}
```

Both checked operations return 1 for accepted inputs. On a length, key
or pointer error they return 0 and clear each non-null output. The caller
must provide full-size writable output buffers. Pass the actual input
lengths when reading external data. A 1,088-byte ciphertext that fails
re-encryption still returns 1 and yields the implicit-rejection secret.

For key import, `baby_mlkem768_validate_ek(ek, ek_len)` checks the length
and all 768 encoded coefficients. `baby_mlkem768_validate_dk(dk, dk_len)`
checks the length and embedded public-key hash. Each returns 1 on success.
The private-key check leaves the private polynomial and rejection seed
outside its scope. Protect the integrity of stored keys separately.

The original `baby_mlkem768_encaps_derand` and `baby_mlkem768_decaps`
remain available for validated inputs. Both return `void`. Ensure the
key remains unchanged after validation and check the ciphertext length
on every call.

The default build shares static scratch across calls and requires serialized
use. Build with `-DMLKEM_THREAD_SAFE` on hosted targets with thread-local
storage to allow concurrent calls. Each thread uses its own scratch block.
`scripts/verify_thread_safety.sh` checks concurrent roundtrips. Freestanding
builds with `__STDC_HOSTED__ == 0` keep shared static scratch.

The public API disables internal caching. Decapsulation compares all
1,088 ciphertext bytes, derives both candidate secrets and uses masked
selection with compiler barriers. The implementation clears named secret
buffers before returning. The [security checklist](SECURITY.md) maps these
controls to the C tests, the [Lean model](benchmarks/2026-12-13-simd-proof-pilot/README.md#implicit-rejection-and-scalar-arithmetic)
and the evidence still required for a complete timing guarantee.

To build from source, copy `baby-mlkem.c`, `baby_mlkem_api.c`,
`baby_mlkem_api.h`, `keccakf1600_avx2.h`, `ntt_roots_generated.h` and the
`*.S` files. `make test-product` links the object, checks exact secrets
for valid and rejected ciphertexts and repeats the valid call after
rejection. `test.c` holds the FIPS 203 vector and cross-path tests.

## Reproducible checks

Two checks produce byte-exact outputs that a downstream user can verify:

- **Cross-path corpus.** `scripts/verify_cross_path_corpus.sh` compares the
  381,228-byte corpus across 22 builds. For each of Clang and GCC it runs
  the inline, fixed-size and checked APIs on native, AVX2 and scalar profiles
  plus two vendored AVX2 backends. The
  digest is pinned in the script and checked by CI:
  `e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67`.
  A different digest fails the job, and `EXPECTED_SHA256=...` overrides it for a
  deliberate change.
- **NIST ACVP vectors.** `acvp_mlkem768_vectors.h` records the SHA-256 of the two
  ACVP-Server files it was generated from and the test-case ids it uses
  (key generation 26 and 27, encapsulation 26 and 27, decapsulation 86 and 87,
  decapsulation key checks 126–135 and encapsulation key checks 136–145).
  `scripts/generate_acvp_vectors.py` warns when regenerating from files with a
  different hash, so a changed vector source is a visible decision.

## Verification gates

The [measurement record](benchmarks/2026-12-21-speed/README.md) includes a
setup script for the comparator checkouts and the Rust dependency lockfile.
After setup, run the checks from [AGENT.md](AGENT.md) in Bash.

```bash
export PIN_CPU=0 C_COMPILER=clang SHOW_FULL_OUTPUT_ON_FAIL=0
make clean && make test
make test-product
./scripts/verify_world_fastest.sh 600 2
UPDATE_REPOS=1 MAX_RETRIES=2 RETRY_LABELS=kyber_upstream_avx2,kyber_upstream_avx2_fair \
  ./scripts/verify_world_fastest.sh 600 2
./scripts/verify_world_fastest_strict.sh 600 2
```

The strict script repeats the standard and upstream comparisons in sequence.
Both check roundtrip medians. The longer reports above also test each
operation separately. The [January 1 strict check](benchmarks/2027-01-01-checked-api/strict.log)
passed both stages. Set `BENCH_REPORT_DIR` to keep every gate attempt.

## Portability

The scalar path is plain C99 and cross-compiles as-is. On targets without a fast
integer divider (RISC-V, AArch64) the reductions switch to

```
q = (x * ceil(2^40/Q)) >> 40,   r = x - q*Q
```

which is exactly `x mod Q` for `x < 346,084,868` — wider than either reduction
site needs (`x <= 3328^2` in the NTT butterfly, `x <= 6*3328^2` in basemul), so
the fixups disappear. The statement is machine-checked exhaustively in Lean 4
(`benchmarks/2026-12-03-nocompiler-feasibility/lean/MlkemReduce.lean`), and the
same directory records the study of proving machine-code rewrites with
NoCompiler.

## ARM64 verification

On AArch64 Linux, install GCC, Clang, Make and Python 3. Each invocation
runs scalar, NEON and native builds in sequence and cleans between them.

```sh
CC=gcc ./scripts/verify_arm64.sh
CC=clang ./scripts/verify_arm64.sh
```

Pass `scalar`, `neon` or `native` to test one profile. The script checks
the selected backend, ACVP vectors, the linked product and the 381,228-byte
corpus against the same SHA-256 digest as x86-64. Native builds also check
NEON arithmetic and paired Keccak. When a Linux compiler omits SHA3 from
`-mcpu=native`, the Keccak test checks the kernel's CPU capabilities before
trying `-march=armv8-a+sha3`. This affects the test only. The log reports
a skip when the instructions are unavailable.

CI runs all six Linux configurations on `ubuntu-24.04-arm` and the three
Apple Clang profiles on macOS. Both native Linux jobs run the pinned Lean
checks. The nightly workflow compares the product with pinned versions of
mlkem-native, liboqs and PQClean. Reproduce that check with Git and CMake
installed, using either compiler.

```sh
./scripts/fetch_arm_comparators.sh
CC=clang ./scripts/bench_arm64.sh --check-only
```

For timing on dedicated Linux hardware, omit `--check-only`. Set
`PIN_CPU` to an allowed CPU number to pin both programs with `taskset`.
The benchmark checks interoperability and corpus equality before timing.
It writes paired measurements under `.verify-work/arm-comparison.*`.

### Ubuntu ARM64 on Apple Silicon

```sh
brew install qemu
./scripts/test_arm64_vm.sh --interop
```

The script verifies and caches the Ubuntu 24.04 ARM64 cloud image under
`.verify-work/arm64-vm/`. It boots a temporary 4-vCPU, 4 GiB guest using
Apple's Hypervisor framework. A read-only ISO supplies the current C
sources and test scripts. The guest installs build tools, runs the six
C configurations and powers off. The console log remains in the printed
run directory. Omit `--interop` to skip the three external libraries.
The guest needs outbound network access.

In an Ubuntu 24.04.5 guest, GCC 13.3 and Clang 18.1.3 passed all six
configurations and 64 interoperability cases per library and compiler.
GCC selected SHA3 with `-mcpu=native`. Clang used baseline NEON and also
passed a separate `-march=armv8-a+sha3` build. Use dedicated hardware for
performance comparisons.

### Lean models and C traces

The [NEON proofs](benchmarks/2026-12-13-simd-proof-pilot/README.md#aarch64-neon)
cover the forward and inverse NTT models, their lane schedules, polynomial
products and paired Keccak. The SHAKE model checks the fixed ML-KEM-768
suffixes, padding and extraction for the two streams. It also checks that
each reset of the matrix lane leaves the nine-block hash independent. Run
`./scripts/verify_simd_proofs.sh --neon-only` on AArch64 with Lean 4.37.0 and
`CC=clang` or `CC=gcc`. It checks 34 NEON theorems and 21 shared decision,
validation and arithmetic theorems, then compares compiled C with Lean on 49,152
NTT words and, where ARM SHA3 is available, 1,600 Keccak
words. The proofs assume the stated instruction semantics and do not
establish machine-code equivalence or cover the complete sampling routines.

## AVX2 forward and inverse NTT verification

The [SIMD pilot](benchmarks/2026-12-13-simd-proof-pilot/README.md) checks
the forward Montgomery multiply for all 127 product factors and 65,536 lane
inputs. For canonical inputs the in-place model proves that signed
operations stay in range and final outputs equal the scalar reference.
The final three stages keep a 32-coefficient block in registers. The
proof checks the butterfly tree at every output for both root table
orders. Additional checks cover buffer offsets and the byte order of
the load and store helpers in isolated Clang builds. The
[forward NTT measurements](benchmarks/2027-01-01-forward-ntt/README.md)
compare the normalized transform, 12-bit output and complete KEM calls.

The [inverse proof](benchmarks/2026-12-13-simd-proof-pilot/README.md#seven-stage-inverse-transform)
covers the fused lane permutations, both reduction schedules and final
scaling. For canonical inputs the AVX2 inverse model produces the same
canonical coefficients as the scalar reference. CI compares the signed
sixth-stage and canonical seventh-stage results with GCC and Clang on
twelve fixtures. The [fused addition and encoding proofs](benchmarks/2026-12-13-simd-proof-pilot/README.md#fused-additions-and-ciphertext-encoding)
extend the result through canonical noise addition, message addition and
every d10 and d4 output byte. CI compares the compiled routines with Lean
on the same fixtures. Full binary equivalence remains outside the proof. Run
`./scripts/verify_simd_proofs.sh` on an AVX2 host
with the pinned Lean toolchain. A separate disassembly check records
instruction subsequences in the AVX2 product and the 32-bit benchmark.

## Performance work

The implementation is the result of measured A/B work: every optimization, and
every rejected one, is logged in `note.md` with its numbers, and the raw runs are
kept under `benchmarks/`. Recent changes:

- `perf: faster basemul for Fil-C and vectorised native decryption` — an AVX2
  basemul kernel with the scalar reduction schedule (three reductions per output
  pair) and a vectorized final NTT level for the native fused decrypt.
- `perf: exact reciprocal reduction for non-x86 scalar paths` — the reduction
  above.

## Repository layout

```
baby-mlkem.c              the core: Keccak, NTT, sampling, K-PKE, ML-KEM-768
baby_mlkem_api.{c,h}      product API
test.c, test_product.c    vector/cross-path and product tests
bench*.c                  cycle benchmarks
include/                  vendored comparator sources (PQClean, Kyber)
scripts/                  comparator builds, size/speed gates, statistics
benchmarks/               dated runs: reports, raw logs, A/B records
note.md                   engineering log (question, change, measurement, verdict)
SECURITY.md               security checklist, evidence and outstanding guarantees
AGENT.md                  acceptance rules
THIRD_PARTY_NOTICES.md    provenance of vendored code
```

## License

baby-mlkem is licensed under the Apache License, Version 2.0 (see `LICENSE`);
`NOTICE` carries the attribution, and `THIRD_PARTY_NOTICES.md` lists the
vendored comparator sources with their licenses.

## How to read the history

The commits are meant to be read in order; they are grouped so that each step is
self-contained:

1. **Core, in six parts** — randomness and Keccak, ring arithmetic and the NTT,
   CBD sampling and the matrix, compression and byte encodings, K-PKE, then
   ML-KEM-768 itself.
2. **Tests and API** — the FIPS 203 vectors and cross-path checks, then the
   original three-function product API and its test.
3. **Benchmarks and gates** — the cycle benchmarks, the vendored comparators, the
   comparison harness with its size and speed gates, and the recorded evidence.
4. **Verification studies** — the NoCompiler assessment and its retry, the
   machine-code equivalence proofs in Lean, and the RV64/AArch64 measurements.
   `benchmarks/README.md` says which claim each directory supports.
5. **Hardening for release** — constant-time decapsulation, the `Compress_1`
   boundary fix, reentrancy, licence inventory, CI, and the final gate record.
6. **Checked API and ARM64** — key validation, checked calls, explicit
   cleanup, AArch64 support and linked checks for selected implementations.

Two tags mark older states: `benchmarks-full` is the tree before the benchmark
directories were trimmed, and `pre-history-cleanup` is the tip before the
history was reorganised in 2026-12-04.

The history was rewritten once (2026-12-04) to group the commits, so a clone
made before then needs `git fetch --all --tags && git reset --hard origin/main`;
`pre-history-cleanup` keeps the old tip reachable.

## Provenance

The comparator sources under `include/` are vendored from their upstream
projects; `THIRD_PARTY_NOTICES.md` lists them with their licenses. The
implementation itself is original, written against FIPS 203.
