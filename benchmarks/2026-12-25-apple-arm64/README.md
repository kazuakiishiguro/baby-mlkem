# ML-KEM-768 on Apple Silicon, 2026-12-25

The native build completed a roundtrip in 26.21 µs, compared with 52.30 µs
for the scalar path in the same source tree. The machine ran macOS 15.7.9
on arm64 with Apple Clang 17.0.0. Clang selected `apple-m1` for
`-mcpu=native`. The test used the product API with internal caches disabled.

## Measurements

[All 120 measured pairs](pairs.csv) include per-operation times in
nanoseconds. Each row below summarizes four warmup pairs followed by 20
measured pairs of 1,000 iterations, alternating which binary ran first.
Times are medians in ns. Speedup is the geometric mean of the 20 ratios
of comparator time to native time for the roundtrip.

| Comparator | Comparator keygen | Encaps | Decaps | Roundtrip | Paired native roundtrip | Speedup |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Scalar | 17,115.5 | 15,834.5 | 18,501.5 | 52,300.5 | 26,210 | 1.994× |
| Armv8-A NEON | 11,178.5 | 12,996 | 14,352.5 | 37,760.5 | 26,246.5 | 1.436× |
| OpenSSL 3.5.10 EVP | 34,968.5 | 23,230.5 | 36,237 | 94,521.5 | 26,226.5 | 3.605× |
| OpenSSL 3.5.10 wire | 37,697.5 | 34,965.5 | 107,336.5 | 182,148 | 26,244 | 6.937× |
| OpenSSL 4.1.1 EVP | 34,371 | 22,951 | 35,971 | 93,462.5 | 26,235.5 | 3.584× |
| OpenSSL 4.1.1 wire | 37,143 | 34,024.5 | 106,289 | 179,383 | 26,231 | 6.819× |

In the scalar comparison, native keygen, encapsulation and decapsulation
took 7,350, 9,121.5 and 10,458 ns respectively. Each harness times the
roundtrip independently. EVP retains an OpenSSL key object across the
individual encapsulation and decapsulation loops. The wire adapter exports
keys and imports them on each operation. The product API accepts serialized
keys. These timings include API costs and use the installed Homebrew static
libraries. CPU affinity was unrestricted. The Armv8-A build also changes
compiler tuning, so its difference from native includes more than SHA3.

For context, the [x86-64 measurements](../2026-12-21-speed/README.md)
used a different CPU, compiler, OS and affinity policy. Those results and
this single-machine comparison do not establish an ISA-wide speed ranking.

## Correctness

The scalar, NEON and native product corpora were identical to the v1.0.9
reference, 381,228 bytes with SHA-256
`e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67`.
Each profile passed the six ACVP cases, product tests and 64 interop cases
against each OpenSSL version. The interop check compares deterministic
serialized keys, ciphertexts and shared secrets, exercises decapsulation in
both directions and checks implicit rejection after modifying a ciphertext.

The ARM tests cover every signed 16-bit input to the final reduction, the
lazy product range for every NTT factor, 12-bit polynomial products, parser
tails, eta=2 samples and asymmetric SHAKE refills. The sanitizer suite
(ASan and UBSan) and four threads performing 100 roundtrips each passed
locally. These checks cover functional behavior. The subsequent [NEON proof suite](../2026-12-13-simd-proof-pilot/README.md#aarch64-neon)
checks 29 theorems and compares 49,152 NTT words and 1,600 paired Keccak
words against compiled C on this arm64 host. Run `./scripts/verify_simd_proofs.sh --neon-only`
with Lean 4.37.0 to repeat the checks.

## Reproduction

Run from the repository root in Bash. Use a new temporary directory for each
run. Make selects the native CPU by default on Apple Silicon. The scalar
comparison keeps native tuning and disables explicit NEON intrinsics.
The compiler may still auto-vectorize C loops.

```bash
set -euo pipefail
work=$(mktemp -d)
build_profile() {
  make clean
  make -j3 test test-product bench_productc ARCH_CFLAGS="$2"
  ./bench_productc --emit-corpus > "$work/$1.bin"
  cp bench_productc "$work/$1"
  for version in 3 4; do
    make test-openssl ARCH_CFLAGS="$2" OPENSSL_INSTALL_PREFIX="$(brew --prefix openssl@$version)"
  done
}
build_profile scalar "-mcpu=native -DMLKEM_DISABLE_NEON"
build_profile neon "-march=armv8-a"
build_profile native "-mcpu=native"
cmp "$work/scalar.bin" "$work/neon.bin"
cmp "$work/scalar.bin" "$work/native.bin"
shasum -a 256 "$work/native.bin"

source scripts/bench_pair_order.sh
RUNNER=()
export BENCH_PAIR_WARMUPS=4 BENCH_PAIR_RUNS=20 SKIP_LOCAL_BUILD=1
for profile in scalar neon; do
  export BENCH_PAIR_DIR="$work/pairs-$profile"
  mkdir "$BENCH_PAIR_DIR"
  bench_pair_capture ./bench_productc "$work/$profile" 1000 "$work"
done
export OPENSSL_HARNESS_CFLAGS="-O3 -mcpu=native"
for version in 3 4; do
  export OPENSSL_INSTALL_PREFIX="$(brew --prefix openssl@$version)"
  for policy in evp wire; do
    export BENCH_PAIR_DIR="$work/pairs-$version-$policy"
    mkdir "$BENCH_PAIR_DIR"
    ./scripts/bench_compare_openssl_mlkem.sh 1000 "$policy"
  done
done
```

Each pair directory contains `run_N.order`, `run_N.local` and `run_N.other`.
The CSV uses the product's `mlkem_*_core_ns_per_op` values and OpenSSL's
`openssl_mlkem768_*_ns_per_op` values. The CSV labels 3 and 4 identify the two
OpenSSL major versions.

| Measured artifact | SHA-256 |
| --- | --- |
| Native bench_productc | `71ef4de1dc9472d40a049e51d625b1e8556f075fe7f018424687ae0ccde2e8cf` |
| OpenSSL 3.5.10 libcrypto.a | `d0f236d6b94afd2e48069afa7ff3cc1d59308f1c2c603d4f05f592d1138bb84f` |
| OpenSSL 4.1.1 libcrypto.a | `10531bfe69dbcabfc8403c6213ae1492640fc05415e49e5704fe86da8522a0e5` |
