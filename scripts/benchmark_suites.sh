# SPDX-License-Identifier: Apache-2.0
# All mandatory speed comparisons. Kyber is measured with two flag sets.
BENCHMARK_LABELS=(
  "kyber_upstream_avx2"
  "kyber_upstream_avx2_fair"
  "mlkem_native"
  "pqclean_avx2"
  "liboqs"
  "boringssl"
  "libcrux_rust"
  "libjade_mlkem768_avx2"
  "botan_mlkem"
  "openssl_mlkem"
  "wolfssl_mlkem"
)

DEFAULT_BENCH_SUITES="$(IFS=,; echo "${BENCHMARK_LABELS[*]}")"
