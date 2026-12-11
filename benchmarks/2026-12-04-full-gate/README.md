# Full comparator gate, 2026-12-04

Re-run of the comparator matrix after the constant-time decapsulation change
(the rejection key is now computed unconditionally, which costs about 1.5 µs per
decapsulation and is what the comparators also pay).

Command, per comparator:

```sh
PIN_CPU=0 C_COMPILER=clang ./scripts/bench_compare_<name>.sh 600 2
```

Two passes are recorded.  The per-comparator logs (`<name>.log`) are single
`local-first` runs.  `paired_two_orders.log` is the two-order pass:

```sh
BENCH_SUITES=kyber_upstream_avx2,kyber_upstream_avx2_fair,mlkem_native,pqclean_avx2,liboqs,boringssl,openssl_mlkem \
PIN_CPU=0 C_COMPILER=clang ./scripts/bench_compare_all_stats.sh 600 2
```

which measures each comparator twice with the opposite order (local-first, then
competitor-first) and reports the median of the two.  The medians below are the
figures the README table quotes.  `results.txt` holds the numbers, the host, the
comparator revisions and the reason for every comparator that could not be
rebuilt.

| Comparator | revision | speedup |
|---|---|---:|
| Kyber reference (AVX2) | `3edd5af` | 1.36x |
| Kyber reference, fair flags | `3edd5af` | 1.36x |
| mlkem-native | `4455f8d` | 1.57x |
| PQClean (AVX2) | `0586a82` | 1.83x (9.68x for its clean C build, single run) |
| liboqs | `43f2367` | 1.72x |
| BoringSSL | `20687c7` | 2.44x |
| OpenSSL | `78cbc7a` (fallback clone) | 2.27x |
| libcrux | `0.0.13` (crates.io) | **1.92x** (measured with the `unsafe_op_in_unsafe_fn` lint allowed) |
| libjade | `90ba5dc4d9da` (formosa-libjade) | **1.80x** (committed generation matches the pinned SHA-256s) |
| Botan | `71c2475b` | **6.50x** (cache audit bypassed explicitly; adapter updated to the current internal KEM-options API) |

The local roundtrip is 11,69x ns in every row, i.e. the change moved it from
about 10.3 µs to 11.7 µs.  The previous numbers (with the conditional rejection
key) are in `benchmarks/2026-12-03-world-fastest-verification/`.
