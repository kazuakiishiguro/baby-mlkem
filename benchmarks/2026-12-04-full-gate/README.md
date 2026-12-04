# Full comparator gate, 2026-12-04

Re-run of the comparator matrix after the constant-time decapsulation change
(the rejection key is now computed unconditionally, which costs about 1.5 µs per
decapsulation and is what the comparators also pay).

Command, per comparator:

```sh
PIN_CPU=0 C_COMPILER=clang ./scripts/bench_compare_<name>.sh 600 2
```

600 iterations per run, one CPU pinned.  Each comparator script accepts an
iteration count and a second argument that these scripts ignore, so every log
holds a single `local-first` sample: the figures below are single paired runs,
not medians of two orders.  `results.txt` holds the numbers, the host, the
comparator revisions and the reason for every comparator that could not be
rebuilt.

| Comparator | revision | speedup |
|---|---|---:|
| Kyber reference (AVX2) | `3edd5af` | 1.37x |
| mlkem-native | `4455f8d` | 1.58x |
| PQClean (AVX2) | `0586a82` | 1.89x (9.68x for its clean C build) |
| liboqs | `43f2367` | 1.73x |
| BoringSSL | `20687c7` | 2.48x |
| OpenSSL | `78cbc7a` | 2.27x |
| libcrux | `0.0.10` (crates.io) | not rebuilt: the script requires the pinned version to be the latest, which it no longer is |
| libjade | distribution | not rebuilt: the distribution directory was not retained |
| Botan | `71c2475b` | not built: the script's cache audit rejects the checkout |

The local roundtrip is 11,69x ns in every row, i.e. the change moved it from
about 10.3 µs to 11.7 µs.  The previous numbers (with the conditional rejection
key) are in `benchmarks/2026-12-03-world-fastest-verification/`.
