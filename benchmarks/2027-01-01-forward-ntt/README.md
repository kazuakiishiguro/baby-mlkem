# Forward NTT and ML-KEM-768, 2027-01-01

On an AMD Ryzen Threadripper 7980X with Clang 18.1.3, median AVX2
forward NTT time fell from 58.66 to 40.99 ns (30.1%). Including 12-bit
encoding, it fell from 68.44 to 46.67 ns (31.8%). The fixed-size API
took about 2% less time for a complete roundtrip on both x86 profiles.
The baseline is `49972f1cc3d1d377a79d67356a47657376b69b61`.

The AVX2 tail loads 32 coefficients once and keeps both butterfly outputs
in registers for distances 8, 4 and 2. The Clang AVX-512 path processes
64 coefficients and shares one product per butterfly between both outputs.
The existing Montgomery products and root tables are unchanged. Both widths
take an unsigned minimum for the final Barrett correction. The 12-bit
encoder combines the two halves of each vector into 16- and 8-byte stores.

## AVX2 transform

The [driver](forward.c) calls the transform from a copy of each linked
product object with the local symbol exposed by `objcopy`. It compiles
the matching 12-bit encoder into the driver. The comparison uses
[mlkem-native at 5bf5679](https://github.com/pq-code-package/mlkem-native/tree/5bf5679d87f0e884f45cf499226107bb2a75f11f)
with AVX-512 disabled. Both sides normalize all 256 coefficients.
mlkem-native uses its own internal order and its own serialization routine.
All 384 output bytes agreed for each of 4,096 deterministic inputs per build.

| Baby-MLKEM | Operation | Baby-MLKEM median (ns) | mlkem-native median (ns) | Paired speedup (95% CI) |
| --- | --- | ---: | ---: | ---: |
| Baseline | NTT + normalization | 58.66 | 41.64 | 0.7104× (0.7090–0.7117) |
| Updated | NTT + normalization | 40.99 | 41.32 | 1.0091× (1.0071–1.0109) |
| Baseline | Same + 12-bit encoding | 68.44 | 48.09 | 0.7034× (0.7021–0.7047) |
| Updated | Same + 12-bit encoding | 46.67 | 48.15 | 1.0287× (1.0255–1.0310) |

Each Baby-MLKEM build ran separately against the same mlkem-native object.
The percentage reductions above compare medians between those runs.
Each timed sample covers 1,600 batches of 16 polynomials with input copies
outside the timer. Six warmup pairs preceded 30 measured pairs. The small
lead over mlkem-native is specific to this CPU, compiler and hot input set.

## Complete KEM calls

Each row below directly pairs the updated and baseline cache-disabled
products on the same host. Native enables AVX-512. Four warmup pairs
preceded 30 measured pairs of 3,000 iterations per loop. Each benchmark
times the roundtrip separately. All eight executables produced the same
381,228-byte corpus with SHA-256
`e4d8f908f9a3c59171deeed712925760b194d692b0c571861f204eabef976b67`.

| Profile | API | Operation | Baseline median (ns) | Updated median (ns) | Paired speedup (95% CI) |
| --- | --- | --- | ---: | ---: | ---: |
| AVX2 | Fixed | Key generation | 5,533.27 | 5,375.58 | 1.0323× (1.0192–1.0448) |
| AVX2 | Fixed | Encapsulation | 4,183.93 | 4,121.30 | 1.0186× (1.0125–1.0266) |
| AVX2 | Fixed | Decapsulation | 5,783.06 | 5,655.29 | 1.0318× (1.0217–1.0423) |
| AVX2 | Fixed | Roundtrip | 15,831.06 | 15,507.92 | 1.0242× (1.0184–1.0300) |
| AVX2 | Checked | Key generation | 5,524.34 | 5,374.65 | 1.0327× (1.0273–1.0391) |
| AVX2 | Checked | Encapsulation | 4,258.16 | 4,200.01 | 1.0073× (0.9921–1.0197) |
| AVX2 | Checked | Decapsulation | 7,466.48 | 7,354.07 | 1.0181× (1.0141–1.0229) |
| AVX2 | Checked | Roundtrip | 17,593.13 | 17,270.72 | 1.0193× (1.0155–1.0228) |
| Native | Fixed | Key generation | 4,021.66 | 3,932.59 | 1.0211× (1.0129–1.0292) |
| Native | Fixed | Encapsulation | 3,606.93 | 3,524.30 | 1.0186× (1.0102–1.0265) |
| Native | Fixed | Decapsulation | 4,268.00 | 4,188.32 | 1.0244× (1.0175–1.0315) |
| Native | Fixed | Roundtrip | 11,981.56 | 11,733.76 | 1.0225× (1.0171–1.0290) |
| Native | Checked | Key generation | 4,022.69 | 3,910.29 | 1.0221× (1.0101–1.0343) |
| Native | Checked | Encapsulation | 3,646.03 | 3,611.24 | 1.0171× (0.9998–1.0356) |
| Native | Checked | Decapsulation | 5,659.27 | 5,559.08 | 1.0187× (1.0058–1.0328) |
| Native | Checked | Roundtrip | 13,360.40 | 13,161.78 | 1.0168× (1.0060–1.0279) |

The roundtrip intervals exclude 1 for both APIs and profiles. Both
checked encapsulation intervals include 1. Code plus read-only data
decreased from 46,007 to 45,706 bytes for AVX2 and from 54,168 to
53,686 bytes for native.

## Reproduction and checks

On Linux, run from the repository root with Clang, GNU binutils, the
baseline commit available locally and a clean checkout of the pinned
mlkem-native revision. The host must support x86-64-v3. The recorded
measurements used logical CPU 6. In both experiments the first measured
pair started with the local binary, and order alternated thereafter.
The intervals use 20,000 paired bootstrap resamples of the geometric mean
of reference time divided by local time. All measured pairs are retained.

```sh
d=benchmarks/2027-01-01-forward-ntt
python3 -B "$d/summary.py"  # recompute from the recorded pairs
MLKEM_NATIVE_DIR=/path/to/mlkem-native PIN_CPU=6 bash "$d/measure.sh" > /tmp/ntt-pairs.csv
python3 -B "$d/summary.py" /tmp/ntt-pairs.csv
```

[Samples](pairs.csv) use mlkem-native as the reference in `base-vs-mlk`
and `current-vs-mlk`, and the baseline Baby-MLKEM build in `product`
and `checked`. The [build log](build.log) lists hashes in AVX2 baseline,
AVX2 updated, native baseline and native updated order.

The [standard, latest and strict comparisons](gates.log) passed all eleven
configurations on CPU 0 with 600 iterations and two runs. These gates
measure the native fixed-size roundtrip. The [SIMD verification](../2026-12-13-simd-proof-pilot/README.md)
checks the fused AVX2 schedule in Lean and compares the [C traces](simd-proofs.log) against
it. The AVX-512 schedule has scalar differential tests. The proof scope
excludes full machine-code equivalence.
