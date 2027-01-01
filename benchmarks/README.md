# benchmarks

Every claim in `README.md` has a recorded measurement here.  Each directory is
one experiment or one verification run; the directory name is its date and
subject.

## Kept here

| Directory | What it evidences |
|---|---|
| [`2027-01-01-release/`](2027-01-01-release/README.md) | v1.1.0 comparisons with v1.0.9, AVX2 workspace reuse and both APIs against ten projects |
| [`2027-01-01-forward-ntt/`](2027-01-01-forward-ntt/README.md) | x86 forward NTT and encoding measurements, Lean checks and complete KEM timings |
| [`2027-01-01-product-assurance/`](2027-01-01-product-assurance/README.md) | Linked product checks and the 176 comparisons at `dbf597d` |
| [`2027-01-01-matrix/`](2027-01-01-matrix/README.md) | Linked matrix input and refill checks, immutable AVX2 selection table and native roundtrip gates |
| [`2027-01-01-checked-api/`](2027-01-01-checked-api/README.md) | Fixed-size and checked API comparisons against ten projects, linked verification and interoperability |
| [`2026-12-30-hardening/`](2026-12-30-hardening/README.md) | Cost of security changes, product sizes and verification scope |
| [`2026-12-29-x86-regression/`](2026-12-29-x86-regression/README.md) | Direct comparison with v1.0.9, native gates, AVX2 timings and extended inverse proofs |
| [`2026-12-25-arm-tuning/`](2026-12-25-arm-tuning/README.md) | ARM64 tuning, direct comparison with 0fcb340 and two runs against three native libraries |
| [`2026-12-25-arm-comparison/`](2026-12-25-arm-comparison/README.md) | Apple Silicon comparisons and interoperability with mlkem-native, liboqs and PQClean |
| [`2026-12-25-apple-arm64/`](2026-12-25-apple-arm64/README.md) | Apple Silicon scalar, NEON and SHA3 profiles, OpenSSL interoperability and timings |
| [`2026-12-24-release/`](2026-12-24-release/README.md) | v1.0.9 AVX2 report, five OpenSSL repeats and release checks |
| [`2026-12-21-encapsulation/`](2026-12-21-encapsulation/README.md) | initial AVX2 optimization results, direct comparison with v1.0.8, loaded and serialized key timings, local object sizes |
| [`2026-12-21-speed/`](2026-12-21-speed/README.md) | December native results and v1.0.8 AVX2 baseline, strict gate results, raw pairs and source pins for 11 configurations |
| `2026-11-18-current-comparator-refresh/` | primary-object size and per-operation cycles for every comparator (the size table in `README.md`), with the paired-run logs the numbers came from |
| `2026-12-04-full-gate/` | previous speed table, two-order medians and exclusions |
| `2026-12-03-world-fastest-verification/` | the earlier speed run, before the constant-time change: one log per comparator, plus the summary |
| `2026-11-19-avx2-permutation-inventory/` | the permutation-count analysis behind the AVX2 matrix-sampling work |
| `2026-11-23-fil-c-portability/` | the Fil-C port, its measurements and the rejected alternatives |
| `2026-12-03-nocompiler-feasibility/` | the NoCompiler study: what its checkers do and do not prove here, and the exhaustively checked Lean proof of the reciprocal reduction |
| `2026-12-04-nocompiler-retry/` | the corrected NoCompiler study (compressed-instruction finding), the distinct-body attempts and the Codex review |
| `2026-12-04-lean-machine-proof/` | machine-code equivalence proofs for RV64 and x86-64 done with `bv_decide`, without NoCompiler |
| `2026-12-04-target-isa-measurements/` | the RV64 and AArch64 measurements under qemu |
| [`2026-12-13-simd-proof-pilot/`](2026-12-13-simd-proof-pilot/README.md) | AVX2 forward and inverse NTT proofs, factor and lane checks, C traces and instruction checks |

## Historical A/B records

The tuning era left 78 dated A/B directories (2026-08) recording each
optimisation that led to the current core, including the rejected ones.  They
are not needed to substantiate the current claims, so they were removed from the
tree to keep the repository small; they remain in the history:

```
# list them
git ls-tree --name-only b3c4f6e benchmarks/

# restore one, or all of them
git checkout b3c4f6e -- benchmarks/2026-08-21-clang-native-keygen-ntt-minsize
git checkout b3c4f6e -- benchmarks/
```

(`b3c4f6e` is the commit before the removal, and the tag
`benchmarks-full` points at it; the commit that added them is unchanged in the
first part of the history.)
