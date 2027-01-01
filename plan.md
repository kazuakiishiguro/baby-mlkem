# ML-KEM Research Plan

## Objective

Build the fastest and smallest ML-KEM implementation in this repository while
maintaining correctness, FIPS 203 compatibility, and security-conscious coding
practice.

## Security assurance

Track the [implemented controls and open requirements](SECURITY.md) for the
public API. The [December 30 results](benchmarks/2026-12-30-hardening/README.md)
cover functional behavior and local costs. The [x86-64 decision proof](proof/x86/README.md)
covers the comparison and key selection in the actual AVX2 and AVX-512
products. The [compiled hash check](proof/x86/README.md#compiled-shake256-caller)
covers the nine-block SHAKE256 rejection caller and both single-state
Keccak permutations. The [x86 trace checker](proof/x86/Trace.md) verifies
conditional public-register and API entry properties in the linked API test
and both benchmarks.
The [stack analysis](proof/x86/Trace.md#local-stack-words) traces selected
reloads to their stores and checks output ranges at the matrix calls
crossed by these words. Lean derives [parser result agreement](proof/x86/Trace.md#matrix-parser-results)
for completed executions under the listed input assumptions.
The [matrix input checks](proof/x86/Trace.md#read-only-constants-and-matrix-inputs)
bind the immutable AVX2 selection table, check the 168-byte and
504-byte windows at all direct parser calls, and follow all eight initial
lanes and refills on GCC and Clang v4. On v3 the translator checks the
four-lane AVX2 stream against symbolic round equations. The optional
fenced build checks direct successors and continuations. The
[January 1 product results](benchmarks/2027-01-01-product-assurance/README.md)
record 42 links and the 176 comparisons at `dbf597d`. Clang native now
has eight public result assumptions. These concern two validation
results, a pointer reload and five shared parser reads. Other mixed
producers and the four-lane scalar refill still need origin checks.
The [evidence bundle](proof/x86/Audit.md) supports independent review.
Review and instruction latency validation on deployment CPUs remain open.
Derivation of the other candidate and end-to-end KEM functional
correctness remain open.
The separate [Linux AArch64
profile](proof/aarch64/README.md) checks all eight functions against a
restricted trace model and verifies barrier placement on direct edges.
Full target-level timing assurance and broader speculation guarantees
remain open. The [January 1 comparison](benchmarks/2027-01-01-product-assurance/README.md)
covers both API policies on one x86-64 host. Repeat on other CPUs and
refresh comparative object sizes before making broader claims.

## Results and open work for v1.0.9

The [December 21 measurements](benchmarks/2026-12-21-speed/README.md)
cover ten projects and eleven configurations. The native roundtrip gates
passed. The [AVX2 follow-up](benchmarks/2026-12-21-encapsulation/README.md)
reduced median encapsulation time by 8.56% versus v1.0.8. The
[December 24 AVX2 comparison](benchmarks/2026-12-24-release/README.md)
passed all 44 checks. In five longer comparisons with a loaded OpenSSL
key, every confidence interval for encapsulation included 1. Keep the
two key policies separate and repeat the measurements on other CPUs.

The [December 29 regression check](benchmarks/2026-12-29-x86-regression/README.md)
found no measurable roundtrip slowdown against v1.0.9 on the same host.
The [inverse NTT proof](benchmarks/2026-12-13-simd-proof-pilot/README.md#fused-additions-and-ciphertext-encoding)
now covers both AVX2 compiler schedules through the fused additions and
d10 and d4 ciphertext encoding for canonical inputs. The next proof task
is to verify the packed polynomial products used by encapsulation and
connect their output bounds to the inverse model.

## AVX2 forward NTT verification after v1.0.7

The [SIMD pilot](benchmarks/2026-12-13-simd-proof-pilot/README.md)
records the corrections to the `a022cd2` baseline, evidence and reproduction
commands. These checks are implemented and verified locally.

| Priority | Acceptance criterion | Check |
|---|---|---|
| P0 | Actual centered HI and LO factors for all 127 roots, scalar identity, ordinary residue and signed range for all 65,536 inputs | `verify_zeta_precomp.py`, `ButterflyShipped.lean`, `ButterflyBounds.lean` |
| P0 | The [fused forward tail](benchmarks/2027-01-01-forward-ntt/README.md) matches the three scalar stages at every output in both table orders | `ForwardFused.lean`, `check_ntt_tail_addresses.py` |
| P0 | Scalar and physical schedules agree on all 128 pairs per tail layer including root and write addresses. Reject the old L1 distance and exchanged roots | `AddressLanes.lean`, `verify_ntt_tail_trace.sh` |
| P1 | Pinned Lean toolchain, required theorems and C traces in CI | `verify_simd_proofs.sh` |
| P1 | AVX2 Clang and GCC runtime factors and full NTT comparisons in both aliasing modes | `make test` in the AVX2 matrix |
| P1 | Separate product and benchmark symbol matches, shift immediate, prefix property and retained disassembly evidence | `AsmShape.lean`, `verify_ntt_butterfly_asm.sh` |

For canonical inputs the model now covers in-place execution through all
seven stages and final normalization. The byte spans cover a valid 512-byte
buffer. CI checks the forward loops with Clang syntax trees and the helper
access widths and lane order with isolated LLVM IR. Remaining work includes
C pointer provenance and checking data flow after inlining in the product.

## Comparison Targets (as of 2026-05-09)

- Most-starred repository tagged `ml-kem`:
  `cloudflare/circl` (1659 stars)
- Most-starred repository with `ml-kem` in the repository name:
  `itzmeanjan/ml-kem` (133 stars)

Re-check commands:

```bash
curl -s 'https://api.github.com/search/repositories?q=topic:ml-kem&sort=stars&order=desc&per_page=10' | jq -r '.items[] | "\(.full_name)\t\(.stargazers_count)\t\(.html_url)"'
curl -s 'https://api.github.com/search/repositories?q=ml-kem+in:name&sort=stars&order=desc&per_page=10' | jq -r '.items[] | "\(.full_name)\t\(.stargazers_count)\t\(.html_url)"'
```

## Dependency Order

1. Baseline and measurement harness:
   - deterministic correctness command (`make test`)
   - deterministic speed command (`make bench-run BENCH_ITERS=<N>`)
   - size command (`size testc benchc`, `wc -c baby-mlkem.c`)
2. Cryptographic primitive correctness:
   - SHA3/Shake vectors and FIPS202 integration
3. Arithmetic core:
   - modular arithmetic, NTT roots, forward/inverse NTT, polynomial ops
4. Serialization and sampling:
   - `byte_encode` / `byte_decode`, `sample_ntt`, CBD
5. K-PKE:
   - keygen/encrypt/decrypt correctness and negative-path checks
6. ML-KEM:
   - keygen/encaps/decaps correctness and deterministic known-answer checks
7. Optimization loop:
   - branch per hypothesis
   - run correctness, speed, size
   - keep only measured wins; log neutral/failures in `note.md`

## Gating Rules Per Experiment

1. `make clean && make test`
2. `make bench-run BENCH_ITERS=200` (increase iterations if noisy)
3. `size testc benchc`
4. `wc -c baby-mlkem.c`
5. Record baseline, result, and interpretation in `note.md`
