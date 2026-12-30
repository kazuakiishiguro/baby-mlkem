# ML-KEM-768 security checklist

**Status 2026-12-30. Experimental.** The native C implementation has targeted
timing countermeasures and explicit buffer cleanup. The evidence does not
establish constant-time execution of a complete binary, equivalence to every
comparator, or FIPS validation. Use a reviewed implementation with evidence
for your target for production keys.

## Scope and assumptions

This checklist covers the three fixed-size functions in
[`baby_mlkem_api.h`](baby_mlkem_api.h) built with the local core. Optional
third-party backends, benchmark code and the internal variable-length
interfaces have separate contracts. The intended software timing property
is that secrets do not determine control flow, memory addresses or the use
of instructions with operand-dependent latency.

The public key, ciphertext, dimensions and configured CPU features are
public. Treat the random coins, private key material, noise, recovered
message, candidate secrets, recomputed ciphertext and rejection flag as
secret. Matrix sampling may depend on the public matrix seed. A
[compiler memory barrier](https://gcc.gnu.org/onlinedocs/gcc/Extended-Asm.html)
constrains optimization. It provides no processor speculation fence.

## Implemented controls

| Control | Implementation | Evidence and limits |
| --- | --- | --- |
| Full ciphertext comparison | `mlkem_ct_diff` accumulates XOR differences across all 1,088 bytes. | The C test covers equality and a mismatch at every position. Lean proves the zero condition and the index sequence for arbitrary lengths. |
| Implicit rejection | Always derive both candidates, including SHAKE256 of `z || c`. Select 32 bytes with separate compiler barriers on the two masks. Return no validity flag. | [FIPS 203 §6.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf). The linked API tests use independently calculated SHA3 and SHAKE values for both outcomes and repeat the valid call after rejection. |
| Scalar arithmetic | Mask the message addend, use unsigned correction for modular addition and subtraction, and combine both recovery comparisons with bitwise AND. | Lean checks the corrections for canonical coefficients and the bit mask for both bit values. C tests check recovery for all 3,329 canonical inputs. |
| Key retention | Always decode the private polynomial vector and clear it after use. The public API disables internal caches even when compiled directly. | The internal test harness can still cache public data. The default scratch space is shared between calls. |
| Intermediate data | `mlkem_cleanse` uses zero stores with a compiler barrier on supported GCC and Clang builds and volatile byte stores on the fallback path. | [FIPS 203 §3.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) calls for destruction as soon as data is no longer needed. The implementation targets named buffers. Complete removal of every copy remains unverified. |
| Regression coverage | The CI matrix exercises the core and the linked product with Clang and GCC. The proof job checks for missing or unfinished theorems. | The corpus checks byte equality across 16 builds. ACVP samples, sanitizers and concurrent roundtrips check functional and memory properties. They cannot establish timing independence. |

The cleanup covers key-generation seed and hash buffers, secret and error
polynomials, encryption noise, intermediate products, decoded secret
polynomials, recovered messages, the recomputed ciphertext, both candidate
secrets, the comparison accumulator and selected SHA3 and SHAKE workspaces.
The test build checks the contents of instrumented objects immediately
after clearing them. It requires named buffers and sizes for key generation,
encapsulation and both decapsulation outcomes. A separate test checks the
wipe boundaries. These tests leave compiler-created copies, assembly scratch,
registers, spills, abnormal exits, swap and crash dumps outside their scope.

The existing [nightly workflow](.github/workflows/nightly.yml) also records
sample timing statistics for decapsulation. Prior measurements apply only
to the builds that produced them. No new side-channel measurement is
claimed for this revision.

The [Lean model](benchmarks/2026-12-13-simd-proof-pilot/ImplicitRejection.lean)
starts with the two ciphertexts and both candidate keys. It assumes
bit-vector operations, identity barriers, a read of each ciphertext at
each comparison index, and reads of both key bytes and one write at each
selection index. It proves output selection and the two index sequences.
It does not model the derivation of the candidates, instruction selection,
C-to-machine-code equivalence or physical execution time.

## What the comparison establishes

These are documented controls of the ten [benchmark projects](README.md#x86-64-ml-kem-768-roundtrip-speed-2026-12-24).
A feature of one backend or an optional check need not apply to a particular
benchmark build. The [pinned revisions](benchmarks/2026-12-21-speed/revisions.txt)
identify the speed comparison. Its results provide no security rating.

| Reference | Relevant control | Status here |
| --- | --- | --- |
| [Kyber](https://github.com/pq-crystals/kyber/blob/3edd5af5991927164edd4aacebfcbee00b8064e7/avx2/kem.c) and [PQClean](https://github.com/PQClean/PQClean/blob/0586a824fc0d49df0b6b6e9179d8d15d06d0974f/crypto_kem/ml-kem-768/avx2/kem.c) | Re-encryption, comparison and conditional selection | Same decision pattern, tested through the public API |
| [OpenSSL](https://github.com/openssl/openssl/blob/9f08dad1be856454f2f0efa69ea1defeea26d00f/crypto/ml_kem/ml_kem.c) and [wolfSSL](https://www.wolfssl.com/documentation/manuals/wolfssl/group__ML__KEM.html) | OpenSSL clears intermediate buffers. wolfSSL exposes key destruction for its key objects. | Internal buffer cleanup implemented. The caller owns the serialized keys. |
| [libcrux 0.0.13](https://docs.rs/crate/libcrux-ml-kem/0.0.13/source/README.md) | Intermediate and key cleanup, optional compile-time secret-independence checks for portable ring operations | Partial cleanup coverage. No corresponding type-system check. |
| [liboqs](https://openquantumsafe.org/liboqs/algorithms/kem/ml-kem.html), [Botan](https://botan.randombit.net/handbook/side_channels.html) and [BoringSSL](https://boringssl.googlesource.com/boringssl/+/HEAD/crypto/fipsmodule/mlkem/mlkem.cc.inc) | Backend-specific test reporting, runtime secret-data checks or annotations | No equivalent evidence across the local product builds. |
| [mlkem-native](https://github.com/pq-code-package/mlkem-native#security) | HOL Light object-code proofs for AArch64 and x86-64 assembly, including control flow, addresses and variable-latency instructions | Open. The local proofs cover selected models. |
| [libjade](https://github.com/formosa-crypto/formosa-libjade/blob/main/docs/assurance.md#ct-and-sct) | Jasmin checks for constant time and speculative constant time on the covered entry points | Open. The local model excludes speculation. |

## Outstanding assurance requirements

- [ ] Establish secret-independent branches, addresses and instruction latency
  for the entire shipped path on each supported target and compiler profile,
  including linked code and assembly. Record the artifact and assumptions.
- [ ] Connect the formal models to those artifacts and cover the remaining
  operations. Include key generation and encapsulation as well as decapsulation.
- [ ] Establish a separate speculative-execution guarantee before claiming
  the level of protection described for libjade's SCT implementation.
- [ ] Verify the complete lifecycle of intermediate secrets and obtain an
  independent review of each release candidate.

Power, electromagnetic emissions and fault injection are outside the current
threat model. There is no physical masking or fault-resistance guarantee.
Choose protections for the deployment environment as described in
[NIST SP 800-227](https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-227.pdf).

## Caller responsibilities

- Supply fresh cryptographically random coins for every call. Keep the
  64-byte key-generation seed and 32-byte encapsulation coins confidential.
- Validate key encodings, key integrity and buffer lengths before calling
  this low-level API. It assumes valid keys and exactly sized buffers.
  The implicit-rejection rule accepts all 1,088-byte ciphertexts.
- Clear caller-owned coins, private keys and shared secrets after use.
- Serialize calls to the default build. Concurrent use requires a hosted
  build with `-DMLKEM_THREAD_SAFE` and functioning thread-local storage.
  Keep calls on one thread non-reentrant.

## Reproduce the checks

On a compatible x86-64 host with Clang, GCC and the pinned Lean toolchain,
run the following from the repository root. The [CI workflow](.github/workflows/ci.yml)
lists the flags for each compiler and architecture.

```sh
make clean && make test test-product
make check-ntt-roots
./scripts/verify_cross_path_corpus.sh
./scripts/verify_sanitizers.sh
./scripts/verify_thread_safety.sh
./scripts/verify_simd_proofs.sh
```

The [hardening measurements](benchmarks/2026-12-30-hardening/README.md)
record the cost of these changes on one machine. They measure throughput
under the standard benchmark workload.
