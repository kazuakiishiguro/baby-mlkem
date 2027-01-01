# ML-KEM-768 security checklist

**Status 2027-01-01. Experimental.** The regular C builds have targeted
timing countermeasures and explicit buffer cleanup. The [x86 trace
checker](proof/x86/Trace.md) and the optional
[AArch64 ELF build](proof/aarch64/README.md) check the code of all eight
functions against restricted trace models. Neither establishes
hardware timing independence, equivalence to every comparator or FIPS
validation. Use a reviewed implementation with evidence for your target
for production keys.

## Scope and assumptions

This checklist covers the eight public functions in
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

## SIMD decision in the regular x86-64 product

On LP64 x86-64 ELF targets with AVX2, the Makefile links
[`mlkem_decide_x86`](mlkem_decide_x86.S) into the product, benchmark and
core tests. This fixed-size function compares all 1,088 ciphertext bytes
and selects the 32-byte result. Both candidate keys have already been
derived. The comparison flag stays inside the function. It clears the
data registers it used before returning. Direct C-only builds, variable
lengths and other architectures retain the C implementation.

`make verify-x86-decision` checks the exact function bytes in the regular
product, the size comparison object and all three linked executables. The
[Lean proof](proof/x86/README.md) covers the output, the instruction and
address sequence, access bounds and final register values in a restricted
machine model. The trusted encoding and instruction semantics, caller,
candidate derivation, instruction latency and speculation remain separate
obligations. The proof covers this function within the fast path.

## x86 fallback key derivation

`make verify-x86-keccak` checks the [compiled rejection hash](proof/x86/README.md#compiled-shake256-caller)
on x86-64-v3 and v4. The interpreter follows the nine calls on symbolic
inputs, the output copy and the state clear. Lean checks the recovered
input offsets and padding and proves agreement of the AVX2 and AVX-512VL
single-state permutations with the 24 scalar rounds. The interpreter,
instruction semantics and library clear are trusted. Other specialized
hash kernels and the derivation of the success candidate are separate.

## Linked x86 product traces

`make verify-x86-path` checks the machine code for all eight functions
in the API test and benchmark executables. The [trace model](proof/x86/Trace.md)
requires agreement on public arguments and enumerated memory and call
results. It traces [selected stack loads](proof/x86/Trace.md#local-stack-words)
to their stores. Lean derives [matrix parser result agreement](proof/x86/Trace.md#matrix-parser-results)
for completed calls. The translator checks output bounds where stack
tracking crosses either matrix helper. Private stack space and valid
buffers remain assumptions. The trace theorem covers PCs, modeled
address operands and selected timing inputs including division operands.
The [matrix input checks](proof/x86/Trace.md#read-only-constants-and-matrix-inputs)
bind the read-only AVX2 table to the executable and check the input
windows at all direct parser calls. The Clang and GCC v4 checks
connect the AVX-512 producer to all eight initial lanes and their
refills. On v3, a symbolic translation checks all 252 words produced
by the four-lane sampler and their initial parser calls. The Clang
eight-lane dispatcher now carries the caller's 16 array words across
entry. Lean derives equality at the 23 reads under the linked memory
contracts. [Coverage by build](benchmarks/2027-01-01-product-assurance/README.md) lists
the remaining caller and public-memory assumptions.
The entry check covers the path to the first API fence. The optional
`make test-x86-fenced` profile adds and verifies barriers on direct edges
and linear continuations. Its [cost](benchmarks/2026-12-30-hardening/README.md#x86-product-trace-and-fence-cost)
is substantial. The default product keeps the original API barriers.

## Speculation barriers and machine code

In regular GCC and Clang builds, the [public API](baby_mlkem_api.c) fences
the first key read after pointer and length checks, the start of the three
fixed-size operations and the caller-buffer clear after its guards. Checked
wrappers use these functions on their success and error paths.

- x86-64 and SSE2-enabled i386 use `LFENCE` with a compiler memory clobber.
  This requires [serializing LFENCE behavior](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/technical-documentation/analyzing-bounds-check-bypass-vulnerabilities.html).
  Check the processor and OS configuration against the
  [AMD guidance](https://www.amd.com/content/dam/amd/en/documents/resources/software-techniques-for-managing-speculation.pdf)
  on dispatch serialization.
- AArch64 uses `SB` when the compiler defines `__ARM_FEATURE_SB` and
  otherwise `DSB SY` followed by `ISB`. See
  [Arm's guidance on speculation barriers](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Security%20Update%2008%20June%202020/Straight-line_Speculation-v1.0.pdf).
- The helper is empty on other architectures, on Fil-C and on unsupported
  compilers. The [Linux CI check](scripts/check_api_barriers.py) checks for
  emitted barriers in the six underlying functions. It establishes neither
  dominance over all accesses nor coverage of internal branches.

For additional compiler hardening on Linux x86-64-v3, CI also exercises
[LLVM speculative load hardening](https://llvm.org/docs/SpeculativeLoadHardening.html)
and the [Clang straight-line speculation option](https://clang.llvm.org/docs/ClangCommandLineReference.html#cmdoption-clang-mharden-sls).
The flags apply to compiler-generated code. Inline assembly, external
functions such as `memcpy` and the caller need their own review. The
linked tests check functional compatibility. They provide no speculative
constant-time proof. This configuration can have a performance cost.

```sh
make clean
make test-product CC=clang \
  ARCH_CFLAGS="-march=x86-64-v3 -mspeculative-load-hardening -mharden-sls=all"
python3 -B scripts/check_api_barriers.py
```

The separate `make test-aarch64-checked` target checks a pinned 302,820-byte
instruction stream. Lean proves equality of PC and address traces for
arbitrary hidden data given equal public registers and equal releases at
two kinds of comparison sites. It also verifies barrier placement on direct
branch successors and straight-line continuations. The release policy,
decoder, hardware assumptions and exact artifact are described in the
[profile notes](proof/aarch64/README.md). The following C controls and
SIMD proof results refer to the regular implementation.

## Input validation

The checked functions implement the input checks in
[FIPS 203 §§7.2–7.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf).
The result of input validation is public. The ciphertext re-encryption
decision remains secret.

| Input | Acceptance condition | Coverage |
| --- | --- | --- |
| Encapsulation key | 1,184 bytes. Both 12-bit values in every three-byte group of the first 1,152 bytes are below 3,329. The last 32 bytes are the public seed. | 10 ACVP cases and all 768 positions at 3,328, 3,329 and 4,095 |
| Decapsulation key | 2,400 bytes. SHA3-256 over bytes [1152, 2336) equals bytes [2336, 2368). | 10 ACVP cases, each digest byte and a changed embedded key |
| Ciphertext | Exactly 1,088 bytes on each decapsulation. | Length checks and exact expected keys for both outcomes |
| Encapsulation coins | Exactly 32 bytes supplied by the caller. | Fixed test coins and a short input |

The private polynomial vector and the last 32 bytes of the private key
are outside the hash check. These checks do not establish key provenance,
key-pair consistency or authenticity. The checked operations return 0
on an input error and clear non-null outputs. Output capacity and disjoint
storage remain caller obligations.

## Implemented controls

| Control | Implementation | Evidence and limits |
| --- | --- | --- |
| Full ciphertext comparison | The x86 SIMD function accumulates 34 or 17 vector differences. The C fallback uses `mlkem_ct_diff`. | The tests cover every byte in C and every bit in the SIMD function. Lean proves the zero condition and the index sequences. |
| Implicit rejection | Always derive both candidates, including SHAKE256 of `z || c`. Select 32 bytes using vector masks on x86 or two compiler barriers in C. Return no validity flag. | [FIPS 203 §6.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf). The linked API tests use independently calculated SHA3 and SHAKE values for both outcomes and repeat the valid call after rejection. |
| Scalar arithmetic | Mask the message addend, use unsigned correction for modular addition and subtraction, and combine both recovery comparisons with bitwise AND. | Lean checks the corrections for canonical coefficients and the bit mask for both bit values. C tests check recovery for all 3,329 canonical inputs. |
| Key retention | Always decode the private polynomial vector and clear it after use. The public API disables internal caches even when compiled directly. | The internal test harness can still cache public data. The default scratch space is shared between calls. |
| Intermediate data | `mlkem_cleanse` uses zero stores with a compiler barrier on supported GCC and Clang builds and volatile byte stores on the fallback path. | [FIPS 203 §3.3](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf) calls for destruction as soon as data is no longer needed. The implementation targets named buffers. Complete removal of every copy remains unverified. |
| Regression coverage | The CI matrix exercises the core and the linked product with Clang and GCC. The proof job checks for missing or unfinished theorems. | The corpus checks byte equality across 22 builds including the checked API. ACVP samples, sanitizers and concurrent roundtrips check functional and memory properties. They cannot establish timing independence. |

The cleanup covers key-generation seed and hash buffers, secret and error
polynomials, encryption noise, intermediate products, decoded secret
polynomials, recovered messages, the recomputed ciphertext, both candidate
secrets, the comparison accumulator and selected SHA3 and SHAKE workspaces.
The copy of the encapsulated key and the re-encryption coins are cleared
after their last use. Rejection hashing absorbs the two inputs directly,
without a concatenation buffer. The test build checks bytes immediately
after each instrumented clear and requires specific counts and lengths
for named buffers, including both uses of the polynomial scratch during
decapsulation. The direct and incremental rejection hash workspaces have
separate cleanup tests. The
[linked cleanup harness](proof/x86/Audit.md#erasure-checks) checks
the regular and fenced objects on nine operations, including the two
API error exits, range boundaries, the order of clear lengths and the
two hash subranges. These tests leave compiler-created copies, assembly scratch,
registers, spills, abnormal exits, swap and crash dumps outside their scope.

The existing [nightly workflow](.github/workflows/nightly.yml) also records
sample timing statistics for decapsulation. Prior measurements apply only
to the builds that produced them. No new side-channel measurement is
claimed for this revision.

The [decision model](benchmarks/2026-12-13-simd-proof-pilot/DecisionSchedule.lean)
relates each loop's computed value to the [functional model](benchmarks/2026-12-13-simd-proof-pilot/ImplicitRejection.lean).
For any two inputs of the same public lengths it proves equal sequences
of modeled loop decisions, arithmetic operations, reads and writes, even
if the selected keys differ. Any cost determined solely by this event
sequence is equal. The model fixes expression evaluation order, treats
mask generation and compiler barriers as fixed operations and assumes
both candidate secrets are available. The C fixture tests compare results
only. They do not prove that a compiler preserves the event sequence.
Candidate derivation, instruction latency, machine-code equivalence and
physical timing remain outside the proof.

## What the comparison establishes

The [January 1 review](benchmarks/2027-01-01-checked-api/README.md#defensive-implementation-review)
records the local API tests and the exact benchmark links checked by Lean.
Its [speed comparisons](benchmarks/2027-01-01-checked-api/README.md#roundtrip-speedups)
cover two input policies and provide no security rating.

The following table summarizes documented controls of the ten [December benchmark projects](README.md#x86-64-ml-kem-768-roundtrip-speed-2026-12-24).
A feature of one backend or an optional check need not apply to a particular
benchmark build. See the [December source revisions](benchmarks/2026-12-21-speed/revisions.txt).

| Reference | Relevant control | Status here |
| --- | --- | --- |
| [Kyber](https://github.com/pq-crystals/kyber/blob/3edd5af5991927164edd4aacebfcbee00b8064e7/avx2/kem.c) and [PQClean](https://github.com/PQClean/PQClean/blob/0586a824fc0d49df0b6b6e9179d8d15d06d0974f/crypto_kem/ml-kem-768/avx2/kem.c) | Re-encryption, comparison and conditional selection | Same decision pattern, tested through the public API |
| [OpenSSL](https://github.com/openssl/openssl/blob/9f08dad1be856454f2f0efa69ea1defeea26d00f/crypto/ml_kem/ml_kem.c) and [wolfSSL](https://www.wolfssl.com/documentation/manuals/wolfssl/group__ML__KEM.html) | OpenSSL clears intermediate buffers. wolfSSL exposes key destruction for its key objects. | Named intermediate buffers are cleared. The caller can clear serialized keys with `baby_mlkem768_clear`. |
| [libcrux 0.0.13](https://docs.rs/crate/libcrux-ml-kem/0.0.13/source/README.md) | Intermediate and key cleanup, optional compile-time secret-independence checks for portable ring operations | Partial cleanup coverage. No corresponding type-system check. |
| [liboqs](https://openquantumsafe.org/liboqs/algorithms/kem/ml-kem.html), [Botan](https://botan.randombit.net/handbook/side_channels.html) and [BoringSSL](https://boringssl.googlesource.com/boringssl/+/HEAD/crypto/fipsmodule/mlkem/mlkem.cc.inc) | Backend-specific test reporting, runtime secret-data checks or annotations | No equivalent evidence across the local product builds. |
| [mlkem-native](https://github.com/pq-code-package/mlkem-native#security) | HOL Light object-code proofs for AArch64 and x86-64 assembly, including control flow, addresses and variable-latency instructions | Conditional trace proofs cover the regular x86 product and separate AArch64 artifact. Instruction latency and ISA correspondence remain assumptions. |
| [libjade](https://github.com/formosa-crypto/formosa-libjade/blob/main/docs/assurance.md#ct-and-sct) | Jasmin checks for constant time and speculative constant time on the covered entry points | Regular API barriers and direct-edge checks for the separate x86 and AArch64 builds. Full speculative constant time remains open. |

## Assurance checklist

- [x] Bind the fixed-size AVX2 and AVX-512 comparison and key selection
  proof to machine code in the regular x86-64 product and benchmarks.
- [x] Check the AVX-512VL single-state Keccak loop and referenced round
  constants in those artifacts and compose the permutation with a model
  of the fixed-size rejection hash.
- [x] Verify the compiled rejection hash caller against the nine-block
  model and cover the AVX2 permutation.
- [x] Check conditional register traces and pre-fence API paths in all three
  x86 links, with direct-edge barrier placement in the fenced build.
- [x] Track selected x86 stack words across branches and bounded matrix
  calls and distinguish the two results of `leave` in the trace policy.
- [x] Derive the public parser results at every linked return and check
  output bounds at the matrix calls used to preserve stack words.
- [x] Bind selected RIP-relative constants and check both seed addresses,
  the eight-lane AVX-512 producer and its initial Clang znver4 consumers.
- [x] Verify the AVX2 shuffle table, both parser read windows and
  the eight-lane refill state in the supported linked schedules.
- [ ] Prove the listed public memory and call results from the API
  contract and validate the full instruction timing assumptions per CPU.
- [x] Check the restricted trace policy and direct-edge barriers for all
  eight functions of a pinned, independently linkable Linux AArch64 object.
- [x] Compare those bytes with the linked API, thread and corpus executables
  and run the linked KEM and validation vectors.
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
- Prefer the [checked operations](README.md#using-it). The original fixed-size
  operations require prior validation, unchanged keys and exact lengths.
- Clear caller-owned coins, private keys and shared secrets after use with
  `baby_mlkem768_clear` or an equivalent platform facility.
- Serialize calls to the default build. Concurrent use requires a hosted
  build with `-DMLKEM_THREAD_SAFE` and functioning thread-local storage.
  Keep calls on one thread non-reentrant.

## Reproduce the checks

On a compatible x86-64 host with Clang, GCC and the pinned Lean toolchain,
run the following from the repository root. The [CI workflow](.github/workflows/ci.yml)
lists the flags for each compiler and architecture.

```sh
make clean && make test test-product
make clean && make verify-x86-decision verify-x86-keccak verify-x86-path ARCH_CFLAGS=-march=x86-64-v4
make verify-x86-fenced ARCH_CFLAGS=-march=x86-64-v4
make clean
make check-ntt-roots
./scripts/verify_cross_path_corpus.sh
./scripts/verify_sanitizers.sh
./scripts/verify_thread_safety.sh
./scripts/verify_simd_proofs.sh
```

The [hardening measurements](benchmarks/2026-12-30-hardening/README.md)
record the cost of these changes on one machine. They measure throughput
under the standard benchmark workload.
