# AArch64 trace-checked profile

This experimental Linux AArch64 ELF object exports the eight functions in
[`baby_mlkem_api.h`](../../baby_mlkem_api.h). It is an alternative to the
usual C and SIMD build. It uses scalar A64, a private stack frame, no external
calls and no runtime dispatch. It prioritizes a small instruction set for
verification. The repository's speed and size rankings do not apply.

## Build and test

Use Python 3.9 or newer, GNU Make, Lean 4.37.0 and an AArch64 toolchain.
The Lean version follows the [existing pin](../../benchmarks/2026-12-13-simd-proof-pilot/lean-toolchain).
With elan installed, run these commands at the repository root.

```sh
elan toolchain install "$(cat benchmarks/2026-12-13-simd-proof-pilot/lean-toolchain)"
make product-aarch64-checked
make test-aarch64-checked
```

On AArch64 Linux the compiler defaults to `cc`. Set `AARCH64_CC` to the
path of GCC or Clang to select the assembler and test compiler. Cross
builds default to `aarch64-linux-gnu-gcc`. The cross test additionally uses
`qemu-aarch64` with a loader and libraries under `/usr/aarch64-linux-gnu`,
overridable with `AARCH64_SYSROOT`. On Ubuntu the cross packages are
`gcc-aarch64-linux-gnu`, `libc6-dev-arm64-cross` and `qemu-user`.

Each target assembles and verifies a fresh object before publishing
`baby_mlkem768_aarch64_checked.o`. Link that object once, using the
[normal buffer and randomness contract](../../SECURITY.md#caller-responsibilities).
Provide at least 12 KiB of additional stack per call, 16-byte SP alignment
and normal little-endian memory supporting unaligned loads and stores.
The private workspace requires no shared scratch or TLS. The ordinary
`make product` continues to build the regular implementation.

## Artifact and checks

[generate.py](generate.py) implements [FIPS 203](https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.203.pdf)
for ML-KEM-768, including the Keccak permutations, sampling, transform,
packing, checks and implicit rejection. Each function is self-contained.
[build.py](build.py) reads ELF64 headers, checks for a single allocated
code section without relocations and requires the eight function extents
to cover that section in order. The pinned instruction bytes have these
properties.

| Property | Value |
| --- | --- |
| Code size | 302,820 bytes, 75,705 32-bit words |
| SHA-256 over the complete text | `017ff6c1526595c4166091d343926b22f0767ab8bcc149c7aceec728b491f331` |
| External references | None |
| Model definitions and executable predicate | [Machine.lean](Machine.lean) |

The test target compares the corresponding symbol bytes in each of three
linked executables with the same digest before running them. It runs the
ACVP KEM vectors and key checks, all 768 coefficient positions, invalid
inputs, implicit rejection, concurrent calls and the pinned 381,228-byte
corpus. QEMU checks functional behavior only. Recheck the code in the
actual deployment if a linker, instrumentation or packaging step might
change the bytes.

## Trace theorem

The checker applies `Profile.accepted` to the little-endian instruction
words of each function. It rejects unrecognized instructions, transfers
outside the function, early returns and missing barriers. The PC uses
function-relative word offsets. The public register class contains x0–x11
and SP. Pointers and lengths arrive in registers. Data arrives in memory.
Only moves of immediate constants and immediate additions or subtractions
on public registers can write that class. The allowed loads and computations
place data in x12–x17 or flags. Stores and loads use a public base and a
fixed displacement without writeback. Results of data computations and
loads can vary arbitrarily between executions.

For every accepted function, `Profile.entry_agreement` proves that every
finite prefix of two runs decodes successfully and has the same sequence
of instruction offsets and effective memory addresses, up to return.
The runs start with equal public registers and use the same public
comparison outcomes at the sites below. The PC fixes the instruction,
access direction and width. Any cost determined solely by this trace
therefore agrees. The theorem allows public loops to have different
lengths on different public inputs. It makes no termination claim.

| Released outcome | Source in the generator | Static sites per function |
| --- | --- | --- |
| Matrix candidate is at least 3,329 | `matrix` samples SHAKE128 from public ρ and two public indices | Two per matrix entry, 18 in each KEM function |
| Key check failed | `checked` uses the aggregate result of `validate_ek` or `validate_dk` | One in each validator and checked KEM function |

Key generation publishes ρ in the encapsulation key. Decapsulation reads
it from the public key embedded in the private key. Both sources are
treated as public. Key validation returns its result to the caller. The
ciphertext comparison has no release site. Decapsulation computes both
candidate secrets and performs register selection after a full comparison.

The decoder enforces the comparison and branch encodings and checks the
site counts. **The sources of those bits are a review assumption.** The
theorem takes their agreement as a hypothesis. The executable check pins
all bytes so that changes to the sources or the sites require revisiting
the manifest. Before changing the pin, review the data flow into every
release and recheck the instruction semantics and test results.

## Barriers and cleanup

`Profile.fenced_predictions` proves that both direct branch successors and
the straight-line continuation after any control transfer, including RET,
start with DSB SY followed by ISB. Entry also starts with that pair.
Assuming the processor blocks speculative accesses across the pair, a
wrong direct prediction encounters a barrier before any data access.
See [Arm's speculation barrier guidance](https://developer.arm.com/-/media/Arm%20Developer%20Community/PDF/Security%20Update%2008%20June%202020/Straight-line_Speculation-v1.0.pdf).
The proof covers placement. Prediction of arbitrary targets, return
prediction, speculative store bypass, transient faults and instruction
timing are outside the model.

A separate executable check, `frameOK`, recognizes the allocation and
common return sequence of the seven functions using scratch. It checks
that the body cannot change SP or branch into either sequence. The return
loop writes 1,536 zero words of eight bytes each to the frame, restores SP,
clears x12–x17 and sets flags to a fixed value. The clear API has no
scratch. This check concerns normal returns. It does not prove erasure of
every physical copy, cleanup at the earliest possible point or behavior
on an interrupt or crash.

## Trust boundary

The Lean kernel checks the two general theorems. The build evaluates the
predicate with Lean's runtime and checks the reported theorem axioms.
The ELF reader, the small A64 decoder and its correspondence to the real
ISA, the runtime, stable disjoint buffers, mapped memory, the caller's
return address and the release assumptions remain trusted. The semantics
stop at RET. They abstract away data values, faults and caches. The build
does not set PSTATE.DIT. A timing claim would additionally require evidence
for operand-independent latency and the processor's barrier behavior on
the deployment target. There is no formal proof of FIPS functional
correctness, end-to-end hardware timing, speculative constant time under
arbitrary prediction, physical masking or equivalence to another library.
