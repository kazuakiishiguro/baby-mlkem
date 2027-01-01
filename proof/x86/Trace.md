# Linked x86-64 product traces

This check covers the eight public functions and all executable sections
of the regular product object in three final links on Linux. It checks
register and stack dependencies with explicit assumptions about memory loads
and call results. The optional fenced object adds a stronger property
about control-flow boundaries. Neither check proves hardware constant
time or resistance to arbitrary speculation.

## Reproduction

Use the [pinned Lean toolchain](../../benchmarks/2026-12-13-simd-proof-pilot/lean-toolchain),
Python 3.10+, GNU binutils and Clang or GCC. Start with a clean build when
changing compiler or flags. CI requires the four initial lanes on
x86-64-v3 and all eight initial and refill lanes on x86-64-v4 and
Clang znver4. See [replay and review](Audit.md) for the offline bundle.

```sh
make clean
make verify-x86-path CC=clang ARCH_CFLAGS=-march=x86-64-v4
make verify-x86-fenced CC=clang ARCH_CFLAGS=-march=x86-64-v4
# Run only on a host supporting the requested extensions.
make test-x86-fenced CC=clang ARCH_CFLAGS=-march=x86-64-v4

# Verify both seed sources, all eight initial consumers and refills.
make clean
REQUIRE_X86_MATRIX_INPUTS=1 make verify-x86-path verify-x86-fenced \
    CC=clang ARCH_CFLAGS=-march=znver4
```

The verification targets read target code without executing it.
[check_path.py](check_path.py) asks GNU ld for the product's section
ranges. For the regular profile it requires byte equality with the
existing `product_testc`, `bench_productc` and `bench_checkedc`. It checks
each executable section size against the object, the disassembly bytes against the
executable, instruction coverage, transfer targets and all eight entry
points. Runtime library calls are limited to `memcpy` and `memset`.
The checker excludes startup, test and benchmark harness code, the PLT
and the library implementations.

The printed `trace_evidence` directory contains all three executables,
`*.cert` inputs to Lean and `*.policy` reports keyed by linked PC.
The reports identify every public entry-register requirement and
every public load or call result used in the proof. Lines marked
`derived` list a reload, its reaching stores and any intervening calls.
Each `bounded-call` line identifies a call checked for output bounds.
`leaf-call` and `return` list the call sites and exits covered by the
matrix result proof. Review the assumptions for the exact executable.
The directory is under
`.verify-work/x86/<profile>/<object-sha256>`. Check a new final link
again if the linker, instrumentation or packaging changes the code.

## Register obligations

[path_model.py](path_model.py) derives a set of registers that must agree
at each instruction. It works backwards to a fixed point, taking the
union at branches. The model distinguishes GP, vector and mask registers,
carry and other condition flags. Its observable inputs include the
registers used in addressing, branch conditions, stack operations,
masked memory operations, gathers, repeated string operations, library
arguments and division operands. PCs determine opcodes and operand widths.

For each edge the predecessor must supply the successor's public
registers. A register written on that edge may be computed from
public inputs. Remaining memory and call results needed for these
computations require explicit equalities at that site. For internal calls the
checker also propagates the target's argument requirements. It tracks
extra preserved registers when no reachable instruction writes them.
Function returns use the System V calling convention and a stable return
address. The call summary and the callee body have separate obligations.

[Trace.lean](Trace.lean) checks the inferred register masks and each
edge. Under the stated instruction and memory contracts, `traces` proves
agreement of modeled observations for any finite number of compatible
steps starting with equal public registers. The theorem assumes the ISA
respects the decoded dependencies, in particular that equal observed
inputs determine the same next PC. It abstracts internal calls by the
stated summaries at their continuations. It makes no termination claim.

### Read-only constants and matrix inputs

[readonly.py](readonly.py) binds selected RIP-relative operands to the
bytes of the final executable. It requires an allocated `.rodata` section,
a matching read-only file mapping, no overlapping load segment on the
same 4 KiB pages and no declared text relocations. The entire operand
must fit. The `constant` records give its linked address and bytes.
The translator retains other inputs of each instruction and checks that
only these loads disappear from the public result list. Mutable
initialization flags retain their obligations.
This uses the same executable in both runs and assumes the loader and
process preserve the checked mappings.

[streams.py](streams.py) checks the eight-lane AVX-512 producer in the
linked code. Its evidence is specific to each call site.

- `seed-origin` traces the address of the 32-byte matrix seed through
  the wrapper. In key generation this is the start of the SHA3-512
  output. The checker also verifies that intervening cleanup misses
  those bytes. In the public-key preparation helper it is the input
  pointer plus 1,152 bytes. The hash and cleanup interfaces, caller
  buffers and equality of the public seed remain assumptions.
- `matrix-source` checks the four seed reads, lane suffixes and three
  passes through all 24 round constants generated with the FIPS 202
  LFSR. It follows the concrete loop counters, tracks defined vector
  inputs and stack spills, and checks that the producer writes every
  byte of the eight 504-byte streams and the 256-byte capacity output
  exactly once. This is a dependency and coverage check. Functional
  equivalence of the eight-lane permutation remains open.
- `matrix-input` identifies a parser call that receives a complete
  504-byte lane from the indicated producer. The checker follows
  incoming control-flow paths for intervening writes. It explores both
  sides of unresolved parser branches, tracking byte masks, lengths and
  offsets to ensure active reads stay inside the lane. The same parser
  also serves other callers. Its shared loads retain explicit public
  result assumptions in the trace certificate.

[windows.py](windows.py) verifies both 168-byte and 504-byte read
windows in the linked parser. It checks the length at each direct call
and explores the reachable instructions with lane-relative pointers.
Only exact integer comparisons prune paths. In particular, the GCC
scalar tail uses the high half of a multiplication to select its initial
triplet. The model keeps vector load widths, including the extra eight
bytes read by the second AVX2 load, and bounds masked loads by the
highest active byte. The report has the following records.

- `parser-window` lists the read PCs and caller PCs for each length.
  These bounds assume a valid input buffer of that length. They cover
  the input reads independently of the caller's initial cursor.
- `lookup` identifies each indexed selection load. The checker
  reconstructs all 256 rows, validates the 2,048 linked bytes against
  the read-only mapping and follows the RIP-relative table base. A
  byte index scaled by eight or an offset masked by `0x7f8` selects
  exactly one aligned row. Four wide loads and one narrow load must use
  the same table. The VBMI2 schedule uses `vpcompressw` instead.
  Index registers remain observable in both the regular and fenced
  checks. Table immutability alone says nothing about index secrecy.
- `parser-rate` names a 168-byte call that reads the same address
  passed to the preceding single-state Keccak permutation. The check
  requires a preserved pointer and no intervening stores. It does not
  assume that every 168-byte call follows such a permutation.

[refill.py](refill.py) tracks the eight-lane continuation by byte
position. Each `matrix-refill` record identifies a lane, permutation
and parser. The 200-byte Keccak state starts with bytes 336 through
503 of that lane and ends with the matching 64-bit lane of each of
capacity vectors 21 through 24. The checker accounts for overlapping
copies, vector insertions and stack spills. It follows both outcomes
of acceptance tests and tracks all 200 positions across repeated
permutations. The parser must receive the same state address with
length 168 and the matching output and cursor. The analysis assumes
the helper interfaces, valid disjoint buffers, the System V register
convention and the separate permutation and parser contracts.

A numeric `producer` in a refill record also binds the stream and
capacity buffers to the producer across intervening calls. With
`producer=argument` the evidence starts at the dispatcher arguments.
[initial.py](initial.py) follows the GCC v4 counter loop from the
wrapper's entry. It checks the vector construction of the eight
consecutive 512-byte output pointers in BSS, the disjoint stack
allocations, the stride of 504, the zero initial cursors, the eight
returned counts and their use by the refill call. A single static
parser PC appears eight times with distinct lane numbers. The
non-refill branch has already consumed all eight initial lanes.

For the Clang and GCC v3 builds, `matrix-four` records the four-lane
AVX2 producer. The translator symbolically evaluates the linked vector
instructions on independent seed and index symbols. It checks the
three output blocks per lane against separately written round equations
using the fixed rotation offsets and LFSR constants. Each of 252
64-bit words must occur at the required destination. The comparison
uses interned expressions with cancellation of XOR terms. It checks
the argument order, index bytes, suffix, padding, rotations, state
updates and transposes together. The first four 504-byte parser calls
must consume these buffers with the supplied output arguments and zero
cursors. The ABI supplies four disjoint writable 512-byte destinations.
The analysis begins at `sample_ntt4`'s arguments and stops at its
fourth initial parser call. Additional mixed noise and tail producers
and the four-lane scalar refill are outside this origin proof.

The Python translator performs the range and origin checks. Lean
checks dependency propagation under the remaining assumptions. Shared
parser loads keep their public-result obligations. The verifier
requires both window lengths and at least one single-state handoff.
With `REQUIRE_X86_MATRIX_INPUTS=1`, missing any initial lane fails the
build. The eight-lane schedules also require both seed sources and
producer-backed refills. The Clang dispatcher must account for all
23 public word reads.
See the [linked results](../../benchmarks/2027-01-01-product-assurance/README.md)
for coverage and the remaining assumptions by profile.

### Matrix parser results

The `v4` certificate tracks which results a call needs from
`sample_ntt_parse_stream_avx2_ready`. The translator collects the union
of the live registers across calls. Clang uses RAX for the coefficient
count. The tested GCC builds also use RDX after one call. Every path
through the parser must carry these requirements to its return. The
translator rejects nested calls, exits outside the function and any
additional public load or call result needed by this analysis.

Lean checks that the requirements propagate along both arms of every
branch and that all exits supply the registers. The `leaf_return`
theorem derives agreement at the continuation from two completed
executions with equal public inputs. Each execution passes its own
return registers to the caller. The `traces` theorem uses this result
for the call step. The proof still requires agreement of the public
matrix loads and constants in the report. It establishes equality of
the returned values under these assumptions. Functional correctness
of the sampler is a separate obligation.

### Local stack words

The certificate marks externally supplied results per register.
For example, `leave` computes RSP from the old RBP and a constant.
Only a live restored RBP needs an equality for the saved word.

[frame.py](frame.py) follows predecessors from fixed 4- and 8-byte
RSP-relative loads and comparisons. It includes both branch arms,
loops and call continuations reachable from the API. Every incoming
path must pass a matching whole-word store. Unknown aliases, partial
overwrites, stack adjustments and unrecognized calls stop derivation.
The checker also accepts an immediate push followed by a register pop
when the push is its only predecessor and the pop is not an entry.

Each local word uses a fresh bit starting at bit 80. The store defines
that bit and the reload consumes it. Lean checks that the store inputs
agree and that the word remains available along every required edge.
Only machine registers can have release rules. The translator reruns
inference and rejects any new public load or call result required by
stack propagation.

Bits 64 through 79 represent the eight caller counters and output
pointers that the Clang dispatcher borrows. The translator checks a
unique call, array separation, one reaching store per slot, the matching
parser result for each counter and a 512-byte BSS range for each
pointer. It rejects reads after a possible update to the same slot.
Each `matrix-word` entry names a load, a call, the corresponding store
and byte offset. The 23 loads consume the bits defined at those stores.
The Lean theorem `passed_words` derives agreement of the borrowed words
from the caller's agreement and preservation within each execution at
call entry. All other local bits stay private to their own frame.

The Clang public-key preparation helper also saves two register arguments
in its 24-byte private frame. Its calls to the decoder and matrix wrapper
pass register arguments and no pointer into that allocation. The checker
recognizes the decoder's 16 stores through RSI and requires verified
dispatcher inputs before extending these lifetimes. This uses the ABI
contract that callees respect unshared caller storage.

Two leaf functions called by `sample_ntt8_matrix` can preserve a word
across a call. [matrix.py](matrix.py) explores the reachable instructions
and possible register bounds for the supported schedules. Unresolved
branches take both arms. If the check cannot establish the bounds, the
reload retains its public-result obligation. The translator checks the
following [output ranges](../../baby-mlkem.c) at each `bounded-call`.

- For `mlkem_keccakf8_sparse_matrix_3_store_blocks_avx512`, the word
  ends at or below the starts of both stack outputs. The state occupies
  25 × 64 bytes and the streams occupy 8 × 504 bytes. The checker follows
  the 168-byte increments of RDX to the loop limit and checks that each
  stream store fits within its 504-byte lane.
- For `sample_ntt_parse_stream_avx2_ready`, every reaching definition
  of the RDX pointer must address a full 512-byte output within the
  linked `.bss` section. The address may be saved on the stack or
  retained in a preserved register. The caller clears ECX before the call. The
  checker tracks an upper bound on the coefficient count, including the
  32- and 8-bit population counts, the conversion to even byte offsets
  and the two scalar stores. For the Clang v4 shuffle, bounds on
  the partial population counts also cover four overlapping stores
  of eight coefficients each. The GCC v3 and v4 paths track the scaled
  output pointers, the bounds of partial population counts and the
  unsigned end checks used in the scalar tail. Every store must fit
  within 512 bytes.

These output checks apply only to the sites marked in the policy.
They assume valid buffers, non-wrapping addresses, private callee stack
space and disjoint globals and stack frames. The Python translation
checks the output ranges and supplies the word lifetimes to the proof.
Lean checks dependency propagation under these contracts.
Run `python3 -B proof/x86/test_models.py` for the translation fixtures.

### Assumptions requiring review

- Initial pointers, lengths and stack location agree. Buffers obey the
  [API contract](../../SECURITY.md#caller-responsibilities). Addresses
  are valid, writes stay within their intended buffers and calls follow
  the ABI. Library behavior depends on public addresses and lengths for
  the modeled observations.
- The exact registers listed in the policy agree at the listed loads
  and calls. These include frame restores, spilled pointers and public
  counters, transform constants, initialization state, public matrix
  words and sampling cursors. The matrix seed and public indices agree.
  For checked operations the listed key-validation results must agree,
  including any intermediate validation difference word marked public.
  The implicit rejection decision has no release rule.
- The lifter classifies these uses syntactically. It does not prove the
  provenance of every stored byte, absence of aliasing or agreement of
  values returning from every opaque call. A change to these assumptions
  can invalidate the timing argument. The policy report exposes the exact
  proof obligations. An unclassified instruction or public input fails
  the check.
- The trusted boundary includes GNU binutils, Python translation,
  instruction semantics, link metadata and Lean runtime evaluation.
  The checks enforce the reported axiom lists for `traces`, `leaf_return`, `passed_words`,
  `guarded_edge` and `barriers`.

Equal observations give equal cost only for a cost function of those
observations. The check assumes operand-independent behavior for other
operations. It does not set a processor timing mode, validate instruction
latency or establish cache, power or frequency independence. See
[Intel's timing guidance](https://www.intel.com/content/www/us/en/developer/articles/technical/software-security-guidance/best-practices/data-operand-independent-timing-isa-guidance.html)
for an example of CPU-specific conditions. Check the actual vendor and
deployment configuration separately.

## Barriers

The regular check marks both sides of each branch reachable from each
API entry until its first LFENCE, including calls and continuations.
Before that fence it permits stack accesses and fixed RIP-relative
references, and rejects caller-buffer accesses. Stack aliases must be
derived from the entry stack pointer. A return without a buffer access
is allowed. The `guarded_edge` theorem checks closure of the marked set
up to a fence. This property applies to entry paths only.

The [optional build](fenced.mk) emits optimized compiler assembly with
LTO disabled and preprocesses the hand-written assembly.
[fence.py](fence.py) inserts LFENCE at function and branch labels and
after control transfers. Verification checks the actual LFENCE encoding
at all eight entries. The `barriers` theorem checks the linear continuation
of each conditional branch, jump, call and return and the internal direct
target when present. The object is published as
`baby_mlkem768_x86_fenced.o` after verification. Link it in place of the
regular product. The regular object and benchmark remain unchanged.
The functional machine-code checks in [README.md](README.md) apply to
the regular build. The fenced version runs linked functional tests
and the full fixed corpus with `test-x86-fenced`.

The placement property assumes [serializing LFENCE behavior](../../SECURITY.md#speculation-barriers-and-machine-code).
It excludes arbitrary predicted targets, return prediction, external
library paths, store bypass and transient faults. The additional fences
have a [substantial cost](../../benchmarks/2026-12-30-hardening/README.md#x86-product-trace-and-fence-cost).
