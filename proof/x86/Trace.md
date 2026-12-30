# Linked x86-64 product traces

This check covers the eight public functions and all executable sections
of the regular product object in two final links on Linux. It checks a
register-dependency model with explicit assumptions about memory loads
and call results. The optional fenced object adds a stronger property
about control-flow boundaries. Neither check proves hardware constant
time or resistance to arbitrary speculation.

## Reproduction

Use the [pinned Lean toolchain](../../benchmarks/2026-12-13-simd-proof-pilot/lean-toolchain),
Python 3.9+, GNU binutils and Clang or GCC. Start with a clean build when
changing compiler or flags. CI tests x86-64-v3 and x86-64-v4.

```sh
make clean
make verify-x86-path CC=clang ARCH_CFLAGS=-march=x86-64-v4
make verify-x86-fenced CC=clang ARCH_CFLAGS=-march=x86-64-v4
# Run only on a host supporting the requested extensions.
make test-x86-fenced CC=clang ARCH_CFLAGS=-march=x86-64-v4
```

The verification targets read target code without executing it.
[check_path.py](check_path.py) asks GNU ld for the product's section
ranges. For the regular profile it requires byte equality with the
existing `product_testc` and `bench_productc`. It checks each executable
section size against the object, the disassembly bytes against the
executable, instruction coverage, transfer targets and all eight entry
points. Runtime library calls are limited to `memcpy` and `memset`.
The checker excludes startup, test and benchmark harness code, the PLT
and the library implementations.

The printed `trace_evidence` directory contains both executables,
`*.cert` inputs to Lean and `*.policy` reports keyed by linked PC.
The reports identify every public entry-register requirement and
every memory or call-result assumption used in the proof. Review
these assumptions for the exact executable. The directory is under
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
registers. A register written on that edge may instead be computed from
public inputs. Memory and call results needed for these computations
require explicit equalities at that site. For internal calls the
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
  The checks enforce the reported axiom lists for `traces`,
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
