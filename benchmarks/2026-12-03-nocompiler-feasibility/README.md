# Can this repository use NoCompiler to optimize the binary directly and prove it in Lean 4?

Short answer: **not for the artifact we ship, and not automatically for the
rewrites that are worth doing** — but the pipeline does work on the RISC-V port
of the same scalar code, and the case study below shows exactly where the
automatic proof stops and what filling that gap costs.

## 1. What NoCompiler is (v0.1.2, checked 2026-12-03)

[h5i-dev/NoCompiler](https://github.com/h5i-dev/NoCompiler), Apache-2.0,
`nocompiler` CLI plus a Lean 4 project (`leanprover/lean4:v4.35.0`).

- Typed assembly for **RISC-V (RV64)** and **AArch64** (`README.md`, and
  `--target aarch64` in the CLI). There is no x86-64 machine semantics.
- `safe check|prove` — memory safety by type checking, soundness in Lean.
- `equiv check|prove|infer|cert` — functional equivalence of two functions,
  proved in Lean (`PartialEquiv` unconditionally, `TotalEquiv` when both sides
  type-check).
- `verify` — a replacement proof: safe and equivalent under the original contract.
- The `compile` subcommand in the README (C/C++/Rust → typed RV64 assembly) is on
  `main` but is **not in the v0.1.2 release binary**; the release has `safe`,
  `equiv`, `verify`, `ui` and the analysis toolkit.

Installation in this sandbox needed three accommodations, all reproducible:

| Issue | Work-around |
|---|---|
| `$HOME` is read-only | `ELAN_HOME`, `NOCOMPILER_INSTALL_DIR`, `NOCOMPILER_HOME` under the workspace |
| no `ld.lld` | symlink `ld.lld` → rustup's `rust-lld` (LLD 21.1.2) |
| no user systemd bus (`Failed to connect to bus`) | `systemd-run` shim that strips its options and `exec`s the command |

Environment: clang 18.1.3 (Ubuntu), Lean 4.35.0, `llvm-mca-18`.

## 1b. Round 2: the optimization was carried into the product

The reciprocal reduction is now in `baby-mlkem.c` behind
`MLKEM_RECIPROCAL_REDUCE`, which is defined for every target **except x86**
(x86 keeps the multiply-shift form it already had; measured neutral there, see
below).  It replaces both scalar reduction sites:

- `mod_q_reduce_ntt_u32()`, once per NTT butterfly (`x ≤ 3328²`);
- the three `% Q` in `ntt_mul_acc3()` / `ntt_mul_acc3_factored_gamma()`
  (`x ≤ 6·3328² = 66,448,384`).

`q = (x·ceil(2^40/Q)) >> 40` is exactly `x/Q` for `x < 346,084,868`, so the
result is in `[0,Q)` and both fixups disappear.

**Correctness.** `make test` and `make test-product` pass on x86 with the
reciprocal path *forced on* (`-DMLKEM_RECIPROCAL_REDUCE`), which exercises the
new arithmetic end to end; the default x86 build, the AVX2-only build and the
native build are unchanged and pass.  `lean/MlkemReduce.lean` machine-checks
both domains exhaustively (11,075,585 and 66,448,385 inputs).

**A domain subtlety the exhaustive check caught.** The shipped NTT form
computes `x*315` in 32 bits, which wraps above `2^32/315 = 13,632,170`; a first
attempt to state one lemma over the whole `6Q²` domain failed, because the
basemul reductions use `% Q` (no wrap) while the NTT one does not.  The two
domains are now separate statements, matching the code.

### Measured cost per unit (`llvm-mca-18`, not silicon)

| Target | Unit | before | after | delta |
|---|---|---|---|---|
| RV64 (SiFive U74) | `mod_q_reduce_ntt_u32` | 15 instr, 16.04 cy | 9 instr, 13.03 cy | **-18.8%** |
| RV64 (U74) | NTT butterfly | 34 instr, 36.0 cy | 29 instr, 33.0 cy | **-8.3%** |
| RV64 (U74) | basemul pair (3 reductions) | 90 instr, 101.0 cy | 66 instr, 72.0 cy | **-28.7%** |
| AArch64 (Neoverse N1) | `mod_q_reduce_ntt_u32` | 9 instr, 7.04 cy | 7 instr, 7.05 cy | 0.0% |
| AArch64 (N1) | NTT butterfly | 26 instr, 14.0 cy | 21 instr, 10.0 cy | **-28.6%** |
| AArch64 (N1) | basemul pair | 49 instr, 22.0 cy | 36 instr, 16.0 cy | **-27.3%** |

The leaf result on AArch64 is a useful negative: `madd` and `csel` already fold
the multiply-subtract and the fixup, so the reciprocal form only trades one
`mov` for one `cmp`/`csel` and is latency-bound at the same 7 cycles.  In the
*loop* the picture changes, because the 40-bit reciprocal constant is hoisted
and the per-iteration `cmp`/`csel` disappears: the butterfly drops 14.0 → 10.0
cycles.

x86-64 scalar profile with the same change forced on (`benchc` core columns,
ns/op keygen/encaps/decaps/roundtrip): `21,647/21,880/25,035/68,745` against
`21,342/21,837/24,975/68,933` and `21,418/21,800/25,061/68,028` against
`21,918/21,812/25,002/68,445` — neutral within noise, hence the guard.

### Estimated effect on an operation

Component shares from the x86 scalar-profile stage harness, applied to the
per-unit deltas above (NTT ≈ 896 butterflies, basemul ≈ 128 pairs; shares
assumed to carry over to the other ISAs, which is the estimate's main
assumption):

| Profile | keygen NTT share | keygen basemul share | estimated keygen gain |
|---|---:|---:|---:|
| RV64 | 37.6% | 6.9% | **≈5%** |
| AArch64 | 37.6% | 6.9% | **≈13%** |

| Profile | encaps NTT share | encaps accumulate share | estimated encaps gain |
|---|---:|---:|---:|
| RV64 | 17.8% | 32.6% | **≈7%** |
| AArch64 | 17.8% | 32.6% | **≈10%** |

So: roughly 5-7% on RV64 and 10-13% on AArch64 for the scalar path, from a
change that is a handful of lines and is exercised by the existing test suite.
No RISC-V or AArch64 hardware (or emulator) was available, so these are
`llvm-mca` estimates scaled by measured work shares, not wall-clock results.

### Ports

The core now cross-compiles cleanly for both targets with the new reduction
(`clang --target=riscv64 -march=rv64gc` and `--target=aarch64 -march=armv8-a`,
freestanding, minimal shim headers): zero errors.  The x86-64 production
artifacts are byte-identical to before the change (native 51,171 B, AVX2-only
43,966 B), since the guard keeps the x86 path untouched.

## 2. What works on this repository's code

`mod_q_reduce_ntt_u32` (baby-mlkem.c:2138) reduces a product of two coefficients
below `Q` and is on the scalar NTT path.  Lifted verbatim into
[`rv64/mlkem_leaf.c`](rv64/mlkem_leaf.c), compiled for RV64 with
`clang --target=riscv64 -march=rv64gc -O3`, it is 15 instructions
([`rv64/orig_one.s`](rv64/orig_one.s)).

The rewrite ([`rv64/opt.s`](rv64/opt.s), 9 instructions) replaces the 32-bit
reciprocal `(x*315)>>20` with `(x*ceil(2^40/Q))>>40`, which is exactly `x/Q` on
the call-site domain, so the sign fixup disappears:

| | instructions | llvm-mca cycles/call (SiFive U74) | block RThroughput |
|---|---:|---:|---:|
| clang 18 `-O3` (original) | 15 | 16.04 | 7.5 |
| rewrite | 9 | **13.03 (-18.8%)** | 5.5 |

(`llvm-mca-18 -mcpu=sifive-u74 -iterations=100`, see [`llvm-mca.txt`](llvm-mca.txt).)

NoCompiler's type checker accepts the original with a signature
([`rv64/orig_signed.s`](rv64/orig_signed.s) /
[`rv64/opt_signed.s`](rv64/opt_signed.s)):

```
$ nocompiler safe check orig_signed.s
mod_q_reduce_ntt_u32: checked (1 queries, 264 µs)
```

so the memory-safety half of the pipeline applies to this code today.

## 3. Where the automatic equivalence proof stops

```
$ nocompiler equiv prove orig_signed.s:mod_q_reduce_ntt_u32 \
      opt_signed.s:mod_q_reduce_ntt_u32 --prove
{"verdict":"reject","dag":"failed",
 "why":["no certificate proposed (no alignment of the loops fits the sample runs)"]}
```

The failure is real, not a setup problem: the reference pair from the same
release proves on this machine (`examples/rel/sum.s` vs `sum_endptr.s` →
`{"verdict":"accept","proof":"total","kernel_seconds":1.3}`), and an
over-strong claim of ours — `x ≤ 2^24` instead of the call-site bound — is
correctly rejected.

Why the rewrite is out of reach of the automatic checkers:

- `(x*315)>>20` and `(x*M)>>40` are **not the same quotient**.  On the
  call-site domain `[0, 3328²]` they differ on **1,035,265 of 11,075,585
  inputs** ([`rv64/quot.c`](rv64/quot.c)).
- The outputs still agree because the original's fixup repairs the only
  mismatch pattern: the 32-bit quotient is never too small, only one too
  large, and in that case `x - q*Q` is negative and `+Q` restores the true
  remainder ([`rv64/cmp.c`](rv64/cmp.c) reports 0 differences on the domain,
  and 3,142,399 differences beyond it, where the original's result is not fully
  reduced).
- The documented escape hatch, rewrite lemmas (`--lemmas`), expresses algebraic
  identities over `mul`/`mulhu`/`srl` (`examples/rel/lemmas/preshift13.lem`);
  it cannot state "these two divisions agree, and the fixup absorbs the case
  where they do not".

So this class of optimisation — the one that exploits input ranges, which is
where the cycle wins are — needs a proof that reasons about the *values*, not
about the algebraic shape.

## 4. The number theory, machine-checked in Lean 4

[`lean/MlkemReduce.lean`](lean/MlkemReduce.lean) defines both computations as
functions into `Int` and proves

```lean
theorem equiv_exhaustive : allAgree = true
```

with `allAgree` checking `orig x == opt x` for **all 11,075,585 inputs** of the
domain.  It compiles against Lean 4.35.0 in 5.7 s, uses only core Lean (the
NoCompiler project has no dependencies), and `#print axioms` reports
`propext, Classical.choice, Quot.sound` plus the `native_decide` axiom — the
same trust level as NoCompiler's default `--prove` mode (`--kernel` replaces
`native_decide` with a kernel reduction and is much slower).

The file also records the paper proof an algebraic version would follow:

- `315·Q = 2^20 + 59`, so `(x·315)>>20` is `a` or `a+1` for `x = a·Q + b`, and
  the negative case is exactly the one the fixup repairs;
- `M·Q = 2^40 + 3177`, so `(x·M)>>40 = a` exactly and no fixup is needed.

Formalising that in Lean would need div/mod reasoning that a dependency-free
project lacks: core `omega` hits its recursion limit on the 40-bit numerals, and
Mathlib's `omega`/`nlinarith`/`ring` are unavailable.  The exhaustive proof is
what this repository can check today.

## 4b. Correction (2026-12-04): the hand-written body was wrong

The 9-instruction `rv64/opt.s` in round 1 ended with `slli 52; srai 52`, i.e. it
sign-extended the result from 12 bits. The function returns `int16_t`, so every
value at or above 2048 came out negative: at `x = 2048` the body returns
`-2048` while the original returns `2048`. The 18.8% cycle figure was measured
on that body and is therefore not a comparison of equivalent code.

Corrected record:

- `rv64/opt_fixed.s` is the same body with `48/48` sign extension; it matches
  the original instruction-by-instruction for `x < 13,632,170` (the range in
  which the original's 32-bit `x*315` does not wrap), checked by
  instruction-level simulation, and the Lean statement in `lean/MlkemReduce.lean`
  covers the arithmetic of both forms.
- The corrected body is 11 instructions, 13.03 cycles, block throughput 5.5,
  against 15 / 16.04 / 7.5 for the original — the same 18.8% cycle and 27%
  throughput difference, now on equivalent code.
- The rejection recorded in section 3 is confounded: that assembly also had the
  C extension enabled (44 bytes of RVC, which NoCompiler's RV64 model does not
  decode) and no `where` range on the signature. The number-theory result
  stands on its own; the claim "the checker cannot certify this rewrite" is
  limited to the invocations recorded here.

## 5. Answer for the shipped artifact

The artifact this repository ships is **x86-64 with AVX2/AVX-512 intrinsics**
(`make product` → 51,171 bytes native, 43,966 bytes AVX2-only).  NoCompiler has
no x86-64 semantics, so:

- its type checker cannot check our production machine code;
- its relational checker cannot prove anything about it;
- the analysis toolkit can disassemble an x86-64 ELF, but nothing it reports
  feeds a proof (`docs/toolkit/`: "Nothing the toolkit computes is an input to a
  proof").

What would be needed, in increasing cost:

1. **An AArch64 port of the kernel** — NoCompiler supports AArch64, so a scalar
   AArch64 build of the same hot functions could be optimized and proved today.
   The repository has no AArch64 build yet.
2. **An RV64 port plus hand-written equivalence lemmas** — the pipeline above
   already type-checks our code; the missing piece is a Lean lemma (or a
   hand-written `Rel` proof) for range-dependent rewrites.  For this one function
   the mathematical core is proved here; bridging it to the machine semantics is
   the remaining work, and it is the same shape for each rewrite, not a one-off.
3. **x86-64 support in the framework** — an x86-64 machine semantics, typed
   assembly for AVX2/AVX-512, and the same soundness proofs.  Out of scope for a
   patch to this repository.

## 6. Reproduction

```sh
# toolchain (workspace-local, no $HOME writes)
export ELAN_HOME=$PWD/.verify-work/nocompiler/elan
export NOCOMPILER_INSTALL_DIR=$PWD/.verify-work/nocompiler/bin
export NOCOMPILER_HOME=$PWD/.verify-work/nocompiler/home
sh install.sh --lean-only          # prebuilt Lean project
lake build NoCompiler              # in $NOCOMPILER_HOME/0.1.2/lean

# our case study
cd benchmarks/2026-12-03-nocompiler-feasibility/rv64
nocompiler safe check orig_signed.s
nocompiler equiv prove orig_signed.s:mod_q_reduce_ntt_u32 \
    opt_signed.s:mod_q_reduce_ntt_u32 --prove
llvm-mca-18 -mtriple=riscv64 -mcpu=sifive-u74 -iterations=100 opt.s

# the Lean statement
lake env lean benchmarks/2026-12-03-nocompiler-feasibility/lean/MlkemReduce.lean
```

## 7. Caveats

- NoCompiler v0.1.2 is a 2026-12-01 release; `main` already has the C frontend
  (`compile`), which would have produced the annotated assembly automatically.
  The conclusions above are about the released binary.
- `llvm-mca` cycle counts are estimates for a SiFive U74 model, not measurements
  on silicon; no RISC-V hardware or emulator was available in this sandbox.
- The domain bound `x ≤ 3328²` is the *call-site* bound for
  `mod_q_reduce_ntt_u32`; the function itself is only a full reduction inside
  that domain, as the 3,142,399 disagreements beyond it show.
