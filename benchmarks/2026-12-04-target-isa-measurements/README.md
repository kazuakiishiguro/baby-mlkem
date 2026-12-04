# Measuring the reduction change on RV64 and AArch64 (2026-12-04)

The 40-bit reciprocal (`q = (x*ceil(2^40/Q))>>40`, exact for `x < 346084868`)
is used on every non-AVX-512 target.  This directory records what it does on the
two ISAs we cannot run on silicon here: the code is cross-compiled and run under
`qemu-riscv64` / `qemu-aarch64` 8.2.2, once with the reciprocal form and once with
`-DMLKEM_NO_RECIPROCAL_REDUCE` (the 32-bit form plus fixup).

| harness | RV64 | AArch64 |
|---|---|---|
| reduction only, 50M calls (`bench_reduce.c`) | **-10%** | **-30%** |
| keygen + encaps + decaps, 300 iterations (`bench_ops.c`) | **-20.2%** | **-5.1%** |

Both variants of each harness exit with the same status, i.e. they agree on the
same input sequence.  Full numbers and build commands are in
[`results.txt`](results.txt).

Caveat: qemu-user time tracks the guest instruction stream, not target cycles.
It is good evidence that the rewrite helps on both ISAs, not a cycle
measurement; the `llvm-mca` estimates (-18.8% per reduction on RV64, -28.6% per
butterfly on AArch64) point the same way.
