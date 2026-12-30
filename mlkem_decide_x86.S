/* SPDX-License-Identifier: Apache-2.0 */
/* System V AMD64, ML-KEM-768 only. Keep this leaf and the instruction
 * encodings and semantics in proof/x86/Decision.lean in sync. */
.section .text.mlkem_decide,"ax",@progbits
.p2align 5
.globl mlkem_decide_x86
.hidden mlkem_decide_x86
.type mlkem_decide_x86,@function
mlkem_decide_x86:
    lfence
    vpxor   %ymm0, %ymm0, %ymm0
    /* Accumulate the entire difference without a data-dependent exit.
     * Every input is allowed to be unaligned. */
    .set .Loff, 0
#if defined(__AVX512F__)
    .rept 17
    vmovdqu64 .Loff(%rdi), %zmm1
    vpxorq    .Loff(%rsi), %zmm1, %zmm1
    vporq     %zmm1, %zmm0, %zmm0
    .set .Loff, .Loff+64
    .endr
    vextracti64x4 $1, %zmm0, %ymm1
    vpor    %ymm1, %ymm0, %ymm0
#else
    .rept 34
    vmovdqu .Loff(%rdi), %ymm1
    vpxor   .Loff(%rsi), %ymm1, %ymm1
    vpor    %ymm1, %ymm0, %ymm0
    .set .Loff, .Loff+32
    .endr
#endif
    /* VTEST sets ZF iff every bit is zero. Expand ZF to a keep mask.
     * Both candidates are read unconditionally. */
    vptest  %ymm0, %ymm0
    sete    %al
    movzbl  %al, %eax
    negl    %eax
    vmovd   %eax, %xmm0
    vpbroadcastd %xmm0, %ymm0
    vpand   (%rdx), %ymm0, %ymm1
    vpandn  (%rcx), %ymm0, %ymm2
    vpor    %ymm2, %ymm1, %ymm1
    vmovdqu %ymm1, (%r8)
    /* Clear the mask, flags and vector temporaries before returning. */
    xorl    %eax, %eax
    vpxor   %ymm0, %ymm0, %ymm0
    vpxor   %ymm1, %ymm1, %ymm1
    vpxor   %ymm2, %ymm2, %ymm2
    vzeroupper
    ret
    int3
.size mlkem_decide_x86, .-mlkem_decide_x86
.section .note.GNU-stack,"",@progbits
