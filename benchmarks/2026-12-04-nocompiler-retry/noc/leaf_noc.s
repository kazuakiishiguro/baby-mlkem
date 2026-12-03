	.text
	.attribute	4, 16
	.attribute	5, "rv64i2p1_m2p0_a2p1_f2p2_d2p2_zicsr2p0"
	.file	"leaf.c"
	.globl	mod_q_add_i16                   # -- Begin function mod_q_add_i16
	.p2align	2
	.type	mod_q_add_i16,@function
mod_q_add_i16:                          # @mod_q_add_i16
# %bb.0:
	add	a0, a1, a0
	li	a1, 13
	slli	a1, a1, 8
	slt	a1, a1, a0
	negw	a1, a1
	lui	a2, 15
	addi	a2, a2, 767
	and	a1, a1, a2
	add	a0, a0, a1
	slli	a0, a0, 48
	srai	a0, a0, 48
	ret
.Lfunc_end0:
	.size	mod_q_add_i16, .Lfunc_end0-mod_q_add_i16
                                        # -- End function
	.globl	mod_q_sub_i16                   # -- Begin function mod_q_sub_i16
	.p2align	2
	.type	mod_q_sub_i16,@function
mod_q_sub_i16:                          # @mod_q_sub_i16
# %bb.0:
	sub	a0, a0, a1
	srli	a1, a0, 31
	lui	a2, 1
	addi	a2, a2, -767
	and	a1, a1, a2
	add	a0, a0, a1
	slli	a0, a0, 48
	srai	a0, a0, 48
	ret
.Lfunc_end1:
	.size	mod_q_sub_i16, .Lfunc_end1-mod_q_sub_i16
                                        # -- End function
	.globl	compress_coeff_d4               # -- Begin function compress_coeff_d4
	.p2align	2
	.type	compress_coeff_d4,@function
compress_coeff_d4:                      # @compress_coeff_d4
# %bb.0:
	slli	a0, a0, 48
	srli	a0, a0, 48
	addi	a0, a0, 104
	lui	a1, 1
	addi	a1, a1, 944
	mul	a0, a0, a1
	slli	a0, a0, 40
	srli	a0, a0, 60
	ret
.Lfunc_end2:
	.size	compress_coeff_d4, .Lfunc_end2-compress_coeff_d4
                                        # -- End function
	.globl	compress_coeff_d10              # -- Begin function compress_coeff_d10
	.p2align	2
	.type	compress_coeff_d10,@function
compress_coeff_d10:                     # @compress_coeff_d10
# %bb.0:
	lui	a1, 161271
	slli	a1, a1, 14
	slli	a0, a0, 48
	mulhu	a0, a0, a1
	lui	a1, 65516
	addiw	a1, a1, 1408
	add	a0, a0, a1
	slli	a0, a0, 25
	srli	a0, a0, 54
	ret
.Lfunc_end3:
	.size	compress_coeff_d10, .Lfunc_end3-compress_coeff_d10
                                        # -- End function
	.globl	mod_q_reduce_ntt_u32            # -- Begin function mod_q_reduce_ntt_u32
	.p2align	2
	.type	mod_q_reduce_ntt_u32,@function
mod_q_reduce_ntt_u32:                   # @mod_q_reduce_ntt_u32
# %bb.0:
	li	a1, 315
	mul	a1, a0, a1
	srliw	a1, a1, 20
	lui	a2, 1048575
	addi	a2, a2, 767
	mul	a1, a1, a2
	add	a0, a1, a0
	sraiw	a1, a0, 31
	lui	a2, 1
	addi	a2, a2, -767
	and	a1, a1, a2
	add	a0, a0, a1
	slli	a0, a0, 48
	srai	a0, a0, 48
	ret
.Lfunc_end4:
	.size	mod_q_reduce_ntt_u32, .Lfunc_end4-mod_q_reduce_ntt_u32
                                        # -- End function
	.ident	"Ubuntu clang version 18.1.3 (1ubuntu1)"
	.section	".note.GNU-stack","",@progbits
	.addrsig
