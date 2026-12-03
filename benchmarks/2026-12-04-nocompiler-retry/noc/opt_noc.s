	.text
	.attribute	4, 16
	.attribute	5, "rv64i2p1_m2p0_a2p1_f2p2_d2p2_zicsr2p0"
	.file	"opt.c"
	.globl	compress_coeff_d10_opt          # -- Begin function compress_coeff_d10_opt
	.p2align	2
	.type	compress_coeff_d10_opt,@function
compress_coeff_d10_opt:                 # @compress_coeff_d10_opt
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
.Lfunc_end0:
	.size	compress_coeff_d10_opt, .Lfunc_end0-compress_coeff_d10_opt
                                        # -- End function
	.globl	compress_coeff_d4_opt           # -- Begin function compress_coeff_d4_opt
	.p2align	2
	.type	compress_coeff_d4_opt,@function
compress_coeff_d4_opt:                  # @compress_coeff_d4_opt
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
.Lfunc_end1:
	.size	compress_coeff_d4_opt, .Lfunc_end1-compress_coeff_d4_opt
                                        # -- End function
	.ident	"Ubuntu clang version 18.1.3 (1ubuntu1)"
	.section	".note.GNU-stack","",@progbits
	.addrsig
