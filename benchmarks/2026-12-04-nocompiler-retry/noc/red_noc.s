	.text
	.attribute	4, 16
	.attribute	5, "rv64i2p1_m2p0_a2p1_f2p2_d2p2_zicsr2p0"
	.file	"red.c"
	.globl	reduce_orig                     # -- Begin function reduce_orig
	.p2align	2
	.type	reduce_orig,@function
reduce_orig:                            # @reduce_orig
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
.Lfunc_end0:
	.size	reduce_orig, .Lfunc_end0-reduce_orig
                                        # -- End function
	.globl	reduce_opt                      # -- Begin function reduce_opt
	.p2align	2
	.type	reduce_opt,@function
reduce_opt:                             # @reduce_opt
# %bb.0:
	slli	a1, a0, 32
	lui	a2, 80635
	addi	a2, a2, 1897
	slli	a2, a2, 32
	mulhu	a1, a1, a2
	srli	a1, a1, 40
	lui	a2, 15
	addi	a2, a2, 767
	mul	a1, a1, a2
	add	a0, a1, a0
	slli	a0, a0, 48
	srai	a0, a0, 48
	ret
.Lfunc_end1:
	.size	reduce_opt, .Lfunc_end1-reduce_opt
                                        # -- End function
	.ident	"Ubuntu clang version 18.1.3 (1ubuntu1)"
	.section	".note.GNU-stack","",@progbits
	.addrsig
