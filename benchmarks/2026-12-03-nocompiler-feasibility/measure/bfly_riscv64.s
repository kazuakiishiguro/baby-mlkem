	.text
	.attribute	4, 16
	.attribute	5, "rv64i2p1_m2p0_a2p1_f2p2_d2p2_c2p0_zicsr2p0_zifencei2p0"
	.file	"bfly.c"
	.globl	bfly_orig                       # -- Begin function bfly_orig
	.p2align	1
	.type	bfly_orig,@function
bfly_orig:                              # @bfly_orig
# %bb.0:
	lhu	a3, 0(a1)
	mul	a2, a3, a2
	li	a3, 315
	mul	a3, a2, a3
	srliw	a3, a3, 20
	lui	a4, 1048575
	addi	a4, a4, 767
	mul	a3, a3, a4
	add	a2, a2, a3
	lh	a3, 0(a0)
	slli	a4, a2, 16
	sraiw	a2, a2, 31
	lui	a5, 53264
	and	a2, a2, a5
	add	a2, a2, a4
	sraiw	a2, a2, 16
	sub	a4, a3, a2
	srli	a6, a4, 31
	lui	a5, 1
	addi	a5, a5, -767
	and	a5, a6, a5
	add	a4, a4, a5
	sh	a4, 0(a1)
	add	a2, a2, a3
	li	a1, 13
	slli	a1, a1, 8
	slt	a1, a1, a2
	negw	a1, a1
	lui	a3, 15
	addi	a3, a3, 767
	and	a1, a1, a3
	add	a1, a1, a2
	sh	a1, 0(a0)
	ret
.Lfunc_end0:
	.size	bfly_orig, .Lfunc_end0-bfly_orig
                                        # -- End function
	.globl	bfly_magic                      # -- Begin function bfly_magic
	.p2align	1
	.type	bfly_magic,@function
bfly_magic:                             # @bfly_magic
# %bb.0:
	lhu	a3, 0(a1)
	mul	a2, a3, a2
	lui	a3, 80635
	addiw	a3, a3, 1897
	mul	a3, a2, a3
	srli	a3, a3, 40
	lui	a4, 15
	addi	a6, a4, 767
	mul	a3, a3, a6
	lh	a5, 0(a0)
	add	a2, a2, a3
	slli	a2, a2, 48
	srai	a2, a2, 48
	sub	a3, a5, a2
	srli	a7, a3, 31
	lui	a4, 1
	addi	a4, a4, -767
	and	a4, a7, a4
	add	a3, a3, a4
	sh	a3, 0(a1)
	add	a2, a2, a5
	li	a1, 13
	slli	a1, a1, 8
	slt	a1, a1, a2
	negw	a1, a1
	and	a1, a1, a6
	add	a1, a1, a2
	sh	a1, 0(a0)
	ret
.Lfunc_end1:
	.size	bfly_magic, .Lfunc_end1-bfly_magic
                                        # -- End function
	.ident	"Ubuntu clang version 18.1.3 (1ubuntu1)"
	.section	".note.GNU-stack","",@progbits
	.addrsig
