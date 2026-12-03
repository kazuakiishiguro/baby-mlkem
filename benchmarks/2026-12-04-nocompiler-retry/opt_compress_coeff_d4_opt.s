	.text
	.attribute	5, "rv64imafdc"
	.globl	compress_coeff_d4_opt
compress_coeff_d4_opt:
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
	.size	compress_coeff_d4_opt, .-compress_coeff_d4_opt
