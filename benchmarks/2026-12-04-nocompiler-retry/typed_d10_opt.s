	.text
	.attribute	5, "rv64imafdc"
	.globl	compress_coeff_d10_opt
#: fn compress_coeff_d10_opt [x]
#:   in     a0: int(x)
#:   out    a0: int
#:   stack  0
compress_coeff_d10_opt:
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
	.size	compress_coeff_d10_opt, .-compress_coeff_d10_opt
