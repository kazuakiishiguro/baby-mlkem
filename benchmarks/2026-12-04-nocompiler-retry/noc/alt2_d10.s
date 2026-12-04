	.option	norvc
	.text
	.globl	compress_coeff_d10_alt2
#: fn compress_coeff_d10_alt2 [x]
#:   in     a0: int(x)
#:   out    a0: int
#:   stack  0
compress_coeff_d10_alt2:
	lui	a1, 161271
	slli	a1, a1, 14
	slli	a0, a0, 48
	mulhu	a0, a0, a1
	li	a2, 268354944
	add	a0, a0, a2
	srli	a0, a0, 29
	andi	a0, a0, 1023
	ret
	.size	compress_coeff_d10_alt2, .-compress_coeff_d10_alt2
