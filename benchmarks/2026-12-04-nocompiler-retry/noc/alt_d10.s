	.option	norvc
	.text
	.globl	compress_coeff_d10_alt
#: fn compress_coeff_d10_alt [x]
#:   in     a0: int(x)
#:   out    a0: int
#:   stack  0
compress_coeff_d10_alt:
	slli	a0, a0, 48
	srli	a0, a0, 48
	li	a1, 165141504
	mul	a0, a0, a1
	li	a2, 268354944
	add	a0, a0, a2
	srli	a0, a0, 29
	andi	a0, a0, 1023
	ret
	.size	compress_coeff_d10_alt, .-compress_coeff_d10_alt
