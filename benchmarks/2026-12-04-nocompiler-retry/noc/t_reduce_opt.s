	.option	norvc
	.text
	.globl	reduce_opt
#: fn reduce_opt [x]
#:   in     a0: int(x)
#:   where  0 <= x <= 11075584
#:   out    a0: int
#:   stack  0
reduce_opt:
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
	.size	reduce_opt, .-reduce_opt
