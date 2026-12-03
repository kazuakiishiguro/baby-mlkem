	.text
	.attribute	5, "rv64imafdc"
	.globl	mod_q_add_i16
mod_q_add_i16:
# %bb.0:
	add	a0, a0, a1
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
	.size	mod_q_add_i16, .-mod_q_add_i16
