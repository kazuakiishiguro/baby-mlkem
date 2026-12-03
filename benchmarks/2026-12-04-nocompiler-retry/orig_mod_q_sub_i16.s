	.text
	.attribute	5, "rv64imafdc"
	.globl	mod_q_sub_i16
mod_q_sub_i16:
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
	.size	mod_q_sub_i16, .-mod_q_sub_i16
