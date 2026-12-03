	.text
	.attribute	5, "rv64imafdc"
#: fn mod_q_reduce_ntt_u32 [x]
#:   in     a0: int(x)
#:   where  0 <= x <= 11075584
#:   out    a0: int
#:   stack  0
	.globl	mod_q_reduce_ntt_u32
	.p2align	1
	.type	mod_q_reduce_ntt_u32,@function
mod_q_reduce_ntt_u32:
	li	a1, 315
	mul	a1, a0, a1
	srliw	a1, a1, 20
	lui	a2, 1048575
	addi	a2, a2, 767
	mul	a1, a1, a2
	add	a0, a0, a1
	sraiw	a1, a0, 31
	lui	a2, 1
	addi	a2, a2, -767
	and	a1, a1, a2
	add	a0, a0, a1
	slli	a0, a0, 48
	srai	a0, a0, 48
	ret
	.size	mod_q_reduce_ntt_u32, .-mod_q_reduce_ntt_u32
