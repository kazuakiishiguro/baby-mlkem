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
# q = (x * ceil(2^40/Q)) >> 40 is exactly floor(x/Q) for 0 <= x < 2^24,
# so r = x - q*Q is already in [0,Q) and the sign fixup disappears.
mod_q_reduce_ntt_u32:
	li	a1, 330282857
	mul	a1, a0, a1
	srli	a1, a1, 40
	li	a2, -3329
	mul	a1, a1, a2
	add	a0, a0, a1
	slli	a0, a0, 52
	srai	a0, a0, 52
	ret
	.size	mod_q_reduce_ntt_u32, .-mod_q_reduce_ntt_u32
