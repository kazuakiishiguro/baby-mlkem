	.text
	.attribute	5, "rv64imafdc"
	.globl	f2
#: fn f2 [x]
#:   in     a0: int(x)
#:   out    a0: int
#:   stack  0
f2:
	addi	a0, a0, 1
	ret
	.size	f2, .-f2
