	.text
	.attribute	5, "rv64imafdc"
	.globl	f1
#: fn f1 [x]
#:   in     a0: int(x)
#:   out    a0: int
#:   stack  0
f1:
	addi	a0, a0, 1
	ret
	.size	f1, .-f1
