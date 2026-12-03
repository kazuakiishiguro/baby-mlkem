	.text
	.file	"bfly.c"
	.globl	bfly_orig                       // -- Begin function bfly_orig
	.p2align	2
	.type	bfly_orig,@function
bfly_orig:                              // @bfly_orig
	.cfi_startproc
// %bb.0:
	ldrh	w8, [x1]
	and	w9, w2, #0xffff
	mov	w10, #-3329                     // =0xfffff2ff
	mul	w8, w8, w9
	mov	w9, #315                        // =0x13b
	mul	w9, w8, w9
	lsr	w9, w9, #20
	madd	w8, w9, w10, w8
	mov	w10, #218169344                 // =0xd010000
	lsl	w9, w8, #16
	cmp	w8, #0
	add	w10, w9, w10
	csel	w8, w10, w9, lt
	ldrsh	w9, [x0]
	asr	w8, w8, #16
	subs	w10, w9, w8
	add	w8, w8, w9
	mov	w9, #62207                      // =0xf2ff
	add	w11, w10, #3329
	add	w9, w8, w9
	csel	w10, w11, w10, lt
	cmp	w8, #3328
	csel	w8, w9, w8, gt
	strh	w10, [x1]
	strh	w8, [x0]
	ret
.Lfunc_end0:
	.size	bfly_orig, .Lfunc_end0-bfly_orig
	.cfi_endproc
                                        // -- End function
	.globl	bfly_magic                      // -- Begin function bfly_magic
	.p2align	2
	.type	bfly_magic,@function
bfly_magic:                             // @bfly_magic
	.cfi_startproc
// %bb.0:
	ldrh	w8, [x1]
	and	w9, w2, #0xffff
	mov	w10, #62207                     // =0xf2ff
	mul	w8, w8, w9
	mov	w9, #46953                      // =0xb769
	movk	w9, #5039, lsl #16
	umull	x9, w8, w9
	lsr	x9, x9, #40
	madd	w8, w9, w10, w8
	ldrsh	w9, [x0]
	sxth	w8, w8
	subs	w11, w9, w8
	add	w8, w8, w9
	add	w12, w11, #3329
	add	w10, w8, w10
	csel	w9, w12, w11, lt
	cmp	w8, #3328
	csel	w8, w10, w8, gt
	strh	w9, [x1]
	strh	w8, [x0]
	ret
.Lfunc_end1:
	.size	bfly_magic, .Lfunc_end1-bfly_magic
	.cfi_endproc
                                        // -- End function
	.ident	"Ubuntu clang version 18.1.3 (1ubuntu1)"
	.section	".note.GNU-stack","",@progbits
	.addrsig
