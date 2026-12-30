#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Emit the standalone AAPCS64 ML-KEM-768 profile for the trace proof.

x0..x5 are arguments. x6..x11 hold only public pointers and counters.
x12..x17 hold all data. There are no calls or linker-provided routines.
The emitted object is checked independently of this generator.
"""
from contextlib import contextmanager
from itertools import count

Q = 3329
# The first page holds Keccak A, B, C, round constants and byte buffers.
B, C, RC = 200, 400, 448
G, H, MSG, REJECT, CHECK, REENC = 640, 704, 736, 768, 800, 1024
# Pages two and three hold 256-coefficient polynomials and root tables.
TMP, VEC = 4096, 5120
# VEC consists of three polynomials, followed by the accumulator and noise.
ACC, NOISE, TABLE, GAMMA = 8192, 9216, 10240, 10752
serial = count()
RC64 = (
    0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
    0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
    0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
)
RHO = (0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43, 25, 39, 41, 45, 15,
       21, 8, 18, 2, 61, 56, 14)


def emit(*instructions):
    for line in instructions:
        print("    " + line)


def label():
    return f".L{next(serial)}"


def fence():
    emit("dsb sy", "isb")


def mark(target):
    print(target + ":")
    fence()


def branch(op, target):
    emit(f"{op} {target}")
    fence()


@contextmanager
def repeat(reg, times):
    start = label()
    emit(f"movz x{reg}, #{times}")
    mark(start)
    yield
    emit(f"sub x{reg}, x{reg}, #1")
    branch(f"cbnz x{reg},", start)


def stack(off):
    return ("sp", off)


def plus(addr, n):
    return addr[0], addr[1] + n


def point(reg, addr):
    base, off = addr
    if off >= 4096:
        emit(f"add x{reg}, {base}, #{off // 4096}, lsl #12")
        base = f"x{reg}"
        off %= 4096
    emit(f"add x{reg}, {base}, #{off}")


def constant(reg, value):
    emit(f"movz x{reg}, #{value & 65535}")
    for shift in (16, 32, 48):
        limb = (value >> shift) & 65535
        if limb:
            emit(f"movk x{reg}, #{limb}, lsl #{shift}")


def copy(src, dst, size):
    assert size % 8 == 0
    point(6, src)
    point(7, dst)
    with repeat(8, size // 8):
        emit("ldr x12, [x6]", "str x12, [x7]", "add x6, x6, #8", "add x7, x7, #8")


def zero(addr, size):
    assert size % 8 == 0
    point(6, addr)
    with repeat(7, size // 8):
        emit("str xzr, [x6]", "add x6, x6, #8")


def enter():
    for _ in range(3):
        emit("sub sp, sp, #1, lsl #12", "str xzr, [sp]")
    for i, rc in enumerate(RC64):
        constant(12, rc)
        emit(f"str x12, [sp, #{RC + i * 8}]")


def leave():
    zero(stack(0), 12288)
    emit("add sp, sp, #3, lsl #12")
    for reg in range(12, 18):
        emit(f"movz x{reg}, #0")
    emit("cmp w12, #0")


def permute():
    """FIPS 202 Keccak-f[1600]. Keep x6..x9 available to the caller."""
    point(10, stack(RC))
    with repeat(11, 24):
        for x in range(5):
            emit(f"ldr x12, [sp, #{8*x}]")
            for y in range(1, 5):
                emit(f"ldr x13, [sp, #{8*(x+5*y)}]", "eor x12, x12, x13")
            emit(f"str x12, [sp, #{C+8*x}]")
        for x in range(5):
            emit(f"ldr x12, [sp, #{C+8*((x-1)%5)}]",
                 f"ldr x13, [sp, #{C+8*((x+1)%5)}]", "eor x12, x12, x13, ror #63")
            for y in range(5):
                src = x + 5*y
                dst = y + 5*((2*x + 3*y) % 5)
                emit(f"ldr x13, [sp, #{8*src}]", "eor x13, x13, x12")
                if RHO[src]:
                    emit(f"ror x13, x13, #{64-RHO[src]}")
                emit(f"str x13, [sp, #{B+8*dst}]")
        for y in range(5):
            for x in range(5):
                emit(f"ldr x{12+x}, [sp, #{B+8*(x+5*y)}]")
            for x in range(5):
                emit(f"bic x17, x{12+(x+2)%5}, x{12+(x+1)%5}",
                     f"eor x17, x17, x{12+x}", f"str x17, [sp, #{8*(x+5*y)}]")
        emit("ldr x12, [x10]", "add x10, x10, #8", "ldr x13, [sp]",
             "eor x13, x13, x12", "str x13, [sp]")


def absorb(pieces, rate, domain, suffix=b"", squeeze=True):
    # ML-KEM hashes only whole lanes followed by at most two suffix bytes.
    zero(stack(0), 200)
    off = 0
    for addr, length in pieces:
        assert length % 8 == 0
        point(6, addr)
        for i in range(0, length, 8):
            emit(f"ldr x12, [x6, #{i}]", f"ldr x13, [sp, #{off}]",
                 "eor x13, x13, x12", f"str x13, [sp, #{off}]")
            off += 8
            if off == rate:
                permute()
                off = 0
    assert off + len(suffix) < rate - 1
    for index, val in enumerate(suffix + bytes([domain])):
        emit(f"ldrb w12, [sp, #{off+index}]", f"movz w13, #{val}",
             "eor w12, w12, w13", f"strb w12, [sp, #{off+index}]")
    emit(f"ldrb w12, [sp, #{rate-1}]", "eor w12, w12, #128",
         f"strb w12, [sp, #{rate-1}]")
    if squeeze:
        permute()


def public_hash(ek, dst):
    absorb([(ek, 1184)], 136, 6)
    copy(stack(0), dst, 32)


def derive(m, h):
    absorb([(m, 32), (h, 32)], 72, 6)
    copy(stack(0), stack(G), 64)


def matrix(rho, col, row):
    # Only the two comparisons of public SHAKE128 candidates are released.
    absorb([(rho, 32)], 168, 31, bytes([col, row]), squeeze=False)
    point(6, stack(TMP))
    emit("movz x7, #256")
    block, done = label(), label()
    mark(block)
    permute()
    point(8, stack(0))
    with repeat(9, 56):
        emit("ldrb w12, [x8]", "ldrb w13, [x8, #1]", "ldrb w14, [x8, #2]",
             "orr w12, w12, w13, lsl #8", "and w12, w12, #4095",
             "lsr w13, w13, #4", "orr w13, w13, w14, lsl #4",
             "add x8, x8, #3")
        for reg in (12, 13):
            skip = label()
            emit(f"cmp w{reg}, #3329")
            branch("b.hs", skip)
            emit(f"str w{reg}, [x6]", "add x6, x6, #4", "sub x7, x7, #1")
            branch("cbz x7,", done)
            mark(skip)
    branch("b", block)
    mark(done)


def roots():
    for i in range(128):
        rev = int(f"{i:07b}"[::-1], 2)
        for start, exp in ((TABLE, rev), (GAMMA, 2*rev+1)):
            emit(f"movz w12, #{pow(17, exp, Q)}", f"str w12, [sp, #{start+4*i}]")


def lower(r):
    # Correct a signed difference in [-q,q).
    emit(f"add w16, w{r}, #3329", f"cmp w{r}, #3329", f"csel w{r}, w16, w{r}, hs")


def upper(r):
    # Canonicalize an unsigned value below 2q.
    emit(f"sub w16, w{r}, #3329", f"cmp w{r}, #3329", f"csel w{r}, w16, w{r}, hs")


def divide(r, quotient=False):
    # floor(2^32/q) gives an underestimate by at most one for a 32-bit input.
    constant(16, (1 << 32) // Q)
    emit(f"umull x16, w{r}, w16", "lsr x16, x16, #32", "movz w17, #3329",
         f"msub w{r}, w16, w17, w{r}")
    if quotient:
        emit(f"cmp w{r}, #3329", f"cinc w{r}, w16, hs")
    else:
        upper(r)


def noise(seed, nonce, dst):
    absorb([(seed, 32)], 136, 31, bytes([nonce]))
    point(6, stack(0))
    point(7, stack(dst))
    with repeat(8, 128):
        emit("ldrb w15, [x6]", "add x6, x6, #1")
        for offset in (0, 4):
            emit(f"ubfx w12, w15, #{offset}, #1")
            for i in (1, 2, 3):
                op = "add" if i == 1 else "sub"
                emit(f"ubfx w13, w15, #{offset+i}, #1", f"{op} w12, w12, w13")
            lower(12)
            emit("str w12, [x7]", "add x7, x7, #4")


def ntt(poly, inverse=False):
    point(7, stack(TABLE + 4*(127 if inverse else 1)))
    for level in (range(1, 8) if inverse else range(7, 0, -1)):
        size = 1 << level
        point(6, stack(poly))
        with repeat(8, 128 // size):
            emit("ldr w15, [x7]", ("sub" if inverse else "add") + " x7, x7, #4")
            with repeat(9, size):
                emit("ldr w12, [x6]", f"ldr w13, [x6, #{4*size}]")
                if not inverse:
                    emit("mul w13, w13, w15")
                    divide(13)
                emit("add w14, w12, w13")
                upper(14)
                emit("sub w13, w13, w12" if inverse else "sub w13, w12, w13")
                lower(13)
                if inverse:
                    emit("mul w13, w13, w15")
                    divide(13)
                emit("str w14, [x6]", f"str w13, [x6, #{4*size}]", "add x6, x6, #4")
            emit(f"add x6, x6, #{4*size}")
    if inverse:
        point(6, stack(poly))
        emit("movz w15, #3303")
        with repeat(8, 256):
            emit("ldr w12, [x6]", "mul w12, w12, w15")
            divide(12)
            emit("str w12, [x6]", "add x6, x6, #4")


def dot_term(index):
    """ACC += TMP * VEC[index] in the NTT representation."""
    for r, off in enumerate((TMP, VEC + index*1024, ACC, GAMMA), 6):
        point(r, stack(off))
    with repeat(10, 128):
        emit("ldr w12, [x6, #4]", "ldr w13, [x7, #4]", "mul w12, w12, w13")
        divide(12)
        emit("ldr w13, [x9]", "mul w12, w12, w13",
             "ldr w13, [x6]", "ldr w14, [x7]", "madd w12, w13, w14, w12",
             "ldr w15, [x8]", "add w12, w12, w15")
        divide(12)
        emit("str w12, [x8]", "ldr w12, [x6, #4]", "mul w12, w12, w14",
             "ldr w14, [x7, #4]", "madd w12, w13, w14, w12",
             "ldr w15, [x8, #4]", "add w12, w12, w15")
        divide(12)
        emit("str w12, [x8, #4]", "add x6, x6, #8", "add x7, x7, #8",
             "add x8, x8, #8", "add x9, x9, #4")


def combine(other, subtract=False):
    point(6, stack(ACC))
    point(7, stack(other))
    with repeat(8, 256):
        emit("ldr w12, [x6]", "ldr w13, [x7]",
             "sub w12, w13, w12" if subtract else "add w12, w12, w13")
        (lower if subtract else upper)(12)
        emit("str w12, [x6]", "add x6, x6, #4", "add x7, x7, #4")


def codec(bits, poly, wire, encode):
    count = {1: 8, 4: 2, 10: 4, 12: 2}[bits]
    width = bits * count // 8
    point(6, stack(poly))
    point(7, wire)
    with repeat(8, 256 // count):
        emit("movz x15, #0")
        if not encode:
            for i in range(width):
                emit(f"ldrb w12, [x7, #{i}]", f"orr x15, x15, x12, lsl #{8*i}")
        for i in range(count):
            if encode:
                emit(f"ldr w12, [x6, #{4*i}]")
                if bits != 12:
                    emit(f"lsl w12, w12, #{bits}", "add w12, w12, #1664")
                    divide(12, quotient=True)
                    emit(f"and w12, w12, #{(1 << bits)-1}")
                emit(f"orr x15, x15, x12, lsl #{bits*i}")
            else:
                emit(f"ubfx x12, x15, #{bits*i}, #{bits}")
                if bits != 12:
                    emit("movz w13, #3329", "mul w12, w12, w13",
                         f"add w12, w12, #{1 << (bits-1)}", f"lsr w12, w12, #{bits}")
                else:
                    upper(12)
                emit(f"str w12, [x6, #{4*i}]")
        if encode:
            for i in range(width):
                emit(f"lsr x12, x15, #{8*i}", f"strb w12, [x7, #{i}]")
        emit(f"add x6, x6, #{4*count}", f"add x7, x7, #{width}")


def keygen(ek, dk, coins):
    absorb([(coins, 32)], 72, 6, bytes([3]))
    copy(stack(0), stack(G), 64)
    rho, sigma = stack(G), stack(G+32)
    for i in range(3):
        s = VEC + i*1024
        noise(sigma, i, s)
        ntt(s)
        codec(12, s, plus(dk, i*384), True)
    for i in range(3):
        noise(sigma, i+3, ACC)
        ntt(ACC)
        for j in range(3):
            matrix(rho, j, i)
            dot_term(j)
        codec(12, ACC, plus(ek, i*384), True)
    copy(rho, plus(ek, 1152), 32)
    copy(ek, plus(dk, 1152), 1184)
    public_hash(ek, plus(dk, 2336))
    copy(plus(coins, 32), plus(dk, 2368), 32)


def encrypt(ek, m, ct):
    seed = stack(G+32)
    for i in range(3):
        y = VEC + i*1024
        noise(seed, i, y)
        ntt(y)
    for i in range(3):
        zero(stack(ACC), 1024)
        for j in range(3):
            matrix(plus(ek, 1152), i, j)
            dot_term(j)
        ntt(ACC, inverse=True)
        noise(seed, i+3, NOISE)
        combine(NOISE)
        codec(10, ACC, plus(ct, 320*i), True)
    zero(stack(ACC), 1024)
    for j in range(3):
        codec(12, TMP, plus(ek, j*384), False)
        dot_term(j)
    ntt(ACC, inverse=True)
    noise(seed, 6, NOISE)
    combine(NOISE)
    codec(1, NOISE, m, False)
    combine(NOISE)
    codec(4, ACC, plus(ct, 960), True)


def encaps(ct, ss, ek, coins):
    public_hash(ek, stack(H))
    derive(coins, stack(H))
    encrypt(ek, coins, ct)
    copy(stack(G), ss, 32)


def compare(a, b, size):
    assert size % 8 == 0
    point(6, a)
    point(7, b)
    emit("movz x12, #0")
    with repeat(8, size // 8):
        emit("ldr x13, [x6]", "ldr x14, [x7]", "eor x13, x13, x14",
             "orr x12, x12, x13", "add x6, x6, #8", "add x7, x7, #8")


def decaps(ss, ct, dk):
    zero(stack(ACC), 1024)
    for i in range(3):
        codec(12, VEC + i*1024, plus(dk, i*384), False)
        codec(10, TMP, plus(ct, i*320), False)
        ntt(TMP)
        dot_term(i)
    ntt(ACC, inverse=True)
    codec(4, TMP, plus(ct, 960), False)
    combine(TMP, subtract=True)
    codec(1, ACC, stack(MSG), True)
    derive(stack(MSG), plus(dk, 2336))
    encrypt(plus(dk, 1152), stack(MSG), stack(REENC))
    absorb([(plus(dk, 2368), 32), (ct, 1088)], 136, 31)
    copy(stack(0), stack(REJECT), 32)
    compare(ct, stack(REENC), 1088)
    emit("cmp x12, #0", "csetm x12, ne")
    for i in range(0, 32, 8):
        emit(f"ldr x13, [sp, #{G+i}]", f"ldr x14, [sp, #{REJECT+i}]",
             "bic x13, x13, x12", "and x14, x14, x12", "orr x13, x13, x14",
             f"str x13, [x0, #{i}]")


def validate_ek(ek):
    point(6, ek)
    emit("movz w12, #0")
    with repeat(7, 384):
        emit("ldrb w13, [x6]", "ldrb w14, [x6, #1]", "ldrb w15, [x6, #2]",
             "orr w13, w13, w14, lsl #8", "and w13, w13, #4095",
             "lsr w14, w14, #4", "orr w14, w14, w15, lsl #4", "add x6, x6, #3")
        for r in (13, 14):
            emit(f"cmp w{r}, #3329", f"cset w{r}, hs", f"orr w12, w12, w{r}")


def validate_dk(dk):
    public_hash(plus(dk, 1152), stack(CHECK))
    compare(stack(CHECK), plus(dk, 2336), 32)
    emit("orr x12, x12, x12, lsr #32")


def arg(i):
    return (f"x{i}", 0)


def checked(pointers, lengths, validator, key, operation=None, outputs=()):
    fail, done = label(), label()
    for i in pointers:
        branch(f"cbz x{i},", fail)
    for i, n in lengths:
        emit(f"sub x6, x{i}, #{n}")
        branch("cbnz x6,", fail)
    validator(arg(key))
    emit("cmp w12, #0")
    branch("b.ne", fail)
    if operation:
        roots()
        operation()
    emit("movz x0, #1")
    branch("b", done)
    mark(fail)
    for i, n in outputs:
        skip = label()
        branch(f"cbz x{i},", skip)
        zero(arg(i), n)
        mark(skip)
    emit("movz x0, #0")
    mark(done)


def clear():
    start, done = label(), label()
    branch("cbz x0,", done)
    branch("cbz x1,", done)
    mark(start)
    emit("strb wzr, [x0]", "add x0, x0, #1", "sub x1, x1, #1")
    branch("cbnz x1,", start)
    mark(done)


@contextmanager
def function(name):
    symbol = "baby_mlkem768_" + name
    print(f".global {symbol}\n.type {symbol}, %function")
    mark(symbol)
    if name != "clear":
        enter()
    yield
    if name != "clear":
        leave()
    emit("ret")
    fence()
    print(f".size {symbol}, .-{symbol}")


def main():
    print(".text")
    with function("clear"):
        clear()
    with function("validate_ek"):
        checked([0], [(1, 1184)], validate_ek, 0)
    with function("validate_dk"):
        checked([0], [(1, 2400)], validate_dk, 0)
    with function("keypair_derand"):
        roots()
        keygen(arg(0), arg(1), arg(2))
    with function("encaps_derand"):
        roots()
        encaps(arg(0), arg(1), arg(2), arg(3))
    with function("decaps"):
        roots()
        decaps(arg(0), arg(1), arg(2))
    with function("encaps_derand_checked"):
        checked([0, 1, 2, 4], [(3, 1184), (5, 32)], validate_ek, 2,
                lambda: encaps(arg(0), arg(1), arg(2), arg(4)), [(0, 1088), (1, 32)])
    with function("decaps_checked"):
        checked([0, 1, 3], [(2, 1088), (4, 2400)], validate_dk, 3,
                lambda: decaps(arg(0), arg(1), arg(3)), [(0, 32)])
    print('.section .note.GNU-stack,"",%progbits')


if __name__ == "__main__":
    main()
