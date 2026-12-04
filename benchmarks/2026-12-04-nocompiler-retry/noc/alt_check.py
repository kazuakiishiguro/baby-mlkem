#!/usr/bin/env python3
"""Check the two hand-written d10 bodies against each other and against C.

clang_body  : lui 161271; slli 14; slli 48(x); mulhu; li 268354944; add;
              slli 25; srli 54
alt2_body   : same mulhu and add, but srli 29; andi 1023
The C expression is ((u16)x*1024 + 1664)*161271 >> 29 & 1023.
"""
M64 = (1 << 64) - 1
C = 0x9D7DC000000

def mulhu(a, b):
    return ((a & M64) * (b & M64)) >> 64

def clang_body(x):
    v = (mulhu((x << 48) & M64, C) + 0xFFEC580) & M64
    return ((v << 25) & M64) >> 54

def alt2_body(x):
    v = (mulhu((x << 48) & M64, C) + 0xFFEC580) & M64
    return (v >> 29) & 1023

def c_expr(x):
    n = (x & 0xFFFF) * 1024 + 1664
    return ((n * 161271) >> 29) & 1023

if __name__ == "__main__":
    bad = [x for x in range(1 << 16) if clang_body(x) != alt2_body(x) or clang_body(x) != c_expr(x)]
    print(f"d10 bodies disagree on {len(bad)} of 65536 inputs" + (f", first {bad[0]}" if bad else ""))
