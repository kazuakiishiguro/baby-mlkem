#!/usr/bin/env python3
"""Instruction-level simulation of the two reduction bodies (no RISC-V hardware).

Models the exact sequences in orig_one.s and opt_fixed.s / opt.s:
  orig:  li 315; mul; srliw 20; li -3329 (lui+addi); mul; add; sraiw 31;
         li 3329; and; add; slli 48; srai 48
  opt:   li M; mul; srli 40; li -3329; mul; add; slli b; srai b
The 12-bit variant (b=12) is the body recorded in the 2026-12-03 study; the
fixed variant (b=16) is opt_fixed.s.
"""
Q = 3329
M = 330282857
MASK32 = (1 << 32) - 1
MASK64 = (1 << 64) - 1

def sext(v, bits):
    v &= (1 << bits) - 1
    return v - (1 << bits) if v >> (bits - 1) else v

def orig(x):
    a1 = ((x * 315) & MASK32) >> 20                      # mul, srliw
    a1 = (a1 * ((-Q) & MASK64)) & MASK64                 # mul by -Q
    a0 = (x + a1) & MASK64                               # add
    a1 = (MASK64 if (a0 & MASK32) >> 31 else 0) & Q      # sraiw, and
    return sext((a0 + a1) & MASK64, 16)                  # add, slli+srai 48

def opt(x, bits=16):
    q = (x * M) >> 40
    return sext(x - q * Q, bits)

if __name__ == "__main__":
    limit = 346084868
    bad_fixed = bad_12 = 0
    first_fixed = first_12 = None
    for x in range(limit):
        o = orig(x)
        if opt(x) != o:
            bad_fixed += 1
            first_fixed = first_fixed if first_fixed is not None else x
        if opt(x, 12) != o:
            bad_12 += 1
            first_12 = first_12 if first_12 is not None else x
    print(f"x < {limit}: fixed body mismatches={bad_fixed} (first {first_fixed})")
    print(f"x < {limit}: 12-bit body mismatches={bad_12} (first {first_12})")
