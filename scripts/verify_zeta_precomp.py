#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check the twiddle precomputation relation in ntt_roots_generated.h.

Every Montgomery butterfly computes

    t = mulhi(b, zeta_hi) - mulhi(mullo(b, zeta_lo), q)

which is the Montgomery reduction of b * zeta_hi only when the generated tables
satisfy `zeta_lo == zeta_hi * QINV (mod 2^16)`.  This script parses every pair of
LO/HI tables (vector and scalar) and checks that relation for every lane.

Exit code 0 when every pair matches, 1 otherwise.
"""
import re
import sys
from pathlib import Path

QINV = (-3327) & 0xFFFF


def strip_braces(text):
    return text.replace("{", " ").replace("}", " ")


def vector_tables(src):
    """name -> lane values for `static const __m256i/__m512i NAME... = {...};`."""
    out = {}
    for name, _dims, body in re.findall(
            r"static const __m(?:256|512)i (\w+)((?:\[\d+\])+)\s*=\s*\{(.*?)\n\};",
            src, re.S):
        lanes = []
        for word in re.findall(r"UINT64_C\(0x([0-9a-fA-F]+)\)", body):
            value = int(word, 16)
            lanes.extend([value & 0xFFFF, (value >> 32) & 0xFFFF])
        out[name] = lanes
    return out


def scalar_tables(src):
    """name -> lane values for `static const int16_t NAME... = {...};`."""
    out = {}
    for name, _dims, body in re.findall(
            r"static const int16_t (\w+)((?:\[\d+\])+)\s*=\s*\{(.*?)\n\};",
            src, re.S):
        out[name] = [int(x) & 0xFFFF for x in re.findall(r"-?\d+", strip_braces(body))]
    return out


def main():
    header = Path(sys.argv[1] if len(sys.argv) > 1 else "ntt_roots_generated.h")
    src = header.read_text()
    tables = {**vector_tables(src), **scalar_tables(src)}
    checked = 0
    failures = 0
    for name in sorted(tables):
        if "_LO" not in name:
            continue
        hi_name = name.replace("_LO", "_HI", 1)
        if hi_name not in tables:
            continue
        lo, hi = tables[name], tables[hi_name]
        n = min(len(lo), len(hi))
        bad = [(i, lo[i], hi[i]) for i in range(n)
               if (hi[i] * QINV) & 0xFFFF != lo[i]]
        checked += n
        if bad:
            failures += 1
            i, l, h = bad[0]
            print(f"{name}: {len(bad)} mismatches, first lane {i}: "
                  f"lo={l:#06x} hi={h:#06x} hi*qinv={(h * QINV) & 0xFFFF:#06x}")
        else:
            print(f"{name:44s} lanes={len(lo):3d} ok")
    print(f"zeta_precomp_lanes_checked={checked} failing_tables={failures}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
