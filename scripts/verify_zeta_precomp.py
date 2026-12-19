#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Check generated Montgomery factors and export the AVX2 forward lanes to Lean."""
import argparse
import math
import re
import sys
from pathlib import Path

Q = 3329
QINV = -3327
ROOT = Path(__file__).resolve().parents[1]


def signed16(x):
    return (x + 32768) % 65536 - 32768


def high(root):
    return (root * 65536 + Q // 2) % Q - Q // 2


def unpack(words):
    return [signed16(word >> bit) for word in words for bit in (0, 16, 32, 48)]


def header_tables(src):
    tables = {}
    pattern = (r"static const (__m256i|__m512i|u?int16_t) (\w+)((?:\[\d+\])*)"
               r"\s*=\s*\{([^;]*)\};")
    for kind, name, dims, body in re.findall(pattern, src):
        if name in tables:
            raise ValueError(f"duplicate table {name}")
        count = math.prod(map(int, re.findall(r"\d+", dims)))
        if kind.startswith("__m"):
            count *= 16 if kind == "__m256i" else 32
            words = re.findall(r"UINT64_C\(0x([0-9a-fA-F]{16})\)", body)
            lanes = unpack(int(w, 16) for w in words)
        else:
            lanes = list(map(int, re.findall(r"-?\d+", body)))
        if len(lanes) != count:
            raise ValueError(f"{name}: expected {count} lanes, found {len(lanes)}")
        tables[name] = lanes
    return tables


def asm_table(src, name):
    bodies = re.findall(rf"^{name}:\n(.*?)^\.size {name},", src, re.M | re.S)
    if len(bodies) != 1:
        raise ValueError(f"expected exactly one assembly table {name}")
    scalar = name.endswith("_SCALAR")
    directive = ".short" if scalar else ".quad"
    values = []
    for line in bodies[0].splitlines():
        op, args = line.split(None, 1)
        if op != directive:
            raise ValueError(f"{name}: unexpected directive {op}")
        values.extend(int(token, 0) for token in args.split(","))
    return list(map(signed16, values)) if scalar else unpack(values)


def check(name, actual, expected):
    if actual is None:
        raise ValueError(f"missing table {name}")
    if len(actual) != len(expected):
        raise ValueError(f"{name}: expected {len(expected)} lanes, found {len(actual)}")
    for i, (got, want) in enumerate(zip(actual, expected)):
        if got != want:
            raise ValueError(f"{name} lane {i}: expected {want}, found {got}")


def repeat(values, n):
    return [value for value in values for _ in range(n)]


def verify(header, assembly):
    tables = header_tables(header)
    rev = [int(f"{i:07b}"[::-1], 2) for i in range(128)]
    check("ZETA", tables.get("ZETA"), [pow(17, i, Q) for i in rev])
    check("GAMMA", tables.get("GAMMA"), [pow(17, 2 * i + 1, Q) for i in rev])
    zeta = tables["ZETA"]
    hi = list(map(high, zeta))
    head_indices = repeat(range(1, 16), 16)
    tail_indices = [repeat(range(k, 2 * k), 128 // k) for k in (16, 32, 64)]
    head = [hi[i] for i in head_indices]
    tail = [[hi[i] for i in group] for group in tail_indices]
    forward = tail[0] + tail[1] + tail[2]
    inverse = forward[::-1]
    inv_scalar = hi[15:1:-1]
    checked = 0

    def pair(template, expected, high_name=None):
        nonlocal checked
        lo_name = template.format("LO")
        hi_name = high_name or template.format("HI")
        check(hi_name, tables.get(hi_name), expected)
        check(lo_name, tables.get(lo_name), [signed16(v * QINV) for v in expected])
        checked += len(expected)

    pair("ZETA_NTT_HEAD_MONT_{}", head)
    pair("ZETA_NTT_TAIL_MONT_{}_L0", tail[0])
    pair("ZETA_NTT_TAIL_MONT_{}_L12", tail[1] + tail[2])
    pair("ZETA_NTT_INV_MONT_{}", inverse + repeat(inv_scalar, 16))

    # The AVX2 Clang product walks the first 24 inverse vectors in reverse.
    # Keep the actual HI and LO words for the proof, including their signs.
    lanes = {}
    for half in ("HI", "LO"):
        name = f"ZETA_NTT_INV_MONT_{half}"
        dense = asm_table(assembly, name)
        check(name + " (.S)", dense, tables[name][:384])
        check(name + "_SCALAR (.S)", asm_table(assembly, name + "_SCALAR"),
              tables[name][384::16])
        lanes[half] = tables[f"ZETA_NTT_HEAD_MONT_{half}"] + dense[::-1]

    # Account for padded, compressed and split AVX-512 layouts explicitly.
    pair("ZETA_NTT_HEAD_MONT_{}_AVX512_DENSE", repeat(hi[2:16], 32))
    pair("ZETA_NTT_TAIL_MONT_{}_AVX512_COMPACT", hi[16:] + [0] * 24)
    dense_tail = repeat(forward, 2)
    pair("ZETA_NTT_TAIL_MONT_{}_AVX512", dense_tail)
    dense_inv = repeat(inverse, 2)
    pair("ZETA_NTT_INV_MONT_{}_AVX512_COMPACT", dense_inv[::4])
    pair("ZETA_NTT_INV_MONT_{}_AVX512_L3_SCALAR", inv_scalar[:8])
    pair("ZETA_MONT_{}_AVX512_SCALAR", hi[7:0:-1])
    # Level 3 uses a separate 256-bit low table and a full-width high table.
    check("ZETA_NTT_INV_MONT_HI_AVX512_DENSE",
          tables.get("ZETA_NTT_INV_MONT_HI_AVX512_DENSE"),
          dense_inv + repeat(inv_scalar[:8], 32))
    for name, values in (("ZETA_NTT_INV_MONT_LO_AVX512_DENSE", dense_inv),
                         ("ZETA_NTT_INV_MONT_LO_AVX512_L3", repeat(inv_scalar[:8], 16))):
        check(name, tables.get(name), [signed16(v * QINV) for v in values])
        checked += len(values)
    gamma = list(map(high, tables["GAMMA"]))
    pair("GAMMA_MONT_{}_CLANG_AVX512", gamma[::2], "GAMMA_MONT_HI_CLANG_AVX512_COMPACT")
    check("GAMMA_MONT_HI_GCC_AVX512", tables.get("GAMMA_MONT_HI_GCC_AVX512"), gamma)
    scale, scaled = high(3303), high(zeta[1] * 3303)
    for suffix, width in (("", 16), ("_AVX512", 32)):
        pair("ZETA_NTT_INV_MONT_SCALE_{}" + suffix, [scale] * width)
        pair("ZETA_NTT_INV_MONT_ZETA_SCALE_{}" + suffix, [scaled] * width)
    check("ZETA_NTT_INV_MONT_FINAL_AVX512_SCALAR",
          tables.get("ZETA_NTT_INV_MONT_FINAL_AVX512_SCALAR"),
          [scale, signed16(scaled * QINV), scaled])

    # Select one representative per root only after checking every repetition.
    indices = head_indices + [i for layer in tail_indices for i in layer]
    factors = [(zeta[i], lanes["HI"][j], lanes["LO"][j])
               for j, i in enumerate(indices) if j == 0 or indices[j - 1] != i]
    return factors, checked


def lean_input(factors):
    rows = ",\n".join(f"    ⟨{root}, {hi}, {lo}⟩" for root, hi, lo in factors)
    return f"""-- Generated by scripts/verify_zeta_precomp.py from the Clang AVX2 tables.
namespace AVX2BF

structure ForwardFactor where
  root : Nat
  hi : BitVec 16
  lo : BitVec 16

def shippedTwiddles : List ForwardFactor :=
  [
{rows}
  ]

end AVX2BF
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("header", nargs="?", type=Path, default=ROOT / "ntt_roots_generated.h")
    parser.add_argument("--asm", type=Path, default=ROOT / "ntt_roots_avx2_constants.S")
    parser.add_argument("--emit-lean", type=Path, help="write ForwardFactors.lean after validation")
    args = parser.parse_args()
    try:
        factors, checked = verify(args.header.read_text(), args.asm.read_text())
        if args.emit_lean:
            args.emit_lean.write_text(lean_input(factors))
    except (OSError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    print(f"zeta_precomp_lanes_checked={checked} avx2_forward_factors={len(factors)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
