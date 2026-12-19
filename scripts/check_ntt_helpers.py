# SPDX-License-Identifier: Apache-2.0
"""Check AVX2 tail helper widths, pointers and lane order in Clang LLVM IR.

Each wrapper accepts one pointer per contiguous group. Give every byte a
distinct symbolic label to detect intra-lane as well as whole-lane permutations.
The wrappers are checked independently so a bad store cannot undo a bad load.
This trusts Clang, the x86 little-endian layout and this small IR interpreter.
It does not check machine code or inlining at individual product call sites.
"""
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HELPERS = {"8_pair": (8, 2), "4_pair": (4, 2), "4_quad_avx2": (4, 4),
           "2_quad": (2, 4), "2_oct_avx2": (2, 8)}


def wrappers():
    yield '#include "baby-mlkem.c"'
    for name, (width, count) in HELPERS.items():
        vec = f"__m{width * count * 16}i"
        args = ", ".join(f"p{i}" for i in range(count))
        ptrs = ", ".join(f"int16_t *p{i}" for i in range(count))
        yield f"{vec} probe_load_{name}({ptrs}) {{ return load_i16x{name}({args}); }}"
        yield f"void probe_store_{name}({ptrs}, {vec} v) {{ store_i16x{name}({args}, v); }}"


def compile_ir(source):
    flags = ["-std=c99", "-D_GNU_SOURCE", "-DBABY_MLKEM_DISABLE_INTERNAL_CACHES",
             "-march=x86-64-v3", "-mavx2", "-mbmi2", "-mpopcnt", "-mno-avx512f",
             "-DMLKEM_AVX2_EXTERNAL_INV_MONT", "-DMLKEM_AVX2_EXTERNAL_SHARED_CONSTANTS",
             "-O3", "-fno-strict-aliasing", "-fno-discard-value-names", "-S", "-emit-llvm"]
    cmd = [os.environ.get("CLANG", "clang"), *flags, "-x", "c", "-", "-o", "-"]
    return subprocess.check_output(cmd, cwd=ROOT, input=source, text=True)


def require(ok, message):
    if not ok:
        raise ValueError(message)


def layout(ty):
    """Return the number of elements and the width in bytes of one element."""
    if re.fullmatch(r"i(?:8|16|32|64)", ty):
        return 1, int(ty[1:]) // 8
    match = re.fullmatch(r"<(\d+) x i(8|16|32|64)>", ty)
    require(match, f"unexpected type {ty}")
    return int(match[1]), int(match[2]) // 8


def elements(operand, values):
    ty, name = operand.rsplit(" ", 1)
    n, size = layout(ty)
    labels = (None,) * (n * size) if name in ("poison", "undef") else values[name]
    require(len(labels) == n * size, f"wrong size for {operand}")
    return [labels[i:i + size] for i in range(0, len(labels), size)]


def vector_op(instruction, values):
    """Evaluate only the data movement instructions emitted for these helpers."""
    op, args = instruction.split(" ", 1)
    if op == "bitcast":
        source, dest = args.split(" to ")
        n, size = layout(dest)
        labels = sum(elements(source, values), ())
        require(len(labels) == n * size, "invalid bitcast width")
        # Reject partial poison instead of treating known bytes of a poison
        # element as available to a later shuffle.
        for i in range(0, len(labels), size):
            require(labels[i:i + size].count(None) in (0, size), "partially undefined bitcast")
        return labels
    require(op in ("extractelement", "insertelement", "shufflevector"),
            f"unsupported instruction {instruction}")
    parts = args.split(", ", 2)
    vec = elements(parts[0], values)
    if op in ("extractelement", "insertelement"):
        match = re.fullmatch(r"i(?:32|64) (\d+)", parts[-1])
        require(match, "expected constant element index")
        i = int(match[1])
        if op == "extractelement":
            return vec[i]
        scalar, = elements(parts[1], values)
        require(len(scalar) == len(vec[i]), "invalid insertion width")
        vec[i] = scalar
        return sum(vec, ())
    vec += elements(parts[1], values)
    mask = re.fullmatch(r"<(\d+) x i32> <(.+)>", parts[2])
    require(mask, "expected constant shuffle mask")
    indices = mask[2].split(", ")
    require(len(indices) == int(mask[1]), "wrong mask length")
    result = []
    for token in indices:
        require(re.fullmatch(r"i32 (?:poison|\d+)", token), f"bad shuffle index {token}")
        result.append((None,) * len(vec[0]) if token == "i32 poison" else vec[int(token[4:])])
    return sum(result, ())


def check(body, direction, width, count):
    # pending enforces one access per original pointer, with no derived pointers.
    expected = tuple(range(width * count * 2))
    size = 2 * width
    pending = {f"%p{i}": expected[i * size:(i + 1) * size] for i in range(count)}
    values = {"%v": expected} if direction == "store" else {}
    lines = body.strip().splitlines()
    require(lines[0] == "entry:" and lines[-1].startswith("  ret "), "unexpected control flow")
    for line in lines[1:-1]:
        dest, _, instruction = line.strip().rpartition(" = ")
        if instruction.startswith(("load ", "store ")):
            op, operands = instruction.split(" ", 1)
            require(op == direction, f"unexpected {op}")
            data, pointer, align = operands.split(", ")
            require(pointer.startswith("ptr %p") and align in ("align 1", "align 2"), line)
            ptr = pointer[4:]
            require(ptr in pending, f"duplicate or unexpected access to {ptr}")
            labels = pending.pop(ptr)
            if op == "load":
                n, unit = layout(data)
                require(n * unit == size, f"expected {size}-byte load at {ptr}")
                values[dest] = labels
            else:
                require(sum(elements(data, values), ()) == labels, f"wrong store at {ptr}")
        else:
            values[dest] = vector_op(instruction, values)
    require(not pending, f"missing accesses to {list(pending)}")
    ret = lines[-1].strip()[4:]
    if direction == "load":
        require(sum(elements(ret, values), ()) == expected, "wrong load order")
    else:
        require(ret == "void", "unexpected return value")


def regressions(body, direction, width, count):
    """Swap two pointer uses in the real IR while preserving access coverage."""
    swapped = re.sub(r"ptr %p([01]),", lambda m: f"ptr %p{1 - int(m[1])},", body)
    try:
        check(swapped, direction, width, count)
    except ValueError:
        return
    raise ValueError("accepted swapped pointer arguments")


def main():
    ir = compile_ir("\n".join(wrappers()))
    require('target triple = "x86_64-' in ir and 'target datalayout = "e-' in ir, "expected x86-64")
    for name, (width, count) in HELPERS.items():
        for direction in ("load", "store"):
            symbol = f"probe_{direction}_{name}"
            functions = re.findall(rf"^define [^\n]*@{symbol}\(([^\n]*)\)[^\n]*\{{\n(.*?)^\}}",
                                   ir, flags=re.MULTILINE | re.DOTALL)
            require(len(functions) == 1, f"missing or ambiguous wrapper {symbol}")
            args, body = functions[0]
            params = [f"%p{i}" for i in range(count)] + (["%v"] if direction == "store" else [])
            require(re.findall(r"%\w+", args) == params, f"unexpected arguments to {symbol}")
            try:
                check(body, direction, width, count)
                regressions(body, direction, width, count)
            except (KeyError, ValueError, IndexError) as exc:
                sys.exit(f"{symbol}: {exc}")
        print(f"ntt_helper=i16x{name} groups={count} lanes_per_group={width} load=ok store=ok")


if __name__ == "__main__":
    main()
