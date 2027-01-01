# SPDX-License-Identifier: Apache-2.0
"""Bound the input reads of the linked matrix parsers for each rate count."""
import re
from dataclasses import dataclass

from check import require
from matrix import WIDTHS, store

PARSER = "sample_ntt_parse_stream_avx2_ready"
GPRS = "rax rbx rcx rdx rsi rdi rsp rbp r8 r9 r10 r11 r12 r13 r14 r15".split()
MASK = (1 << 64) - 1
# Independent of the C preprocessor expansion. Each accepted lane supplies
# the index of its low byte. PSHUFB discards the remaining lanes.
TABLE = b"".join(bytes(2*i for i in range(8) if m & (1 << i)).ljust(8, b"\xff")
                 for m in range(256))


@dataclass(frozen=True)
class Lane:
    offset: int


@dataclass(frozen=True)
class Literal:
    address: int


@dataclass(frozen=True)
class Bits:
    mask: int               # unknown integer, all other bits are zero


def combine(a, b, subtract=False):
    if isinstance(a, int) and isinstance(b, int):
        return (a - b if subtract else a + b) & MASK
    if isinstance(a, Lane) and isinstance(b, int):
        return Lane((a.offset - b if subtract else a.offset + b) & MASK)
    if isinstance(a, Lane) and isinstance(b, Lane) and subtract:
        return (a.offset - b.offset) & MASK
    if isinstance(a, int) and isinstance(b, Lane) and not subtract:
        return Lane((a + b.offset) & MASK)
    return None


def address(expr, values, end):
    m = re.fullmatch(r"\[(r\w+)(?:\+(r\w+)\*([1248]))?([+-]0x[0-9a-f]+)?\]", expr)
    if not m:
        return None
    if m[1] == "rip" and not m[2]:
        return Literal(end + int(m[4] or "0", 0))
    a = values.get(m[1])
    if m[2]:
        b = values.get(m[2])
        if m[3] != "1":
            b = b * int(m[3]) if isinstance(b, int) else None
        a = combine(a, b)
    return combine(a, int(m[4] or "0", 0))


def lookup(expr, values, rodata):
    m = re.fullmatch(r"\[(r\w+)\+(r\w+)\*([18])\]", expr)
    require(m, "unexpected matrix lookup address")
    base, index, scale = values.get(m[1]), values.get(m[2]), int(m[3])
    if scale == 1 and isinstance(base, Bits):
        base, index = index, base
    require(isinstance(base, Literal) and rodata.read(base.address, len(TABLE)) == TABLE,
            "matrix lookup outside immutable selection table")
    require(isinstance(index, Bits) and index.mask * scale == 0x7f8,
            "unbounded or misaligned selection table index")
    return base.address


def read_input(pc, r, values, length, rodata, reads, tables):
    if "[rip" in r.text:
        require(rodata.constant(r), "mutable matrix parser constant")
        return
    operand, = (a for a in r.args if "[" in a)
    m = re.fullmatch(r"(\w+) PTR (\[.*\])", operand)
    require(m and m[1] in WIDTHS, f"unexpected parser address at {pc:x}")
    size = WIDTHS[m[1]]
    if r.op == "vmovq" and size == 8:
        base = lookup(m[2], values, rodata)
        require(tables.setdefault(pc, base) == base, "inconsistent matrix table")
        return
    offset = address(m[2], values, r.end)
    require(isinstance(offset, Lane) and r.op in ("vpermq", "vmovdqu8", "vmovdqu", "movzx"),
            f"unknown parser read at {pc:x}: {r.text}")
    if "{" in r.text:
        k = values.get("k1")
        require(r.op == "vmovdqu8" and r.args[0].endswith("{k1}{z}") and isinstance(k, int),
                "unknown parser byte mask")
        size = min(size, k.bit_length())
    require(offset.offset + size <= length, f"parser read outside {length}-byte lane at {pc:x}")
    reads.add(pc)


def step(r, values, names, regs):
    """Only exact values may prune a branch. Drop every unsupported write."""
    op, args = r.op, r.args
    dst = args[0]
    src = args[1] if len(args) > 1 else ""
    out = values.copy()
    for reg in values:
        if r.writes & regs[reg] or (reg == "rsp" and op in ("push", "pop")):
            del out[reg]

    def get(arg):
        if arg.startswith("0x") or arg == "1":
            return int(arg, 0)
        if arg in names:
            x = values.get(names[arg])
            if arg == names[arg]:
                return x
            if isinstance(x, int):
                return x & 0xffffffff
        return None

    a, b = get(dst), get(src)
    comparison = None
    if op == "cmp" and dst in GPRS and isinstance(a, int) and isinstance(b, int):
        comparison = a, b
    if op == "mul" and dst in GPRS and isinstance(a, int) and isinstance(values.get("rax"), int):
        # GCC selects the first scalar triplet by the parity of the
        # triplet count using an unsigned high-half multiply.
        product = a * values["rax"]
        out.update(rax=product & MASK, rdx=product >> 64)
    if dst not in names or not r.writes & regs[dst] or not src or ("[" in src and op != "lea"):
        return out, comparison
    value = None
    if op == "xor" and dst == src:
        value = 0
    elif op in ("mov", "movabs", "kmovq"):
        value = b
    elif op == "movzx" and re.fullmatch(r"[abcd][lh]|[sd]il|[bs]pl|r(?:[89]|1[0-5])b", src):
        value = Bits(255)
    elif op == "lea":
        value = address(src, values, r.end)
    elif op in ("add", "sub"):
        value = combine(a, b, op == "sub")
    elif op == "and" and isinstance(b, int):
        if isinstance(a, int):
            value = a & b
            comparison = value, 0
        else:
            value = Bits(b)
    elif op == "shr" and dst != names[dst] and src == "0x18":
        value = Bits(255)
    if dst != names[dst]:
        if isinstance(value, int):
            value &= 0xffffffff
        elif not isinstance(value, Bits):
            value = None
    if value is not None:
        out[names[dst]] = value
    return out, comparison


def parser_window(code, entry, regs, flags, rodata, length):
    """RDI is a lane-relative address. Unknown acceptance tests fork.
    Account for unrolled scalar tails and every active vector byte.
    """
    names = {reg: reg for reg in GPRS + ["k1"]}
    names.update({("e" + reg[1:] if i < 8 else reg + "d"): reg for i, reg in enumerate(GPRS)})
    todo = [(entry, {"rdi": Lane(0), "rsi": length}, None)]
    seen, reads, tables = set(), set(), {}
    while todo:
        pc, values, cmp = todo.pop()
        key = pc, frozenset(values.items()), cmp
        if key in seen:
            continue
        seen.add(key)
        require(len(seen) <= 100000, "unsupported matrix parser schedule")
        r = code[pc]
        require(not r.summary and r.op not in ("rep", "leave", "lock") and
                r.owner == code[entry].owner and (r.edges or r.op == "ret"), "unsupported parser path")
        if "[" in r.text and r.op not in ("nop", "lea") and not store(r):
            read_input(pc, r, values, length, rodata, reads, tables)
        if cmp is not None and r.op in ("ja", "jae", "jb", "jbe", "je", "jne"):
            a, b = cmp
            taken = {"ja": a > b, "jae": a >= b, "jb": a < b, "jbe": a <= b,
                     "je": a == b, "jne": a != b}[r.op]
            todo.append((r.target if taken else r.end, values, None))
            continue
        out, comparison = step(r, values, names, regs)
        todo.extend((t, out, comparison if r.writes & flags else cmp) for t in r.edges)
    require(reads, "missing matrix input reads")
    return reads, tables


def parser_windows(frames, flags, rodata):
    windows, tables, sites = {}, {}, {}
    for pc in sorted(frames.reachable):
        r = frames.code[pc]
        if not r.summary or not r.target or frames.code[r.target].owner != PARSER:
            continue
        require(r.args[0].endswith(f" <{PARSER}>"), "unexpected parser entry")
        src = frames.definition(pc, "esi")
        require(src is not None and frames.code[src].op == "mov" and
                frames.code[src].args[1] in ("0xa8", "0x1f8"), f"unknown parser length at {pc:x}")
        length = int(frames.code[src].args[1], 0)
        key = r.target, length
        if key not in windows:
            reads, lookups = parser_window(frames.code, r.target, frames.registers, flags, rodata, length)
            windows[key] = reads
            tables.update(lookups)
        sites[pc] = key
    required = {pc for pc in frames.reachable if frames.code[pc].owner == PARSER and
                frames.code[pc].op == "vmovq" and frames.code[pc].load}
    require(tables.keys() == required, "unverified matrix table load")
    require({length for _, length in windows} == {168, 504}, "missing matrix parser path")
    return windows, tables, sites
