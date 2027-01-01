# SPDX-License-Identifier: Apache-2.0
"""Bound writes of the two x86 matrix leaves used for stack propagation.

Explore every reachable (instruction, abstract state). Unknown branches
take both arms. Unknown writes to a tracked base or cursor stop derivation.
Stack isolation, valid non-wrapping buffers and instruction decoding remain
part of the trace model's trusted boundary.
"""
import re
from typing import NamedTuple

WIDTHS = {"BYTE": 1, "WORD": 2, "DWORD": 4, "QWORD": 8,
          "XMMWORD": 16, "YMMWORD": 32, "ZMMWORD": 64}


def store(r):
    return "[" in r.args[0] and r.op not in ("cmp", "test", "nop")


class Streams(NamedTuple):
    offset: int = 0
    end_known: bool = False
    compared: bool = False

    def step(self, r, regs):
        op, args = r.op, r.args
        pos, end, compared = self
        if r.writes & regs["rsi"]:
            return None
        if r.writes & regs["rdi"]:
            if pos or op != "lea" or args != ["rdi", "[rdx+0x1f8]"]:
                return None
            end = True
        if r.writes & regs["rdx"]:
            if op != "add" or args != ["rdx", "0xa8"] or pos + 168 > 504:
                return None
            pos += 168
        if store(r):
            m = re.fullmatch(r"(\w+) PTR \[(rdx|rsi|rsp)([+-]0x[0-9a-f]+)?\]", args[0])
            if not m or m[1] not in WIDTHS:
                return None
            if m[2] != "rsp":
                # RDX walks three rates within each 504-byte lane.
                start = int(m[3] or "0", 0)
                if m[2] == "rdx":
                    if not 0 <= start < 8 * 504 or start % 504 + pos + WIDTHS[m[1]] > 504:
                        return None
                elif start < 0 or start + WIDTHS[m[1]] > 25 * 64:
                    return None
        if op == "jne" and compared:
            return [(r.end if pos == 504 else r.target, Streams(pos, end))]
        compare = end and op == "cmp" and args == ["rdi", "rdx"]
        return [(pc, Streams(pos, end, compare)) for pc in r.edges]


class Cursor(NamedTuple):
    # The live cursor is between zero and cap, in coefficients. Initially
    # ECX holds the count. MOVSXD copies it and ADD scales RAX to bytes.
    # In 'both', ECX still holds the unscaled count for the first guard.
    cap: int = 256
    phase: str = "count"
    wide: bool = False
    narrow: str = ""
    guard: tuple = ()

    def step(self, r, regs):
        op, args = r.op, r.args
        cap, phase, wide, narrow, guard = self
        if r.writes & regs["rdx"] or op in ("push", "pop", "leave"):
            return None
        if store(r):
            m = re.fullmatch(r"(\w+) PTR \[rdx(?:\+(rcx\*2|rax\*1))?\]", args[0])
            if not m or m[1] not in WIDTHS:
                return None
            if m[2] == "rcx*2" and phase != "count":
                return None
            if m[2] == "rax*1" and phase not in ("both", "bytes"):
                return None
            if m[2] and 2 * cap + WIDTHS[m[1]] > 512:
                return None

        if r.writes & regs["rcx"]:
            if phase == "count":
                if op == "add" and args == ["ecx", "eax"] and wide:
                    cap += 32
                elif op == "add" and args == ["ecx", "r9d"] and narrow == "pop":
                    cap += 8
                elif op != "movsxd" or args != ["rcx", "ecx"]:
                    return None
            elif phase == "copy":
                return None
            elif phase == "both":
                phase = "bytes"
        if r.writes & regs["r9"]:
            if op == "kmovb" and args[0] == "r9d":
                narrow = "byte"
            elif op == "popcnt" and args == ["r9d", "r9d"] and narrow == "byte":
                narrow = "pop"
            else:
                narrow = ""
        if r.writes & regs["rax"]:
            if phase == "count":
                wide = op == "popcnt" and args == ["eax", "eax"]
                if op == "movsxd" and args == ["rax", "ecx"]:
                    phase = "copy"
            elif phase == "copy" and op == "add" and args == ["rax", "rax"]:
                phase = "both"
            elif phase in ("both", "bytes") and op == "add" and args == ["rax", "0x2"]:
                phase, cap = "bytes", cap + 1
            elif phase in ("both", "bytes") and op == "shr" and args == ["rax", "1"]:
                phase = "result"
            else:
                return None
        if cap > 256:
            return None

        # Refine only the small signed comparisons immediately preceding
        # the guard. A byte offset is even, so 0x1ff admits at most 255.
        limit = ()
        if op == "cmp":
            if phase in ("count", "both") and args[0] == "ecx" and args[1] in ("0xe0", "0xf8", "0xff"):
                limit = (int(args[1], 0), 1)
            if phase in ("both", "bytes") and args[0] == "rax" and args[1] in ("0x1ff", "0x200"):
                limit = (int(args[1], 0), 2)
        result = []
        for i, pc in enumerate(r.edges):
            c = cap
            if guard and ((op == "jg" and i == 0) or (op == "jl" and i == 1)):
                threshold, scale = guard
                c = min(c, (threshold - int(op == "jl")) // scale)
            result.append((pc, Cursor(c, phase, wide, narrow, limit)))
        return result


def bounded_outputs(code, entry, regs, parser):
    todo = [(entry, Cursor() if parser else Streams())]
    seen = set()
    while todo:
        pc, state = todo.pop()
        if (pc, state) in seen:
            continue
        seen.add((pc, state))
        r = code[pc]
        if (r.owner != code[entry].owner or r.summary or r.op == "rep" or
                (not r.edges and r.op != "ret")):
            return False
        edges = state.step(r, regs)
        if edges is None:
            return False
        todo.extend(edges)
    return True
