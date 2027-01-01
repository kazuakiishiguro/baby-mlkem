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
        if op == "pop" and phase == "result" and args[0] in ("rbx", "rbp", "r14", "r15"):
            return [(pc, self) for pc in r.edges]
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
            if phase == "both" and args == ["rcx", "0xff"]:
                limit = (255, 1)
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


class PackedCursor(NamedTuple):
    """Clang also emits four overlapping stores for the AVX2 shuffle.

    Track maxima in coefficient units. A mask fact bounds its population
    count only. A base fact denotes the output plus twice the bound.
    """
    bounds: tuple = (("rdx", ("base", 0)), ("rcx", ("low", 256)))
    guard: int = 0

    def step(self, r, regs):
        op, a = r.op, r.args
        old = dict(self.bounds)
        dst = a[0]
        if op in ("leave", "pop") or r.writes & (regs["rdx"] | regs["rsp"]):
            return None
        if op == "push" and dst not in ("rbp", "r15", "r14", "rbx"):
            return None
        if store(r):
            m = re.fullmatch(r"XMMWORD PTR \[(r\w+)(?:\+(r\w+)\*2)?\]", dst)
            if not m or op not in ("vextracti128", "vmovdqu"):
                return None
            base, index = old.get(m[1]), old.get(m[2]) if m[2] else ("count", 0)
            if (not base or base[0] != "base" or not index or index[0] != "count" or
                    base[1] + index[1] + 8 > 256):
                return None

        new = {name: val for name, val in old.items() if not r.writes & regs[name]}
        cursor = old.get("rcx")
        if op == "movsxd" and a == ["rcx", "ecx"] and cursor and cursor[0] == "low":
            new["rcx"] = ("count", cursor[1])
        elif op == "mov" and a == ["r10", "rcx"] and cursor:
            new["r10"] = cursor
        elif op == "movzx" and dst == "ecx" and a[1] in ("bl", "cl"):
            new["rcx"] = ("mask", 8)
        elif op == "and" and dst in ("ecx", "ebx") and a[1] in ("0xff00ff", "0xffffff"):
            new["r" + dst[1:]] = ("mask", 16 if a[1] == "0xff00ff" else 24)
        elif op == "popcnt" and dst in ("r14d", "r15d", "ebx", "ecx", "rcx"):
            reg = {"ebx": "rbx", "ecx": "rcx", "rcx": "rcx", "r14d": "r14", "r15d": "r15"}[dst]
            if a[1] not in ("ebx", "ecx", "rcx"):
                return None
            fact = old.get("rbx" if a[1] == "ebx" else "rcx")
            limit = 64 if a[1] == "rcx" else 32
            new[reg] = ("count", fact[1] if fact and fact[0] == "mask" else limit)
        elif op == "lea" and a == ["r11", "[rdx+r10*2]"]:
            if old.get("r10", ("",))[0] != "count":
                return None
            new["r11"] = ("base", old["r10"][1])
        elif op == "add" and a == ["rcx", "r10"]:
            if not cursor or cursor[0] != "count" or old.get("r10", ("",))[0] != "count":
                return None
            cap = cursor[1] + old["r10"][1]
            if cap > 256:
                return None
            new["rcx"] = ("count", cap)
        elif op == "lea" and a == ["rax", "[rcx+rcx*1]"]:
            if not cursor or cursor[0] != "count":
                return None
            return [(pc, Cursor(cursor[1], "both")) for pc in r.edges]

        guard = 0
        if (op == "cmp" and dst in ("rcx", "ecx") and cursor and cursor[0] == "count"
                and a[1] in ("0xe0", "0xf8")):
            guard = int(a[1], 0)
        edges = []
        for i, pc in enumerate(r.edges):
            values = new.copy()
            if self.guard and op == "ja" and i == 0:
                values["rcx"] = ("count", min(cursor[1], self.guard))
            edges.append((pc, PackedCursor(tuple(sorted(values.items())), guard)))
        return edges


def bounded_outputs(code, entry, regs, parser):
    start = Streams()
    if parser:
        start = Cursor()
        if any(r.owner == code[entry].owner and r.op == "vextracti128" and store(r)
               for r in code.values()):
            start = PackedCursor()
    todo = [(entry, start)]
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
