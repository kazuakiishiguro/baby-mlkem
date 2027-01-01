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
        if op == "pop" and phase == "result" and args[0] in ("rbx", "rbp", "r12", "r14", "r15"):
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
        if op == "push" and dst not in ("rbp", "r15", "r14", "r12", "rbx"):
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
        elif op == "mov" and a in (["r10", "rcx"], ["r11", "rcx"]) and cursor:
            new[dst] = cursor
        elif op == "mov" and a == ["r9d", "0xff"]:
            new["r9"] = ("byte", 255)
        elif op == "and" and a == ["ecx", "r9d"] and old.get("r9") == ("byte", 255):
            new["rcx"] = ("mask", 8)
        elif op == "movzx" and dst == "ecx" and a[1] in ("bl", "cl"):
            new["rcx"] = ("mask", 8)
        elif op == "and" and dst in ("ecx", "ebx") and a[1] in ("0xff00ff", "0xffffff"):
            new["r" + dst[1:]] = ("mask", 16 if a[1] == "0xff00ff" else 24)
        elif op == "popcnt" and dst in ("r12d", "r14d", "r15d", "ebx", "ecx", "rcx"):
            reg = {"r12d": "r12", "ebx": "rbx", "ecx": "rcx", "rcx": "rcx", "r14d": "r14", "r15d": "r15"}[dst]
            if a[1] not in ("ebx", "ecx", "rcx"):
                return None
            fact = old.get("rbx" if a[1] == "ebx" else "rcx")
            limit = 64 if a[1] == "rcx" else 32
            new[reg] = ("count", fact[1] if fact and fact[0] == "mask" else limit)
        elif op == "lea" and a in (["r11", "[rdx+r10*2]"], ["r14", "[rdx+r11*2]"]):
            index = "r10" if dst == "r11" else "r11"
            if old.get(index, ("",))[0] != "count":
                return None
            new[dst] = ("base", old[index][1])
        elif op == "add" and a in (["rcx", "r10"], ["rcx", "r11"]):
            index = a[1]
            if not cursor or cursor[0] != "count" or old.get(index, ("",))[0] != "count":
                return None
            cap = cursor[1] + old[index][1]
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
        if any(r.owner == code[entry].owner and r.op == "movsxd" and r.args == ["rdi", "ecx"]
               for r in code.values()):
            start = GccCursor()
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


class GccCursor(NamedTuple):
    """Upper bounds in coefficients. A 'room' flag means RSI is below end."""
    bounds: tuple = (("rdx", ("base", 0)), ("rcx", ("low", 256)))
    guard: tuple = ()

    def step(self, r, regs):
        op, a = r.op, r.args
        old, dst = dict(self.bounds), a[0]
        if op in ("leave", "rep") or r.writes & regs["rsp"]:
            return None
        if op in ("push", "pop") and dst not in ("rbp", "r13", "r12", "rbx"):
            return None
        if store(r):
            m = re.fullmatch(r"(XMMWORD|WORD) PTR \[(r\w+)(?:\+(r\w+)\*2)?(?:\+0x0)?\]", dst)
            if not m or op not in ("mov", "vmovdqu", "vextracti64x2", "vextracti128"):
                return None
            base, index = old.get(m[2]), old.get(m[3]) if m[3] else ("count", 0)
            width = WIDTHS[m[1]] // 2
            if (not base or base[0] != "base" or not index or index[0] != "count" or
                    base[1] + index[1] + width > 256):
                return None

        new = {k: v for k, v in old.items() if not r.writes & regs[k]}
        if r.writes & regs["rsi"] and new.get("rdx") == ("room", 1):
            del new["rdx"]
        guard = ()
        cursor = old.get("rdi")
        ptr = old.get("rsi")
        if op == "movsxd" and a == ["rdi", "ecx"] and old.get("rcx") == ("low", 256):
            new["rdi"] = ("count", 256)
        elif (op == "mov" and a[1] in old and
              ((dst in ("r10", "r13") and a[1] == "rdx") or
               (dst == "rsi" and a[1] in ("rdi", "r13", "r8"))) and old[a[1]][0] == "base"):
            new[dst] = old[a[1]]
        elif op == "movzx" and a[1] == "cl" and dst in ("ebx", "r13d"):
            new["rbx" if dst == "ebx" else "r13"] = ("mask", 8)
        elif op == "and" and dst in ("ebx", "edx", "r11d") and a[1] in ("0xff00ff", "0xffffff"):
            new[{"ebx": "rbx", "edx": "rdx", "r11d": "r11"}[dst]] = ("mask", int(a[1], 0).bit_count())
        elif op == "popcnt":
            names = dict(ebx="rbx", ecx="rcx", edx="rdx", r11d="r11", r13d="r13")
            if dst not in names or a[1] not in names:
                return None
            mask = old.get(names[a[1]])
            new[names[dst]] = ("count", mask[1] if mask and mask[0] == "mask" else 32)
        elif op == "lea":
            m = re.fullmatch(r"\[(r10|r13)\+rdi\*2(?:\+0x0)?\]", a[1])
            if m and old.get(m[1]) == ("base", 0) and cursor and cursor[0] == "count":
                new[dst] = ("base", cursor[1])
            elif a[1] == "[rsi+0x2]" and ptr and ptr[0] == "base" and ptr[1] < 256:
                new[dst] = ("base", ptr[1]+1)
            elif a[1] in ("[r13+0x200]", "[r10+0x200]") and old.get(a[1][1:4]) == ("base", 0):
                new[dst] = ("end", 256)
        elif op == "add" and dst == "rdi" and cursor and cursor[0] == "count":
            add = old.get(a[1])
            if not add or add[0] != "count" or cursor[1] + add[1] > 256:
                return None
            new[dst] = ("count", cursor[1] + add[1])
        elif op == "add" and a == ["rsi", "0x2"] and ptr and ptr[0] == "base" and ptr[1] < 256:
            new[dst] = ("base", ptr[1]+1)
        elif op == "cmp":
            if dst == "rdi" and cursor and cursor[0] == "count" and a[1] in ("0xe0", "0xf8"):
                guard = ("count", min(cursor[1], int(a[1], 0)))
            elif old.get(dst, ("",))[0] == "base" and old.get(a[1]) == ("end", 256):
                guard = ("below", dst)
        elif op == "setb" and dst == "dl" and self.guard == ("below", "rsi"):
            new["rdx"] = ("room", 1)
        elif op == "test" and a == ["dl", "dl"] and old.get("rdx") == ("room", 1):
            guard = ("room", 1)
        if op == "mov" and dst == "rsi" and self.guard == ("below", a[1]):
            guard = ("below", "rsi")
        edges = []
        for i, pc in enumerate(r.edges):
            values = new.copy()
            if self.guard and self.guard[0] == "count" and (op, i) in (("ja", 0), ("jbe", 1)):
                values["rdi"] = self.guard
            if ((self.guard == ("below", "rsi") and (op, i) == ("jae", 0)) or
                    (self.guard == ("room", 1) and (op, i) in (("je", 0), ("jne", 1)))):
                if not ptr or ptr[0] != "base":
                    return None
                values["rsi"] = ("base", min(ptr[1], 255))
            edges.append((pc, GccCursor(tuple(sorted(values.items())), guard)))
        return edges
