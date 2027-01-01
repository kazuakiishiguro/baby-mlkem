# SPDX-License-Identifier: Apache-2.0
"""Symbolic initial matrix schedules for the linked GCC loop and AVX2 x4.

Pointer regions are disjoint, valid ABI buffers. Compare the four-lane
stream word for word with three independent applications of the Keccak
round equations. Neither the compiler schedule nor concrete seeds are
used in the reference. A term is a set of XOR summands, with interned
identifiers for non-linear operations. No digest equality is assumed.
"""
import re

from check import require
from lift import Ptr, gpr, merge, vector_op
from matrix import WIDTHS, bounded_outputs
from refill import DISPATCH
from streams import PRODUCER, round_table
from windows import PARSER


class Terms:
    def __init__(self):
        self.ids = {}

    def atom(self, *key):
        return frozenset([self.ids.setdefault(key, len(self.ids))])

    def word(self, value):
        if isinstance(value, frozenset):
            return value
        require(type(value) is int, "expected a symbolic word or literal")
        return self.atom("literal", value) if value else frozenset()

    def rotate(self, value, amount):
        value = self.word(value)
        return self.atom("rol", value, amount) if amount and value else value

    def andn(self, x, y):
        return self.atom("andn", self.word(x), self.word(y))

    def suffix(self, value):
        if isinstance(value, tuple) and value[0] == "or":
            return self.suffix(value[1]) | self.suffix(value[2])
        return frozenset([value])

    def combine(self, x, y):
        if isinstance(x, tuple) and x[0] in ("left", "right"):
            _, value, count = merge(x, y)
            return self.rotate(value, count)
        # OR has no carry. Retain symbolic row and column byte identities.
        return ("or", x, y) if len(self.suffix(("or", x, y))) < 3 else self.atom(
            "suffix", self.suffix(("or", x, y)))

    def round(self, a, rc):
        rotations = (0, 1, 62, 28, 27, 36, 44, 6, 55, 20, 3, 10, 43,
                     25, 39, 41, 45, 15, 21, 8, 18, 2, 61, 56, 14)
        c = [a[x] ^ a[x+5] ^ a[x+10] ^ a[x+15] ^ a[x+20] for x in range(5)]
        b = [None] * 25
        for i, rotation in enumerate(rotations):
            x, y = i % 5, i // 5
            d = c[(x-1) % 5] ^ self.rotate(c[(x+1) % 5], 1)
            b[y+5*((2*x+3*y) % 5)] = self.rotate(a[i] ^ d, rotation)
        for row in range(0, 25, 5):
            for x in range(5):
                a[row+x] = b[row+x] ^ self.andn(b[row+(x+1) % 5], b[row+(x+2) % 5])
        a[0] ^= self.word(int.from_bytes(rc, "little"))

    def expected(self, lane):
        state = [self.atom("seed", i*8) for i in range(4)] + [self.word(0)] * 21
        state[4] = self.atom("suffix", frozenset([("row", lane), ("column", lane, 8), 0x1f0000]))
        state[20] = self.word(1 << 63)
        for _ in range(3):
            for rc in round_table():
                self.round(state, rc)
            yield from state[:21]


def byte_shuffle(terms, data, masks):
    """Recognize only independent rotates within each 64-bit lane."""
    result = []
    for i, (word, mask) in enumerate(zip(data, masks, strict=True)):
        indices = [b & 0x8f for b in mask.to_bytes(8, "little")]
        base = (i % 2)*8
        delta = indices[0] - base
        require(0 <= delta < 8 and all(index == base + (j+delta) % 8
                for j, index in enumerate(indices)), "non-rotating byte shuffle")
        result.append(terms.rotate(word, (-8*delta) % 64))
    return result


def register(name):
    return gpr(name[:-1] if re.fullmatch(r"r[0-9]+d", name) else name)


class Initial:
    def __init__(self, frames, rodata, windows, lanes):
        self.frames, self.ro, self.windows, self.lanes = frames, rodata, windows, lanes
        self.reg = dict(rdi=Ptr("seed"), rsi=Ptr("row"), rdx=Ptr("column"),
                        rcx=Ptr("out", 0), r8=Ptr("out", 1), r9=Ptr("out", 2))
        self.stack, self.vec, self.stream = {}, {}, {}
        self.size = 0
        self.terms = Terms()
        self.calls = []
        self.producer = self.state = self.base = self.dispatch = None
        self.wipes = 0
        self.condition = None
        self.proved = set()

    def address(self, expr):
        m = re.fullmatch(r"\[(r\w+)(?:\+(r\w+)\*([1248]))?([+-]0x[0-9a-f]+)?\]", expr)
        require(m, f"unsupported matrix address {expr}")
        base = self.reg[m[1]]
        if m[2]:
            index = self.reg[m[2]]
            scale = int(m[3])
            if isinstance(index, Ptr):
                require(scale == 1 and type(base) is int, "invalid scaled address")
                base = index + base
            else:
                require(type(index) is int, "unknown matrix index")
                base += index * scale
        require(isinstance(base, Ptr), "unknown matrix base")
        return base + int(m[4] or "0", 0)

    def memory(self, arg):
        kind, expr = arg.split(" PTR ")
        return self.address(expr), WIDTHS[kind]

    def save(self, ptr, width, data):
        require(ptr.region == "stack" and 0 <= ptr.off <= self.size-width
                and width in (4, 8) and ptr.off % width == 0, "invalid matrix spill")
        require(self.state is None or ptr.off+width <= self.state.off,
                "overwriting producer state or stream")
        # Keep a width tag on every half word so partial overwrites invalidate a load.
        for i in range(0, width, 4):
            self.stack[ptr.off+i] = (ptr.off, width, data)

    def load(self, ptr, width):
        region, pos = ptr.region, ptr.off
        if region == "stack":
            slot = self.stack.get(pos)
            require(slot and slot[:2] == (pos, width) and all(
                self.stack.get(pos+i) == slot for i in range(0, width, 4)), "invalid matrix reload")
            return slot[2]
        if region == "args" and pos == 16 and width == 8:
            return Ptr("out", 3)
        if region in ("row", "column") and width == 1 and 0 <= pos < 4:
            return (region, pos)
        if region == "seed" and width == 8 and pos in range(0, 32, 8):
            return self.terms.atom("seed", pos)
        require(region == "image" and width == 8, "unexpected matrix input")
        return int.from_bytes(self.ro.read(pos, width), "little")

    def read(self, arg):
        if "[" in arg:
            return self.load(*self.memory(arg))
        if arg.startswith("0x"):
            return int(arg, 0)
        return self.reg[register(arg)]

    def write(self, dst, value):
        if "[" in dst:
            ptr, width = self.memory(dst)
            if ptr.region == "image":
                require(width == 8 and ptr.off not in self.stream, "duplicate matrix store")
                self.stream[ptr.off] = value
            else:
                self.save(ptr, width, value)
        else:
            require(not isinstance(value, Ptr) or register(dst) == dst, "truncated matrix pointer")
            self.reg[register(dst)] = value

    def vector_read(self, arg):
        if "[" in arg:
            ptr, width = self.memory(arg)
            if width == 4:
                return [self.load(ptr+i, 1) for i in range(4)]
            require(width % 8 == 0, "partial matrix operand")
            return [self.load(ptr+i, 8) for i in range(0, width, 8)]
        if arg[1:3] == "mm":
            return self.vec[arg[3:]][:{"x": 2, "y": 4, "z": 8}[arg[0]]]
        return [self.read(arg)]

    def vector(self, op, args):
        if op == "vzeroupper":
            self.vec.clear()
            return
        dst = args[0]
        src = [self.vector_read(arg) for arg in args[1:]]
        a = src[0]
        t = self.terms
        if op == "vpmovzxbq":
            require(len(a) == 4 and args[1].startswith("DWORD PTR "), "invalid index vector")
            v = a
        elif op == "vpxor":
            v = [t.word(x) ^ t.word(y) for x, y in zip(*src, strict=True)]
        elif op == "vpandn":
            v = [t.andn(x, y) for x, y in zip(*src, strict=True)]
        elif op == "vpor":
            v = [t.combine(x, y) for x, y in zip(*src, strict=True)]
        elif op == "vpshufb":
            v = byte_shuffle(t, *src)
        elif op == "vpsllq":
            n = src[1][0]
            v = [x+(n,) if isinstance(x, tuple) and x[0] == "column" else ("left", x, n) for x in a]
        elif op in ("vpunpcklqdq", "vpunpckhqdq", "vunpcklpd", "vunpckhpd"):
            j = int("h" in op)
            v = [vec[k+j] for k in (0, 2) for vec in src]
        elif op in ("vperm2f128", "vperm2i128"):
            require(src[2] in ([0x20], [0x31]), "unknown matrix permute")
            j = 2 if src[2][0] == 0x31 else 0
            v = a[j:j+2] + src[1][j:j+2]
        elif op in ("vinsertf128", "vinserti128", "vinserti64x4", "vpinsrq"):
            require(src[2] == [1], "unsupported insert")
            j = {"vinserti64x4": 4, "vpinsrq": 1}.get(op, 2)
            v = a[:j] + src[1]
        else:
            n = self.memory(dst)[1]//8 if "[" in dst else {"x": 2, "y": 4, "z": 8}[dst[0]]
            v = vector_op("vmovdqa" if op == "vmovaps" else op, src, n)
        if "[" in dst:
            ptr, width = self.memory(dst)
            require(8*len(v) == width, "incorrect matrix store width")
            for i, word in enumerate(v):
                if ptr.region == "image":
                    pos = ptr.off+8*i
                    require(pos not in self.stream, "overlapping matrix stream")
                    self.stream[pos] = word
                else:
                    self.save(ptr+8*i, 8, word)
        else:
            if op == "vmovq":
                v = v + [0]
            require(len(v) == {"x": 2, "y": 4, "z": 8}[dst[0]], "incorrect matrix register width")
            self.vec[dst[3:]] = v

    def zero(self, ptr, width):
        require(width in (640, 800), "unexpected state initialization length")
        for i in range(0, width, 8):
            self.save(ptr+i, 8, 0)

    def check_stream(self):
        require(len(self.stream) == 4*63 and self.wipes == 3, "missing matrix blocks")
        self.base = Ptr("image", min(self.stream))
        require(any(lo <= self.base.off and self.base.off+2016 <= hi
                    for lo, hi in self.frames.bss), "matrix stream outside BSS")
        for i in range(4):
            for j, value in enumerate(self.terms.expected(i)):
                require(self.stream.get(self.base.off+i*504+j*8) == value,
                        f"incorrect four-lane stream at lane {i}, word {j}")

    def call(self, pc, r):
        f, a = self.frames, self.reg
        target = f.code[r.target].owner if r.target else "memset@plt"
        require(r.args[0].endswith(f" <{target}>"), "unexpected matrix call entry")
        result = None
        require(not self.calls or target == PARSER or target.split(".")[0] == DISPATCH,
                "additional call during matrix parsing")
        if target == "memset@plt":
            require(a["rsi"] == 0, "nonzero state initialization")
            self.zero(a["rdi"], a["rdx"])
        elif target == "mlkem_cleanse":
            require(a["rsi"] == 800, "incomplete matrix scratch clear")
            self.zero(a["rdi"], a["rsi"])
            self.wipes += 1
        elif target == PRODUCER:
            require(self.lanes == 8 and self.producer is None and a["rdi"] == Ptr("seed")
                    and bounded_outputs(f.code, r.target, f.registers, False), "unexpected x8 producer")
            self.producer = pc
            self.state, self.base = a["rsi"], a["rdx"]
            require(self.state.region == self.base.region == "stack" and
                    0 <= self.state.off and self.state.off+1600 <= self.base.off
                    and self.base.off+4032 <= self.size, "invalid producer frame")
            self.stack = {k: v for k, v in self.stack.items() if k < self.state.off}
        elif target == PARSER:
            i = len(self.calls)
            if self.lanes == 4:
                if not i:
                    self.check_stream()
                require(len(self.stream) == 252, "modified four-lane stream")
            if r.target not in self.proved:
                require(bounded_outputs(f.code, r.target, f.registers, True), "unbounded parser writes")
                self.proved.add(r.target)
            require(i < self.lanes and self.base and a["rdi"] == self.base+504*i and
                    a["rsi"] == 504 and a["rcx"] == 0 and (r.target, 504) in self.windows,
                    "incorrect initial parser arguments")
            out = a["rdx"]
            if self.lanes == 8:
                require(out.region == "image" and any(lo <= out.off and out.off+512 <= hi
                        for lo, hi in f.bss), "invalid GCC output pointer")
                if i:
                    require(out == self.calls[0][1]+512*i, "nonconsecutive GCC output")
            else:
                require(out == Ptr("out", i), "incorrect four-lane output")
            self.calls.append((pc, out))
            result = ("cursor", i)
        else:
            require(target.split(".")[0] == DISPATCH and self.lanes == len(self.calls) == 8
                    and a["rdi"] == self.base and a["rsi"] == self.state, "unexpected matrix dispatch")
            for i, (_, dest) in enumerate(self.calls):
                require(self.load(a["rdx"]+8*i, 8) == dest and
                        self.load(a["rcx"]+4*i, 4) == ("cursor", i), "incorrect GCC refill arguments")
            self.dispatch = pc
        self.vec.clear()
        self.reg = {k: v for k, v in a.items() if k in
                    ("rbp", "rbx", "r12", "r13", "r14", "r15", "rsp")}
        if result:
            self.reg["rax"] = result

    def scalar(self, op, a):
        dst, src = a[:2]
        if op == "lea":
            self.write(dst, self.address(src))
        elif op == "movzx" and src == "dl":
            self.write(dst, self.reg["rdx"])
        elif op in ("mov", "movabs", "movzx"):
            self.write(dst, self.read(src))
        elif op == "xor" and dst == src:
            self.write(dst, 0)
        elif op == "imul" and a == ["rax", "r12", "0xa8"]:
            self.write(dst, self.read(src)*168)
        elif op in ("sub", "add"):
            self.write(dst, self.read(dst) + (1 if op == "add" else -1)*int(src, 0))
        elif op == "shl" and src == "0x8":
            self.write(dst, self.read(dst)+(8,))
        elif op == "or" and dst in ("r12d", "r15d"):
            old = self.read(dst)
            self.write(dst, (old or frozenset()) | self.read(src))
        elif op == "or":
            self.write(dst, self.terms.combine(self.read(dst), self.read(src)))
        else:
            raise SystemExit(f"unsupported matrix scalar {op} {a}")

    def results(self):
        require(len(self.calls) == self.lanes, "incomplete matrix loop")
        return [(p, i, self.windows[self.frames.code[p].target, 504])
                for i, (p, _) in enumerate(self.calls)]

    def run(self, entry):
        pc, owner = entry, self.frames.code[entry].owner
        saves = []
        for _ in range(30000):
            r = self.frames.code[pc]
            a, op, at = r.args, r.op, pc
            require(r.owner == owner and "{" not in r.text, f"unexpected matrix instruction {r.text}")
            self.reg["rip"] = Ptr("image", r.end)
            pc = r.end
            if op in ("lfence", "nop", "endbr64"):
                continue
            if op == "push" and not self.size:
                require(a[0] in ("rbp", "rbx", "r12", "r13", "r14", "r15") and
                        a[0] not in saves and "rsp" not in self.reg, "unexpected matrix save")
                saves.append(a[0])
                continue
            if op == "mov" and a == ["rbp", "rsp"] and not self.size:
                require(saves == ["rbp"], "incorrect stack argument base")
                self.reg["rbp"] = Ptr("args")
            elif op == "and" and a[0] == "rsp" and not self.size:
                require(len(saves) == 6 and "rsp" not in self.reg and
                        a[1] in ("0xffffffffffffffe0", "0xffffffffffffffc0"), "invalid stack alignment")
                self.reg["rsp"] = Ptr("stack")
            elif op == "sub" and a[0] == "rsp":
                require(not self.stack and self.reg["rsp"] == Ptr("stack"), "unexpected stack motion")
                self.size += int(a[1], 0)
            elif op == "or" and a == ["QWORD PTR [rsp]", "0x0"] and not self.stack:
                pass  # GCC stack probe
            elif op == "rep" and a == ["stos QWORD PTR es:[rdi]", "rax"]:
                require(self.reg["rax"] == 0, "invalid state fill")
                n = 8*self.reg["rcx"]
                self.zero(self.reg["rdi"], n)
                self.reg.update(rcx=0, rdi=self.reg["rdi"]+n)
            elif op == "jmp":
                pc = r.target
            elif op == "cmp":
                x, y = map(self.read, a)
                if isinstance(x, tuple) and x[0] == "cursor":
                    require(y == 255, "unexpected cursor comparison")
                    self.condition = frozenset([x[1]])
                else:
                    require(type(x) is type(y) and type(x) in (int, Ptr), "unknown loop condition")
                    self.condition = x != y
                continue
            elif op == "setle" and a == ["dl"] and isinstance(self.condition, frozenset):
                self.reg["rdx"] = self.condition
            elif op == "test" and a == ["r12d", "r12d"] and self.lanes == 8:
                require(self.reg["r12"] == frozenset(range(8)), "missing GCC count test")
                self.condition = True  # follow the refill arm after all eight initial calls
                continue
            elif op == "jne":
                require(type(self.condition) is bool, "unresolved matrix branch")
                if self.lanes == 4 and self.calls:
                    require(self.reg["r14"] == len(self.calls) and
                            self.condition == (len(self.calls) < 4), "incorrect GCC lane bound")
                    if not self.condition:
                        return self.results()
                pc = r.target if self.condition else r.end
            elif op == "inc":
                self.write(a[0], self.read(a[0])+1)
            elif op.startswith("v"):
                self.vector(op, a)
            elif r.summary:
                self.call(at, r)
                # Clang has four distinct call sites. GCC must also reach
                # the loop exit after the fourth visit to its single site.
                if self.dispatch or (self.lanes == 4 and len({p for p, _ in self.calls}) == 4):
                    return self.results()
            else:
                self.scalar(op, a)
            if op != "mov":
                self.condition = None
        raise SystemExit("matrix schedule did not reach all initial calls")


def initial_loops(frames, rodata, windows):
    for entry in sorted(frames.roots):
        owner = frames.code[entry].owner
        if owner == "sample_ntt4" or owner.startswith("sample_ntt8_matrix.constprop."):
            require(not frames.preds[entry] and not any(
                frames.code[p].owner != owner for pc in frames.reachable
                if frames.code[pc].owner == owner for p in frames.preds[pc]), "matrix entry bypass")
            machine = Initial(frames, rodata, windows, 4 if owner == "sample_ntt4" else 8)
            calls = machine.run(entry)
            yield entry, machine, calls
