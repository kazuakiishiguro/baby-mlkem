# SPDX-License-Identifier: Apache-2.0
"""Restricted symbolic interpreter for the linked x86 rejection hash and AVX2 Keccak.

Only public integers and pointers can participate in control or addressing.
An opaque word is a tuple. The only ways to consume one are transfers and
the explicitly modeled 64-bit data operations. No execution of target code.
"""
from dataclasses import dataclass
import re
from typing import NamedTuple

from check import function, output, require

HASH = "shake256_mlkem768_rejection"
AVX2 = "mlkem_keccakf1600_avx2"
AVX512 = "mlkem_keccakf1600_avx512vl"
SAVED = ("rbx", "rbp", "r12", "r13", "r14", "r15")
VOLATILE = ("rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11")
WIDTH = {"QWORD": 1, "XMMWORD": 2, "YMMWORD": 4, "ZMMWORD": 8}


class Insn(NamedTuple):
    end: int
    op: str
    args: list


def instructions(path, name):
    fn = function(path, name)
    start = fn.address + fn.start
    pc = start
    rows = {}
    for line in output("objdump", "-dw", "-Mintel", "--disassemble=" + name, path).splitlines():
        cols = line.split("\t")
        if len(cols) < 3 or not re.fullmatch(r"\s*[0-9a-f]+:", cols[0]):
            continue
        raw = bytes.fromhex(cols[1])
        pos = pc - fn.address
        require(pc == int(cols[0][:-1], 16) and raw and
                raw == fn.section[pos:pos + len(raw)], f"{name} instruction extent at {pc:x}")
        text = cols[2].split("#")[0].strip()
        text = re.sub(r"^(?:(?:data16|cs) +)+nop\b", "nop", text)
        op, _, operands = text.partition(" ")
        rows[pc] = Insn(pc + len(raw), op, operands.strip().split(",") if operands else [])
        pc += len(raw)
    require(pc == start + fn.size, f"incomplete disassembly of {name}")
    return rows


@dataclass(frozen=True)
class Ptr:
    region: str
    off: int = 0

    def __add__(self, n):
        require(isinstance(n, int), "nonconstant displacement")
        return Ptr(self.region, self.off + n)


def gpr(name):
    if re.fullmatch("e(ax|bx|cx|dx|si|di|sp|bp)", name):
        return "r" + name[1:]
    require(name in SAVED + VOLATILE + ("rsp", "rip"), f"unmodeled register {name}")
    return name


def xor(a, b):
    if a == 0:
        return b
    if b == 0:
        return a
    return ("xor", a, b)


def merge(a, b):
    # OR of complementary logical shifts, including the ADD(x,x) form.
    if a[0] == "right":
        a, b = b, a
    require(a[0] == "left" and b[0] == "right" and a[1] == b[1] and
            0 < a[2] < 64 and a[2] + b[2] == 64, "expected rotate construction")
    return ("rol", a[1], a[2])


def vector_op(op, src, n):
    a = src[0]
    if op == "vmovq":
        return a[:1]
    if op in ("vmovups", "vmovdqa", "vmovdqu", "vmovdqu64", "vmovdqu8", "vmovdqa64"):
        require(len(src) == 1 and len(a) == n, "move width")
        return a
    if op == "vpbroadcastq":
        return [a[0]] * n
    if op in ("vpunpcklqdq", "vpunpckhqdq"):
        require(n == 2, "expected 128-bit unpack")
        j = int(op == "vpunpckhqdq")
        return [a[j], src[1][j]]
    if op == "vinserti128":
        require(src[2] == [1] and n == 4, "unexpected insert")
        return a[:2] + src[1]
    if op in ("vextracti128", "vpextrq"):
        require(src[1] == [1] and len(a) == 2*n, "unexpected extract")
        return a[n:]
    if op == "vpermq":
        return [a[(src[1][0] >> (2*i)) & 3] for i in range(4)]
    if op == "vpshufd":
        # 4e swaps qwords per 128 bits. ee broadcasts the high qword.
        require(src[1][0] in (0x4e, 0xee), "unsupported dword shuffle")
        return [a[i ^ 1 if src[1][0] == 0x4e else i | 1] for i in range(n)]
    if op == "vpsrldq":
        require(src[1] == [8] and n == 4, "expected lane shift by one word")
        return [a[1], 0, a[3], 0]
    if op == "vpblendd":
        mask = src[2][0]
        require(all((mask >> (2*i)) & 3 in (0, 3) for i in range(n)), "split qword")
        return [src[(mask >> (2*i)) & 1][i] for i in range(n)]
    if op == "vpsrlq":
        return [("right", x, src[1][0]) for x in a]
    if op == "vpaddq":
        require(a == src[1], "expected doubling")
        return [("left", x, 1) for x in a]
    fn = {"vpxor": xor, "vpxorq": xor, "vxorps": xor, "vpor": merge,
          "vpandn": lambda x, y: ("andn", x, y),
          "vpsllvq": lambda x, y: ("left", x, y),
          "vpsrlvq": lambda x, y: ("right", x, y)}.get(op)
    require(fn and len(src) == 2 and len(a) == len(src[1]) == n, f"unsupported operation {op}")
    return [fn(x, y) for x, y in zip(*src)]


class Machine:
    def __init__(self, code, align):
        self.code = code
        self.start = Ptr("stack", align)
        self.reg = {r: ("saved", r) for r in SAVED}
        self.reg["rsp"] = self.start
        self.vec = {}
        self.mem = {}
        self.equal = None
        self.pc = min(code)
        self.visited = set()

    def address(self, operand):
        base = re.fullmatch(r"\[(\w+)(?:\+(\w+)\*([1248]))?([+-]0x[0-9a-f]+)?\]", operand)
        require(base, f"unsupported address {operand}")
        reg, index, scale, disp = base.groups()
        p = self.reg[reg]
        require(isinstance(p, (Ptr, int)), "address requires public pointer or index")
        if index:
            x = self.reg[index]
            if isinstance(x, Ptr):
                require(scale == "1" and isinstance(p, int), "invalid pointer index")
                p = x + p
            else:
                require(isinstance(x, int), "index requires integer")
                p = p + x * int(scale)
        return p + int(disp or "0", 0)

    def memory(self, operand):
        typ, addr = operand.split(" PTR ")
        return self.address(addr), WIDTH[typ]

    def load(self, ptr, n):
        return [self.mem[ptr + 8*i] for i in range(n)]

    def store(self, ptr, values):
        require(ptr.region == "stack" and self.start.off - 512 <= ptr.off and
                ptr.off + len(values)*8 <= self.start.off or
                ptr.region == "out" and 0 <= ptr.off and ptr.off + len(values)*8 <= 32 or
                ptr.region == "state" and 0 <= ptr.off and ptr.off + len(values)*8 <= 200,
                f"unexpected write {ptr}")
        require(ptr.off % 8 == 0, "unaligned symbolic word")
        for i, v in enumerate(values):
            self.mem[ptr + i*8] = v

    def read(self, arg):
        if "[" in arg:
            return self.load(*self.memory(arg))
        if arg[0].isdigit():
            return [int(arg, 0)]
        if re.fullmatch("[xyz]mm[0-9]+", arg):
            return self.vec[arg[3:]][:{"x": 2, "y": 4, "z": 8}[arg[0]]]
        x = self.reg[gpr(arg)]
        if arg.startswith("e"):
            require(isinstance(x, int), "expected public dword")
            x &= 0xffffffff
        return [x]

    def width(self, dst):
        if "[" in dst:
            return self.memory(dst)[1]
        return {"x": 2, "y": 4, "z": 8}.get(dst[0], 1)

    def write(self, dst, values):
        n = self.width(dst)
        if "[" in dst:
            require(len(values) == n, "store width")
            self.store(self.memory(dst)[0], values)
        elif re.fullmatch("[xyz]mm[0-9]+", dst):
            require(len(values) <= n, "vector width")
            self.vec[dst[3:]] = values + [0]*(8-len(values))
        else:
            x, = values
            if dst.startswith("e"):
                require(isinstance(x, int), "narrow register")
                x &= 0xffffffff
            self.reg[gpr(dst)] = x

    def pop(self, dst):
        self.write(dst, self.load(self.reg["rsp"], 1))
        self.reg["rsp"] += 8

    def step(self, op, args):
        d = args[0] if args else ""
        if op == "nop":
            return
        if op == "push":
            value = self.read(d)
            self.reg["rsp"] += -8
            self.store(self.reg["rsp"], value)
        elif op == "pop":
            self.pop(d)
        elif op == "leave":
            self.reg["rsp"] = self.reg["rbp"]
            self.pop("rbp")
        elif op == "mov":
            self.write(d, self.read(args[1]))
        elif op == "lea":
            self.write(d, [self.address(args[1])])
        elif op == "cmp":
            x, y = (self.read(arg)[0] for arg in args)
            require(isinstance(x, (int, Ptr)) and type(x) is type(y), "non-public compare")
            self.equal = x == y
        elif op == "jne":
            require(self.equal is not None, "missing public compare")
            if not self.equal:
                self.pc = int(d.split()[0], 16)
            self.equal = None
        elif op in ("add", "sub", "inc"):
            n = 1 if op == "inc" else int(args[1], 0)
            x = self.read(d)[0]
            require(isinstance(x, (int, Ptr)), "non-public loop arithmetic")
            self.write(d, [x + (-n if op == "sub" else n)])
            self.equal = None
        elif op == "and" and d == "rsp":
            mask = int(args[1], 0)
            require(mask in (2**64-32, 2**64-64), "stack alignment")
            self.reg[d] = Ptr("stack", self.reg[d].off & (mask - 2**64))
            self.equal = None
        elif op == "xor" and d == args[1]:
            self.write(d, [0])
            self.equal = None
        elif op == "xor" and d.startswith("BYTE PTR "):
            p = self.address(d.split(" PTR ")[1])
            base = p + -(p.off % 8)
            self.store(base, [xor(self.mem[base], int(args[1], 0) << (8*(p.off % 8)))])
            self.equal = None
        elif op in ("xor", "btc"):
            x = self.read(args[1])[0]
            self.write(d, [xor(self.read(d)[0], 1 << x if op == "btc" else x)])
            self.equal = None
        elif op == "vzeroupper":
            for i in list(self.vec):
                if int(i) < 16:
                    self.vec[i] = self.vec[i][:2] + [0]*6
        elif op in ("vpxor", "vxorps") and args[1] == args[2]:
            self.write(d, [0]*self.width(d))
        elif op.startswith("v"):
            self.write(d, vector_op(op, [self.read(a) for a in args[1:]], self.width(d)))
        elif op == "call":
            require(self.reg["rsp"].off % 16 == 0, "unaligned call")
            self.call(int(d.split()[0], 16))
            for r in VOLATILE:
                # GCC IPA relies on the local AVX2 permutation keeping RDI.
                # Packed.certificate checks this stronger postcondition.
                if r != "rdi" or self.cleared or not self.keep_rdi:
                    self.reg.pop(r, None)
            self.vec.clear()
            self.equal = None
        else:
            raise ValueError(f"unexpected instruction {op}")

    def run(self):
        for _ in range(6000):
            self.visited.add(self.pc)
            end, op, args = self.code[self.pc]
            self.reg["rip"] = Ptr("ro", end)
            if op == "ret":
                require(not args and self.reg["rsp"] == self.start and
                        all(self.reg[r] == ("saved", r) for r in SAVED), "ABI restore")
                require(set(self.code) == self.visited, "uncovered instruction in function")
                return
            self.current, self.pc = self.pc, end
            self.step(op, args)
        raise ValueError("instruction limit")


def source_id(term):
    if term == 0:
        return 0
    if term == 31:
        return 141
    if term == 1 << 63:
        return 142
    kind, i = term
    require(kind in ("z", "c") and 0 <= i < (4 if kind == "z" else 136), "bad input word")
    return (1 if kind == "z" else 5) + i


class Caller(Machine):
    def __init__(self, code, align, perm, clear, keep_rdi):
        self.keep_rdi = keep_rdi
        super().__init__(code, align)
        self.perm, self.clear = perm, clear
        self.reg.update(rdi=Ptr("z"), rsi=Ptr("c"), rdx=Ptr("out"))
        for name, count in (("z", 4), ("c", 136)):
            for i in range(count):
                self.mem[Ptr(name, 8*i)] = (name, i)
        self.blocks = []
        self.base = None
        self.cleared = False

    def call(self, target):
        p = self.reg["rdi"]
        require(not self.cleared and p == self.reg["rsp"] and
                p.off + 200 <= self.start.off, "invalid state workspace")
        if self.base is None:
            self.base = p
        require(p == self.base, "unexpected state base")
        b = len(self.blocks)
        if target == self.clear:
            require(b == 9 and self.reg["rsi"] == 200, "expected final 200-byte clear")
            self.store(p, [0]*25)
            self.cleared = True
            return
        require(target == self.perm and b < 9, "unexpected permutation call")
        sources = []
        for i, word in enumerate(self.load(p, 25)):
            if b:
                prior = ("result", b-1, i)
                if word == prior:
                    word = 0
                else:
                    require(word[0] == "xor" and prior in word[1:], "missing previous state")
                    word = word[2] if word[1] == prior else word[1]
            sources.append(source_id(word))
        self.blocks.append(bytes(sources))
        self.store(p, [("result", b, i) for i in range(25)])

    def certificate(self):
        self.run()
        require(self.cleared and self.load(self.base, 25) == [0]*25, "state clear contract")
        require(self.load(Ptr("out"), 4) == [("result", 8, i) for i in range(4)], "wrong squeeze")
        return b"".join(self.blocks)


def emit(word):
    # Postfix word expressions. Lean independently normalizes and checks
    # the arithmetic against all 25 scalar Keccak outputs.
    op = word[0]
    if op == "input":
        return bytes([word[1]])
    if op == "rc":
        return bytes([25])
    if op == "rol":
        return emit(word[1]) + bytes([64 + word[2]])
    require(op in ("andn", "xor"), "unexpected word operator")
    return emit(word[1]) + emit(word[2]) + bytes([26 if op == "xor" else 27])


class Packed(Machine):
    def __init__(self, code, align, table):
        super().__init__(code, align)
        self.table = table
        self.reg["rdi"] = Ptr("state")
        self.store(Ptr("state"), [("input", i) for i in range(25)])
        self.shape = {}
        self.outputs = None
        self.rounds = 0
        self.constants = []
        self.live = False
        self.header, = [int(ins.args[0].split()[0], 16) for ins in code.values() if ins.op == "jne"]

    def load(self, ptr, n):
        if ptr.region != "ro":
            require(not self.live or ptr.region != "state", "unexpected state access inside loop")
            return super().load(ptr, n)
        start, data = self.table
        off = ptr.off - start
        require(0 <= off <= len(data)-8*n, "read outside constant section")
        values = [int.from_bytes(data[i:i+8], "little") for i in range(off, off + n*8, 8)]
        # Only the round constant uses a non-RIP-relative table read.
        if self.rc_load:
            require(self.live and len(self.constants) == self.rounds and len(set(values)) == 1,
                    "expected one broadcast constant per round")
            self.constants.append(values[0])
            return [("rc",)]*n
        return values

    def step(self, op, args):
        if self.current == self.header and not self.live:
            require(not self.shape, "repeated loop entry")
            self.live = True
            written, live = set(), set()
            for pc, ins in self.code.items():
                if pc < self.header:
                    continue
                if ins.op == "jne":
                    break
                if ins.op.startswith("v"):
                    for reg in ins.args[1:]:
                        if re.fullmatch("[xy]mm[0-9]+", reg) and reg[3:] not in written:
                            live.add(reg[3:])
                    written.add(ins.args[0][3:])
            self.shape = {r: self.vec[r][:] for r in live}
            # No data outside the vector bank can carry state across rounds.
            self.reg = {r: v for r, v in self.reg.items()
                        if isinstance(v, (int, Ptr)) or r in SAVED}
        if self.live:
            require(op.startswith("v") or op in ("cmp", "add", "jne"), "unexpected loop instruction")
            require("[" not in args[0], "unexpected loop store")
        self.rc_load = op in ("vmovq", "vpxor") and "[" in args[-1] and "rip" not in args[-1]
        super().step(op, args)
        if op != "jne":
            return
        # Prove the loop invariant by renaming the next set of 25 lanes
        # back to the corresponding independent inputs after each round.
        result = [None]*25
        for reg, initial in self.shape.items():
            for j, x in enumerate(initial[:4]):
                if isinstance(x, tuple):
                    require(x[0] == "input", "unknown packed input")
                    lane = self.vec[reg][j]
                    i = x[1]
                    require(result[i] in (None, lane), "inconsistent replicated word")
                    result[i] = lane
        require(None not in result and self.outputs in (None, result), "inconsistent round result")
        self.outputs = result
        self.rounds += 1
        require(len(self.constants) == self.rounds and self.rounds <= 24, "wrong iota count")
        if self.pc == self.header:
            # A non-state lane may be reused only if its value was preserved.
            self.vec = {r: [x if isinstance(x, tuple) or self.vec[r][j] == x
                            else ("undefined",) for j, x in enumerate(xs)]
                        for r, xs in self.shape.items()}
        else:
            self.live = False

    def certificate(self):
        self.run()
        require(self.reg["rdi"] == Ptr("state"), "permutation must preserve RDI")
        require(self.rounds == 24 and self.load(Ptr("state"), 25) == self.outputs,
                "wrong round count or final unpacking")
        return (b"".join(x.to_bytes(8, "little") for x in self.constants) +
                b"".join(emit(x) + b"\xff" for x in self.outputs))


def check_clear(path, *, require_memset=False):
    """Specialize the local clear to the aligned 200-byte state argument."""
    rows = instructions(path, "mlkem_cleanse")

    def text(r):
        return r.op + (" " + ",".join(r.args) if r.args else "")

    code = [r for r in rows.values() if r.op != "lfence"]
    if code[0].op in ("push", "sub"):
        # Keep the platform memset contract explicit.
        ops = [text(r) for r in code]
        require(ops[-1] == "ret" and re.fullmatch(r"call [0-9a-f]+ <memset@plt>", ops[-3]),
                "unexpected cleanse call")
        ops[-3] = "memset"
        # Clang can schedule the independent callee-save copy on either
        # side of clearing ESI, once RSI has been copied to RDX.
        if ops[2:4] == ["xor esi,esi", "mov rbx,rdi"]:
            ops[2:4] = ["mov rbx,rdi", "xor esi,esi"]
        require(ops in (["push rbx", "mov rdx,rsi", "mov rbx,rdi", "xor esi,esi",
                         "memset", "pop rbx", "ret"],
                        ["sub rsp,0x8", "mov rdx,rsi", "xor esi,esi",
                         "memset", "add rsp,0x8", "ret"]), "unexpected memset arguments")
        return
    require(not require_memset, "expected an out-of-line memset for product cleanup")
    # GCC's size object inlines memset. RSI=200 takes the >=8 arm.
    # The first and last qwords are stored explicitly. With a 16-byte
    # aligned base, REP STOS writes (200-8)/8 qwords starting at base+8.
    require([text(r) for r in code[:2]] == ["mov rdx,rdi", "cmp esi,0x8"] and
            code[2].op == "jae", "unexpected inline cleanse entry")
    pc = int(code[2].args[0].split()[0], 16)
    for expected in ("mov QWORD PTR [rdi],0x0", "mov edi,esi", "mov r8,rdx", "xor eax,eax",
                     "mov QWORD PTR [rdx+rdi*1-0x8],0x0", "lea rdi,[rdx+0x8]",
                     "and rdi,0xfffffffffffffff8", "sub r8,rdi", "lea ecx,[rsi+r8*1]",
                     "shr ecx,0x3", "rep stos QWORD PTR es:[rdi],rax", "ret"):
        require(text(rows[pc]) == expected, f"unexpected inline cleanse at {pc:x}")
        pc = rows[pc].end


def check_hash_link(path):
    # Integration check only. The hash proof begins at the fixed-size
    # function, with its three pointers in the System V argument registers.
    caller = None
    prior = {}
    for line in output("objdump", "-dw", "-Mintel", path).splitlines():
        symbol = re.match(r"^[0-9a-f]+ <([^>]+)>:", line)
        if symbol:
            caller = symbol[1]
        if not caller or not caller.startswith(("baby_mlkem768_decaps", "mlkem_decaps")):
            continue
        call = re.search(r"\bcall\s+[0-9a-f]+ <([^>]+)>", line)
        if not call:
            continue
        if call[1].startswith("mlkem_rejection_key"):
            prior[caller] = call[1]
        if call[1] == "mlkem_decide_x86" and caller in prior:
            thunk = list(instructions(path, prior[caller]).values())
            require(len(thunk) == 1 and thunk[0].op == "jmp" and
                    thunk[0].args[0].endswith(f" <{HASH}>"), "unexpected rejection-key adapter")
            return
    raise SystemExit(f"missing rejection hash and selection call sites in {path}")


def lift(path, profile):
    check_hash_link(path)
    check_clear(path)
    perm = AVX2 if profile == "avx2" else AVX512
    targets = []
    for name in (perm, "mlkem_cleanse"):
        f = function(path, name)
        targets.append(f.address + f.start)
    caller = instructions(path, HASH)
    plans = {Caller(caller, a, *targets, profile == "avx2").certificate() for a in range(8, 64, 16)}
    require(len(plans) == 1, "stack alignment changed the hash")
    plan, = plans
    if profile != "avx2":
        return plan
    match = re.search(r"^\s*\[\s*\d+\]\s+\.rodata\s+PROGBITS\s+(.+)$",
                      output("readelf", "-SW", path), re.MULTILINE)
    require(match, "missing read-only section")
    addr, off, size, _, flags = match[1].split()[:5]
    require(flags == "A", "expected read-only constants")
    start = int(off, 16)
    table = (int(addr, 16), path.read_bytes()[start:start + int(size, 16)])
    body = instructions(path, AVX2)
    certs = {Packed(body, a, table).certificate() for a in (8, 24)}
    require(len(certs) == 1, "stack alignment changed the permutation")
    return plan + certs.pop()
