# SPDX-License-Identifier: Apache-2.0
"""Trace public inputs of the linked eight-lane matrix producer."""
import re

from check import require
from matrix import WIDTHS, store

PRODUCER = "mlkem_keccakf8_sparse_matrix_3_store_blocks_avx512"
STORE_WIDTHS = {"vmovdqa64": 64, "vmovdqu": 32, "vmovq": 8}


def round_table():
    # FIPS 202 LFSR, as in Keccak.lean. Check the actual loads in each
    # of the three passes, including the partially unrolled first round.
    state = 1
    for _ in range(24):
        word = 0
        for j in range(7):
            word |= (state & 1) << ((1 << j) - 1)
            state = ((state << 1) & 255) ^ (0x71 if state & 128 else 0)
        yield word.to_bytes(8, "little")


def lane_suffixes():
    return b"".join(bytes([i // 3, i % 3, 0x1f]) + bytes(5) for i in range(8))


class Producer:
    """Track defined vector operands and individual bytes, not hash values."""

    def __init__(self, rodata):
        self.rodata = rodata
        self.defined = 0
        self.seed, self.local, self.stream, self.capacity = set(), set(), set(), set()
        self.rax = self.rcx = self.limit = None
        self.offset = 0
        self.suffix = None
        self.rounds = []

    def memory(self, r, operand):
        m = re.fullmatch(r"(\w+) PTR \[(rdi|rsi|rdx|rsp|rip|rax)([+-]0x[0-9a-f]+)?\]", operand)
        require(m and m[1] in WIDTHS, f"unexpected producer operand {operand}")
        width, base, pos = WIDTHS[m[1]], m[2], int(m[3] or "0", 0)
        if store(r):
            require(STORE_WIDTHS.get(r.op) == width, "expected full-width matrix store")
        if base == "rdx":
            pos += self.offset
        cells = set(range(pos, pos + width))
        if base == "rsp":
            require(-128 <= pos and pos + width <= 264, "matrix spill outside private frame")
            if store(r):
                self.local.update(cells)
            else:
                require(cells <= self.local, "uninitialized matrix spill")
        elif store(r):
            require(base in ("rdx", "rsi"), "unexpected matrix output")
            output = self.stream if base == "rdx" else self.capacity
            require(output.isdisjoint(cells), "overlapping matrix stores")
            output.update(cells)
        elif base == "rdi":
            require(self.limit is None and 0 <= pos and pos + width <= 32, "unexpected seed load")
            self.seed.update(cells)
        elif base == "rip":
            self.suffix = r.end + pos
            require(self.rodata.read(self.suffix, width) == lane_suffixes(), "matrix lane suffixes")
        else:
            require(base == "rax" and self.rax is not None and width == 8, "unknown matrix input")
            self.rounds.append(self.rax + pos)

    def vector(self, r):
        # The normal translator includes implicit read/modify/write inputs
        # such as the old destination of VPTERNLOGQ. VEX/EVEX writes define
        # the whole vector, including any zeroed upper lanes.
        require("{" not in r.text and not ((r.inputs >> 16) & ~self.defined),
                f"uninitialized or masked producer operand: {r.text}")
        if "[" in r.text:
            self.memory(r, next(a for a in r.args if "[" in a))
        elif r.inputs & 0xffff:
            require(r.op == "vpbroadcastq" and r.args[1] == "rax" and self.rax == 1 << 63,
                    "unexpected scalar matrix input")
        require(not r.writes & 0xffff, "vector changed a matrix base")
        self.defined |= r.writes >> 16

    def finish(self):
        require(self.seed == set(range(32)) and self.suffix is not None, "matrix seed or suffix missing")
        require(self.stream == set(range(8 * 504)) and self.capacity == set(range(21 * 64, 25 * 64)),
                "incomplete matrix output")
        require(len(self.rounds) == 72, "matrix round count")
        start = self.rounds[0]
        require(self.rounds == list(range(start, start + 192, 8)) * 3 and
                self.rodata.read(start, 192) == b"".join(round_table()), "matrix round constants")
        return self.suffix, start

    def run(self, code, entry):
        # The two JNEs depend only on the constant-table cursor and the
        # stream offset. Follow their actual iterations, including fences.
        pc, branch = entry, None
        prologue = [("push", ["rbp"]), ("mov", ["rbp", "rsp"]),
                    ("and", ["rsp", "0xffffffffffffffc0"]), ("sub", ["rsp", "0x108"])]
        frame = 0
        for _ in range(20000):
            r = code[pc]
            op, args = r.op, r.args
            require(r.owner == PRODUCER, "matrix transfer outside producer")
            pc = r.end
            if op in ("nop", "lfence", "endbr64"):
                continue
            if frame < len(prologue):
                require((op, args) == prologue[frame], "unexpected matrix prologue")
                frame += 1
            elif frame > len(prologue):
                require(op == "ret", "unexpected matrix epilogue")
                return self.finish()
            elif op == "leave":
                frame += 1
            elif op.startswith("v"):
                self.vector(r)
            elif op == "movabs" and args == ["rax", "0x8000000000000000"]:
                self.rax = 1 << 63
            elif op == "lea" and args == ["rdi", "[rdx+0x1f8]"]:
                self.limit = self.offset + 504
            elif op == "lea" and args[0] in ("rax", "rcx"):
                disp = re.fullmatch(r"\[rip([+-]0x[0-9a-f]+)\]", args[1])
                require(disp, "unexpected matrix table pointer")
                setattr(self, args[0], r.end + int(disp[1], 0))
            elif op == "add" and args == ["rax", "0x20"] and self.rax is not None:
                self.rax += 32
            elif op == "add" and args == ["rdx", "0xa8"]:
                self.offset += 168
            elif op == "cmp" and args == ["rcx", "rax"] and None not in (self.rax, self.rcx):
                branch = self.rcx != self.rax
                continue
            elif op == "cmp" and args == ["rdi", "rdx"] and self.limit is not None:
                branch = self.limit != self.offset
                continue
            elif op == "jne" and branch is not None:
                if branch:
                    pc = r.target
            elif op == "jmp" and r.target:
                pc = r.target
            elif op != "xchg" or args != ["ax", "ax"]:
                raise SystemExit(f"unsupported matrix instruction: {r.text}")
            branch = None
        raise SystemExit("matrix producer did not reach return within instruction bound")


def parser_reads(code, entry, regs, flags, rodata, length):
    """Check the input window of the native parser with a fixed byte length.

    RDI is relative to the lane base. Track exact public indices and the
    byte mask. Data-dependent acceptance tests take both possible arms.
    A register with no known value cannot bound an address or a branch.
    """
    mask = (1 << 64) - 1
    tracked = ("rdi", "rsi", "rax", "r8", "k1")
    start = (0, length, None, None, None)
    todo, seen, reads = [(entry, start, None)], set(), set()
    while todo:
        pc, state, cmp = todo.pop()
        if (pc, state, cmp) in seen:
            continue
        seen.add((pc, state, cmp))
        require(len(seen) <= 50000, "unsupported matrix parser schedule")
        r = code[pc]
        op, args = r.op, r.args
        require(not r.summary and op not in ("rep", "push", "pop", "leave") and
                r.owner == code[entry].owner and (r.edges or op == "ret"), "unsupported parser path")
        values = dict(zip(tracked, state))

        # RDI is a relative address, never an integer offset or a length.
        def integer(arg):
            if arg.startswith("0x"):
                return int(arg, 0)
            return values.get(arg) if arg != "rdi" else None

        if "[" in r.text and op not in ("nop", "lea") and not store(r):
            if "[rip" in r.text:
                require(rodata.constant(r), "mutable matrix parser constant")
            else:
                m = re.fullmatch(r"(\w+) PTR \[rdi(?:\+(?:(rax|r8)\*1|(0x[0-9a-f]+)))?\]", args[-1])
                require(m and m[1] in WIDTHS and op in ("vmovdqu8", "vmovdqu", "movzx"),
                        f"unknown parser read at {pc:x}")
                size = WIDTHS[m[1]]
                if "{" in r.text:
                    k = values["k1"]
                    require(op == "vmovdqu8" and args[0].endswith("{k1}{z}") and k is not None,
                            "unknown parser byte mask")
                    size = min(size, k.bit_length())
                offset = values[m[2]] if m[2] else int(m[3] or "0", 0)
                require(offset is not None and values["rdi"] is not None and
                        values["rdi"] + offset + size <= length, f"parser read outside lane at {pc:x}")
                reads.add(pc)

        if cmp is not None and op in ("ja", "jb", "jbe"):
            a, b = cmp
            taken = {"ja": a > b, "jb": a < b, "jbe": a <= b}[op]
            todo.append((r.target if taken else r.end, state, None))
            continue
        if r.writes & flags:
            cmp = None
            if op == "cmp":
                a, b = integer(args[0]), integer(args[1])
                if a is not None and b is not None:
                    cmp = a, b

        updated = values.copy()
        for reg in tracked:
            if not r.writes & regs[reg]:
                continue
            value = None
            if op == "xor" and args[0] == args[1] and args[0] in ("eax", "r8d"):
                value = 0
            elif args[0] == reg and op in ("mov", "movabs", "kmovq"):
                value = integer(args[1])
            elif args[0] == reg and op == "lea":
                m = re.fullmatch(r"\[(rax|r8)\+(0x[0-9a-f]+)\]", args[1])
                if m and values[m[1]] is not None:
                    value = values[m[1]] + int(m[2], 0)
            elif args[0] == reg and op in ("add", "sub"):
                a = values[reg]
                b = integer(args[1])
                if a is not None and b is not None:
                    value = a + (b if op == "add" else -b)
            if reg == "rdi":
                require(op == "add" and value is not None and value <= length, "invalid lane base")
            updated[reg] = None if value is None else value & mask
        todo.extend((t, tuple(updated.values()), cmp) for t in r.edges)
    require(reads, "missing matrix input reads")
    return reads


def digest_origin(frames, call, ptr):
    """Match the first half of the 64-byte keygen digest across cleanup."""
    if ptr is None or ptr[1] != "rsp":
        return None
    seen = set()
    while call not in seen and call not in frames.roots and len(frames.preds[call]) == 1:
        seen.add(call)
        call, = frames.preds[call]
        r = frames.code[call]
        if store(r) or r.op in ("push", "pop", "leave", "rep") or r.writes & frames.registers["rsp"]:
            break
        if not r.summary:
            continue
        size = frames.definition(call, "esi")
        if (not r.target or size is None or frames.code[size].op != "mov" or
                frames.code[size].args != ["esi", "0x21"]):
            break
        name = frames.code[r.target].owner
        if not r.args[0].endswith(f" <{name}>"):
            break
        if name in ("sha3_512_mlkem_fixed", "sha3_512") and frames.pointer(call, "rdx") == ptr:
            return call
        cleanup = frames.pointer(call, "rdi")
        if (name != "mlkem_cleanse" or cleanup is None or cleanup[:2] != ptr[:2] or
                not (cleanup[2] + 33 <= ptr[2] or ptr[2] + 32 <= cleanup[2])):
            break
    return None


def seed_origins(frames, producer):
    """Report only seed pointers resolved at both the wrapper and the caller."""
    origin = frames.pointer(producer, "rdi")
    if not origin or origin[1:] != ("rdi", 0):
        return
    for pc in sorted(frames.reachable):
        r = frames.code[pc]
        if not r.summary or r.target != origin[0]:
            continue
        ptr = frames.pointer(pc, "rdi")
        if r.owner == "baby_mlkem768_keypair_derand":
            digest = digest_origin(frames, pc, ptr)
            if digest is not None:
                yield pc, f"digest={digest:x} bytes=0..31"
        elif (r.owner in ("kpke_prepare_public_hash_no_cache_shared_clang_avx512",
                          "kpke_prepare_public_no_cache") and ptr and ptr[1:] == ("rdi", 1152)):
            yield pc, "ek=1152..1183"


def matrix_sources(frames, flags, rodata):
    """Check each direct producer, then bind supported consumers by call site."""
    code = frames.code
    sources, inputs, parsers = {}, {}, {}
    for pc in sorted(frames.reachable):
        r = code[pc]
        if not r.summary or not r.target or code[r.target].owner != PRODUCER:
            continue
        require(r.args[0].endswith(f" <{PRODUCER}>"), "unexpected matrix producer entry")
        sources[pc] = Producer(rodata).run(code, r.target)
        if pc not in frames.stream_bases:
            continue
        for call in sorted(frames.call_limits):
            lane = frames.stream_lane(pc, call)
            if lane is None:
                continue
            entry = code[call].target
            if entry not in parsers:
                parsers[entry] = parser_reads(code, entry, frames.registers, flags, rodata, 504)
            inputs[call] = (pc, lane, parsers[entry])
    return sources, inputs
