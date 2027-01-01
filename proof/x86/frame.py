# SPDX-License-Identifier: Apache-2.0
"""Find bounded stack word lifetimes in the decoded x86 control-flow graph.

Normal successors include the continuation of a call. Callee entries are
separate roots. Unknown aliases, stack motion and ordinary calls end a
lifetime. Unsupported reloads retain the existing public-value obligation.
"""
from collections import defaultdict
import re
from typing import NamedTuple

from matrix import WIDTHS, bounded_outputs, store


class Word(NamedTuple):
    offset: int
    width: int

    @property
    def end(self):
        return self.offset + self.width


def stack_word(operand):
    match = re.fullmatch(r"(BYTE|WORD|DWORD|QWORD|[XYZ]MMWORD) PTR \[rsp(?:\+(0x[0-9a-f]+))?\]", operand)
    if not match:
        return None
    return Word(int(match[2] or "0", 0), WIDTHS[match[1]])


class Frames:
    def __init__(self, code, entries, registers, bss):
        self.code = code
        self.registers = registers
        self.bss = bss
        self.roots = set(entries.values())
        self.preds = defaultdict(set)
        self.call_limits = {}
        self.stream_bases = {}
        self.state_bases = {}
        # Padding after an unconditional jump can fall through to a join
        # without having an incoming edge of its own. Start only at actual
        # API entries, and include both arms, all calls and continuations.
        self.reachable = set()
        todo = list(self.roots)
        while todo:
            pc = todo.pop()
            if pc in self.reachable:
                continue
            self.reachable.add(pc)
            r = code[pc]
            if r.summary and r.target:
                self.roots.add(r.target)
                todo.append(r.target)
            for edge in r.edges:
                self.preds[edge].add(pc)
                todo.append(edge)

    def definition(self, pc, reg):
        """Nearest unambiguous full register definition in the same block."""
        seen = set()
        while pc not in self.roots and pc not in seen and len(self.preds[pc]) == 1:
            seen.add(pc)
            pc, = self.preds[pc]
            r = self.code[pc]
            if r.summary:
                return pc if r.result & self.registers[reg] else None
            if r.op in ("push", "pop", "leave", "rep") or r.writes & self.registers["rsp"]:
                return None
            if r.writes & self.registers[reg]:
                return pc if r.args[0] == reg else None
        return None

    def pointer(self, pc, reg):
        """Resolve a pointer to an entry argument or a stack allocation.

        Accept only full-width copies and fixed positive offsets. All
        predecessors, including loop back edges, must agree on the origin.
        """
        todo, seen, origins = [(pc, reg, 0)], {}, set()
        while todo:
            at, name, offset = todo.pop()
            if (at, name) in seen:
                if seen[at, name] != offset:
                    return None
                continue
            seen[at, name] = offset
            if at in self.roots:
                if self.preds[at]:
                    return None
                origins.add((at, name, offset))
                continue
            if not self.preds[at]:
                return None
            for src in self.preds[at]:
                r = self.code[src]
                # GCC can place an initialization branch in a separate
                # .cold symbol. Its edges must reach the same definition.
                owner = self.code[pc].owner
                if r.owner not in (owner, owner + ".cold") or r.op == "rep":
                    return None
                if name == "rsp" and (r.op in ("push", "pop", "leave") or
                                      r.writes & self.registers["rsp"]):
                    origins.add((src, name, offset))
                    continue
                if not r.writes & self.registers[name]:
                    todo.append((src, name, offset))
                    continue
                if r.args[0] != name or r.op not in ("mov", "lea", "add"):
                    return None
                if r.op == "add":
                    if not re.fullmatch(r"0x[0-9a-f]{1,7}", r.args[1]):
                        return None
                    todo.append((src, name, offset + int(r.args[1], 0)))
                    continue
                base, displacement = r.args[1], 0
                if r.op == "lea":
                    m = re.fullmatch(r"\[(r\w+)(?:\+(0x[0-9a-f]+))?\]", base)
                    if not m:
                        return None
                    base, displacement = m[1], int(m[2] or "0", 0)
                if not re.fullmatch(r"r(?:[abcd]x|si|di|sp|bp|[89]|1[0-5])", base):
                    return None
                todo.append((src, base, offset + displacement))
        return origins.pop() if len(origins) == 1 else None

    def public_store(self, pc):
        """Avoid trading a reload obligation for a new opaque input."""
        r = self.code[pc]
        if not r.inputs & ~r.before:
            return True
        src = r.args[1]
        at = self.definition(pc, src)
        if at is None:
            return False
        producer = self.code[at]
        if producer.summary:
            return bool(producer.result & self.registers[src])
        return not producer.external and not producer.inputs & ~producer.before

    def lifetime(self, load, word, producer=None):
        """Every incoming path must encounter a whole-word store first."""
        todo = [load]
        seen, stores, calls = set(), set(), set()
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            if pc in self.roots or not self.preds[pc]:
                return None
            for src in self.preds[pc]:
                r = self.code[src]
                if r.owner != self.code[load].owner:
                    return None
                if src == producer:
                    stores.add(src)
                    continue
                if r.summary:
                    if self.call_limits.get(src, 0) < word.end:
                        return None
                    calls.add(src)
                elif r.op in ("push", "pop", "leave", "rep") or r.writes & self.registers["rsp"]:
                    return None
                elif store(r):
                    # Include locked writes and SIMD stores. RIP-relative
                    # globals cannot alias an allocated stack frame.
                    if "[rip" not in r.args[0]:
                        other = stack_word(r.args[0])
                        if not other:
                            return None
                        if producer is None and word == other and r.op == "mov" and (
                                r.args[1] in self.registers or r.args[1].startswith("0x")):
                            stores.add(src)
                            continue
                        if other.offset < word.end and word.offset < other.end:
                            return None
                todo.append(src)
        return (stores, calls) if stores else None

    def bss_pointer(self, pc, reg, size):
        # Clang can keep the first few destinations in callee-saved
        # registers across the producer and preceding parser calls.
        seen = set()
        while pc not in seen and pc not in self.roots and len(self.preds[pc]) == 1:
            if not re.fullmatch(r"r(?:[abcd]x|si|di|bp|[89]|1[0-5])", reg):
                return False
            seen.add(pc)
            pc, = self.preds[pc]
            r = self.code[pc]
            if not r.writes & self.registers[reg]:
                continue
            if r.args[0] != reg or r.op not in ("lea", "mov"):
                return False
            if r.op == "mov":
                reg = r.args[1]
                continue
            addr = re.fullmatch(r"\[rip([+-]0x[0-9a-f]+)\]", r.args[1])
            if not addr:
                return False
            p = r.end + int(addr[1], 0)
            return any(start <= p and p + size <= end for start, end in self.bss)
        return False

    def stack_offset(self, pc, reg):
        base, ptr = self.pointer(pc, "rsp"), self.pointer(pc, reg)
        if base and ptr and base[1:] == ("rsp", 0) and base[:2] == ptr[:2]:
            return ptr[2]
        return None

    def matrix_calls(self):
        """Check write arguments of two existing, register-only matrix calls.

        Check the output extents in baby-mlkem.c against each leaf. No
        frame preservation is inferred for other calls. Inspect in address
        order so later calls may rely on previously checked intervals.
        """
        checked = {}
        for pc in sorted(self.reachable):
            r = self.code[pc]
            if not r.summary or not r.target or r.owner != "sample_ntt8_matrix":
                continue
            callee = self.code[r.target].owner
            parser = callee == "sample_ntt_parse_stream_avx2_ready"
            if not parser and callee != "mlkem_keccakf8_sparse_matrix_3_store_blocks_avx512":
                continue
            if r.target not in checked:
                checked[r.target] = bounded_outputs(self.code, r.target, self.registers, parser)
            if not checked[r.target] or not r.args[0].endswith(f" <{callee}>"):
                continue
            if not parser:
                # Both output arrays start at or above this limit.
                offsets = [self.stack_offset(pc, reg) for reg in ("rsi", "rdx")]
                if None not in offsets:
                    self.call_limits[pc] = min(offsets)
                    state, stream = offsets
                    if stream + 8 * 504 <= state or state + 25 * 64 <= stream:
                        self.stream_bases[pc] = stream
                        self.state_bases[pc] = state
            else:
                # RDX points at a 256-coefficient output. Verify that all
                # reaching definitions materialize a full array in .bss.
                zero = self.definition(pc, "ecx")
                if (zero is None or self.code[zero].op != "xor" or
                        self.code[zero].args != ["ecx", "ecx"]):
                    continue
                if self.bss_pointer(pc, "rdx", 512):
                    self.call_limits[pc] = float("inf")
                    continue
                at = self.definition(pc, "rdx")
                if at is None or self.code[at].op != "mov":
                    continue
                word = stack_word(self.code[at].args[1])
                if not word or word.width != 8:
                    continue
                fact = self.lifetime(at, word)
                if fact and all(self.bss_pointer(s, self.code[s].args[1], 512) for s in fact[0]):
                    self.call_limits[pc] = float("inf")

    def stream_lane(self, producer, call):
        """Find a whole 504-byte lane preserved up to a bounded parser call."""
        if producer not in self.stream_bases or self.call_limits.get(call) != float("inf"):
            return None
        start = self.stack_offset(call, "rdi")
        length = self.definition(call, "esi")
        if (start is None or length is None or
                self.code[length].op != "mov" or self.code[length].args != ["esi", "0x1f8"]):
            return None
        lane, rem = divmod(start - self.stream_bases[producer], 504)
        if rem or not 0 <= lane < 8 or not self.lifetime(call, Word(start, 504), producer):
            return None
        return lane

    def sources(self, pc):
        r = self.code[pc]
        if (r.op == "pop" and re.fullmatch(r"r(?:[abcd]x|si|di|bp|[89]|1[0-5])", r.args[0])
                and pc not in self.roots and len(self.preds[pc]) == 1):
            store, = self.preds[pc]
            push = self.code[store]
            if (push.end == pc and push.op == "push" and push.owner == r.owner and
                    re.fullmatch("0x[0-9a-f]+", push.args[0])):
                return {store}, set()
        if r.op in ("cmp", "mov"):
            word = stack_word(r.args[0 if r.op == "cmp" else 1])
            if word and word.width in (4, 8):
                return self.lifetime(pc, word)
        return None
