# SPDX-License-Identifier: Apache-2.0
"""Find bounded stack word lifetimes in the decoded x86 control-flow graph.

Normal successors include the continuation of a call. Callee entries are
separate roots. Unknown aliases, stack motion and ordinary calls end a
lifetime. Unsupported reloads retain the existing public-value obligation.
"""
from collections import defaultdict
import re
from typing import NamedTuple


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
    widths = {"BYTE": 1, "WORD": 2, "DWORD": 4, "QWORD": 8,
              "XMMWORD": 16, "YMMWORD": 32, "ZMMWORD": 64}
    return Word(int(match[2] or "0", 0), widths[match[1]])


class Frames:
    def __init__(self, code, entries, registers, bss):
        self.code = code
        self.registers = registers
        self.bss = bss
        self.roots = set(entries.values())
        self.preds = defaultdict(set)
        self.call_limits = {}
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
            if r.summary or r.op in ("push", "pop", "leave", "rep") or r.writes & self.registers["rsp"]:
                return None
            if r.writes & self.registers[reg]:
                return pc if r.args[0] == reg else None
        return None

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
        return not producer.external and not producer.inputs & ~producer.before

    def lifetime(self, load, word):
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
                if r.summary:
                    if self.call_limits.get(src, 0) < word.end:
                        return None
                    calls.add(src)
                elif r.op in ("push", "pop", "leave", "rep") or r.writes & self.registers["rsp"]:
                    return None
                elif "[" in r.args[0] and r.op not in ("cmp", "test", "nop"):
                    # Include locked writes and SIMD stores. RIP-relative
                    # globals cannot alias an allocated stack frame.
                    if "[rip" not in r.args[0]:
                        other = stack_word(r.args[0])
                        if not other:
                            return None
                        if word == other and r.op == "mov" and (
                                r.args[1] in self.registers or r.args[1].startswith("0x")):
                            stores.add(src)
                            continue
                        if other.offset < word.end and word.offset < other.end:
                            return None
                todo.append(src)
        return (stores, calls) if stores else None

    def bss_pointer(self, pc, reg, size):
        if reg not in self.registers:
            return False
        at = self.definition(pc, reg)
        if at is None:
            return False
        r = self.code[at]
        if r.op == "lea":
            addr = re.fullmatch(r"\[rip([+-]0x[0-9a-f]+)\]", r.args[1])
            if addr:
                p = r.end + int(addr[1], 0)
                return any(start <= p and p + size <= end for start, end in self.bss)
        return False

    def leaf_outputs(self, entry, parser):
        """Validate the store bases of both matrix leaf functions.

        Bounds of indexed outputs and the private frame remain contracts.
        The stream producer advances RDX by one rate per iteration.
        """
        todo, seen = [entry], set()
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            r = self.code[pc]
            if (r.owner != self.code[entry].owner or r.summary or r.op == "rep" or
                    (not r.edges and r.op != "ret")):
                return False
            if r.writes & self.registers["rdx"]:
                if parser or r.op != "add" or r.args != ["rdx", "0xa8"]:
                    return False
            if not parser and r.writes & self.registers["rsi"]:
                return False
            if "[" in r.args[0] and r.op not in ("cmp", "test", "nop"):
                base = (r"rdx(?:\+(?:rcx\*2|rax\*1))?" if parser else
                        r"(?:(?:rsi|rdx)(?:\+0x[0-9a-f]+)?|rsp(?:[+-]0x[0-9a-f]+)?)")
                if not re.fullmatch(r"\w+ PTR \[" + base + r"\]", r.args[0]):
                    return False
            todo.extend(r.edges)
        return True

    def matrix_calls(self):
        """Check write arguments of two existing, register-only matrix calls.

        The callee contracts are the output extents in baby-mlkem.c. No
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
                checked[r.target] = self.leaf_outputs(r.target, parser)
            if not checked[r.target] or not r.args[0].endswith(f" <{callee}>"):
                continue
            if not parser:
                # Both output arrays start at or above this limit.
                offsets = []
                for reg in ("rsi", "rdx"):
                    at = self.definition(pc, reg)
                    if at is not None and self.code[at].op == "lea":
                        match = re.fullmatch(r"\[rsp\+(0x[0-9a-f]+)\]", self.code[at].args[1])
                        if match:
                            offsets.append(int(match[1], 0))
                if len(offsets) == 2:
                    self.call_limits[pc] = min(offsets)
            else:
                # RDX points at a 256-coefficient output. Verify that all
                # reaching definitions materialize a full array in .bss.
                at = self.definition(pc, "rdx")
                if at is None or self.code[at].op != "mov":
                    continue
                word = stack_word(self.code[at].args[1])
                if not word or word.width != 8:
                    continue
                fact = self.lifetime(at, word)
                if fact and all(self.bss_pointer(s, self.code[s].args[1], 512) for s in fact[0]):
                    self.call_limits[pc] = float("inf")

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
