# SPDX-License-Identifier: Apache-2.0
"""Check the linked matrix continuation, relative to its argument buffers.

A byte label denotes an origin in the stream, capacity, or a complete
permuted state. The permutation and parser use their separate contracts.
All control paths are explored except concrete GCC loop-counter tests.
"""
import re
from typing import NamedTuple

from check import require
from frame import Word
from matrix import WIDTHS, store
from windows import PARSER

DISPATCH = "sample_ntt8_refill_lanes"
SINGLE = "sample_ntt8_refill_lane_clang"
KECCAK = "mlkem_keccakf1600_avx512vl"
STREAM = tuple(range(8 * 504))
CAPACITY = tuple(range(len(STREAM), len(STREAM) + 256))


def initial(lane):
    start = lane * 504 + 336
    return STREAM[start:start+168] + tuple(
        CAPACITY[word * 64 + lane * 8 + i] for word in range(4) for i in range(8))


# Subsequent permutations carry the same lane and byte positions. Distinct
# labels also detect reordering within the same lane between calls.
PERMUTED = [tuple(-1 - 200*i - j for j in range(200)) for i in range(8)]
STATES = {initial(i): i for i in range(8)}
STATES.update({state: i for i, state in enumerate(PERMUTED)})


class Ptr(NamedTuple):
    region: str
    offset: int = 0

    def add(self, offset):
        return Ptr(self.region, self.offset + offset)


def address(expr, values):
    m = re.fullmatch(r"\[(r\w+)(\+rax\*8)?(?:\+(0x[0-9a-f]+))?\]", expr)
    require(m and isinstance(values.get(m[1]), Ptr), f"unknown refill pointer {expr}")
    pos = int(m[3] or "0", 0)
    if m[2]:
        require(type(values.get("rax")) is int and 0 <= values["rax"] < 8, "unknown refill lane")
        pos += 8 * values["rax"]
    return values[m[1]].add(pos)


def access(arg, values, stack, lane, data=None):
    m = re.fullmatch(r"(\w+) PTR (\[.*\])", arg)
    require(m and m[1] in WIDTHS, f"unknown refill operand {arg}")
    size = WIDTHS[m[1]]
    region, pos = address(m[2], values)
    require(pos >= 0, "negative refill offset")
    end = pos + size
    if region == "count":
        require(size == 4 and pos % 4 == 0 and end <= 32, "invalid lane counter")
        count = Ptr("cursor", pos // 4)
        require(data is None or data == count, "mismatched refill count")
        return count
    if region == "stack":
        require(0 <= pos and end <= len(stack), "refill outside private frame")
        if data is not None:
            # GCC saves a pointer to the end of the first capacity row.
            if isinstance(data, Ptr):
                require(size == 8 and data.region == "stack", "unexpected pointer spill")
                data = (data,) * 8
            require(type(data) is tuple and len(data) == size, "partial refill store")
            stack[pos:end] = data
            return
        data = tuple(stack[pos:end])
        require(None not in data, "uninitialized refill stack read")
        if any(isinstance(x, Ptr) for x in data):
            require(size == 8 and data == (data[0],) * 8, "partial pointer reload")
            return data[0]
        return data
    require(data is None, "refill modified an input")
    if region == "outputs":
        require(size == 8 and pos % 8 == 0 and end <= 64, "invalid lane output")
        return Ptr("output", pos // 8)
    if region == "stream":
        require(end <= len(STREAM) and (lane is None or
                lane * 504 <= pos and end <= (lane + 1) * 504), "invalid lane stream")
        return STREAM[pos:end]
    require(region == "capacity" and end <= 256 and pos >= 0, "invalid capacity read")
    return CAPACITY[pos:end]


def transfer(r, values, stack, lane):
    op, args = r.op, r.args
    dst, src = args[:2]
    require("{" not in r.text, "masked refill transfer")

    def assign(value):
        if isinstance(value, Ptr):
            narrow = dst.startswith("e") or dst.endswith("d")
            require(narrow == (value.region == "cursor"), "incorrect refill register width")
        # A narrower register write also invalidates its wider spelling.
        aliases = ("xmm", "ymm", "zmm") if dst[1:3] == "mm" else ()
        for prefix in aliases:
            values.pop(prefix + dst[3:], None)
        if dst.startswith("e"):
            values.pop("r" + dst[1:], None)
        elif re.fullmatch(r"r[a-z]{2}", dst):
            values.pop("e" + dst[1:], None)
        elif re.fullmatch(r"r[0-9]+d?", dst):
            values.pop(dst.rstrip("d"), None)
            values.pop(dst.rstrip("d") + "d", None)
        else:
            require(aliases, "unsupported refill register")
        values[dst] = value

    if op == "lea":
        assign(address(src, values))
    elif op == "add":
        require(isinstance(values.get(dst), Ptr) and dst != "rsp", "invalid refill increment")
        values[dst] = values[dst].add(int(src, 0))
    elif op == "xor" and dst == src == "edx":
        assign(0)
    elif op == "movsxd" and args == ["rax", "edx"]:
        assign(values["edx"])
    elif op in ("vpinsrq", "vinserti128") and args[-1] == "0x1":
        other = access(args[2], values, stack, lane) if op == "vpinsrq" else values[args[2]]
        width = 8 if op == "vpinsrq" else 16
        low = values.get(src if width == 8 else "x" + src[1:])
        require(type(low) is tuple and len(low) == len(other) == width, "invalid refill insert")
        assign(low + other)
    else:
        require(op in ("mov", "vmovups", "vmovdqa64", "vmovdqu64", "vmovdqu", "vmovq"),
                f"unsupported refill operation {r.text}")
        if "[" in dst:
            access(dst, values, stack, lane, values[src])
        elif "[" in src:
            assign(access(src, values, stack, lane))
        elif src.startswith("0x"):
            require(dst in ("edx", "esi"), "unknown refill immediate")
            assign(int(src, 0))
        else:
            assign(values[src])


def trace(code, entry, windows, lane=None, accesses=None):
    """Follow both the unrolled Clang dispatcher and the GCC lane loop."""
    if lane is None:
        args = dict(rdi=Ptr("stream"), rsi=Ptr("capacity", -21*64),
                    rdx=Ptr("outputs"), rcx=Ptr("count"))
    else:
        args = dict(rdi=Ptr("stream", lane*504), rsi=Ptr("capacity"), edx=lane,
                    rcx=Ptr("output", lane), r8d=Ptr("cursor", lane))
    todo = [(entry, args, (), None, None)]
    seen, pairs = set(), set()
    while todo:
        pc, values, cells, pending, equal = todo.pop()
        key = pc, frozenset(values.items()), cells, pending, equal
        if key in seen:
            continue
        seen.add(key)
        require(len(seen) < 10000, "unsupported refill loop")
        r = code[pc]
        require(r.owner == code[entry].owner and (r.edges or r.op == "ret"), "refill transfer")
        values, stack = values.copy(), list(cells)
        edges, op, a = r.edges, r.op, r.args
        if accesses is not None and op == "mov" and "[" in r.text:
            operand = a[0] if store(r) else a[1]
            location = address(operand.split(" PTR ")[1], values)
            accesses.setdefault(pc, set()).add((location, store(r)))
        if op in ("lfence", "endbr64", "nop", "jmp") or (op == "xchg" and a == ["ax", "ax"]):
            pass
        elif op == "je":
            require(equal is not None, "unknown refill loop bound")
            edges = (r.target if equal else r.end,)
        elif op in ("jg", "jle", "jl"):
            pass  # Take both outcomes for every acceptance count.
        elif op == "cmp":
            equal = None
            if a == ["r14", "rdx"]:
                require(isinstance(values.get("r14"), Ptr) and isinstance(values.get("rdx"), Ptr)
                        and values["r14"].region == values["rdx"].region == "stack", "lane loop")
                equal = values["r14"] == values["rdx"]
            elif "[" in a[0]:
                access(a[0], values, stack, lane)
        elif (op == "push" or (op == "mov" and a == ["rbp", "rsp"]) or
              (op == "and" and a == ["rsp", "0xffffffffffffffc0"])):
            require(not stack, "unexpected refill prologue")
        elif op == "sub" and a[0] == "rsp":
            require(not stack and a[1] in ("0xd0", "0x100", "0x200"), "refill allocation")
            stack = [None] * int(a[1], 0)
            values["rsp"] = Ptr("stack")
        elif (op in ("add", "lea") and a[0] == "rsp") or op in ("pop", "ret"):
            require(pending is None, "permutation without a parser")
            values.clear()
            stack = []
        elif op == "vzeroupper":
            values = {k: v for k, v in values.items() if "mm" not in k}
        elif r.summary:
            require(r.target in code and "rdi" in values, "unknown refill call")
            target = code[r.target].owner
            require(a[0].endswith(f" <{target}>"), "unexpected refill call entry")
            base = values["rdi"]
            saved = {k: v for k, v in values.items() if k in
                     ("rsp", "rbx", "rbp", "ebp", "r12", "r13", "r14", "r15")}
            if target == SINGLE and lane is None:
                i = values["edx"]
                require(0 <= i < 8 and base == Ptr("stream", i*504) and
                        values["rsi"] == Ptr("stack") and cells == CAPACITY and
                        values["rcx"] == Ptr("output", i) and values["r8d"] == Ptr("cursor", i),
                        "inconsistent refill dispatcher")
                pairs.update(trace(code, r.target, windows, i))
                saved["eax"] = Ptr("cursor", i)
            elif target == KECCAK:
                require(pending is None and isinstance(base, Ptr) and base.region == "stack" and
                        0 <= base.offset <= len(cells) - 200, "invalid refill permutation")
                i = STATES.get(cells[base.offset:base.offset+200])
                require(i is not None and (lane is None or lane == i), "incorrect refill state")
                stack[base.offset:base.offset+200] = PERMUTED[i]
                pending = pc, base, i
            else:
                require(target == PARSER and pending is not None, "unexpected refill call")
                perm, ptr, i = pending
                require(base == ptr and values["esi"] == 168 and (r.target, 168) in windows and
                        cells[ptr.offset:ptr.offset+200] == PERMUTED[i] and
                        values["rdx"] == Ptr("output", i) and values["ecx"] == Ptr("cursor", i),
                        "inconsistent refill parser arguments")
                pairs.add((i, perm, pc))
                saved["eax"] = Ptr("cursor", i)
                pending = None
            values = saved
        else:
            require(a[0] != "rsp" and (stack or op in ("mov", "lea")),
                    "unexpected refill frame change")
            transfer(r, values, stack, lane)
        if op not in ("lfence", "nop", "cmp"):
            equal = None
        todo.extend((t, values, tuple(stack), pending, equal) for t in edges)
    require({i for i, _, _ in pairs} == (set(range(8)) if lane is None else {lane}),
            "missing refill lanes")
    return pairs


def refill_inputs(frames, sources, windows, accesses=None):
    results = {}
    for pc in sorted(frames.reachable):
        r = frames.code[pc]
        if not r.summary or not r.target or frames.code[r.target].owner.split(".")[0] != DISPATCH:
            continue
        require(r.args[0].endswith(f" <{frames.code[r.target].owner}>"), "unexpected refill entry")
        pairs = trace(frames.code, r.target, windows, accesses=accesses)
        origin = None
        for src in sources:
            if src not in frames.stream_bases:
                continue
            stream, state = frames.stream_bases[src], frames.state_bases[src]
            if (frames.stack_offset(pc, "rdi") == stream and frames.stack_offset(pc, "rsi") == state and
                    frames.lifetime(pc, Word(stream, 8 * 504), src) and
                    frames.lifetime(pc, Word(state + 21 * 64, 4 * 64), src)):
                origin = src
        results[pc] = origin, sorted(pairs)
    return results


def rate_origin(frames, call):
    """Match the preserved state pointer across a single-state permutation."""
    pc, reg, seen = call, "rdi", set()
    while pc not in seen and pc not in frames.roots and len(frames.preds[pc]) == 1:
        seen.add(pc)
        pc, = frames.preds[pc]
        r = frames.code[pc]
        if r.owner != frames.code[call].owner:
            return None
        if r.summary:
            if not r.target or r.writes & frames.registers[reg]:
                return None
            target = frames.code[r.target].owner
            if target not in (KECCAK, "mlkem_keccakf1600_avx2") or not r.args[0].endswith(f" <{target}>"):
                return None
            if reg == "rdi":
                return pc
            src = frames.definition(pc, "rdi")
            if src is not None and frames.code[src].op == "mov" and frames.code[src].args[1] == reg:
                # The source must still be the one used by the permutation.
                at = pc
                while at != src:
                    at, = frames.preds[at]
                    if frames.code[at].writes & frames.registers[reg]:
                        return None
                return pc
            return None
        if store(r) or r.op in ("push", "pop", "leave", "rep"):
            return None
        if r.writes & frames.registers[reg]:
            if r.op != "mov" or r.args[0] != reg or not re.fullmatch(r"r(?:bx|bp|1[2-5])", r.args[1]):
                return None
            reg = r.args[1]
    return None


def initial_reads(code, accesses):
    """Only borrow a word whose reads all precede updates on every path."""
    reads, updates = {}, []
    for pc, events in accesses.items():
        require(len(events) == 1, "ambiguous dispatcher access")
        (ptr, write), = events
        if ptr.region not in ("count", "outputs"):
            continue
        if write:
            updates.append((pc, ptr))
        else:
            reads[pc] = ptr
    for at, ptr in updates:
        todo, seen = list(code[at].edges), set()
        while todo:
            pc = todo.pop()
            if pc not in seen:
                seen.add(pc)
                require(reads.get(pc) != ptr, "dispatcher reread an updated word")
                todo.extend(code[pc].edges)
    return reads


def borrow_words(frames, inputs, refills, accesses):
    """Link the unrolled Clang dispatcher to 16 verified caller stores."""
    code = frames.code
    if len(refills) != 1:
        return {}
    call, (origin, _) = next(iter(refills.items()))
    target = code[call].target
    if origin is None or code[target].owner != DISPATCH:
        return {}
    require(not frames.preds[target] and not any(
        pc != call and r.summary and r.target and code[r.target].owner == DISPATCH
        for pc, r in code.items()), "ambiguous dispatcher entry")
    require(not any(code[p].owner != DISPATCH for pc in frames.reachable
                    if code[pc].owner == DISPATCH for p in frames.preds[pc]),
            "branch into the dispatcher")
    count = frames.stack_offset(call, "rcx")
    outputs = frames.stack_offset(call, "rdx")
    require(count is not None and outputs is not None and
            0 <= count and count + 32 <= outputs and outputs + 64 <= frames.call_limits[origin],
            "overlapping dispatcher arguments")
    facts = {}
    for i in range(8):
        for region, base, size, slot in (("count", count, 4, i), ("outputs", outputs, 8, i+8)):
            word = Word(base + i*size, size)
            fact = frames.lifetime(call, word)
            require(fact and len(fact[0]) == 1, "incomplete dispatcher argument")
            writer, = fact[0]
            src = code[writer].args[1]
            if region == "count":
                parser = frames.definition(writer, src)
                require(src == "eax" and parser in inputs and inputs[parser][:2] == (origin, i)
                        and code[parser].result & frames.registers[src], "unexpected cursor source")
            else:
                require(frames.bss_pointer(writer, src, 512), "unknown dispatcher destination")
            facts[Ptr(region, i*size)] = (writer, 1 << (64+slot))
    reads = initial_reads(code, accesses)
    require(set(reads.values()) == set(facts), "incomplete dispatcher word coverage")
    evidence = {}
    for pc, ptr in reads.items():
        writer, bit = facts[ptr]
        require(code[pc].load and code[pc].op == "mov", "unsupported dispatcher read")
        code[writer].writes |= bit
        code[call].borrow |= bit
        code[pc].inputs |= bit
        code[pc].load = False
        evidence[pc] = (call, writer, ptr)
    return evidence
