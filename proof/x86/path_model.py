# SPDX-License-Identifier: Apache-2.0
"""Lower all executable sections of the dedicated product link to public-register obligations."""
from dataclasses import dataclass
import re

from check import output, require
from frame import Frames
from initial import initial_loops
from readonly import ReadOnly
from refill import borrow_words, rate_origin, refill_inputs
from streams import matrix_sources, seed_origins
from windows import PARSER, parser_windows

API = {"baby_mlkem768_" + s for s in (
    "validate_ek", "validate_dk", "keypair_derand", "encaps_derand", "decaps",
    "clear", "encaps_derand_checked", "decaps_checked")}
# Integer and bitwise SIMD instructions in the supported compiler schedules.
# Non-destructive destinations are explicit, except the merge cases below.
VECTOR = set("""
kxnorw vpblendmb vpcompressw vpdpwssd vpermb vpermi2b vpermt2b vpmovm2d
kmovb kmovd kmovq kmovw korw vbroadcasti128 vbroadcastss vextracti128
vextracti32x4 vextracti32x8 vextracti64x2 vextracti64x4 vinsertf128 vinserti128 vinserti32x4 vinserti64x2
vinserti64x4 vmovapd vmovaps vmovd vmovddup vmovdqa vmovdqa32 vmovdqa64
vmovdqu vmovdqu16 vmovdqu64 vmovdqu8 vmovlhps vmovmskps vmovq vmovsd
vmovups vorps vpacksswb vpackusdw vpackuswb vpaddb vpaddd vpaddq
vpaddw vpalignr vpand vpandd vpandn vpandq vpblendd vpblendmd
vpblendmq vpblendmw vpblendvb vpblendw vpbroadcastb vpbroadcastd vpbroadcastq vpbroadcastw
vpcmpeqd vpcmpeqw vpcmpgtb vpcmpgtd vpcmpgtw vpcmpltd vpcmpltuq vpcmpltuw
vpcmpnled vpcmpnleud vpcmpnlew vperm2f128 vperm2i128 vpermd vpermi2q vpermi2w
vpermq vpermt2d vpermt2q vpermt2w vpermw vpextrd vpextrq vpgatherqq
vpinsrd vpinsrq vpinsrw vpmaddubsw vpmaddwd vpmaskmovd vpmaxud vpminsd
vpminud vpminuw vpmovb2m vpmovd2m vpmovdw vpmovmskb vpmovsxbw vpmovsxwd vpmovusdw
vpmovw2m vpmovzxbd vpmovzxbq vpmovzxbw vpmovzxwd vpmovzxwq vpmulhrsw vpmulhuw
vpmulhw vpmulld vpmullw vpmuludq vpor vpord vporq vprold
vprolq vprorq vpshufb vpshufd vpslld vpslldq vpsllq vpsllvd
vpsllvq vpsllw vpsrad vpsraw vpsrld vpsrldq vpsrlq vpsrlvq
vpsrlvw vpsrlw vpsubb vpsubd vpsubw vpternlogd vpternlogq vpunpckhbw
vpunpckhdq vpunpckhqdq vpunpckhwd vpunpcklbw vpunpckldq vpunpcklqdq vpunpcklwd vpxor
vpxord vpxorq vshufi64x2 vshufps vunpckhpd vunpcklpd vxorpd vxorps
""".split())
JCC = set("ja jae jb jbe je jg jge jl jle jne jns js".split())
REGS = {}
for j, name in enumerate(("ax", "bx", "cx", "dx", "si", "di", "sp", "bp")):
    for spelling in ("r"+name, "e"+name, name, name[0]+"l" if j < 4 else name+"l"):
        REGS[spelling] = 1 << j
    if j < 4:
        REGS[name[0]+"h"] = 1 << j
for j in range(8, 16):
    for suffix in ("", "d", "w", "b"):
        REGS[f"r{j}{suffix}"] = 1 << j
for j in range(32):
    for prefix in "xyz":
        REGS[f"{prefix}mm{j}"] = 1 << (16+j)
for j in range(8):
    REGS[f"k{j}"] = 1 << (48+j)
CC, CF = 1 << 56, 1 << 57
FLAGS = CC | CF
SP, BP, AX, DX, CX, SI, DI = (REGS[x] for x in "rsp rbp rax rdx rcx rsi rdi".split())
CLOBBERS = FLAGS | AX | CX | DX | SI | DI | 0xf00 | (((1 << 40)-1) << 16)
REG_NAMES = ["r"+n for n in ("ax", "bx", "cx", "dx", "si", "di", "sp", "bp")]
REG_NAMES += [f"r{i}" for i in range(8, 16)] + [f"v{i}" for i in range(32)]
REG_NAMES += [f"k{i}" for i in range(8)] + ["cc", "carry"]


def names(bits):
    return ",".join(n for i, n in enumerate(REG_NAMES) if bits & (1 << i))


def regs(text):
    mask = 0
    for tok in re.findall(r"\b\w+\b", text):
        mask |= REGS.get(tok, 0)
    return mask


@dataclass
class Row:
    end: int
    owner: str
    text: str
    op: str
    args: list
    observe: int = 0
    writes: int = 0
    inputs: int = 0
    before: int = 0
    edges: tuple = ()
    target: int = 0
    load: bool = False
    summary: bool = False
    borrow: int = 0   # caller words passed to a verified dispatcher
    result: int = 0   # outputs derived from a completed leaf execution
    returns: int = 0  # outputs required at every exit of this leaf

    @property
    def transfer(self):
        return self.op in JCC or self.op in {"jmp", "call", "ret"}

    @property
    def external(self):
        # LEAVE sets RSP to old RBP+8 independently of the saved frame
        # pointer fetched from [RBP]. Only the RBP result needs a contract.
        if self.op == "leave":
            return BP
        return self.writes & ~self.result if self.load or self.summary else 0


def executable_sections(path):
    sections = {}
    for line in output("readelf", "-SW", path).splitlines():
        match = re.match(r"^\s*\[\s*\d+\]\s+(\S+)\s+PROGBITS\s+(.+)$", line)
        if not match:
            continue
        addr, off, size, _, flags = match[2].split()[:5]
        if "X" not in flags or match[1] == ".plt":
            continue
        require(flags == "AX" and match[1] not in sections, "unexpected executable section")
        sections[match[1]] = (int(addr, 16), int(off, 16), int(size, 16))
    require(any(name.startswith(".text") for name in sections), "missing product code")
    return sections


def regions(obj, linkmap):
    # GNU ld maps can wrap longer section names onto their own line.
    expected = {name: size for name, (_, _, size) in executable_sections(obj).items() if size}
    spans = {}
    pattern = r"^ (\.\S+)\s+(0x[0-9a-f]+)\s+(0x[0-9a-f]+) " + re.escape(str(obj)) + r"$"
    for name, base, length in re.findall(pattern, linkmap.read_text(), re.MULTILINE):
        if name in expected:
            require(name not in spans and int(length, 16) == expected[name], "link map extent")
            spans[name] = (int(base, 16), int(length, 16))
    require(spans.keys() == expected.keys(), f"incomplete product link map for {obj}")
    return list(spans.values())


def decode(path, spans):
    data = path.read_bytes()
    sections = executable_sections(path)
    starts = {p for base, length in spans for p in range(base, base+length)}
    require(len(starts) == sum(size for _, size in spans), "overlapping sections")
    code, entries, external = {}, {}, {}
    active = False
    for line in output("objdump", "-dwz", "-Mintel", path).splitlines():
        section = re.match(r"Disassembly of section (.+):", line)
        if section:
            active = section[1] in sections
            if active:
                addr, off, size = sections[section[1]]
                owner = section[1]
            continue
        symbol = re.match(r"^([0-9a-f]+) <([^>]+)>:", line)
        if symbol:
            owner = symbol[2]
            if owner in API:
                entries[owner] = int(symbol[1], 16)
            if not active and owner in ("memcpy@plt", "memset@plt"):
                external[int(symbol[1], 16)] = owner
            continue
        if not active or not re.match(r"^\s*[0-9a-f]+:", line):
            continue
        address, binary, asm = line.split("\t")[:3]
        pc, raw = int(address[:-1], 16), bytes.fromhex(binary)
        if pc not in starts:
            continue
        pos = off + pc - addr
        require(raw and pc not in code and raw == data[pos:pos+len(raw)] and
                addr <= pc <= addr + size - len(raw), "unexpected machine-code extent")
        text = asm.split("#")[0].strip()
        text = re.sub(r"^(?:(?:data16|cs) +)+nop\b", "nop", text).removeprefix("{evex} ")
        op, _, operands = text.partition(" ")
        if op == "lfence":
            require(raw == b"\x0f\xae\xe8", "unexpected fence encoding")
        code[pc] = Row(pc+len(raw), owner, text, op, operands.strip().split(","))
    for addr, size in spans:
        pc = addr
        while pc < addr + size:
            require(pc in code, f"uncovered bytes at {pc:x}")
            pc = code[pc].end
        require(pc == addr+size, "instruction crosses section")
    require(entries.keys() == API and all(p in code for p in entries.values()),
            "missing public function")
    for pc, row in code.items():
        classify(pc, row, code, external)
    # Internal calls may preserve additional caller-saved registers under
    # interprocedural optimization. Prove preservation by absence of writes
    # on every reachable instruction, including nested direct calls.
    for entry in {r.target for r in code.values() if r.summary and r.target}:
        seen, todo, writes = set(), [entry], 0
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            r = code[pc]
            if r.summary and r.target:
                todo.append(r.target)
            else:
                writes |= r.writes
                if r.op == "jmp" and not r.target:
                    writes |= CLOBBERS
            todo.extend(r.edges)
        for r in code.values():
            if r.summary and r.target == entry:
                r.writes &= writes
    return code, entries


def classify(pc, r, code, external):
    op, args = r.op, r.args
    dst = args[0].split("{")[0]
    out = REGS.get(dst, 0)
    rest = regs(",".join(args[1:]))
    allregs = regs(r.text)
    mem = re.findall(r"\[([^]]*)\]", r.text)
    if mem and op not in ("lea", "nop"):
        require(len(mem) == 1 or op == "rep", r.text)
        for addr in mem:
            for reg in re.findall(r"\b[a-z]\w*\b", addr):
                require(reg in REGS or reg == "rip", f"unsupported address register {reg}")
            r.observe |= regs(addr)
        r.observe |= regs(" ".join(re.findall(r"\{(k\d+)\}", r.text)))
        if op == "vpmaskmovd":
            r.observe |= regs(args[1])
        r.load = any("[" in a for a in args[1:]) or op in ("cmp", "test", "lock")
    if op not in ("int3", "ret", "jmp"):
        if r.end in code:
            r.edges = (r.end,)
        else:
            require(op in ("nop", "lfence"), "unexpected end of executable section")
    if op in JCC or op in ("jmp", "call"):
        require(re.match(r"^[0-9a-f]+\s+<", dst), f"indirect transfer at {pc:x}")
        t = int(dst.split()[0], 16)
        require(t in code or t in external, f"unresolved direct target {t:x}")
        if t in code:
            r.target = t
        else:
            require(op in ("call", "jmp"), "unexpected external conditional")
            r.observe |= DI | SI | DX
        if op == "call":
            r.observe |= SP
            r.writes = CLOBBERS
            r.summary = True
        else:
            if t in code:
                r.edges += (t,)
            if op in JCC:
                r.observe |= CF if op in ("jae", "jb") else FLAGS if op in ("ja", "jbe") else CC
        return
    if op == "ret":
        r.observe |= SP
    elif op in ("int3", "nop", "lfence", "endbr64"):
        pass
    elif op == "vzeroupper":
        # Keep the public requirement for any partially preserved register.
        pass
    elif op == "push":
        r.observe |= SP
    elif op in ("pop", "leave"):
        r.observe |= SP if op == "pop" else BP
        r.writes = out if op == "pop" else BP | SP
        r.inputs = r.observe
        r.load = True
    elif op == "rep":
        require(dst.startswith(("movs ", "stos ")), r.text)
        r.observe |= CX | DI | (SI if dst.startswith("movs ") else 0)
    elif op == "lock":
        require(dst.startswith("cmpxchg "), r.text)
        r.writes = AX | FLAGS
        r.inputs = allregs | AX
    elif op in ("mov", "movabs", "movsxd", "movzx", "lea"):
        r.writes = out
        r.inputs = rest
    elif op in ("mul", "div", "idiv") or (op == "imul" and len(args) == 1):
        r.writes = AX | DX | FLAGS
        r.inputs = AX | allregs
        if op in ("div", "idiv"):
            require(not mem, "expected register-only division")
            r.inputs |= DX
            r.observe |= r.inputs
    elif op in ("test", "cmp", "vptest"):
        r.writes, r.inputs = FLAGS, allregs
    elif op == "xchg":
        require(not mem, "unexpected memory exchange")
        if args[0] != args[1]:
            r.writes = r.inputs = allregs
    elif op in ("cdq", "cdqe"):
        r.writes, r.inputs = (DX if op == "cdq" else AX), AX
    elif op in ("setb", "sete", "setle", "cmova", "cmovbe", "cmove"):
        r.writes, r.inputs = out, allregs | FLAGS
    elif op in ("add", "and", "btc", "dec", "imul", "inc", "neg", "not", "or", "popcnt",
                "sar", "sarx", "shl", "shlx", "shr", "sub", "xor"):
        r.writes = out | (0 if op in ("not", "sarx", "shlx") else FLAGS)
        r.inputs = rest if op in ("popcnt", "sarx", "shlx") or len(args) == 3 else allregs
        if op in ("inc", "dec"):
            r.writes = out | CC
        if op == "btc":
            r.writes = out | CF
        if op in ("shl", "shr", "sar") and not re.fullmatch("0x[1-9a-f][0-9a-f]*|1", args[1]):
            r.inputs |= FLAGS
        if op in ("xor", "sub") and dst == args[1]:
            r.inputs = 0
        if "[" in dst:
            r.load = True
    elif op in VECTOR:
        r.writes = out
        r.inputs = rest | regs(args[0][len(dst):])
        if op.startswith(("vpternlog", "vpermi2", "vpermt2", "vpdpwssd")) or (
                "{k" in args[0] and "{z}" not in args[0]):
            r.inputs |= out
        if op == "vpgatherqq":
            r.writes |= regs(args[0])  # mask also updated
        if op in ("kxnorw", "vpxor", "vpxord", "vpxorq", "vxorps", "vxorpd") and args[1] == args[2] and "{" not in args[0]:
            r.inputs = 0
    else:
        raise ValueError(f"unclassified instruction at {pc:x} in {r.owner}: {r.text}")
    if out and out < (1 << 16) and not dst.startswith("e") and not re.fullmatch(
            r"r(?:[89]|1[0-5])d?|r(?:[abcd]x|si|di|sp|bp)", dst):
        r.inputs |= out  # partial register write


def infer(code):
    # Backwards fixed point. Each site must supply the inputs of every
    # observation and every value needed by either possible successor.
    order = sorted(code, reverse=True)
    for r in code.values():
        r.before = 0
    changed = True
    while changed:
        changed = False
        for pc in order:
            r = code[pc]
            after = 0
            for t in r.edges:
                after |= code[t].before
            need = r.observe | (after & ~r.writes)
            if not r.edges:
                need |= r.returns
            if r.op == "call" and r.target:
                need |= code[r.target].before
            if after & r.writes:
                need |= r.inputs
            if need != r.before:
                r.before = need
                changed = True
    for pc in sorted(code):
        r = code[pc]
        if not r.external:
            continue
        required = 0
        for t in r.edges:
            required |= r.external & code[t].before
        if required:
            yield pc, required


def cursor_results(code, initial):
    """Propagate the live parser outputs through every reachable return."""
    parser = "sample_ntt_parse_stream_avx2_ready"
    targets = {}
    for pc, mask in initial.items():
        r = code[pc]
        if r.summary and r.target and code[r.target].owner == parser:
            require(not mask & ~(AX | DX), "unexpected matrix result register")
            targets[r.target] = targets.get(r.target, 0) | mask
    for entry, mask in targets.items():
        seen, exits, todo = set(), set(), [entry]
        while todo:
            pc = todo.pop()
            if pc in seen:
                continue
            seen.add(pc)
            r = code[pc]
            require(r.owner == parser and not r.summary, f"expected parser leaf at {pc:x}")
            if not r.edges:
                require(r.op == "ret", f"unexpected parser exit at {pc:x}")
                exits.add(pc)
            r.returns |= mask
            todo.extend(r.edges)
        require(exits, "missing parser return")
        for r in code.values():
            if r.summary and r.target == entry:
                require(r.args[0].endswith(f" <{parser}>"), "unexpected parser entry")
                r.result = mask & r.writes


def policy(r, mask, code):
    """Record the exact memory and call postconditions needed by this build."""
    owner = r.owner.split(".")[0]
    if r.summary:
        require(r.target, "no external return release")
        callee = code[r.target].owner
        if callee == "bitrev7" and owner == "init_ntt_roots" and mask == AX:
            return "public transform index"
        if mask == AX and owner in ("baby_mlkem768_encaps_derand_checked", "baby_mlkem768_decaps_checked"):
            if callee in ("baby_mlkem768_validate_ek", "baby_mlkem768_validate_dk", "mlkem_ct_diff"):
                return "key validation result"
        raise ValueError(f"unsupported public call result {r.owner} {r.text}")
    if r.op in ("pop", "leave"):
        return "frame restore"
    if "[rip" in r.text:
        return "global constants and initialization"
    if "[rsp" in r.text or "[rbp" in r.text:
        require(r.op in ("mov", "cmp"), r.text)
        return "frame pointer or public counter reload"
    if owner == "init_ntt_roots":
        return "public transform roots"
    if owner in ("sample_ntt4", "sample_ntt8_matrix", "sample_ntt8_refill_lanes",
                 "sample_ntt_parse_stream_avx2_ready", "mlkem_keygen_noise2_sample_matrix2_avx2",
                 "hash_matrix_x3_parse_group"):
        return "public matrix words, pointers and counters"
    raise ValueError(f"unsupported public load {r.owner} {r.text}")


def entry_prefix(code, entries):
    """Mark every instruction reachable before crossing the first fence.
    Stack aliases are established from RSP, including GCC realignment.
    Check both the callee and continuation when the prefix includes a call.
    """
    seen = set()
    todo = [(pc, SP) for pc in entries.values()]
    while todo:
        pc, stack = todo.pop()
        if (pc, stack) in seen:
            continue
        seen.add((pc, stack))
        r = code[pc]
        if r.op == "lfence":
            continue
        require(r.op != "rep" and (r.op not in ("jmp", "call") or r.target),
                f"external access before boundary fence at {pc:x}")
        if r.op not in ("lea", "nop"):
            for addr in re.findall(r"\[([^]]*)\]", r.text):
                m = re.fullmatch(r"(\w+)(?:[+-]0x[0-9a-f]+)?", addr)
                require(m and (m[1] == "rip" or REGS.get(m[1], 0) & stack),
                        f"expected stack or RIP access before fence at {pc:x}")
            if r.op in ("push", "pop", "call", "ret"):
                require(stack & SP, "untracked stack pointer")
        if r.summary:
            todo.append((r.target, SP))
        after = stack & ~r.writes
        if (r.op == "mov" and r.args[1] == "rsp" or
                r.op == "lea" and r.args[1] == "[rsp+0x8]" or
                r.op in ("sub", "add", "and") and r.args[0] == "rsp" and r.args[1].startswith("0x")):
            if stack & SP:
                after |= REGS.get(r.args[0], 0)
        todo.extend((t, after) for t in r.edges)
    return {pc for pc, _ in seen}


def bss_ranges(path):
    for line in output("readelf", "-SW", path).splitlines():
        section = re.match(r"^\s*\[\s*\d+\]\s+\.bss\s+NOBITS\s+(.+)$", line)
        if section:
            addr, _, size, _, flags = section[1].split()[:5]
            if flags == "WA":
                yield int(addr, 16), int(addr, 16) + int(size, 16)


def derive_frames(frames):
    # A fresh bit denotes a local word from the reaching stores up to
    # the reload. Backward propagation now requires the store source
    # register to be public. The bit may never enter a new stack frame.
    code = frames.code
    initial = dict(infer(code))
    cursor_results(code, initial)
    frames.matrix_calls()
    derived = {}
    for pc in initial:
        fact = frames.sources(pc)
        if not fact or not all(frames.public_store(store) for store in fact[0]):
            continue
        bit = 1 << (80 + len(derived))
        for store in fact[0]:
            code[store].writes |= bit
        code[pc].inputs |= bit
        code[pc].load = False
        derived[pc] = fact
    final = dict(infer(code))
    for pc, mask in final.items():
        require(not mask & ~initial.get(pc, 0),
                f"return or stack propagation needs an additional public result at {pc:x}")
    return final, derived


def certificate(path, spans, fenced, report, *, require_matrix=False):
    code, entries = decode(path, spans)
    frames = Frames(code, entries, REGS, tuple(bss_ranges(path)))
    releases, derived = derive_frames(frames)
    rodata = ReadOnly.linked(path)
    windows, tables, sites = parser_windows(frames, FLAGS, rodata)
    if tables:
        require(len(tables) == 5 and len(set(tables.values())) == 1,
                "expected four wide and one narrow lookup into one table")
    else:
        require(any(code[pc].op == "vpcompressw" and code[pc].owner == PARSER
                    for pc in frames.reachable), "missing matrix selection path")
    sources, inputs = matrix_sources(frames, windows, rodata)
    accesses = {}
    refills = refill_inputs(frames, sources, windows, accesses)
    borrowed = borrow_words(frames, inputs, refills, accesses)
    if borrowed:
        frames.private_preparation(next(iter(refills)), derived, releases)
    # One parser PC may execute once per lane. Keep dynamic iterations
    # separate from the static call sites used by the frame analysis.
    lanes = [(pc, *data) for pc, data in inputs.items()]
    four = {}
    for entry, machine, calls in initial_loops(frames, rodata, windows):
        if machine.lanes == 4:
            four[entry] = machine.base.off
            src = entry
        else:
            src, dispatch = machine.producer, machine.dispatch
            require(src in sources and dispatch in refills, "unknown GCC matrix loop")
            refills[dispatch] = src, refills[dispatch][1]
        lanes.extend((pc, src, lane, reads) for pc, lane, reads in calls)
    require(not sources or refills, "no refill dispatcher for the eight-lane producer")
    rates = {pc: src for pc, (_, length) in sites.items() if length == 168
             and (src := rate_origin(frames, pc)) is not None}
    require(rates, "no single-state refill path")
    origins = {pc: list(seed_origins(frames, pc)) for pc in sources}
    if require_matrix and not sources:
        require(len(four) == 1 and len(lanes) == 4 and
                {lane for _, _, lane, _ in lanes} == set(range(4)),
                "expected all four AVX2 matrix inputs")
    if require_matrix and sources:
        require(len(sources) == 1 and len(lanes) == 8 and
                {lane for _, _, lane, _ in lanes} == set(range(8)),
                "expected all eight matrix input lanes")
        require(len(refills) == 1 and next(iter(refills.values()))[0] in sources,
                "expected producer-backed refill lanes")
        if inputs:
            require(len(borrowed) == 23, "missing Clang dispatcher word evidence")
        paths = next(iter(origins.values()))
        require(any(origin.startswith("digest=") for _, origin in paths) and
                any(origin.startswith("ek=") for _, origin in paths), "missing matrix seed origin")
    constants = {}
    for pc in releases:
        literal = rodata.constant(code[pc])
        if literal:
            constants[pc] = literal
            code[pc].load = False
    remaining = dict(infer(code))
    require(remaining == {p: mask for p, mask in releases.items() if p not in constants and p not in borrowed and p not in derived},
            "unexpected change to public results after binding constants")
    releases = remaining
    prefix = entry_prefix(code, entries)
    ids = {pc: i+1 for i, pc in enumerate(sorted(code))}
    args = (DI, SI, DX, CX, REGS["r8"], REGS["r9"])
    arity = dict(clear=2, validate_ek=2, validate_dk=2, keypair_derand=3, decaps=3,
                 encaps_derand=4, encaps_derand_checked=6, decaps_checked=5)
    lines = []
    for name, pc in sorted(entries.items()):
        allowed = SP | sum(args[:arity[name.removeprefix("baby_mlkem768_")]])
        require(code[pc].before & ~allowed == 0, f"unsupported entry requirements for {name}")
        require(not fenced or code[pc].op == "lfence", f"missing entry barrier at {name}")
        lines.append(f"entry {pc:x} {name} {names(code[pc].before)}")
    for pc, mask in releases.items():
        r = code[pc]
        desc = policy(r, mask, code)
        lines.append(f"{pc:x} {r.owner} {names(mask)} [{desc}] {r.text}")
    for pc, (call, writer, ptr) in sorted(borrowed.items()):
        lines.append(f"matrix-word {pc:x} call={call:x} store={writer:x} "
                     f"array={ptr.region} offset={ptr.offset} {code[pc].text}")
    for pc, (addr, data) in constants.items():
        lines.append(f"constant {pc:x} {code[pc].owner} address={addr:x} bytes={data.hex()} {code[pc].text}")
    for (entry, length), reads in windows.items():
        loads = ",".join(f"{s:x}" for s in sorted(reads))
        calls = ",".join(f"{s:x}" for s, key in sites.items() if key == (entry, length))
        lines.append(f"parser-window {entry:x} length={length} reads={loads} calls={calls}")
    for pc, addr in sorted(tables.items()):
        lines.append(f"lookup {pc:x} address={addr:x} rows=256 width=8 {code[pc].text}")
    for pc, (suffix, table) in sources.items():
        lines.append(f"matrix-source {pc:x} seed=rdi+0..31 suffix={suffix:x} rounds={table:x} {code[pc].text}")
        for site, origin in origins[pc]:
            lines.append(f"seed-origin {site:x} producer={pc:x} {origin} {code[site].owner}")
    for pc, perm in rates.items():
        lines.append(f"parser-rate {pc:x} permutation={perm:x} length=168 {code[pc].owner}")
    for pc, (origin, pairs) in refills.items():
        producer = f"{origin:x}" if origin is not None else "argument"
        for lane, perm, call in pairs:
            lines.append(f"matrix-refill {pc:x} producer={producer} lane={lane} "
                         f"permutation={perm:x} parser={call:x} length=168")
    for entry, base in four.items():
        lines.append(f"matrix-four {entry:x} stream={base:x} seed=rdi+0..31 "
                     "row=rsi+0..3 column=rdx+0..3 rounds=72 words=252")
    for pc, src, lane, reads in lanes:
        loads = ",".join(f"{s:x}" for s in sorted(reads))
        lines.append(f"matrix-input {pc:x} producer={src:x} lane={lane} length=504 reads={loads}")
    for pc in sorted(code):
        r = code[pc]
        if r.returns and not r.edges:
            lines.append(f"return {pc:x} {r.owner} {names(r.returns)}")
        if r.result:
            lines.append(f"leaf-call {pc:x} {r.owner} {names(r.result)} {r.text}")
    for pc, (stores, calls) in derived.items():
        writers = ",".join(f"{s:x}" for s in sorted(stores))
        crossed = ",".join(f"{s:x}" for s in sorted(calls)) or "-"
        lines.append(f"derived {pc:x} {code[pc].owner} stores={writers} calls={crossed} {code[pc].text}")
    for pc in sorted({pc for _, calls in derived.values() for pc in calls}):
        lines.append(f"bounded-call {pc:x} {code[pc].owner} {code[pc].text}")
    rows = []
    # Zero denotes no edge. A transfer has two potential prediction sites,
    # its linear continuation and its direct internal target, when present.
    for pc in sorted(code):
        r = code[pc]
        if fenced and r.transfer:
            for t in [r.end] + ([r.target] if r.target else []):
                require(t in code and code[t].op == "lfence", f"missing edge fence at {pc:x}")
        row = ["v4", r.before, r.observe, r.writes, r.inputs, releases.get(pc, 0),
               r.external, r.result, r.returns, r.borrow, int(r.op == "lfence"), int(r.transfer),
               int(pc in prefix),
               ids.get(r.end, 0) if r.transfer else 0, ids.get(r.target, 0),
               ids.get(r.target, 0) if r.summary else 0,
               *(ids[edge] for edge in r.edges)]
        rows.append(" ".join(map(str, row)))
    report.write_text("\n".join(lines) + "\n")
    print(f"functions=8 instructions={len(rows)} public_postconditions={len(releases)} "
          f"borrowed_loads={len(borrowed)} constant_loads={len(constants)} matrix_sources={len(sources)+len(four)} "
          f"matrix_inputs={len(lanes)} "
          f"parser_rates={len(rates)} refill_lanes={sum(len(pairs) for _, pairs in refills.values())} "
          f"parser_windows={len(windows)} lookup_loads={len(tables)} "
          f"leaf_calls={sum(bool(r.result) for r in code.values())} "
          f"derived_stack_words={len(derived)} transfers={sum(r.transfer for r in code.values())} "
          f"fences={sum(r.op == 'lfence' for r in code.values())} prefix_sites={len(prefix)}", flush=True)
    return "\n".join(rows) + "\n"
