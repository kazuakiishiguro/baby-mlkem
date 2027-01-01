# SPDX-License-Identifier: Apache-2.0
"""Small independent instruction fixtures for the trusted x86 translators."""
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from audit import compatible, manifest

from fence import instrument
from frame import Frames
from initial import Initial, Terms, byte_shuffle
from lift import Ptr, Machine, merge, vector_op
from matrix import bounded_outputs
from path_model import (AX, BP, DX, DI, FLAGS, SP, REGS, Row, classify, derive_frames,
                        entry_prefix, infer, policy)
from readonly import ReadOnly
from refill import Ptr as RefillPtr, initial_reads, KECCAK, rate_origin, trace
from streams import Producer, digest_origin, lane_suffixes, round_table
from windows import PARSER, TABLE, parser_window, parser_windows


def graph(*lines):
    code = {}
    for i, text in enumerate(lines, 1):
        op, _, args = text.partition(" ")
        code[i] = Row(i+1, "fixture", text, op, args.split(","))
    for i, row in code.items():
        classify(i, row, code, {})
    return code


def frame_policy(code, entries, bss):
    return derive_frames(Frames(code, entries, REGS, bss))


class LiftTests(unittest.TestCase):
    def test_assignment_and_permutation(self):
        a, b = [1, 2, 3, 4], [5, 6, 7, 8]
        self.assertEqual(vector_op("vpblendd", [a, b, [0x30]], 4), [1, 2, 7, 4])
        self.assertEqual(vector_op("vpermq", [a, [0x93]], 4), [4, 1, 2, 3])
        self.assertEqual(vector_op("vpshufd", [a, [0x4e]], 4), [2, 1, 4, 3])
        self.assertEqual(vector_op("vpsrldq", [a, [8]], 4), [2, 0, 4, 0])
        with self.assertRaises(SystemExit):
            vector_op("vpblendd", [a, b, [1]], 4)

    def test_shift_pair(self):
        x = ("input", 12)
        self.assertEqual(merge(("right", x, 43), ("left", x, 21)), ("rol", x, 21))
        with self.assertRaises(SystemExit):
            merge(("right", x, 42), ("left", x, 21))

    def test_call_frame(self):
        m = Machine({0: None}, 8)
        m.reg.update(rdi=Ptr("z"), rax=("input", 0))
        self.assertEqual(m.address("[rdi+0x8]"), Ptr("z", 8))
        with self.assertRaises(SystemExit):
            m.address("[rdi+rax*8]")
        with self.assertRaises(SystemExit):
            m.step("cmp", ["rax", "0x8"])
        with self.assertRaises(SystemExit):
            m.store(Ptr("out", 32), [0])


class TraceTests(unittest.TestCase):
    def test_first_barrier(self):
        ok = graph("test rdi,rdi", "je 5 <end>", "lfence", "mov rax,QWORD PTR [rdi]", "ret")
        self.assertEqual(entry_prefix(ok, {"api": 1}), {1, 2, 3, 5})
        with self.assertRaises(SystemExit):
            entry_prefix(graph("mov rax,QWORD PTR [rdi]", "ret"), {"api": 1})

    def test_observable_operands(self):
        code = graph("div ecx", "vpgatherqq ymm4{k2},QWORD PTR [rax+ymm3*1]", "ret")
        self.assertEqual(code[1].observe, AX | DX | REGS["rcx"])
        self.assertEqual(code[2].observe, AX | REGS["ymm3"] | REGS["k2"])
        self.assertEqual(code[3].observe, SP)

    def test_unsigned_word_min(self):
        for reg in ("ymm", "zmm"):
            row = graph(f"vpminuw {reg}0,{reg}1,{reg}2", "ret")[1]
            self.assertEqual(row.writes, REGS[reg + "0"])
            self.assertEqual(row.inputs, REGS[reg + "1"] | REGS[reg + "2"])
            self.assertEqual(row.observe, 0)

    def test_dependencies(self):
        code = graph("mov rdx,QWORD PTR [rdi]", "mov rcx,QWORD PTR [rdx]", "ret")
        self.assertEqual(list(infer(code)), [(1, DX)])
        self.assertEqual(code[1].before, SP | DI)
        with self.assertRaises(ValueError):
            policy(code[1], DX, code)
        with self.assertRaises(SystemExit):
            graph("jmp rax")

    def test_branch_fences(self):
        asm = "jne .Ldone\naddl $1,%ecx\n.Ldone:\nret"
        self.assertEqual(list(instrument(asm)),
                         ["jne .Ldone", "\tlfence", "addl $1,%ecx",
                          ".Ldone:", "\tlfence", "ret", "\tlfence"])


class FrameTests(unittest.TestCase):
    store = "mov QWORD PTR [rsp+0x8],0x1234"
    read = ("mov rax,QWORD PTR [rsp+0x8]", "mov rcx,QWORD PTR [rax]", "ret")

    def test_leave_outputs(self):
        code = graph("leave", "ret")
        self.assertEqual(dict(infer(code)), {})
        self.assertEqual(code[1].before, BP)
        self.assertEqual(dict(infer(graph("leave", "mov rax,QWORD PTR [rbp]", "ret"))),
                         {1: BP})

    def test_immediate_push(self):
        code = graph("push 0x8", "pop rax", *self.read[1:])
        self.assertEqual(frame_policy(code, {"api": 1}, ()), ({}, {2: ({1}, set())}))
        for prefix in (("push rdi",), ("je 3 <pop>", "push 0x8")):
            code = graph(*prefix, "pop rax", *self.read[1:])
            self.assertEqual(frame_policy(code, {"api": 1}, ()), ({len(prefix)+1: AX}, {}))
        code = graph("push 0x8", "pop rax", *self.read[1:])
        self.assertEqual(frame_policy(code, {"api": 1, "other": 2}, ()), ({2: AX}, {}))

    def test_all_reaching_stores(self):
        code = graph("je 4 <second>", self.store, "jmp 5 <join>", self.store,
                     "jne 5 <join>", *self.read)
        self.assertEqual(frame_policy(code, {"api": 1}, ()), ({}, {6: ({2, 4}, set())}))
        self.assertTrue(code[5].before & (1 << 80))
        self.assertFalse(code[1].before & (1 << 80))
        code = graph("je 3 <join>", self.store, *self.read)
        self.assertEqual(frame_policy(code, {"api": 1}, ()), ({3: AX}, {}))

    def test_counter(self):
        code = graph("mov DWORD PTR [rsp],0x100", "cmp DWORD PTR [rsp],0x100",
                     "jne 4 <end>", "ret")
        self.assertEqual(frame_policy(code, {"api": 1}, ()), ({}, {2: ({1}, set())}))

    def test_conservative_lifetime(self):
        for op in ("vmovdqu XMMWORD PTR [rsp],xmm1", "mov DWORD PTR [rsp+0xc],eax",
                   "mov QWORD PTR [rdi],rax", "mov QWORD PTR [rsp+rcx*8],rax",
                   "add rsp,0x8", "call 5 <other>", "rep stos QWORD PTR es:[rdi],rax"):
            with self.subTest(op=op):
                code = graph(self.store, op, *self.read)
                self.assertEqual(frame_policy(code, {"api": 1}, ()), ({3: AX}, {}))
        code = graph(self.store, "mov QWORD PTR [rsp+0x10],rax", *self.read)
        self.assertEqual(frame_policy(code, {"api": 1}, ()), ({}, {3: ({1}, set())}))

    def test_store_dependencies(self):
        store = "mov QWORD PTR [rsp+0x8],rdx"
        code = graph("lea rdx,[rip+0x40]", store, *self.read)
        self.assertEqual(frame_policy(code, {"api": 1}, ()), ({}, {3: ({2}, set())}))
        self.assertEqual(code[1].before, SP)
        self.assertEqual(code[2].before, SP | DX)
        for source in ("mov rdx,QWORD PTR [rdi]", "call 5 <other>"):
            code = graph(source, store, *self.read)
            self.assertEqual(frame_policy(code, {"api": 1}, ()), ({3: AX}, {}))

    def test_matrix_outputs(self):
        producer = "mlkem_keccakf8_sparse_matrix_3_store_blocks_avx512"
        parser = "sample_ntt_parse_stream_avx2_ready"

        def check(limit="0x10", size=512, write="mov WORD PTR [rdx],cx", init="xor ecx,ecx"):
            code = graph("lea rdx,[rip+0x40]", "mov QWORD PTR [rsp+0x8],rdx",
                         "lea rsi,[rsp+0x20]", f"lea rdx,[rsp+{limit}]",
                         f"call c <{producer}>", "mov rdx,QWORD PTR [rsp+0x8]", init,
                         f"call e <{parser}>", *self.read,
                         "vmovdqu YMMWORD PTR [rsi],ymm1", "ret", write, "ret")
            for pc, row in code.items():
                row.owner = "sample_ntt8_matrix" if pc < 12 else producer if pc < 14 else parser
            return frame_policy(code, {"api": 1}, ((0x42, 0x42+size),))

        self.assertEqual(check(), ({}, {6: ({2}, {5}), 9: ({2}, {5, 8})}))
        self.assertEqual(check(limit="0x8"), ({6: DX, 9: AX}, {}))
        self.assertEqual(check(size=511), ({9: AX}, {6: ({2}, {5})}))
        self.assertEqual(check(init="mov ecx,0x101"), ({9: AX}, {6: ({2}, {5})}))
        self.assertEqual(check(write="mov QWORD PTR [rdx+rbp*1],rax"),
                         ({9: AX}, {6: ({2}, {5})}))


class ProvenanceTests(unittest.TestCase):
    def test_public_key_pointer(self):
        def address(change, owner="fixture"):
            code = graph("mov r12,rdi", "je 4 <join>", change,
                         "add r12,0x480", "mov rdi,r12", "ret")
            code[3].owner = owner
            return Frames(code, {"api": 1}, REGS, ()).pointer(6, "rdi")
        self.assertEqual(address("nop"), (1, "rdi", 1152))
        self.assertEqual(address("nop", "fixture.cold"), (1, "rdi", 1152))
        self.assertIsNone(address("mov r12,rsi", "fixture.cold"))
        self.assertIsNone(address("nop", "unrelated.cold"))
        self.assertIsNone(address("mov r12,rsi"))
        self.assertIsNone(address("mov r12d,edi"))

    def test_digest_pointer(self):
        def digest(offset):
            code = graph("sub rsp,0x70", "lea r13,[rsp+0x30]", "mov rdx,r13",
                         "mov esi,0x21", "call b <sha3_512>", f"lea rdi,[rsp+{offset}]",
                         "mov esi,0x21", "call c <mlkem_cleanse>", "mov rdi,r13",
                         "ret", "ret", "ret")
            code[11].owner = "sha3_512"
            code[12].owner = "mlkem_cleanse"
            frames = Frames(code, {"api": 1}, REGS, ())
            return digest_origin(frames, 10, frames.pointer(10, "rdi"))
        self.assertEqual(digest("0xf"), 5)
        self.assertIsNone(digest("0x10"))

    def test_loader_mapping(self):
        image = bytes(range(64))
        section = "[18] .rodata PROGBITS 00001000 000000 000040 00 A 0 0 64"
        segment = "LOAD 0x0 0x1000 0x1000 0x40 0x40 R 0x1000"
        self.assertEqual(ReadOnly.from_headers(image, section, segment, ""), ReadOnly(4096, image))
        for invalid in ("", segment.replace(" R ", " RW "), segment.replace("0x40", "0x30"),
                        segment + "\nLOAD 0x80 0x1080 0x1080 0x0 0x40 RW 0x1000"):
            with self.assertRaises(SystemExit):
                ReadOnly.from_headers(image, section, invalid, "")
        with self.assertRaises(SystemExit):
            ReadOnly.from_headers(image, section, segment, "FLAGS TEXTREL")
        with self.assertRaises(SystemExit):
            ReadOnly.from_headers(image, section.replace(" A ", " WA "), segment, "")

    def test_constant_extent(self):
        ro = ReadOnly(0x42, bytes(range(64)))
        add = graph("vpaddq zmm1,zmm0,ZMMWORD PTR [rip+0x40]", "ret")[1]
        self.assertEqual(ro.constant(add), (0x42, ro.data))
        self.assertEqual(add.inputs, REGS["zmm0"])
        for text in ("vpaddq zmm1,zmm0,ZMMWORD PTR [rip+0x41]",
                     "mov eax,DWORD PTR [rip+0x3f]", "mov eax,DWORD PTR [rdi+0x40]",
                     "lock cmpxchg DWORD PTR [rip+0x40],ecx"):
            self.assertIsNone(ro.constant(graph(text, "ret")[1]))

    def test_producer_inputs(self):
        p = Producer(ReadOnly(0x42, lane_suffixes()))
        p.vector(graph("vmovdqa64 zmm0,ZMMWORD PTR [rip+0x40]", "ret")[1])
        p.vector(graph("vmovdqa64 ZMMWORD PTR [rsp-0x78],zmm0", "ret")[1])
        p.vector(graph("vmovdqa64 zmm1,ZMMWORD PTR [rsp-0x78]", "ret")[1])
        for text in ("vpbroadcastq zmm0,QWORD PTR [rdi+0x19]",
                     "vmovdqa64 zmm1,ZMMWORD PTR [rsp-0x77]",
                     "vpmaskmovd YMMWORD PTR [rdx],ymm0,ymm1",
                     "vpternlogq zmm2,zmm1,zmm0,0x96",
                     "vmovdqa64 zmm3,ZMMWORD PTR [rip+0x41]"):
            with self.assertRaises(SystemExit):
                p.vector(graph(text, "ret")[1])

    def test_producer_constants_and_coverage(self):
        table = b"".join(round_table())
        self.assertEqual(table[:8], (1).to_bytes(8, "little"))
        self.assertEqual(table[-8:], (0x8000000080008008).to_bytes(8, "little"))
        p = Producer(ReadOnly(0x100, table))
        p.seed = set(range(32))
        p.suffix = 0x80
        p.rounds = list(range(0x100, 0x1c0, 8)) * 3
        p.stream = set(range(8 * 504))
        p.capacity = set(range(21 * 64, 25 * 64))
        self.assertEqual(p.finish(), (0x80, 0x100))
        with self.assertRaises(SystemExit):
            p.memory(graph("vmovq QWORD PTR [rdx],xmm0", "ret")[1], "QWORD PTR [rdx]")
        p.rodata = ReadOnly(0x100, bytes(192))
        with self.assertRaises(SystemExit):
            p.finish()
        p.rodata = ReadOnly(0x100, table)
        p.stream.remove(503)
        with self.assertRaises(SystemExit):
            p.finish()

    def test_lane_lifetime(self):
        def lane(intervening, start="0xe48"):
            code = graph("call 7 <producer>", intervening, f"lea rdi,[rsp+{start}]",
                         "mov esi,0x1f8", "call 8 <parser>", "ret", "ret", "ret")
            frames = Frames(code, {"api": 1}, REGS, ())
            frames.stream_bases[1] = 0x80
            frames.call_limits[5] = float("inf")
            return frames.stream_lane(1, 5)
        self.assertEqual(lane("mov DWORD PTR [rsp+0x40],eax"), 7)
        self.assertIsNone(lane("mov DWORD PTR [rsp+0xe47],eax"))
        self.assertIsNone(lane("mov DWORD PTR [rsi],eax"))
        self.assertIsNone(lane("nop", "0xe49"))

    def test_parser_read_window(self):
        def check(*lines):
            return parser_window(graph(*lines, "ret"), 1, REGS, FLAGS, ReadOnly(0, b""), 504)[0]
        loop = ("xor eax,eax", "vmovdqu xmm0,XMMWORD PTR [rdi+rax*1]",
                "add rax,0x10", "cmp rax,0x1e8", "jbe 2 <loop>")
        self.assertEqual(check(*loop), {2})
        with self.assertRaises(SystemExit):
            check(*loop[:3], "cmp rax,0x1f0", loop[4])
        load = "vmovdqu8 zmm4{k1}{z},ZMMWORD PTR [rdi+0x1c8]"
        self.assertEqual(check("movabs rax,0xffffffffffff", "kmovq k1,rax", load), {3})
        for prefix in ((), ("movabs rax,0x1000000000000", "kmovq k1,rax"),
                       ("je 4 <read>", "movabs rax,0xffffffffffff", "kmovq k1,rax")):
            with self.assertRaises(SystemExit):
                check(*prefix, load)

    def test_lookup_bytes_and_index(self):
        def run(index="movzx ecx,bl", scale=8, data=TABLE, base="lea r9,[rip+0x20]"):
            code = graph(base, index, f"vmovq xmm7,QWORD PTR [r9+rcx*{scale}]",
                         "movzx ecx,BYTE PTR [rdi]", "ret")
            return parser_window(code, 1, REGS, FLAGS, ReadOnly(0x22, data), 168)
        self.assertEqual(run(), ({4}, {3: 0x22}))
        self.assertEqual(run("and ecx,0x7f8", 1), run())
        self.assertEqual(run("shr ecx,0x18"), run())
        for bad in (dict(data=TABLE[:-1] + b"\0"), dict(base="mov r9,0x22"),
                    dict(index="movzx ecx,bx"), dict(index="and ecx,0x7ff", scale=1),
                    dict(index="shr ecx,0x17"), dict(scale=1), dict(base="je 2 <join>")):
            with self.subTest(bad=list(bad)), self.assertRaises(SystemExit):
                run(**bad)

    def test_avx2_read_extent(self):
        def run(offset, length="0xa8", branch="nop"):
            code = graph(f"mov esi,{length}", f"call 6 <{PARSER}>", "mov esi,0x1f8",
                         f"call 6 <{PARSER}>", "ret", branch, f"mov r8,{offset}",
                         "vpermq ymm1,YMMWORD PTR [rdi+r8*1+0x18],0x94", "ret")
            for i in range(6, 10):
                code[i].owner = PARSER
            return parser_windows(Frames(code, {"api": 1}, REGS, ()), FLAGS, ReadOnly(0, b""))
        self.assertEqual(run("0x70")[2], {2: (6, 168), 4: (6, 504)})
        with self.assertRaises(SystemExit):
            run("0x71")
        with self.assertRaises(SystemExit):
            run("0x70", "0xa7")
        with self.assertRaises(SystemExit):
            run("0x70", branch="je 8 <load>")

    def test_rate_pointer(self):
        def source(mid):
            code = graph("mov rdi,r14", f"call 6 <{KECCAK}>", mid, "mov rdi,r14", "ret", "ret")
            code[6].owner = KECCAK
            return rate_origin(Frames(code, {"api": 1}, REGS, ()), 5)
        self.assertEqual(source("lfence"), 2)
        self.assertIsNone(source("inc r14"))
        self.assertIsNone(source("mov QWORD PTR [rdi],rax"))

    def test_reassembled_state(self):
        def run(last=0x1b8, word=0xc0, length=168, restore="mov rdi,r14"):
            body = ["sub rsp,0xd0", "mov r14,rsp", "mov rbx,rcx", "mov ebp,r8d",
                    "movsxd rax,edx"]
            for src, dst in ((0x150, 0), (0x190, 64), (last, 104)):
                body.extend([f"vmovups zmm0,ZMMWORD PTR [rdi+{src:#x}]",
                             f"vmovups ZMMWORD PTR [rsp+{dst:#x}],zmm0"])
            for i, offset in enumerate((0, 64, 128, word)):
                body.extend([f"mov rcx,QWORD PTR [rsi+rax*8+{offset:#x}]",
                             f"mov QWORD PTR [rsp+{168 + i*8:#x}],rcx"])
            loop = len(body) + 1
            body.extend(["mov rdi,r14", f"call 1f <{KECCAK}>", f"mov esi,{length:#x}",
                         restore, "mov rdx,rbx", "mov ecx,ebp", f"call 20 <{PARSER}>",
                         "mov ebp,eax", "cmp eax,0x100", f"jl {loop:x} <again>", "ret"])
            code = graph(*body, "ret", "ret")
            code[31].owner, code[32].owner = KECCAK, PARSER
            return trace(code, 1, {(32, 168): set()}, 3)

        self.assertEqual(run(), {(3, 21, 26)})
        for bad in (dict(last=0x1b7), dict(last=0x1b9), dict(word=0x80),
                    dict(length=169), dict(restore="lea rdi,[r14+0x8]")):
            with self.subTest(**bad), self.assertRaises(SystemExit):
                run(**bad)


class MatrixTests(unittest.TestCase):
    def test_streams(self):
        def loop(offset="0xe68", state="0x600", branch="jne"):
            code = graph("lea rdi,[rdx+0x1f8]", f"vmovq QWORD PTR [rdx+{offset}],xmm1",
                         "add rdx,0xa8", "cmp rdi,rdx", f"{branch} 2 <loop>",
                         f"vmovdqa64 ZMMWORD PTR [rsi+{state}],zmm1", "ret")
            return bounded_outputs(code, 1, REGS, False)

        self.assertTrue(loop())
        self.assertFalse(loop(offset="0xe69"))
        self.assertFalse(loop(state="0x601"))
        self.assertFalse(loop(branch="jmp"))

    def test_vector_cursor(self):
        def check(limit="0xe0", mask="kmovb"):
            code = graph(f"cmp ecx,{limit}", "jg 7 <narrow>", "popcnt eax,eax",
                         "vmovdqu64 ZMMWORD PTR [rdx+rcx*2],zmm4", "add ecx,eax",
                         "jmp 1 <wide>", "cmp ecx,0xf8", "jg d <exit>",
                         f"{mask} r9d,k1", "popcnt r9d,r9d",
                         "vmovdqu XMMWORD PTR [rdx+rcx*2],xmm4", "add ecx,r9d", "ret")
            return bounded_outputs(code, 1, REGS, True)

        self.assertTrue(check())
        self.assertFalse(check(limit="0xf8"))
        self.assertFalse(check(mask="kmovd"))

    def test_packed_cursor(self):
        def check(limit="0xe0", mask="0xffffff", base="rdx"):
            code = graph("movsxd rcx,ecx", f"cmp ecx,{limit}", "ja a <done>",
                         "mov r10,rcx", f"lea r11,[{base}+r10*2]", f"and ebx,{mask}",
                         "popcnt ebx,ebx", "vextracti128 XMMWORD PTR [r11+rbx*2],ymm4,0x1",
                         "jmp 2 <wide>", "ret")
            return bounded_outputs(code, 1, REGS, True)
        self.assertTrue(check())
        self.assertFalse(check(limit="0xf8"))
        self.assertFalse(check(mask="0x1ffffff"))
        self.assertFalse(check(base="rdi"))

    def test_scalar_cursor(self):
        def check(limit="0x1ff", branch="jl"):
            code = graph("movsxd rax,ecx", "add rax,rax", "cmp ecx,0xff",
                         "jg d <exit>", "mov WORD PTR [rdx+rax*1],cx", "add rax,0x2",
                         f"cmp rax,{limit}", "jg b <test>", "mov WORD PTR [rdx+rax*1],cx",
                         "add rax,0x2", "cmp rax,0x200", f"{branch} 5 <loop>", "shr rax,1", "ret")
            return bounded_outputs(code, 1, REGS, True)

        self.assertTrue(check())
        self.assertFalse(check(limit="0x200"))
        self.assertFalse(check(branch="jle"))

    def test_leaf_results(self):
        parser = "sample_ntt_parse_stream_avx2_ready"

        def fixture(source):
            code = graph(f"call 4 <{parser}>", "mov rcx,QWORD PTR [rax]", "ret",
                         "test rdi,rdi", "je 8 <second>", "xor eax,eax", "ret", source, "ret")
            for pc in range(4, 10):
                code[pc].owner = parser
            return code

        code = fixture("mov rax,rdi")
        self.assertEqual(frame_policy(code, {"api": 1}, ()), ({}, {}))
        self.assertEqual(code[1].result, AX)
        for pc in (7, 9):
            self.assertEqual(code[pc].before, AX | SP)
        for source in ("mov rax,QWORD PTR [rdi]", "call 9 <nested>", "int3"):
            with self.assertRaises(SystemExit):
                frame_policy(fixture(source), {"api": 1}, ())



class EvidenceTests(unittest.TestCase):
    def test_cpu_scope(self):
        cpu = {"supported_levels": ["x86-64-v3"], "vendor_id": ["AuthenticAMD"],
               "cpu family": ["25"], "model": ["24"], "stepping": ["1"], "shared_flags": []}
        self.assertTrue(compatible(cpu, "x86-64-v3"))
        self.assertFalse(compatible(cpu, "x86-64-v4"))
        self.assertFalse(compatible(cpu, "znver4"))
        cpu["supported_levels"].append("x86-64-v4")
        self.assertFalse(compatible(cpu, "znver4"))
        cpu["shared_flags"] = ["avx512_vbmi2", "avx512vbmi", "avx512_vnni"]
        self.assertTrue(compatible(cpu, "znver4"))
        cpu["model"].append("other")
        self.assertFalse(compatible(cpu, "native"))
        self.assertFalse(compatible(cpu, "znver4"))

    def test_manifest_inventory(self):
        with TemporaryDirectory() as tmp:
            root = Path(tmp)
            p = root/"proof.cert"
            p.write_bytes(b"one")
            expected = manifest(root)
            (root/"SHA256SUMS").write_text(expected)
            self.assertEqual(expected, manifest(root))
            p.write_bytes(b"two")
            self.assertNotEqual(expected, manifest(root))
            p.write_bytes(b"one")
            (root/"extra").touch()
            self.assertNotEqual(expected, manifest(root))


class InitialTests(unittest.TestCase):
    def test_private_stack_words(self):
        m = Initial(None, None, None, 8)
        m.size = 32
        p = Ptr("stack", 8)
        m.save(p, 8, 7)
        self.assertEqual(m.load(p, 8), 7)
        m.save(p+4, 4, 1)
        with self.assertRaises(SystemExit):
            m.load(p, 8)
        with self.assertRaises(SystemExit):
            m.save(p+24, 4, 0)
        m.state = Ptr("stack", 16)
        with self.assertRaises(SystemExit):
            m.save(p+8, 4, 0)

    def test_permutation_word_order(self):
        m = Initial(None, None, None, 4)
        m.vector("vmovq", ["xmm0", "0x11"])
        m.vector("vpinsrq", ["xmm1", "xmm0", "0x22", "0x1"])
        m.vec["2"] = [3, 4]
        m.vector("vinserti128", ["ymm3", "ymm1", "xmm2", "0x1"])
        m.vec["4"] = [5, 6, 7, 8]
        m.vector("vpunpckhqdq", ["ymm5", "ymm3", "ymm4"])
        self.assertEqual(m.vec["5"], [34, 6, 4, 8])
        m.vector("vperm2i128", ["ymm5", "ymm3", "ymm4", "0x31"])
        self.assertEqual(m.vec["5"], [3, 4, 7, 8])
        with self.assertRaises(SystemExit):
            m.vector("vperm2i128", ["ymm5", "ymm3", "ymm4", "0x30"])

    def test_rotate_mask(self):
        t = Terms()
        x = t.atom("seed", 0)
        m = int.from_bytes(bytes([7, 0, 1, 2, 3, 4, 5, 6]), "little")
        self.assertEqual(byte_shuffle(t, [x], [m]), [t.rotate(x, 8)])
        for bad in (m ^ 1, m | 128, m | 8):
            with self.assertRaises(SystemExit):
                byte_shuffle(t, [x], [bad])

    def test_complete_stream(self):
        m = Initial(Frames({}, {}, REGS, ((0, 2016),)), None, None, 4)
        m.wipes = 3
        for i in range(4):
            for j, word in enumerate(m.terms.expected(i)):
                m.stream[i*504+j*8] = word
        m.check_stream()
        m.stream[8], m.stream[512] = m.stream[512], m.stream[8]
        with self.assertRaises(SystemExit):
            m.check_stream()
        del m.stream[8]
        with self.assertRaises(SystemExit):
            m.check_stream()

    def test_gcc_vector_limits(self):
        def fixture(guard, mask):
            return graph("mov r13,rdx", "movsxd rdi,ecx", "cmp rdi,"+guard, "ja a <stop>",
                         "lea r9,[r13+rdi*2+0x0]", "and edx,"+mask, "popcnt edx,edx",
                         "vextracti64x2 XMMWORD PTR [r9+rdx*2],ymm1,0x1", "nop", "ret")
        self.assertTrue(bounded_outputs(fixture("0xe0", "0xffffff"), 1, REGS, True))
        self.assertFalse(bounded_outputs(fixture("0xf8", "0xffffff"), 1, REGS, True))
        self.assertFalse(bounded_outputs(fixture("0xe0", "0xffffffff"), 1, REGS, True))

    def test_gcc_scalar_room(self):
        for branch in ("jae 8 <stop>", "jb 8 <stop>"):
            code = graph("mov r10,rdx", "movsxd rdi,ecx", "lea rsi,[r10+rdi*2]",
                         "lea r11,[r10+0x200]", "cmp rsi,r11", branch, "mov WORD PTR [rsi],bx", "ret")
            self.assertEqual(bounded_outputs(code, 1, REGS, True), branch.startswith("jae"))

    def test_no_borrow_after_store(self):
        p, q = RefillPtr("count", 0), RefillPtr("count", 4)
        code = graph("mov DWORD PTR [rbx],eax", "jne 4 <end>",
                     "mov r8d,DWORD PTR [rbx+0x4]", "ret")
        events = {1: {(p, True)}, 3: {(q, False)}}
        self.assertEqual(initial_reads(code, events), {3: q})
        for reads in ({(p, False)}, {(p, False), (q, False)}):
            with self.assertRaises(SystemExit):
                initial_reads(code, {1: {(p, True)}, 3: reads})


if __name__ == "__main__":
    unittest.main()
