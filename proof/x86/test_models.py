# SPDX-License-Identifier: Apache-2.0
"""Small independent instruction fixtures for the trusted x86 translators."""
import unittest

from fence import instrument
from lift import Ptr, Machine, merge, vector_op
from path_model import (AX, BP, DX, DI, SP, REGS, Row, classify, derive_frames,
                        entry_prefix, infer, policy)


def graph(*lines):
    code = {}
    for i, text in enumerate(lines, 1):
        op, _, args = text.partition(" ")
        code[i] = Row(i+1, "fixture", text, op, args.split(","))
    for i, row in code.items():
        classify(i, row, code, {})
    return code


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
        self.assertEqual(derive_frames(code, {"api": 1}, ()), ({}, {2: ({1}, set())}))
        for prefix in (("push rdi",), ("je 3 <pop>", "push 0x8")):
            code = graph(*prefix, "pop rax", *self.read[1:])
            self.assertEqual(derive_frames(code, {"api": 1}, ()), ({len(prefix)+1: AX}, {}))
        code = graph("push 0x8", "pop rax", *self.read[1:])
        self.assertEqual(derive_frames(code, {"api": 1, "other": 2}, ()), ({2: AX}, {}))

    def test_all_reaching_stores(self):
        code = graph("je 4 <second>", self.store, "jmp 5 <join>", self.store,
                     "jne 5 <join>", *self.read)
        self.assertEqual(derive_frames(code, {"api": 1}, ()), ({}, {6: ({2, 4}, set())}))
        self.assertTrue(code[5].before & (1 << 64))
        self.assertFalse(code[1].before & (1 << 64))
        code = graph("je 3 <join>", self.store, *self.read)
        self.assertEqual(derive_frames(code, {"api": 1}, ()), ({3: AX}, {}))

    def test_counter(self):
        code = graph("mov DWORD PTR [rsp],0x100", "cmp DWORD PTR [rsp],0x100",
                     "jne 4 <end>", "ret")
        self.assertEqual(derive_frames(code, {"api": 1}, ()), ({}, {2: ({1}, set())}))

    def test_conservative_lifetime(self):
        for op in ("vmovdqu XMMWORD PTR [rsp],xmm1", "mov DWORD PTR [rsp+0xc],eax",
                   "mov QWORD PTR [rdi],rax", "mov QWORD PTR [rsp+rcx*8],rax",
                   "add rsp,0x8", "call 5 <other>", "rep stos QWORD PTR es:[rdi],rax"):
            with self.subTest(op=op):
                code = graph(self.store, op, *self.read)
                self.assertEqual(derive_frames(code, {"api": 1}, ()), ({3: AX}, {}))
        code = graph(self.store, "mov QWORD PTR [rsp+0x10],rax", *self.read)
        self.assertEqual(derive_frames(code, {"api": 1}, ()), ({}, {3: ({1}, set())}))

    def test_store_dependencies(self):
        store = "mov QWORD PTR [rsp+0x8],rdx"
        code = graph("lea rdx,[rip+0x40]", store, *self.read)
        self.assertEqual(derive_frames(code, {"api": 1}, ()), ({}, {3: ({2}, set())}))
        self.assertEqual(code[1].before, SP)
        self.assertEqual(code[2].before, SP | DX)
        for source in ("mov rdx,QWORD PTR [rdi]", "call 5 <other>"):
            code = graph(source, store, *self.read)
            self.assertEqual(derive_frames(code, {"api": 1}, ()), ({3: AX}, {}))

    def test_matrix_outputs(self):
        producer = "mlkem_keccakf8_sparse_matrix_3_store_blocks_avx512"
        parser = "sample_ntt_parse_stream_avx2_ready"

        def check(limit="0x10", size=512, write="mov WORD PTR [rdx],cx"):
            code = graph("lea rdx,[rip+0x40]", "mov QWORD PTR [rsp+0x8],rdx",
                         "lea rsi,[rsp+0x20]", f"lea rdx,[rsp+{limit}]",
                         f"call b <{producer}>", "mov rdx,QWORD PTR [rsp+0x8]",
                         f"call d <{parser}>", *self.read,
                         "vmovdqu YMMWORD PTR [rsi],ymm1", "ret", write, "ret")
            for pc, row in code.items():
                row.owner = "sample_ntt8_matrix" if pc < 11 else producer if pc < 13 else parser
            return derive_frames(code, {"api": 1}, ((0x42, 0x42+size),))

        self.assertEqual(check(), ({}, {6: ({2}, {5}), 8: ({2}, {5, 7})}))
        self.assertEqual(check(limit="0x8"), ({6: DX, 8: AX}, {}))
        self.assertEqual(check(size=511), ({8: AX}, {6: ({2}, {5})}))
        self.assertEqual(check(write="mov QWORD PTR [rdx+rbp*1],rax"),
                         ({8: AX}, {6: ({2}, {5})}))


if __name__ == "__main__":
    unittest.main()
