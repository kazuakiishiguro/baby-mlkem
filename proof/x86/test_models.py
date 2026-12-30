# SPDX-License-Identifier: Apache-2.0
"""Small independent instruction fixtures for the trusted x86 translators."""
import unittest

from fence import instrument
from lift import Ptr, Machine, merge, vector_op
from path_model import AX, DX, DI, SP, REGS, Row, classify, entry_prefix, infer, policy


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


if __name__ == "__main__":
    unittest.main()
