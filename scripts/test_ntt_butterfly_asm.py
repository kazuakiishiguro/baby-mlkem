# SPDX-License-Identifier: Apache-2.0
"""Regression tests for the symbol and subsequence rules in AsmShape.lean."""
import unittest

from check_ntt_butterfly_asm import MONTGOMERY, TAIL, match


def symbol(*ops, name="target"):
    return [f"0000 <{name}>:"] + [f" {i:x}: {op}" for i, op in enumerate(ops)]


class PatternTests(unittest.TestCase):
    def test_prefix_and_interleaving(self):
        # The old AWK matcher discarded the first high multiply on the second low.
        code = symbol("vpmullw", "vpmulhw", "vpmullw", "vpmulhw", "vpsubw")
        self.assertEqual(match(code, "target", MONTGOMERY), ["0", "1", "3", "4"])
        for prefix in ("vpmullw", "vpmulhw", "vpsubw", "nop"):
            match(symbol(prefix, *MONTGOMERY), "target", MONTGOMERY)

    def test_symbol_boundary(self):
        first = symbol("vpmullw", "vpmulhw")
        second = symbol("vpmulhw", "vpsubw", name="next")
        with self.assertRaises(ValueError):
            match(first + second, "target", MONTGOMERY)
        with self.assertRaises(ValueError):
            match(first + ["Disassembly of section .other:"] + second[1:],
                  "target", MONTGOMERY)
        with self.assertRaises(ValueError):
            match(symbol(*MONTGOMERY, name="target_extra"), "target", MONTGOMERY)
        with self.assertRaises(ValueError):
            match(first + symbol(*MONTGOMERY), "target", MONTGOMERY)

    def test_exact_order_and_opcodes(self):
        for ops in (("vpmulhw", "vpmullw", "vpmulhw", "vpsubw"),
                    ("vpmullw", "vpmulhw", "vpmulhuw", "vpsubw"),
                    ("vpmullw", "vpmulhw", "nop # vpmulhw", "vpsubw")):
            with self.assertRaises(ValueError):
                match(symbol(*ops), "target", MONTGOMERY)

    def test_shift_immediate(self):
        for imm in ("$0x28", "$40"):
            match(symbol("vpmulld", "vpmuludq", f"vpsrlq {imm}, %ymm1, %ymm2"),
                  "target", TAIL)
        for imm in ("$32", "$0x20", "$400", "$0x280", "%xmm0"):
            with self.assertRaises(ValueError):
                match(symbol("vpmulld", f"vpsrlq {imm}, %ymm1, %ymm2 # $40"),
                      "target", TAIL)


if __name__ == "__main__":
    unittest.main()
