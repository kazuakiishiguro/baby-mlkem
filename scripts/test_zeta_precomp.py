#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Regression checks for the physical AVX2 factor layouts."""
import re
import unittest

from verify_zeta_precomp import ROOT, verify


HEADER = (ROOT / "ntt_roots_generated.h").read_text()
ASM = (ROOT / "ntt_roots_avx2_constants.S").read_text()
HEAD = "ZETA_NTT_HEAD_MONT_HI"
INV = "ZETA_NTT_INV_MONT_HI"


def change_word(src, table, update):
    start = src.index(table)
    word = re.compile(r"0x[0-9a-f]{16}")
    return src[:start] + word.sub(lambda m: f"0x{update(int(m[0], 16)):016x}", src[start:], count=1)


class CheckFactors(unittest.TestCase):
    def test_forward_order(self):
        factors, _ = verify(HEADER, ASM)
        self.assertEqual(len(factors), 127)
        self.assertEqual(factors[0], (1729, -758, 31498))
        self.assertEqual(factors[-1][0], 2154)

    def test_missing_or_truncated(self):
        for text in ("", HEADER.replace(HEAD, "REMOVED"), HEADER.replace(
                HEAD + "[15]", HEAD + "[14]")):
            with self.subTest(size=len(text)), self.assertRaises(ValueError):
                verify(text, ASM)
        for text in ("", ASM.replace(INV + ":", "REMOVED:"),
                     re.sub(r"  \.quad .*?\n", "", ASM, count=1)):
            with self.subTest(size=len(text)), self.assertRaises(ValueError):
                verify(HEADER, text)

    def test_second_and_fourth_lanes(self):
        for bit in (16, 48):
            def flip(word):
                return word ^ (1 << bit)
            with self.subTest(bit=bit), self.assertRaisesRegex(ValueError, HEAD):
                verify(change_word(HEADER, HEAD, flip), ASM)
            with self.subTest(bit=bit), self.assertRaisesRegex(ValueError, INV):
                verify(HEADER, change_word(ASM, INV + ":", flip))

    def test_raw_root_even_with_matching_low(self):
        # The old raw root still satisfies the LO/HI relation if both change.
        header = HEADER
        for half, value in (("HI", 1729), ("LO", (1729 * -3327) & 65535)):
            header = change_word(header, f"ZETA_NTT_HEAD_MONT_{half}",
                                 lambda _: value * 0x0001000100010001)
        with self.assertRaisesRegex(ValueError, HEAD):
            verify(header, ASM)


if __name__ == "__main__":
    unittest.main()
