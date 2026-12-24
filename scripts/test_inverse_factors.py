#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Mutation tests for the AVX2 inverse Montgomery trace."""
import unittest

from verify_inverse_factors import ROOT, check_trace, reference, schedule, trace


SOURCE = (ROOT / "baby-mlkem.c").read_text()
EXPECTED = reference()


class InverseFactors(unittest.TestCase):
    def test_reference_order_and_scales(self):
        self.assertEqual(len(EXPECTED), 128)
        self.assertEqual(EXPECTED[0], (2154, 1628, 23132))
        self.assertEqual(EXPECTED[125], (2580, -359, 14745))
        self.assertEqual(EXPECTED[126:], [(3303, 512, 512), (1652, -266, -32522)])

    def test_last_lane_and_missing_vector(self):
        for cc in ("clang", "gcc"):
            rows = [EXPECTED[i][1:] for i in schedule(cc)]
            self.assertEqual(len(rows), 1024)
            self.assertEqual(check_trace(cc, rows, EXPECTED), EXPECTED)
            with self.assertRaisesRegex(ValueError, "product lanes"):
                check_trace(cc, rows[:-16], EXPECTED)
            hi, lo = rows[-1]
            rows[-1] = (hi, lo ^ 1)
            with self.assertRaisesRegex(ValueError, "vector 63 lane 15"):
                check_trace(cc, rows, EXPECTED)

    def test_wrong_fused_block(self):
        # Change both halves to the next valid factor. Checking only the
        # Montgomery relation would miss this error in the external layout.
        broken = SOURCE.replace("MLKEM_INV_MONT_LO(1, i)", "MLKEM_INV_MONT_LO(1, i ^ 1)")
        broken = broken.replace("MLKEM_INV_MONT_HI(1, i)", "MLKEM_INV_MONT_HI(1, i ^ 1)")
        with self.assertRaisesRegex(ValueError, "clang vector 1 lane 0"):
            check_trace("clang", trace(broken, "clang"), EXPECTED)

    def test_swapped_external_scalar(self):
        # Keep all table bytes intact but exchange adjacent splats.
        index = "MLKEM_INV_MONT_INDEX(level, index) - 24"
        broken = SOURCE.replace(index, f"({index}) ^ 1")
        with self.assertRaisesRegex(ValueError, "clang vector 24 lane 0"):
            check_trace("clang", trace(broken, "clang"), EXPECTED)

    def test_missing_scaled_zeta(self):
        start = SOURCE.index("ntt_inv_mont_scale_pair_i16x16(")
        broken = SOURCE[:start] + SOURCE[start:].replace(
            "ZETA_NTT_INV_MONT_ZETA_SCALE_", "ZETA_NTT_INV_MONT_SCALE_", 2)
        with self.assertRaisesRegex(ValueError, "gcc vector 49 lane 0"):
            check_trace("gcc", trace(broken, "gcc"), EXPECTED)


if __name__ == "__main__":
    unittest.main()
