"""Unit tests for PQ-DLC-02 shared verification machinery and PQ-DLC-01 harness helpers."""
from decimal import Decimal
from fractions import Fraction
import hashlib
import math
import sys
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (HERE, RESEARCH / "pqsb_01", RESEARCH / "pqsb_02"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import parameter_frontier as pf
import pq_dlc_02_study as study
import refund_budget as rb
import run_regtest


def count_ops_standalone(script: bytes) -> int:
    """Bitcoin Core EvalScript WITNESS_V0 nOpCount mirror (non-push opcodes > OP_16)."""
    i, n = 0, 0
    while i < len(script):
        op = script[i]
        i += 1
        if 1 <= op <= 0x4B:
            i += op
        elif op == 0x4C:
            i += 1 + script[i]
        elif op == 0x4D:
            i += 2 + int.from_bytes(script[i : i + 2], "little")
        elif op == 0x4E:
            i += 4 + int.from_bytes(script[i : i + 4], "little")
        if op > 0x60:
            n += 1
    assert i == len(script)
    return n


class PqDlc02Tests(unittest.TestCase):
    def test_refund_budget_baseline_reproduced(self):
        rep = rb.report()
        self.assertEqual(rep["weak_branch"]["layout"], (50, 4, 2, 98))
        self.assertEqual(rep["weak_branch"]["ratio"], "2332890")
        self.assertAlmostEqual(rep["weak_branch"]["advantage_upper_bits"], 21.15368685255891, places=10)
        self.assertEqual(rep["single_branch"]["layout"], (99, 8, 5, 201))
        self.assertEqual(rep["single_branch"]["ratio"], "744503334541120")

    def test_shared_verifier_opcode_and_byte_limits(self):
        pub_s = b"\x02" + b"\x11" * 32
        pub_r = b"\x03" + b"\x22" * 32
        for n_s, n_r, h, c in (
            (74, 74, 8, 6),
            (76, 76, 8, 5),
            (65, 65, 9, 4),
            (85, 67, 8, 5),
            (84, 68, 8, 5),
        ):
            cs = [hashlib.sha256(f"S:{n_s}:{i}".encode()).digest()[:20] for i in range(n_s)]
            cr = [hashlib.sha256(f"R:{n_r}:{i}".encode()).digest()[:20] for i in range(n_r)]
            sc_alt = study.shared_script_altstack(cs, pub_s, cr, pub_r, (59,) * h, c, 1_000_000)
            sc_fr = study.shared_script_front_cosig(cs, pub_s, cr, pub_r, (59,) * h, c, 1_000_000)
            self.assertEqual(count_ops_standalone(sc_alt), study.shared_ops_altstack(n_s, h, c))
            self.assertEqual(count_ops_standalone(sc_fr), study.shared_ops_front_cosig(n_s, h, c))
            self.assertLessEqual(count_ops_standalone(sc_alt), 201)
            self.assertLessEqual(count_ops_standalone(sc_fr), 201)
            self.assertLessEqual(len(sc_alt), 3600)
            self.assertLessEqual(len(sc_fr), 3600)

    def test_disjoint_pool_enforcement_and_padding_guard(self):
        pub = b"\x02" + b"\x11" * 32
        cs = [hashlib.sha256(f"dup:{i}".encode()).digest()[:20] for i in range(20)]
        with self.assertRaisesRegex(ValueError, "disjoint"):
            study.shared_script_altstack(cs, pub, cs, pub, (59,) * 4, 2, 500)
        cr = [hashlib.sha256(f"other:{i}".encode()).digest()[:20] for i in range(25)]
        with self.assertRaisesRegex(ValueError, "expects"):
            study.shared_script_altstack(cs, pub, cr, pub, (59,) * 4, 2, 500)

    def test_shared_verifier_dominates_naive_duplication(self):
        weak = rb.best(98)
        shared_layout = pf.Layout(74, 8, 6, (59,) * 8)
        shared_ratio = Fraction(pf.assignment_count(shared_layout), shared_layout.mu)
        shared_bits = pf.log2_fraction(shared_ratio)
        self.assertGreater(shared_bits - weak["advantage_upper_bits"], 25.0)
        self.assertLessEqual(study.shared_ops_altstack(74, 8, 6), 201)
        self.assertLessEqual(study.shared_script_bytes_altstack(74, 74, 8, 6), 3600)

    def test_sats_conversion_exact(self):
        self.assertEqual(run_regtest.sats("0.00100000"), 100_000)
        self.assertEqual(run_regtest.sats(Decimal("0.00002500")), 2_500)
        with self.assertRaises(ValueError):
            run_regtest.sats("0.000000001")


if __name__ == "__main__":
    unittest.main()
