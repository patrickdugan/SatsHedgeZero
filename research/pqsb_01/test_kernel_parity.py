"""Tests for the independent candidate oracle used by kernel_parity.py."""
import unittest

from kernel_parity import direct_gate_hit, public_nonces


class GateFixture:
    def __init__(self, options):
        self.options = options
        self.h = len(options)
        self.D = (59,) * self.h

    def matches(self, later_digest, earlier_digest, length):
        return self.options[earlier_digest]


class KernelParityOracleTests(unittest.TestCase):
    def test_different_signs_of_one_opening_cannot_fill_two_positions(self):
        lock = GateFixture([[(4, 1)], [(4, -1)]])
        self.assertFalse(direct_gate_hit(lock, [0, 1, 2]))

    def test_backtracking_finds_an_injective_assignment(self):
        lock = GateFixture([[(4, 1), (6, -1)], [(4, 1)]])
        self.assertTrue(direct_gate_hit(lock, [0, 1, 2]))

    def test_an_empty_gate_rejects_the_candidate(self):
        lock = GateFixture([[(4, 1)], []])
        self.assertFalse(direct_gate_hit(lock, [0, 1, 2]))

    def test_public_nonces_include_boundary_values_and_replay(self):
        values = public_nonces("fixture", 128)
        self.assertEqual(values[:32], bytes(32))
        self.assertEqual(values[32:64], b"\xff" * 32)
        self.assertEqual(len(values), 4096)
        self.assertEqual(values, public_nonces("fixture", 128))
        self.assertNotEqual(values, public_nonces("other-fixture", 128))
        self.assertEqual(len({values[i:i + 32] for i in range(0, len(values), 32)}), 128)


if __name__ == "__main__":
    unittest.main()
