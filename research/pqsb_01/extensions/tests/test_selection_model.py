"""Boundary controls for the legacy extraction proof obligation."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "formal"))
from legacy_boundary import exhaustive_patterns, run_boundary


class LegacyBoundaryChecks(unittest.TestCase):
    def test_honest_pattern_passes(self):
        for count in range(1, 17):
            self.assertTrue(run_boundary((False,) * count).accepted)

    def test_last_extraction_reaches_key_guard(self):
        for count in range(1, 17):
            got = run_boundary((False,) * (count - 1) + (True,))
            self.assertFalse(got.accepted)
            self.assertEqual(got.reason, "der_signature_as_public_key")
            self.assertEqual(got.opening_checks, count)

    def test_first_crossing_has_two_possible_checked_fields(self):
        self.assertEqual(run_boundary((True, False, False)).index_rejection_offset, 0)
        self.assertEqual(run_boundary((True, True, False)).index_rejection_offset, -1)

    def test_each_guard_has_an_exposing_control(self):
        self.assertTrue(run_boundary((True, True), index_guard=False).accepted)
        self.assertTrue(run_boundary((False, False, True), key_guard=False).accepted)

    def test_complete_small_domain_and_exact_accounting(self):
        receipt = exhaustive_patterns(6)
        self.assertEqual(receipt["totals"]["patterns"], 126)
        self.assertEqual(receipt["totals"]["passed_boundary_guards"], 6)
        self.assertEqual(receipt["totals"]["der_signature_as_public_key"], 6)
        self.assertEqual(receipt["totals"]["overlong_index"], 114)

    def test_invalid_unbounded_domain_fails(self):
        for count in (0, -1, 21):
            with self.assertRaises(ValueError):
                exhaustive_patterns(count)


if __name__ == "__main__":
    unittest.main()
