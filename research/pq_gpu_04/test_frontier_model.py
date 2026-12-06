"""Check budget arithmetic, source separation, and strict model thresholds."""
import math
import unittest

import frontier_model as fm


class BudgetModelTests(unittest.TestCase):
    def test_eight_extra_bits_cost_256_times_at_fixed_rate(self):
        rate = 100_000_000
        self.assertAlmostEqual(fm.expected_seconds(44.73, rate) /
                               fm.expected_seconds(36.73, rate), 256.0)

    def test_doubling_measured_rate_buys_one_bit_in_fixed_gap_model(self):
        left = fm.fixed_gap_screen(51.27, 100_000_000, 60, 128)
        right = fm.fixed_gap_screen(51.27, 200_000_000, 60, 128)
        self.assertAlmostEqual(right["expected_one_hit_target_bits"] -
                               left["expected_one_hit_target_bits"], 1.0)
        self.assertAlmostEqual(left["additional_advantage_bits_required"] -
                               right["additional_advantage_bits_required"], 1.0)

    def test_geometric_completion_is_not_expected_work_as_a_guarantee(self):
        self.assertEqual(fm.completion_probability(1, 0), 0)
        self.assertEqual(fm.completion_probability(1, 1), 0.5)
        self.assertEqual(fm.completion_probability(1, 2), 0.75)
        self.assertEqual(fm.completion_probability(0, 1), 1)
        self.assertAlmostEqual(fm.completion_probability(32, 1 << 32),
                               1 - math.exp(-1), places=9)

    def test_upstream_rows_reproduce_published_rounded_work(self):
        rows = {r["nominal_level_bits"]: r for r in fm.runnable_profiles()}
        self.assertEqual(round(rows[80]["expected_trials_log2"], 2), 31.79)
        self.assertEqual(round(rows[88]["expected_trials_log2"], 2), 39.79)
        self.assertEqual(round(rows[95]["expected_trials_log2"], 2), 45.79)
        self.assertEqual(rows[88]["script_bytes"], 1985)
        self.assertEqual(rows[95]["script_bytes"], 2176)
        self.assertEqual(rows[88]["release_arrangement_cutoff"], 120)

    def test_exceptional_term_controls_exact_integer_threshold(self):
        rows = {r["nominal_level_bits"]: r for r in fm.runnable_profiles()}
        self.assertFalse(rows[87]["meets_exact_nominal_threshold"])
        self.assertFalse(rows[95]["meets_exact_nominal_threshold"])
        self.assertTrue(rows[88]["meets_exact_nominal_threshold"])
        self.assertGreater(rows[95]["per_query_bound_bits"], 94.9999)
        self.assertLess(rows[95]["per_query_bound_bits"], 95.0)

    def test_announced_and_executable_layouts_remain_separate(self):
        report = fm.build_report()
        rows = {r["id"]: r for r in report["profiles"]}
        old = rows["runnable_single_position_pins_88"]
        new = rows["announced_multi_position_pins_88"]
        self.assertEqual(old["source_commit"], fm.UPSTREAM_SHA)
        self.assertIsNone(new["source_commit"])
        self.assertIsNone(new["meets_exact_nominal_threshold"])
        self.assertEqual(new["expected_trials_log2"], 36.73)
        self.assertEqual(new["script_bytes"], 2526)
        ratio = old["projected_search_seconds"] / new["projected_search_seconds"]
        self.assertGreater(ratio, 8.3)
        self.assertLess(ratio, 8.4)
        self.assertEqual(report["measured_gpu_results"], [])

    def test_custom_rate_requires_provenance_and_stays_a_projection(self):
        with self.assertRaises(ValueError):
            fm.build_report(12345)
        report = fm.build_report(12345, rate_label="synthetic unit-test rate")
        self.assertEqual(report["rate"]["kind"], "caller_supplied")
        self.assertIsNone(report["rate"]["source_url"])
        self.assertFalse(report["rate"]["rtx5080_measured_by_this_program"])
        self.assertTrue(all(not r["measured_here"] for r in report["profiles"]))

    def test_bad_numeric_inputs_are_rejected(self):
        for rate in (0, -1, float("inf"), float("nan")):
            with self.subTest(rate=rate), self.assertRaises(ValueError):
                fm.expected_seconds(40, rate)
        for count in (-1, 1.2, True):
            with self.subTest(count=count), self.assertRaises(ValueError):
                fm.completion_probability(40, count)


if __name__ == "__main__":
    unittest.main()
