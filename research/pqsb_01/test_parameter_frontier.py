"""Independent finite counts and published-vector checks for the PQSB model."""
import itertools
import math
import unittest
from fractions import Fraction

import parameter_frontier as pf


class EncodingTests(unittest.TestCase):
    def test_der_partition_covers_every_nonzero_scalar(self):
        self.assertEqual(sum(pf.der_count(length) for length in range(1, 34)), pf.Q - 1)
        self.assertEqual(pf.der_count(1), 127)
        self.assertEqual(pf.der_count(33), pf.Q - (1 << 255))
        self.assertEqual(sum(pf.der_count(length, pf.P - pf.Q) for length in range(1, 34)), pf.P - pf.Q - 1)

    def test_fixed_first_component_encoding_lengths(self):
        def length(value):
            return (value.bit_length() + 8) // 8
        self.assertEqual(length(pf.R_X), 21)
        self.assertEqual(length(pf.Q - pf.R_X), 33)

    def test_exact_length_probabilities_partition_windows(self):
        for length in range(54, 60):
            self.assertEqual(pf.exact_probability(length), pf.distance_probability(length) - pf.distance_probability(length - 1))
            self.assertLess(pf.exact_probability(length), pf.distance_probability(length))
            self.assertGreater(pf.exceptional_probability(length), 0)
        for length in range(54, 59):
            self.assertEqual(pf.exact_probability(length + 1), 256 * pf.exact_probability(length))

    def test_shortest_first_minimizes_adjacent_exceptional_terms(self):
        # Swapping adjacent lengths affects Delta_a + r p_a Delta_b only.
        for a in range(54, 60):
            for b in range(a, 60):
                for remaining in range(1, 10):
                    first = pf.exceptional_probability(a) + remaining * pf.distance_probability(a) * pf.exceptional_probability(b)
                    reverse = pf.exceptional_probability(b) + remaining * pf.distance_probability(b) * pf.exceptional_probability(a)
                    self.assertLessEqual(first, reverse)


class PoolCountingTests(unittest.TestCase):
    def test_assignment_formula_against_exhaustive_small_pools(self):
        cases = 0
        for n in range(4, 10):
            for h in range(1, min(4, n) + 1):
                for c in range(h + 1):
                    if n < h + c or min(pf.choice_factors(n, h, c)) <= 0:
                        continue
                    layout = pf.Layout(n, h, c, (59,) * h)
                    counted = sum(pf.pool_tags(n, c, gates) is not None for gates in itertools.permutations(range(n), h))
                    self.assertEqual(counted, pf.assignment_count(layout), (n, h, c))
                    cases += 1
        self.assertGreater(cases, 50)

    def test_arrangement_count_against_all_released_orders(self):
        for n, h, c in ((7, 3, 1), (9, 3, 2), (8, 2, 2)):
            for gates in itertools.permutations(range(n), h):
                tags = pf.pool_tags(n, c, gates)
                if tags is None:
                    continue
                actual = 0
                for candidate in itertools.permutations(gates):
                    expected_tags = pf.pool_tags(n, c, candidate)
                    if expected_tags is not None and set(expected_tags) <= set(tags):
                        actual += 1
                self.assertEqual(pf.arrangement_count(n, h, c, gates, tags), actual)
                self.assertEqual(actual % math.factorial(h - c), 0)
                self.assertGreaterEqual(actual, math.factorial(h - c))

    def test_more_commitments_increase_the_optimistic_signer_choices(self):
        for h in range(7, 11):
            for c in range(1, 7):
                counts = [math.prod(pf.choice_factors(n, h, c)) for n in range(max(h + c, 3 * c), 128)]
                self.assertTrue(all(a < b for a, b in zip(counts, counts[1:])))

    def test_multidisclosure_exposure_is_monotone_and_exceeds_single_cutoff(self):
        toy = pf.exposure_toy()
        counts = [row["compatible_order_count"] for row in toy["rows"]]
        self.assertEqual(counts[0], 1)
        self.assertTrue(all(a < b for a, b in zip(counts, counts[1:])))
        self.assertGreater(counts[-1], 100)
        layout = pf.Layout(toy["n"], toy["h"], toy["c"], (59,) * toy["h"])
        self.assertLessEqual(counts[-1], pf.assignment_count(layout))
        # Every released candidate individually satisfies the one-release cutoff.
        for row in toy["rows"]:
            self.assertEqual(pf.arrangement_count(toy["n"], toy["h"], toy["c"], tuple(row["released_gates"]), tuple(row["released_tags"])), 1)

    def test_kept_sampling_is_reproducible_and_reports_uncertainty(self):
        a = pf.sample_kept(14, 3, 2, 100, 17)
        self.assertEqual(a, pf.sample_kept(14, 3, 2, 100, 17))
        self.assertEqual(sum(a["histogram"].values()), 100)
        self.assertLess(a["one_sided_99pct_hoeffding_lower"], a["estimate"])
        self.assertGreaterEqual(a["proposal_draws"], 100)


class PublishedParameterTests(unittest.TestCase):
    def test_published_targets_work_and_resource_counts(self):
        expected = {
            "paper_80": (80.093109187, 31.791042657, 1985, 50),
            "paper_88": (88.093109136, 39.791042657, 1985, 50),
            "paper_91": (91.415037488, 42.644007720, 2629, 45),
            "upstream_87": (86.999999889, 37.787733138, 2176, 47),
            "upstream_95": (94.999972513, 45.787733138, 2176, 47),
        }
        for name, (layout, kept, source) in pf.PUBLISHED.items():
            row = pf.report(layout, kept, source)
            bits, trials, size, items = expected[name]
            self.assertAlmostEqual(row["forgery_target_classical_bits"], bits, places=7)
            self.assertAlmostEqual(row["expected_nonce_log2"], trials, places=7)
            self.assertEqual(row["resources"]["counted_operations"], 201)
            self.assertEqual(row["resources"]["script_bytes"], size)
            self.assertEqual(row["resources"]["witness_items_before_script"], items)
            self.assertTrue(row["resources"]["packing_condition"])
            self.assertTrue(row["resources"]["passes_counted_resource_limits"])

    def test_sample_kept_changes_time_and_leaves_alpha_fixed(self):
        layout = pf.PUBLISHED["paper_80"][0]
        alpha, theta, _ = pf.model(layout)
        alpha_half, theta_half, _ = pf.model(layout, Fraction(1, 2))
        self.assertEqual(alpha, alpha_half)
        self.assertEqual(theta, 2 * theta_half)

    def test_nonce_output_weight_and_unmeasured_5080_are_explicit(self):
        layout = pf.PUBLISHED["paper_88"][0]
        row = pf.report(layout)
        res = row["resources"]
        self.assertEqual(res["spend_vbytes_upper_p2wpkh_uniform_nonce"] - res["spend_vbytes_upper_p2wpkh_no_nonce"], 43)
        self.assertIsNone(row["rtx5080_rate"])

    def test_128_commitments_fail_the_length_59_packing_condition(self):
        layout = pf.Layout(128, 7, 1, (59,) * 7)
        self.assertFalse(pf.resources(layout)["packing_condition"])
        self.assertFalse(pf.resources(layout)["upstream_keygen_spread_at_least_2_pow_200"])

    def test_exceptional_term_limits_a_naive_hard_length_projection(self):
        layout = pf.Layout(110, 8, 4, (54,) * 8)
        ideal, exceptional, _ = pf.length_terms(layout.lengths)
        alpha, _, _ = pf.model(layout)
        self.assertGreater(exceptional, layout.mu * ideal)
        self.assertLess(-pf.log2_fraction(alpha), 124)

    def test_reallocating_a_byte_to_the_first_gate_improves_the_bound_at_equal_work(self):
        upstream = pf.PUBLISHED["upstream_95"][0]
        candidate = pf.RESEARCH_CANDIDATES["reordered_95"]
        original_alpha, original_theta, _ = pf.model(upstream)
        candidate_alpha, candidate_theta, _ = pf.model(candidate)
        self.assertEqual(candidate_theta, original_theta)
        self.assertLess(candidate_alpha, original_alpha)
        self.assertEqual(pf.resources(candidate)["script_bytes"], pf.resources(upstream)["script_bytes"])

    def test_bad_parameters_are_rejected(self):
        with self.assertRaises(ValueError):
            pf.Layout(5, 3, 3, (59,) * 3)
        with self.assertRaises(ValueError):
            pf.Layout(79, 9, 4, (60,) * 9)
        for kept in (Fraction(0), Fraction(2)):
            with self.assertRaises(ValueError):
                pf.model(pf.PUBLISHED["paper_80"][0], kept)
        with self.assertRaises(ValueError):
            pf.sample_kept(5, 3, 3, 100, 1)


if __name__ == "__main__":
    unittest.main()
