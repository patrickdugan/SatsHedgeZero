"""Adversarial allocation, amount conservation, and nonce-traffic checks."""
from fractions import Fraction
import itertools
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "analysis"))
from capital_model import (Exposure, allocated_classical_bound, equal_shard_values,
                           fee_sats, liquidity, nonce_traffic, rest_commitment_bound,
                           worst_classical_bound)


def value(r):
    return Fraction(int(r["numerator"]), int(r["denominator"]))


class CapitalTests(unittest.TestCase):
    def test_amounts_conserved_under_fragmentation(self):
        for total in (0, 1, 107, 10_000_000_001):
            for count in (1, 3, 8, 100):
                out = equal_shard_values(total, count)
                self.assertEqual(sum(out), total)
                self.assertLessEqual(max(out) - min(out), 1)

    def test_global_budget_keeps_any_theft_bound_constant(self):
        results = []
        for n in (1, 10, 100):
            e = [Exposure(str(i), 10_000 // n, Fraction(1, 1 << 20)) for i in range(n)]
            results.append(worst_classical_bound(e, 100))
        self.assertEqual({value(r["probability_any_upper"]) for r in results}, {Fraction(100, 1 << 20)})
        self.assertEqual(value(results[0]["expected_direct_loss_sats_upper"]),
                         100 * value(results[2]["expected_direct_loss_sats_upper"]))

    def test_global_budget_is_conserved(self):
        e = [Exposure("a", 10, Fraction(1, 8)), Exposure("b", 20, Fraction(1, 16))]
        result = worst_classical_bound(e, 15)
        spent = sum(value(x["queries"]) for x in result["loss_maximizing_allocation"])
        self.assertEqual(spent + value(result["unused_relaxed_queries"]), 15)

    def test_expected_loss_orders_value_times_difficulty(self):
        e = [Exposure("large", 100, Fraction(1, 1000)), Exposure("small", 1, Fraction(1, 20))]
        result = worst_classical_bound(e, 10)
        self.assertEqual(value(result["loss_maximizing_allocation"][0]["queries"]), 10)

    def test_knapsack_matches_exhaustive_integer_allocation(self):
        e = [Exposure("a", 4, Fraction(1, 4)), Exposure("b", 9, Fraction(1, 8)),
             Exposure("c", 1, Fraction(1, 2))]
        for budget in range(19):
            best = Fraction(0)
            for qa in range(budget + 1):
                for qb in range(budget - qa + 1):
                    qc = budget - qa - qb
                    r = allocated_classical_bound(e, [qa, qb, qc])
                    best = max(best, value(r["expected_direct_loss_sats_upper"]))
            self.assertEqual(value(worst_classical_bound(e, budget)["expected_direct_loss_sats_upper"]), best)

    def test_fractional_relaxation_dominates_integer_budget(self):
        e = [Exposure("a", 8, Fraction(2, 3)), Exposure("b", 7, Fraction(3, 8))]
        for budget in range(10):
            upper = value(worst_classical_bound(e, budget)["expected_direct_loss_sats_upper"])
            for qa in range(budget + 1):
                result = allocated_classical_bound(e, [qa, budget - qa])
                self.assertLessEqual(value(result["expected_direct_loss_sats_upper"]), upper)

    def test_no_loss_above_total_value(self):
        e = [Exposure("a", 100, Fraction(1, 8)), Exposure("b", 50, Fraction(1, 16))]
        r = worst_classical_bound(e, 1000)
        self.assertEqual(value(r["probability_any_upper"]), 1)
        self.assertEqual(value(r["expected_direct_loss_sats_upper"]), 150)

    def test_one_any_bound_and_loss_bound_have_distinct_objectives(self):
        e = [Exposure("small-fast", 1, Fraction(1, 4)), Exposure("big-slow", 100, Fraction(1, 16))]
        r = worst_classical_bound(e, 1)
        self.assertEqual(value(r["probability_any_upper"]), Fraction(1, 4))
        self.assertEqual(value(r["expected_direct_loss_sats_upper"]), Fraction(100, 16))

    def test_hash_multitarget_surface_grows_with_wallet(self):
        one = rest_commitment_bound(10, 1000)
        hundred = rest_commitment_bound(10, 100_000)
        self.assertEqual(value(hundred["probability_upper"]), 100 * value(one["probability_upper"]))
        self.assertAlmostEqual(one["work_exponent_for_bound_to_reach_one"] - hundred["work_exponent_for_bound_to_reach_one"],
                               6.643856189774725)

    def test_fee_rounds_up_once_per_transaction(self):
        self.assertEqual(fee_sats(1103, Fraction(5, 2)), 2758)
        self.assertEqual(fee_sats(122 + 1103, 5), 6125)

    def test_little_law_mean_and_unstable_service(self):
        r = liquidity(6, 100_000_000, 1200, 73)
        self.assertEqual(value(r["mean_inflight_outputs"]), 2)
        self.assertEqual(value(r["mean_inflight_value_sats"]), 200_000_000)
        self.assertTrue(r["stable_service_condition"])
        self.assertFalse(liquidity(60, 1, 1200, 73)["stable_service_condition"])

    def test_nonce_traffic_and_pipeline_floor(self):
        r = nonce_traffic(1000, 1000, 32_000, 64_000, 64_000, batch=100, startup_seconds=Fraction(1, 100))
        self.assertEqual(value(r["expected_nonce_bytes"]), 32_000)
        self.assertEqual(r["batch_nonce_bytes"], 3200)
        self.assertEqual(value(r["serial_stage_seconds"]), Fraction(36, 10))
        self.assertEqual(value(r["fully_overlapped_stage_floor_seconds"]), 1)

    def test_invalid_inputs(self):
        for action in (lambda: Exposure("x", -1, Fraction(1, 2)),
                       lambda: Exposure("x", 1, Fraction(0)),
                       lambda: worst_classical_bound([], -1),
                       lambda: allocated_classical_bound([], [1]),
                       lambda: fee_sats(-1, 5),
                       lambda: nonce_traffic(1, 0, 1, 1),
                       lambda: rest_commitment_bound(1, 0)):
            with self.assertRaises(ValueError):
                action()


if __name__ == "__main__":
    unittest.main()
