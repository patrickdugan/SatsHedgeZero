#!/usr/bin/env python3
"""Unit tests for WP5 operational_audit.py invariants."""

import unittest

import operational_audit as oa


class TestOperationalAudit(unittest.TestCase):
    def setUp(self) -> None:
        self.report = oa.generate_audit_report()

    def test_categories_strictly_separated(self) -> None:
        for row in self.report["reduced_work_fixtures"]:
            self.assertEqual(row["category"], "reduced_work_fixture")
            self.assertFalse(row["full_cryptographic_strength"])
        for row in self.report["measured_real_length"]:
            self.assertEqual(row["category"], "measured_real_length")
        for row in self.report["projections"]:
            self.assertEqual(row["category"], "projection")

    def test_native_fixture_conservation(self) -> None:
        fix = self.report["reduced_work_fixtures"][0]
        self.assertEqual(
            fix["assert_fee_sats"] + fix["disprove_fee_sats"] + fix["anchor_sats"],
            fix["recovery_debit_sats"],
        )
        self.assertEqual(
            fix["safe_holding_sats"] + fix["recovery_debit_sats"],
            fix["reserve_sats"],
        )
        self.assertEqual(
            fix["terminal_custody_sats"] + fix["sweep_fee_sats"],
            fix["safe_holding_sats"],
        )

    def test_measured_pq_gpu_03_anchors(self) -> None:
        by_key = {
            (r["scheme"], r["level"], r["device"]): r
            for r in self.report["measured_real_length"]
        }
        l124_gpu = by_key[("legacy", "L124", "gpu_sm120")]
        self.assertEqual(l124_gpu["n_completed"], 30)
        self.assertAlmostEqual(l124_gpu["solver_s_p50"], 1.185)
        self.assertAlmostEqual(l124_gpu["e2e_wall_s_p50"], 3.4764)
        self.assertEqual(l124_gpu["tx_vsize_median"], 1_747)

        l80_gpu = by_key[("segwit_pins", "L80", "gpu_sm120")]
        self.assertEqual(l80_gpu["n_completed"], 30)
        self.assertAlmostEqual(l80_gpu["solver_s_p50"], 1.81)

    def test_security_never_claims_end_to_end_124_bits(self) -> None:
        sec = self.report["security_and_scope_audit"]
        self.assertFalse(sec["end_to_end_claims_124_bit_security"])
        self.assertEqual(sec["end_to_end_classical_upper_bound_bits"], 63)
        self.assertLess(
            sec["end_to_end_classical_upper_bound_bits"],
            sec["stage2_terminal_profile"]["classical_bits"],
        )
        bounds = sec["research_scope_boundaries"]
        self.assertTrue(bounds["stock_bitcoin_consensus_only"])
        self.assertFalse(bounds["production_custody_enabled"])
        self.assertTrue(bounds["binohash_symmetry_result_is_construction_specific"])
        self.assertFalse(bounds["general_keyless_impossibility_established"])
        self.assertFalse(bounds["combinatorial_coverage_proves_distributed_pqsb_security"])
        self.assertFalse(bounds["combinatorial_coverage_proves_setup_deletion"])

    def test_fee_grid_monotonic_and_positive(self) -> None:
        grid = self.report["fee_and_capital_overhead"]
        self.assertEqual(
            len(grid), len(oa.FEE_RATES_SAT_VB) * len(oa.MINER_DIRECT_MULTIPLIERS)
        )
        for row in grid:
            self.assertEqual(
                row["stage1_total_cost_sats"] + row["stage2_total_cost_sats"],
                row["combined_two_stage_cost_sats"],
            )
            self.assertGreater(row["stage2_to_stage1_cost_ratio"], 4.0)
            self.assertGreater(
                row["min_reserve_sats"]["max_drag_10bps"],
                row["min_reserve_sats"]["max_drag_50bps"],
            )


if __name__ == "__main__":
    unittest.main()
