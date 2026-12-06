#!/usr/bin/env python3
"""Regression and integrity test suite for PQ-GPU-03 deliverables."""
from __future__ import annotations

import csv
import json
from pathlib import Path
import sys
import unittest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from common import GPU_BUDGET_SECONDS, VRAM_CAP_MIB, audit_no_secrets


class TestPqGpu03Deliverables(unittest.TestCase):
    def test_no_secrets_or_local_paths_in_bundle(self):
        findings = audit_no_secrets(HERE)
        self.assertEqual(findings, [], f"Secret/path scrub failures: {findings}")

    def test_machine_and_upstream_lock_pinned(self):
        m = json.loads((HERE / "machine.json").read_text())
        u = json.loads((HERE / "upstream-lock.json").read_text())
        self.assertEqual(m["gpu"]["cuda_device_prop"]["compute_capability"], "12.0")
        self.assertFalse(m["caps"]["production_custody_enabled"])
        self.assertEqual(m["caps"]["cloud_spend_usd"], 0.0)
        self.assertEqual(u["upstreams"]["espresso_pqsb"]["commit"], "944bc932151ea61bfd4774b6855a36a2b96b62bb")
        self.assertEqual(u["upstreams"]["fireblocks_pqb"]["commit"], "e99da3d2ed5d7e248bfdadb6f935ca837214572d")
        self.assertFalse(u["upstreams"]["espresso_pqsb"]["dirty"])
        self.assertFalse(u["upstreams"]["fireblocks_pqb"]["dirty"])

    def test_budget_vram_and_measured_vs_projected_separation(self):
        receipt = json.loads((HERE / "receipt.json").read_text())
        self.assertFalse(receipt["production_custody_enabled"])
        self.assertEqual(receipt["cloud_spend_usd"], 0.0)
        self.assertTrue(receipt["budget_audit"]["within_gpu_wall_cap"])
        self.assertLessEqual(receipt["budget_audit"]["gpu_wall_seconds_used"], GPU_BUDGET_SECONDS)
        self.assertTrue(receipt["budget_audit"]["within_vram_cap"])
        self.assertLessEqual(receipt["budget_audit"]["peak_vram_mib_observed"], VRAM_CAP_MIB)
        self.assertEqual(receipt["secret_scrub_findings"], [])

        with open(HERE / "summary.csv", encoding="utf-8") as f:
            rows = list(csv.DictReader(f))
        types = {r["measurement_type"] for r in rows}
        self.assertEqual(types, {"measured", "projection"})
        # Projections must never claim completed full signs
        for r in rows:
            if r["measurement_type"] == "projection":
                self.assertEqual(int(r["n_completed"]), 0)

    def test_raw_runs_preserve_right_censored_and_vram_caps(self):
        lines = [json.loads(ln) for ln in (HERE / "raw_runs.jsonl").read_text().splitlines() if ln.strip()]
        self.assertGreater(len(lines), 100)
        for rec in lines:
            self.assertEqual(rec["measurement_type"], "measured")
            telem = rec.get("telemetry")
            if telem and telem.get("peak_vram_mib") is not None:
                self.assertLessEqual(telem["peak_vram_mib"], VRAM_CAP_MIB)
            if rec.get("censored"):
                self.assertFalse(rec.get("completed"))

    def test_regtest_phase_d_consensus_vs_policy_and_custody(self):
        d = json.loads((HERE / "receipts" / "regtest_phase_d.json").read_text())
        self.assertTrue(d["production_custody_disabled"])
        spends = d["live_spends"]
        self.assertGreaterEqual(len(spends), 7)
        for s in spends:
            self.assertTrue(s["consensus_accepted"])
            self.assertTrue(s["block_included"])
            self.assertEqual(s["confirmations"], 1)
            if s["scheme"] == "segwit_pins":
                self.assertTrue(s["policy_accepted"])
                self.assertTrue(s["mempool_relayed"])
            else:
                # Nonstandard bare Legacy / PQB scripts: policy refusal is expected, consensus accepts
                self.assertFalse(s["policy_accepted"])
                self.assertFalse(s["mempool_relayed"])
            if s["system"] == "fireblocks_pqb":
                self.assertTrue(s["reduced_work"])
                self.assertIn("REDUCED_WORK", s["reduced_work_label"])
        self.assertTrue(d["custody_and_fence"]["pqsb_01_custody_regtest"]["passed"])
        self.assertTrue(d["custody_and_fence"]["pqsb_02_reserve_regtest"]["passed"])


if __name__ == "__main__":
    unittest.main()
