#!/usr/bin/env python3
"""Verification & integrity test suite for PQ-GPU-05 deliverables, receipts, parity, and hygiene."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import unittest

HERE = Path(__file__).resolve().parent
RECEIPTS = HERE / "receipts"
PATCHES = HERE / "patches"


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class TestPqGpu05Deliverables(unittest.TestCase):
    def test_01_stage0_baseline_audit(self) -> None:
        p = RECEIPTS / "baseline_audit.json"
        self.assertTrue(p.exists(), f"Missing {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        self.assertEqual(data["baseline_commit"], "e2ea27fc348501a88d1254bd9007082a9b61a62c")
        checks = data["artifact_hash_checks"]
        self.assertEqual(len(checks), 7)
        for fn, ch in checks.items():
            self.assertTrue(ch["exact_match"] or ch["crlf_normalized_match"], f"Hash mismatch for {fn}")
        self.assertEqual(data["counts"]["total_raw_rows"], 192)
        self.assertEqual(data["counts"]["censored_rows"], 4)
        self.assertEqual(data["counts"]["gpu_rows"], 170)
        meds = data["cohorts_completed_descriptive"]
        self.assertAlmostEqual(meds["legacy_124"]["median_e2e_wall_s"], 3.4763725, places=5)
        self.assertAlmostEqual(meds["legacy_132"]["median_e2e_wall_s"], 54.1863815, places=5)
        self.assertAlmostEqual(meds["segwit_80"]["median_e2e_wall_s"], 4.0817235, places=5)
        self.assertAlmostEqual(meds["segwit_88"]["median_e2e_wall_s"], 422.529402, places=5)
        sw88_c = meds["segwit_88"]["censored_details"][0]
        self.assertAlmostEqual(sw88_c["wall_s"], 115.138086, places=4)
        self.assertAlmostEqual(sw88_c["timeout_cap_s"], 114.657167725, places=4)

    def test_02_stage1a_pq04_cuda_worker(self) -> None:
        oracle = json.loads((RECEIPTS / "pq04_worker_cuda_oracle.json").read_text(encoding="utf-8"))
        self.assertTrue(oracle["passed"])
        self.assertTrue(oracle["gpu_executed"])
        self.assertEqual(oracle["cuda_arch"], "sm_120")
        summary = json.loads((RECEIPTS / "pq04_cuda_transport" / "summary.json").read_text(encoding="utf-8"))
        counts = {r["batch_count"]: r for r in summary}
        for c in (4096, 65536, 262144):
            self.assertIn(c, counts)
            self.assertEqual(counts[c]["complete_pairs"], 5)
            self.assertGreater(counts[c]["median_paired_transport_speedup"], 1.0)

    def test_03_stage1b_espresso_persistent_daemon(self) -> None:
        self.assertTrue((PATCHES / "espresso_search_daemon.patch").exists())
        self.assertGreater((PATCHES / "espresso_search_daemon.patch").stat().st_size, 200)

        parity = json.loads((RECEIPTS / "stage1_parity.json").read_text(encoding="utf-8"))
        self.assertTrue(parity["passed"])
        self.assertGreaterEqual(parity["total_cases"], 12)
        for case in parity["cases"]:
            self.assertTrue(case["exact_parity_baseline_vs_cli_vs_daemon"])

        summary = json.loads((RECEIPTS / "stage1_summary.json").read_text(encoding="utf-8"))
        fw = summary["fixed_work_paired"]
        self.assertGreater(fw["fixed_4calls_l124_shape"]["paired_speedup_warm_vs_fresh"]["p50"], 1.0)
        self.assertGreater(fw["fixed_8calls_l124_restart_shape"]["paired_speedup_warm_vs_fresh"]["p50"], 1.0)
        # Verify cold-start and warm-session reported separately
        for lvl in ("L124", "L132"):
            arms = summary["full_signing"][lvl]
            self.assertIn("baseline_fresh", arms)
            self.assertIn("persistent_warm", arms)
            self.assertIn("persistent_cold", arms)
            self.assertIn("amortized_e2e_wall_s_per_spend", arms["persistent_warm"])

        reg = json.loads((RECEIPTS / "stage1_regtest_custody.json").read_text(encoding="utf-8"))
        self.assertTrue(reg["core_consensus_all_mined_and_verified"])
        self.assertTrue(reg["custody_fence"]["exact_byte_replay_allowed"])
        self.assertTrue(reg["custody_fence"]["conflicting_second_spend_refused"])

    def test_04_stage2_fireblocks_opt(self) -> None:
        s2 = json.loads((RECEIPTS / "stage2_fireblocks.json").read_text(encoding="utf-8"))
        inv = s2["invariants"]
        self.assertTrue(inv["security_parameters_unchanged"])
        self.assertTrue(inv["candidate_distribution_unchanged"])
        self.assertTrue(inv["fusion_enabled_QG_FUSE_1"])
        self.assertTrue(inv["all_kat_parity_passed"])
        self.assertTrue(inv["all_queue_parity_passed"])
        self.assertEqual(inv["completed_bitcoin_spends"], 0)
        self.assertEqual(s2["hardware_pmu_counters"]["ncu_status"], "unavailable")

        # Verify z-block vs predicate-trial separation (72 / 192 / 64)
        expected_mult = {"pin": 72, "round0": 192, "round1": 64}
        for arm_key in ("baseline", "candidate"):
            arm = s2["head_to_head_final"][arm_key]
            for st, mult in expected_mult.items():
                st_d = arm["stages"][st]
                self.assertEqual(st_d["tries_per_z"], mult)
                ratio = st_d["steady_predicate_trials_per_s_median"] / st_d["steady_zblocks_per_s_median"]
                self.assertAlmostEqual(ratio, mult, delta=0.5)
                self.assertLessEqual(st_d["peak_vram_mib"], 12288.0)

        # Every build must have exact KAT hits [192, 47]
        for vname, prep in s2["parity"].items():
            counts = [c["observed_hits"] for c in prep["kat_cases"]]
            self.assertEqual(counts, [192, 47], f"Unexpected KAT hits for {vname}: {counts}")

    def test_05_stage3_frontier_and_protocol_note(self) -> None:
        f5080 = json.loads((RECEIPTS / "frontier_5080.json").read_text(encoding="utf-8"))
        self.assertEqual(f5080["baseline_commit"], "e2ea27fc348501a88d1254bd9007082a9b61a62c")
        for key, expected_ghz in (
            ("rtx5080_segwit_l80_median", 1.335),
            ("rtx5080_segwit_l88_median", 1.102),
        ):
            sc = f5080["scenarios"][key]
            self.assertAlmostEqual(sc["rate_ghz_equivalent"], expected_ghz, places=3)
            self.assertGreater(len(sc["released_single_position_pins"]), 0)
            self.assertGreater(len(sc["announced_multi_position_pins_hypothetical"]), 0)
            for row in sc["announced_multi_position_pins_hypothetical"]:
                self.assertIn("hypothetical", row["rate_transfer_status"])
            budgets = {r["budget_seconds"]: r for r in sc["fixed_gap_screens_128bit_classical"]}
            self.assertIn(60.0, budgets)
            self.assertIn(7200.0, budgets)
            for sec in (60.0, 7200.0):
                self.assertTrue(budgets[sec]["achievability_claim"].startswith("none"))
                self.assertGreater(budgets[sec]["required_selection_advantage_bits"], 80.0)

        note = (HERE / "PROTOCOL_RESEARCH_NOTE.md").read_text(encoding="utf-8")
        for kw in ("Threat Model", "Resource Budgets", "Proof Obligations", "One-Use Binding", "201"):
            self.assertIn(kw, note)

    def test_06_receipt_integrity_and_secret_scrubbing(self) -> None:
        rec = json.loads((HERE / "receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["cloud_spend_usd"], 0)
        self.assertLessEqual(rec["total_gpu_wall_s"], 7200.0)
        self.assertLessEqual(rec["peak_vram_mib"], 12288.0)
        self.assertFalse(rec["production_custody_enabled"])
        for rel, expected_sha in rec["artifact_sha256"].items():
            p = HERE / rel
            self.assertTrue(p.exists(), f"Receipt references missing file: {rel}")
            self.assertEqual(sha256_file(p), expected_sha, f"SHA-256 mismatch for {rel}")

        # Scrub audit: zero local paths or secret tokens in committed text/json/md/patch files
        forbidden = [
            re.compile(r"/home/[a-zA-Z0-9_.-]+/"),
            re.compile(r"[A-Za-z]:\\Users\\"),
            re.compile(r"[A-Za-z]:/Users/"),
            re.compile(r"\bhf_[A-Za-z0-9]{16,}\b"),
            re.compile(r"\bghp_[A-Za-z0-9]{20,}\b"),
            re.compile(r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY"),
        ]
        for path in HERE.rglob("*"):
            if not path.is_file() or path.suffix in (".gz", ".tar", ".pyc", ".bin") or "__pycache__" in path.parts:
                continue
            if path.name == "test_pq_gpu_05.py":
                continue
            text = path.read_text(encoding="utf-8", errors="ignore")
            for pat in forbidden:
                m = pat.search(text)
                self.assertIsNone(
                    m,
                    f"Forbidden path/secret pattern {pat.pattern!r} found in {path.relative_to(HERE)}: {m.group(0) if m else ''}",
                )


if __name__ == "__main__":
    unittest.main()
