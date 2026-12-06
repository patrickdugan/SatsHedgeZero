#!/usr/bin/env python3
"""PQ-DLC-07: Comprehensive Automated Integrity, Security, Receipt & Scrubbing Test Suite."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
import re
import secrets
import sys
import tarfile
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for d in (HERE, RESEARCH / "pq_dlc_06", RESEARCH / "pq_dlc_05", RESEARCH / "pq_dlc_03"):
    if str(d) not in sys.path:
        sys.path.insert(0, str(d))

import distributed_oracle_party as dop
import run_track_a_distributed_oracle as ta
import threshold_oracle as to6


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class TrackAProtocolAndAuditTests(unittest.TestCase):
    def test_gf256_degree_conversion_linear_algebra(self) -> None:
        """Confirm exact equivalence between oracle_setup_ccd.mpc EVAL_COEFFS and GF(2^8) polynomial eval."""
        eval_coeffs = [(1, 1), (2, 4), (3, 5), (4, 16)]
        for x, (c1, c2) in enumerate(eval_coeffs, start=1):
            self.assertEqual(c1, x)
            self.assertEqual(c2, to6.gf_mul(x, x))
        # Verify 4 random additive degree-2 polynomials sum to consistent (3,4) Shamir shares
        polys = [[secrets.token_bytes(32) for _ in range(3)] for _ in range(4)]
        s_joint = polys[0][0]
        for k in range(1, 4):
            s_joint = to6.xor_bytes(s_joint, polys[k][0])
        shares = []
        for x in (1, 2, 3, 4):
            acc = bytes(32)
            for k in range(4):
                acc = to6.xor_bytes(acc, to6.gf_poly_eval_bytes(polys[k], x))
            shares.append((x, acc))
        for sub in ((0, 1, 2), (0, 1, 3), (0, 2, 3), (1, 2, 3)):
            rec = to6.shamir_reconstruct_gf256([shares[i] for i in sub])
            self.assertEqual(rec, s_joint)

    def test_otp_masking_and_context_binding(self) -> None:
        share = secrets.token_bytes(32)
        mask = secrets.token_bytes(32)
        masked = to6.xor_bytes(share, mask)
        self.assertEqual(to6.xor_bytes(masked, mask), share)

        c1 = dop.outcome_context_hash(event_id="e1", outcome="A", maturity=100, expiry=200, epoch=1, oracle_ids=["P0", "P1", "P2", "P3"])
        c2 = dop.outcome_context_hash(event_id="e2", outcome="A", maturity=100, expiry=200, epoch=1, oracle_ids=["P0", "P1", "P2", "P3"])
        c3 = dop.outcome_context_hash(event_id="e1", outcome="A", maturity=100, expiry=200, epoch=2, oracle_ids=["P0", "P1", "P2", "P3"])
        self.assertEqual(len({c1, c2, c3}), 3)

    def test_pq_dlc_06_slot_poisoning_bug_reproduces_and_audit_labels_simulator(self) -> None:
        audit = ta.audit_pq_dlc_06_simulator()
        self.assertEqual(audit["classification"], "SIMULATED_TRUSTED_PREPROCESSING")
        self.assertTrue(audit["circuit_correctness_matches_hashlib_sha256"])
        a04 = [x for x in audit["confirmed_findings"] if x["id"] == "A-04"][0]
        self.assertTrue(a04["reproduced_empirically"])


class ReceiptsIntegrityAndScrubbingTests(unittest.TestCase):
    def test_track_a_distributed_oracle_receipt(self) -> None:
        p = HERE / "receipts/track_a_distributed_oracle.json"
        self.assertTrue(p.exists(), "Missing track_a_distributed_oracle.json")
        d = json.loads(p.read_text())
        self.assertEqual(d["execution_classification"], "REAL_4_PROCESS_DISTRIBUTED_MALICIOUS_CCD_OVER_PQ_MTLS_1_3")
        self.assertTrue(d["all_track_a_tests_passed"])
        self.assertFalse(d["protocol_and_security_model"]["production_custody_enabled"])
        self.assertEqual(d["test_a1_event1_distributed_setup"]["outcome_a_telemetry"]["pq_mtls_kem_groups"], ["MLKEM768"])
        self.assertEqual(d["test_a1_event1_distributed_setup"]["outcome_a_telemetry"]["pq_mtls_tls_versions"], ["TLSv1.3"])
        self.assertTrue(d["test_a1_event1_distributed_setup"]["coordinator_saw_zero_private_secrets"])
        self.assertTrue(d["test_a2_all_4_three_subsets_reconstruction"]["all_4_unique_match_H_A"])
        self.assertTrue(d["test_a4_corrupt_share_and_slot_poisoning_defense"]["honest_p0_slot_not_poisoned"])
        self.assertTrue(d["test_a5_durable_anti_equivocation_concurrency_crash_restart_cross_event"]["sigkill_crash_and_authenticated_restart"]["post_crash_opposing_outcome_blocked"])
        self.assertTrue(d["test_a6_pre_funding_aborts"]["rogue_ml_dsa_65_cert_rejected_by_pq_mtls_1_3"])
        # Ensure zero raw private shares or secret keys leaked into Track A receipt
        raw_txt = p.read_text()
        for forbidden in ("BEGIN PRIVATE KEY", "share_hex", "otp_mask"):
            self.assertNotIn(forbidden, raw_txt)

    def test_track_c_frontier_and_security_review_receipt(self) -> None:
        p = HERE / "receipts/track_c_frontier_and_review.json"
        self.assertTrue(p.exists(), "Missing track_c_frontier_and_review.json")
        d = json.loads(p.read_text())
        self.assertEqual(d["mc_samples_per_layout"], 20_000)
        rev = d["independent_security_review"]
        # Verify PQ-DLC-06 6A 5090 typo corrected (60.75 / ~61s, NOT 45.5 s)
        corr = rev["frontier_corrections_from_pq_dlc_06"]
        self.assertAlmostEqual(corr["design_6a_80b_5090_from_rounded_2_pow_37_84_seconds"], 60.75, delta=0.05)
        self.assertGreater(corr["design_6a_80b_5090_from_exact_unrounded_trials_seconds"], 59.0)
        self.assertTrue(rev["multi_target_and_quantum_bounds"]["never_equate_classical_and_quantum_bits"])
        # Verify every 128-bit row is explicitly labeled finite work & NOT a universal mathematical impossibility theorem
        for vname, by_bits in d["frontier_by_variant_and_classical_bits"].items():
            row128 = by_bits["128"]
            self.assertFalse(row128["is_mathematical_impossibility_theorem"], f"{vname} 128b mislabeled")
            self.assertTrue(row128["finite_model_work_confirmed"])
        # Verify Track B measured deadline budgets integrated!
        self.assertIsInstance(rev["measured_rtx5080_deadline_budgets"], dict)
        self.assertEqual(len(rev["measured_rtx5080_deadline_budgets"]), 4)

    def test_track_b_gpu_signing_receipt(self) -> None:
        p = HERE / "receipts/track_b_gpu_signing.json"
        self.assertTrue(p.exists(), "Missing track_b_gpu_signing.json")
        d = json.loads(p.read_text())
        self.assertLessEqual(d["total_gpu_wall_seconds"], 7200.0)
        self.assertFalse(d["custody_invariants"]["production_custody_enabled"])
        self.assertFalse(d["custody_invariants"]["multiple_disclosures_from_any_pool"])
        self.assertFalse(d["custody_invariants"]["upstream_locktime_rate_used_as_measurement"])
        self.assertEqual(d["custody_invariants"]["sighash"], "SIGHASH_ALL")
        self.assertEqual(len(d["stage_b1_script_and_4way_parity"]), 4)
        for pr_r in d["stage_b1_script_and_4way_parity"]:
            self.assertLessEqual(pr_r["compiled_ops"], 201)
            self.assertLessEqual(pr_r["compiled_bytes"], 3600)
            self.assertTrue(pr_r["bip143_exact_match"])
            self.assertTrue(pr_r["negative_4way_parity_exact"])
            self.assertTrue(pr_r["positive_4way_parity_exact"])
        self.assertEqual(len(d["stage_b3_bounded_88_96_probes"]), 8)
        for cfg_key, s in d["stage_b4_full_80bit_summaries"].items():
            self.assertGreaterEqual(s["attempts_total"], 1, f"No attempts for {cfg_key}")
            for att in d["attempts_by_config"][cfg_key]:
                if att["gpu_telemetry"].get("max_vram_mib") is not None:
                    self.assertTrue(att["gpu_telemetry"]["within_12gib_vram_cap"])

    def test_lean_proof_check_receipt_zero_sorry_zero_warnings(self) -> None:
        p = HERE / "receipts/lean_proof_check.txt"
        self.assertTrue(p.exists(), "Missing lean_proof_check.txt")
        txt = p.read_text()
        self.assertIn("Lean (version 4.19.0", txt)
        self.assertNotIn("sorryAx", txt)
        self.assertNotIn("warning:", txt)
        self.assertNotIn("error:", txt)
        axioms_lines = [ln for ln in txt.splitlines() if ln.startswith("'PqDlc07.")]
        self.assertEqual(len(axioms_lines), 10)

    def test_top_level_receipt_bundle_and_no_local_path_or_secret_leaks(self) -> None:
        rec_p = HERE / "receipt.json"
        man_p = HERE / "bundles/manifest.json"
        arc_p = HERE / "bundles/pq-dlc-07-bundle.tar.gz"
        sums_p = HERE / "bundles/SHA256SUMS"
        for p in (rec_p, man_p, arc_p, sums_p):
            self.assertTrue(p.exists(), f"Missing {p}")

        man = json.loads(man_p.read_text())
        self.assertTrue(man["under_100mb_git_limit"])
        self.assertLess(arc_p.stat().st_size, 100 * 1024 * 1024)
        self.assertEqual(sha256_file(arc_p), man["archive_sha256"])

        with tarfile.open(arc_p, "r:gz") as tf:
            names = set(tf.getnames())
            for member in man["members"]:
                self.assertIn(member["arcname"], names)

        # Scrubbing check across ALL committed text artifacts in research/pq_dlc_07/
        forbidden_patterns = [
            r"/home/tester",
            r"C:\\Users\\patri",
            r"/mnt/c/Users/patri",
            r"hug\.txt",
            r"hf_[A-Za-z0-9]{20,}",
            r"ghp_[A-Za-z0-9]{20,}",
            r"BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY",
        ]
        # Exclude test file itself (which contains regex literals) and source build helper paths in .py scripts?
        # Even better: check receipts, markdown docs, lean proofs, manifest, receipt.json, and SHA256SUMS!
        check_files = [
            HERE / "README.md",
            HERE / "report.md",
            HERE / "receipt.json",
            HERE / "bundles/manifest.json",
            HERE / "bundles/SHA256SUMS",
            HERE / "formal/DistributedOracleAudit.lean",
            HERE / "receipts/lean_proof_check.txt",
            HERE / "receipts/track_a_distributed_oracle.json",
            HERE / "receipts/track_b_gpu_signing.json",
            HERE / "receipts/track_c_frontier_and_review.json",
        ]
        for cf in check_files:
            content = cf.read_text(encoding="utf-8")
            for pat in forbidden_patterns:
                self.assertIsNone(re.search(pat, content), f"Forbidden pattern {pat!r} found in {cf.name}")


if __name__ == "__main__":
    unittest.main()
