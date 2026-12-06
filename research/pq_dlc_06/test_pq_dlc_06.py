#!/usr/bin/env python3
"""Offline unit, threshold-MPC, compressed-script, audit, receipt-integrity, Lean-axiom & hygiene tests for PQ-DLC-06.

Runs cleanly via `python3 -m unittest discover -s research/pq_dlc_06 -p 'test_*.py' -v`
without requiring live bitcoind, OpenSSL >= 3.5, libbitcoinconsensus, Lean, or upstream PQSB.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sys
import unittest

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (
    HERE,
    RESEARCH / "pq_dlc_05",
    RESEARCH / "pq_dlc_04",
    RESEARCH / "pq_dlc_03",
    RESEARCH / "pq_dlc_01",
    RESEARCH / "pqsb_01",
    RESEARCH / "pqsb_02",
):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

import compressed_oracle_script as cos
import oracle_tranche_script as ots
import threshold_oracle as to


def _dummy_pools(n: int):
    coms_s = [hashlib.sha256(f"s-{i}".encode()).digest()[:20] for i in range(n)]
    coms_r = [hashlib.sha256(f"r-{i}".encode()).digest()[:20] for i in range(n)]
    pub_s = b"\x02" + hashlib.sha256(b"pub-s").digest()
    pub_r = b"\x02" + hashlib.sha256(b"pub-r").digest()
    return coms_s, pub_s, coms_r, pub_r


class ThresholdOracleAndCompressedScriptTests(unittest.TestCase):
    def test_dealer_free_mpc_sha256_all_subsets_and_malicious_abort(self) -> None:
        ora = to.DealerFreeThresholdSha256Oracle("unit-evt")
        self.assertEqual(ora.TRUST_MODEL, "DEALER_FREE_3_OF_4_GF256_VSS_PLUS_AUTHENTICATED_BOOLEAN_MPC")
        # All 4 three-subsets reconstruct exact unique S matching MPC SHA-256 digest H_A
        recs = set()
        for subset in ((0, 1, 2), (0, 1, 3), (0, 2, 3), (1, 2, 3)):
            sec, cheaters = ora.verify_and_reconstruct("A", [(i + 1, ora._shares_a[i]) for i in subset])
            self.assertEqual(cheaters, [])
            self.assertEqual(hashlib.sha256(sec).digest(), ora.hash_a)
            recs.add(sec)
        self.assertEqual(len(recs), 1)

        # Corrupted share localized & excluded; remaining 3 honest shares reconstruct S
        bad = bytearray(ora._shares_a[2])
        bad[5] ^= 0x55
        sec2, cheaters2 = ora.verify_and_reconstruct(
            "A", [(1, ora._shares_a[0]), (2, ora._shares_a[1]), (3, bytes(bad)), (4, ora._shares_a[3])]
        )
        self.assertEqual(cheaters2, [2])
        self.assertIn(sec2, recs)

        # Honest anti-equivocation blocks conflicting release
        ora.release_share(0, "A")
        with self.assertRaises(RuntimeError):
            ora.release_share(0, "B")

        # Malicious VSS dealer localized & aborted
        with self.assertRaises(to.MpcAbortError) as ctx_vss:
            to.DealerFreeThresholdSha256Oracle("unit-bad-vss", malicious_vss_dealer=1)
        self.assertIn("[1]", str(ctx_vss.exception))

        # Malicious SPDZ MPC wire flip aborted
        with self.assertRaises(to.MpcAbortError):
            to.DealerFreeThresholdSha256Oracle("unit-bad-mpc", malicious_mpc_tamper_and_idx=9)

    def test_trusted_dealer_separately_labeled(self) -> None:
        td = to.TrustedDealerShamirOracle("unit-td")
        self.assertEqual(td.TRUST_MODEL, "TRUSTED_DEALER_ONLY_NOT_QUORUM_SECURE")
        self.assertEqual(td.transcript.trust_model, "TRUSTED_DEALER_ONLY_NOT_QUORUM_SECURE")
        sec = td.reconstruct_from_subset("B", (1, 2, 3))
        self.assertEqual(hashlib.sha256(sec).digest(), td.hash_b)

    def test_compressed_scripts_design_6a_dominates_6c_and_rejects_adversarial_pools(self) -> None:
        h_a = hashlib.sha256(b"A").digest()
        h_b = hashlib.sha256(b"B").digest()
        # Compressed 1-hash gate = 2 ops, 35 bytes
        g = cos.compressed_oracle_gate(h_b)
        pg = ots.parse_script_opcodes(g)
        self.assertEqual((pg["counted_ops"], pg["total_bytes"]), (2, 35))

        # Design 6A beats Design 6C by 5 ops and 6 bytes on identical (70/8/4)
        cs, ps, cr, pr = _dummy_pools(70)
        p6a = ots.parse_script_opcodes(cos.shared_script_compressed_imm_rec_6a(cs, ps, cr, pr, h_b, h_a, (59,) * 8, 4, 1_000_000))
        p6c = ots.parse_script_opcodes(cos.shared_script_compressed_imm_rec_6c(cs, ps, cr, pr, h_b, h_a, (59,) * 8, 4, 1_000_000))
        self.assertEqual(p6c["counted_ops"] - p6a["counted_ops"], 5)
        self.assertEqual(p6c["total_bytes"] - p6a["total_bytes"], 6)

        # 63/9/4 Compressed Direct & 53/9/4 Design 6A hit exact 201 ops & <= 3,600 B
        cs63, ps63, cr63, pr63 = _dummy_pools(63)
        p63 = ots.parse_script_opcodes(cos.shared_script_compressed_direct(cs63, ps63, cr63, pr63, h_b, (59,) * 9, 4, 1_000_000))
        self.assertEqual(p63["counted_ops"], 201)
        self.assertLessEqual(p63["total_bytes"], 3600)

        cs53, ps53, cr53, pr53 = _dummy_pools(53)
        p53 = ots.parse_script_opcodes(cos.shared_script_compressed_imm_rec_6a(cs53, ps53, cr53, pr53, h_b, h_a, (59,) * 9, 4, 1_000_000))
        self.assertEqual(p53["counted_ops"], 201)
        self.assertLessEqual(p53["total_bytes"], 3600)

        # Adversarial commitment generation controls: duplicate commitment, overlapping pools, duplicate pubkey, equal hashes
        with self.assertRaises(ValueError):
            cos.shared_script_compressed_direct([cs[0]] * 70, ps, cr, pr, h_b, (59,) * 8, 4, 1_000_000)
        with self.assertRaises(ValueError):
            cos.shared_script_compressed_direct(cs, ps, cs, pr, h_b, (59,) * 8, 4, 1_000_000)
        with self.assertRaises(ValueError):
            cos.shared_script_compressed_direct(cs, ps, cr, ps, h_b, (59,) * 8, 4, 1_000_000)
        with self.assertRaises(ValueError):
            cos.shared_script_compressed_imm_rec_6a(cs, ps, cr, pr, h_b, h_b, (59,) * 8, 4, 1_000_000)


class ReceiptAndIntegrityTests(unittest.TestCase):
    def test_compressed_frontier_and_audit_receipt(self) -> None:
        data = json.loads((HERE / "receipts" / "compressed_frontier_and_audit.json").read_text(encoding="utf-8"))
        ft = data["frontier_by_variant_and_bits"]
        for v in (
            "ungated_front_cosig",
            "pq_dlc_05_direct_3of4",
            "pq_dlc_05_design3c_imm_rec",
            "pq_dlc_06_compressed_direct",
            "pq_dlc_06_compressed_direct_maturity",
            "pq_dlc_06_compressed_imm_rec_6a",
            "pq_dlc_06_compressed_imm_rec_6a_maturity",
        ):
            for tb in ("80", "88", "96", "128"):
                row = ft[v][tb]
                self.assertGreaterEqual(row["classical_forgery_bits"], float(tb))
                self.assertTrue(row["compiled_script"]["passes_standardness"])
            # All 128-bit configurations explicitly recorded as computationally infeasible in 201-op SegWit
            self.assertEqual(ft[v]["128"]["feasibility"], "COMPUTATIONALLY_INFEASIBLE_IN_201OP_SEGWIT")

        # Compressed direct is > 10x faster than PQ-DLC-05 direct at 80b; Design 6A is > 50x faster than Design 3C!
        self.assertLess(ft["pq_dlc_06_compressed_direct"]["80"]["projected_seconds_borrowed_1_335Gs"], 35.0)
        self.assertLess(ft["pq_dlc_06_compressed_imm_rec_6a"]["80"]["projected_seconds_borrowed_1_335Gs"], 200.0)
        self.assertGreaterEqual(len(data["infeasible_configurations"]), 10)

        aud = data["security_audit"]
        self.assertEqual(aud["design_6a_vs_6c_compressed_comparison_at_70_8_4"]["design_6a_op_savings"], 5)
        self.assertEqual(aud["4_exceptional_probability_audit"]["exact_fraction_matches_qsb2_float_max_rel_diff"], 0.0)
        self.assertEqual(aud["4_exceptional_probability_audit"]["max_L0_thresholds_for_h8"]["128"]["max_L0_for_h8"], 52)

    def test_regtest_compressed_oracle_receipt(self) -> None:
        data = json.loads((HERE / "receipts" / "regtest_compressed_oracle.json").read_text(encoding="utf-8"))
        self.assertTrue(data["all_passed"])
        self.assertEqual(data["core_version"], "/Satoshi:31.1.0/")
        self.assertFalse(data["networkactive"])
        self.assertEqual(data["openssl"]["signature_algorithm"], "SLH-DSA-SHA2-128s")

        hyg = data["pool_hygiene"]
        self.assertEqual(hyg["total_fresh_disjoint_pools"], 20)
        self.assertFalse(hyg["multiple_disclosures_from_any_pool"])
        self.assertFalse(hyg["trusted_settlement_service_used"])
        self.assertFalse(hyg["acp_0x81_used"])
        self.assertFalse(hyg["production_custody_enabled"])

        scens = data["scenarios"]
        self.assertEqual(len(scens), 4)
        for name, entry in scens.items():
            self.assertTrue(entry["passed"], f"Scenario failed: {name}")

        s1 = scens["scenario_1_dealer_free_mpc_and_malicious_abort"]
        self.assertTrue(s1["slh_dsa_4_of_4_announcement_verified"])
        self.assertTrue(s1["malicious_vss_dealer_localized_and_aborted"])
        self.assertTrue(s1["malicious_mpc_spdz_mac_aborted"])
        self.assertEqual(s1["separately_labeled_trusted_dealer_baseline"]["trust_model"], "TRUSTED_DEALER_ONLY_NOT_QUORUM_SECURE")

        s3 = scens["scenario_3_compressed_imm_rec_6a_53_9_4_and_audit5"]
        rec = s3["branch2_owner_immediate_recovery_before_expiry"]
        self.assertLess(rec["mined_height"], rec["expiry_height"])
        self.assertTrue(rec["one_disclosure_fence_blocked_later_refund"])
        aud5 = s3["audit_finding_5_empirical_proof"]
        self.assertTrue(aud5["nLockTime_0_blocks_pre_expiry_wtxid_malleation"])
        self.assertTrue(aud5["post_expiry_public_secret_wtxid_malleation_consensus_valid"])
        self.assertTrue(aud5["txid_invariant"])
        self.assertTrue(aud5["wtxid_changed"])

    def test_lean_proof_check_receipt(self) -> None:
        txt = (HERE / "receipts" / "lean_proof_check.txt").read_text(encoding="utf-8")
        self.assertIn("Lean (version 4.19.0", txt)
        self.assertNotIn("sorryAx", txt)
        self.assertNotIn("error:", txt)
        expected = [
            "PqDlc06.threshold_available_with_one_faulty",
            "PqDlc06.threshold_quorum_intersection_ge_two",
            "PqDlc06.threshold_quorum_exclusion_under_one_equivocator",
            "PqDlc06.malicious_share_exclusion_preserves_availability",
            "PqDlc06.two_equivocators_break_threshold_exclusion",
            "PqDlc06.shamir34_perfect_2_secrecy_f5",
            "PqDlc06.shamir34_unique_3_reconstruction_f5",
            "PqDlc06.dealer_free_additive_masking_secrecy",
            "PqDlc06.trusted_dealer_knows_secret_with_zero_shares",
            "PqDlc06.compressed_single_secret_exclusivity",
            "PqDlc06.shared_owner_pool_one_disclosure_invariant",
            "PqDlc06.design6a_immediate_recovery_before_expiry",
            "PqDlc06.design6a_maturity_cltv_blocks_early_release",
            "PqDlc06.design6a_nlocktime_zero_prevents_branch3_cltv",
            "PqDlc06.reorg_preserves_compressed_fences",
        ]
        for thm in expected:
            self.assertIn(f"'{thm}'", txt, f"Missing #print axioms output for {thm}")

    def test_top_level_receipt_and_bundle(self) -> None:
        rec = json.loads((HERE / "receipt.json").read_text(encoding="utf-8"))
        self.assertEqual(rec["budget"]["cloud_spend_usd"], 0)
        self.assertLessEqual(rec["budget"]["total_cpu_regtest_seconds"], 1800)
        self.assertFalse(rec["custody_policy"]["production_custody_enabled"])
        self.assertFalse(rec["custody_policy"]["trusted_settlement_service_used"])
        self.assertFalse(rec["custody_policy"]["acp_0x81_used"])
        for rel, expected_sha in rec["deliverable_sha256"].items():
            fp = HERE / rel
            self.assertTrue(fp.exists(), f"Missing deliverable {rel}")
            self.assertEqual(hashlib.sha256(fp.read_bytes()).hexdigest(), expected_sha)
        bundle = HERE / "bundles" / "pq-dlc-06-bundle.tar.gz"
        self.assertTrue(bundle.exists())
        self.assertLessEqual(bundle.stat().st_size, 100 * 1024 * 1024)

    def test_no_local_paths_or_secrets_in_pq_dlc_06(self) -> None:
        pat = re.compile(r"/home/|C:[/\\]Users|hf_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}|BEGIN [A-Z ]*PRIVATE KEY")
        for dp, dn, fn in os.walk(HERE):
            dn[:] = [d for d in dn if d != "__pycache__"]
            for f in fn:
                p = Path(dp) / f
                if p.name == "test_pq_dlc_06.py" or p.suffix in (".gz", ".tar", ".sqlite"):
                    continue
                txt = p.read_text(encoding="utf-8", errors="ignore")
                m = pat.search(txt)
                if m is not None:
                    self.fail(f"Disallowed local path/secret pattern {m.group(0)!r} in {p.relative_to(HERE)}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
