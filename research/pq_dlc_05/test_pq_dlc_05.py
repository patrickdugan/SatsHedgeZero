#!/usr/bin/env python3
"""Offline unit, script-parser, Phase 3 fence, receipt-integrity, Lean-axiom, and hygiene tests for PQ-DLC-05.

Runs cleanly via `python3 -m unittest discover -s research/pq_dlc_05 -p 'test_*.py' -v`
without requiring live bitcoind, libbitcoinconsensus, Lean, or upstream PQSB binaries.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (
    HERE,
    RESEARCH / "pq_dlc_04",
    RESEARCH / "pq_dlc_03",
    RESEARCH / "pq_dlc_01",
    RESEARCH / "pqsb_01",
    RESEARCH / "pqsb_02",
):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from custody import CustodyError
import oracle_tranche as ot
import oracle_tranche_script as ots


def _dummy_pools(n: int):
    coms_s = [hashlib.sha256(f"s-{i}".encode()).digest()[:20] for i in range(n)]
    coms_r = [hashlib.sha256(f"r-{i}".encode()).digest()[:20] for i in range(n)]
    pub_s = b"\x02" + hashlib.sha256(b"pub-s").digest()
    pub_r = b"\x02" + hashlib.sha256(b"pub-r").digest()
    return coms_s, pub_s, coms_r, pub_r


class OracleTrancheScriptUnitTests(unittest.TestCase):
    def test_strict_opcode_parser_skips_0xab_inside_pushdata(self) -> None:
        # 4 distinct 32-byte hashes saturated with 0xab (OP_CODESEPARATOR)
        poison = [b"\xab" * 32, b"\xab" * 31 + b"\x01", b"\xab" * 31 + b"\x02", b"\xab" * 31 + b"\x03"]
        toy = ots.build_standalone_oracle_gate_script(poison)
        p = ots.parse_script_opcodes(toy)
        self.assertEqual(p["counted_ops"], 16)
        self.assertEqual(p["codesep_offsets"], [])
        self.assertEqual(p["push_0xab_bytes"], 125)
        self.assertEqual(p["total_bytes"], 150)

        # Now compile a real 66/8/4 Phase 1 script using those 0xab-poisoned oracle hashes!
        coms_s, pub_s, coms_r, pub_r = _dummy_pools(66)
        script = ots.shared_script_oracle_gated_front_cosig(coms_s, pub_s, coms_r, pub_r, poison, (59,) * 8, 4, 1_000_000)
        p_full = ots.parse_script_opcodes(script)
        self.assertEqual(p_full["counted_ops"], 201)
        self.assertEqual(len(p_full["codesep_offsets"]), 8)
        self.assertGreaterEqual(p_full["push_0xab_bytes"], 125)
        self.assertLessEqual(p_full["total_bytes"], 3600)

    def test_phase1_and_phase3_script_resource_exact_bounds(self) -> None:
        # Phase 1 direct gated 66/8/4 -> 201 ops, 3261 B at expiry=1_000_000
        coms_s, pub_s, coms_r, pub_r = _dummy_pools(66)
        ora = ots.IndependentHashOracles("unit-p1", deterministic_seed=b"pq-dlc-05-unit-p1")
        s_p1 = ots.shared_script_oracle_gated_front_cosig(
            coms_s, pub_s, coms_r, pub_r, ora.hashes_b, (59,) * 8, 4, 1_000_000
        )
        p1 = ots.parse_script_opcodes(s_p1)
        self.assertEqual(p1["counted_ops"], 201)
        self.assertEqual(p1["total_bytes"], 3261)
        self.assertEqual(len(p1["codesep_offsets"]), 8)

        # Phase 3 Design 3C (shared gate) saves 6 ops & 3 bytes vs Design 3A (nested gate) on identical (n, h, c)
        coms_s3, pub_s3, coms_r3, pub_r3 = _dummy_pools(70)
        s_3c = ots.shared_script_immediate_recovery_shared_gate(
            coms_s3, pub_s3, coms_r3, pub_r3, ora.hashes_b, ora.hashes_a, (59,) * 7, 3, 1_000_000
        )
        s_3a = ots.shared_script_immediate_recovery_nested(
            coms_s3, pub_s3, coms_r3, pub_r3, ora.hashes_b, ora.hashes_a, (59,) * 7, 3, 1_000_000
        )
        p3c = ots.parse_script_opcodes(s_3c)
        p3a = ots.parse_script_opcodes(s_3a)
        self.assertEqual(p3a["counted_ops"] - p3c["counted_ops"], 6)
        self.assertEqual(p3a["total_bytes"] - p3c["total_bytes"], 3)

        # Phase 3 Design 3C optimum 71/7/4 hits exact 201 ops and 3599 B <= 3600 B!
        cs71, ps71, cr71, pr71 = _dummy_pools(71)
        s_71 = ots.shared_script_immediate_recovery_shared_gate(
            cs71, ps71, cr71, pr71, ora.hashes_b, ora.hashes_a, (59,) * 7, 4, 1_000_000
        )
        p71 = ots.parse_script_opcodes(s_71)
        self.assertEqual(p71["counted_ops"], 201)
        self.assertEqual(p71["total_bytes"], 3599)
        self.assertEqual(len(p71["codesep_offsets"]), 7)

        # Phase 3 Design 3C exact 80b optimum 49/7/6 hits 201 ops and 2685 B!
        cs49, ps49, cr49, pr49 = _dummy_pools(49)
        s_49 = ots.shared_script_immediate_recovery_shared_gate(
            cs49, ps49, cr49, pr49, ora.hashes_b, ora.hashes_a, (59,) * 7, 6, 1_000_000
        )
        p49 = ots.parse_script_opcodes(s_49)
        self.assertEqual(p49["counted_ops"], 201)
        self.assertEqual(p49["total_bytes"], 2685)
        self.assertEqual(len(p49["codesep_offsets"]), 7)

    def test_honest_oracle_anti_equivocation_and_local_trader_fence(self) -> None:
        ora = ots.IndependentHashOracles("unit-anti-eq", deterministic_seed=b"pq-dlc-05-unit-eq")
        self.assertEqual(len(set(ora.hashes_a + ora.hashes_b)), 8)
        slots_a = ora.release_quorum_witness_slots("A", (0, 1, 2))
        self.assertEqual(slots_a[3], b"")
        # Oracles 1 & 2 already released A -> conflicting release B MUST raise RuntimeError
        with self.assertRaises(RuntimeError):
            ora.release_quorum_witness_slots("B", (1, 2, 3))

        # Local per-trader fence blocks double disclosure across Phase 3 immediate recovery & refund
        class _MiniVault:
            def __init__(self, b: bytes) -> None:
                self.script = b
                self.script_sha256 = hashlib.sha256(b).hexdigest()

        with tempfile.TemporaryDirectory(prefix="pqdlc05_unit_fence_") as td:
            st_a = ots.TraderLocalStore(
                root_dir=Path(td),
                trader="A",
                contract_label="unit",
                funding_txid="11" * 32,
                own_vout=0,
                opposing_vout=1,
                own_vault=_MiniVault(b"\x51\x01"),
                opposing_vault=_MiniVault(b"\x51\x02"),
                chain_genesis="22" * 32,
            )
            st_a.own_store.generate_once(b"immediate-recovery-plan", lambda _p: b"rec-bytes", lambda _p, _a: True)
            self.assertEqual(st_a.own_store.release("broadcaster"), b"rec-bytes")
            # Subsequent timelocked refund on the SAME shared owner pool MUST be blocked!
            with self.assertRaises(CustodyError):
                st_a.own_store.generate_once(b"timelocked-refund-plan", lambda _p: b"ref-bytes", lambda _p, _a: True)
            # Identical-byte replay succeeds with 0 extra signer calls
            self.assertEqual(st_a.own_store.release("broadcaster"), b"rec-bytes")
            # Opposing settlement pool fence remains completely independent & unclaimed
            self.assertFalse(st_a.statuses()["opposing_settle_pool"]["claimed"])


class ReceiptAndIntegrityTests(unittest.TestCase):
    def test_preflight_receipts(self) -> None:
        pt = (HERE / "receipts" / "preflight_tests.txt").read_text(encoding="utf-8")
        self.assertIn("Ran 7 tests", pt)
        self.assertIn("OK", pt)
        pm = json.loads((HERE / "receipts" / "preflight_model.json").read_text(encoding="utf-8"))
        self.assertEqual((pm["gated"]["n"], pm["gated"]["h"], pm["gated"]["c"]), (66, 8, 4))
        self.assertEqual(pm["gated"]["ops"], 201)
        self.assertEqual(pm["gated"]["script_bytes"], 3261)

    def test_frontier_study_receipt(self) -> None:
        fs = json.loads((HERE / "receipts" / "frontier_study.json").read_text(encoding="utf-8"))
        c80 = fs["concrete_80bit_screen"]
        c88 = fs["concrete_88bit_screen"]
        for key in (
            "ungated_front_cosig",
            "phase1_direct_gated",
            "phase1_direct_gated_maturity_cltv",
            "phase3_shared_gate",
            "phase3_shared_gate_maturity_cltv",
            "phase3_nested_gate",
        ):
            self.assertGreaterEqual(c80[key]["classical_forgery_bits"], 80.0)
            self.assertGreaterEqual(c88[key]["classical_forgery_bits"], 88.0)
            self.assertTrue(c80[key]["compiled_script"]["passes_standardness"])
            self.assertTrue(c88[key]["compiled_script"]["passes_standardness"])
        # Design 3C (shared gate) strictly dominates Design 3A (nested gate) at BOTH 80b and 88b
        self.assertLess(c80["phase3_shared_gate"]["empirical_log2_work"], c80["phase3_nested_gate"]["empirical_log2_work"])
        self.assertLess(c88["phase3_shared_gate"]["empirical_log2_work"], c88["phase3_nested_gate"]["empirical_log2_work"])

    def test_regtest_oracle_tranche_receipt(self) -> None:
        data = json.loads((HERE / "receipts" / "regtest_oracle_tranche.json").read_text(encoding="utf-8"))
        self.assertTrue(data["all_passed"])
        self.assertEqual(data["core_version"], "/Satoshi:31.1.0/")
        self.assertEqual(data["chain"], "regtest")
        self.assertFalse(data["networkactive"])
        self.assertEqual(data["peer_connections"], 0)

        hyg = data["pool_hygiene"]
        self.assertEqual(hyg["total_fresh_disjoint_pools"], 72)
        self.assertFalse(hyg["multiple_disclosures_from_any_pool"])
        self.assertFalse(hyg["trusted_settlement_service_used"])
        self.assertFalse(hyg["acp_0x81_used"])
        self.assertFalse(hyg["production_custody_enabled"])

        scens = data["scenarios"]
        self.assertEqual(len(scens), 9)
        for name, entry in scens.items():
            self.assertTrue(entry["passed"], f"Scenario failed: {name}")

        sa = scens["stage_a_standalone_oracle_gate_16_masks"]
        self.assertTrue(sa["all_16_masks_verified_consensus_and_core"])
        self.assertEqual((sa["accepting_masks_count"], sa["rejecting_masks_count"]), (5, 11))
        self.assertTrue(sa["push_0xab_poison_test_passed"])

        s1 = scens["scenario_1_phase1_66_8_4_outcome_A_and_negative_controls"]
        self.assertEqual(s1["script_ops"], 201)
        self.assertTrue(all(s1["negative_controls"].values()))
        self.assertFalse(s1["trusted_settlement_service_used"])

        s3 = scens["scenario_3_all_quorum_subsets_fresh_pools"]
        self.assertTrue(s3["all_5_accepting_quorums_verified_on_core"])

        s5 = scens["scenario_5_equivocation_negative_case"]
        self.assertTrue(s5["honest_oracle_anti_equivocation_blocked_conflict"])
        self.assertTrue(s5["faulty_2_equivocator_both_opposing_spends_mined"])

        p3 = scens["stage_c_phase3_immediate_recovery_shared_gate"]["layouts"]
        for tag in ("71_7_4_old_model_opt", "49_7_6_exact_80b_opt"):
            rec = p3[tag]["branch2_owner_immediate_recovery_before_expiry"]
            self.assertLess(rec["mined_height"], rec["expiry_height"])
            self.assertTrue(rec["one_disclosure_fence_blocked_subsequent_refund"])
            self.assertTrue(p3[tag]["cross_branch_selector_attack_rejected"])
            self.assertTrue(p3[tag]["wrong_outcome_recovery_rejected"])

    def test_lean_proof_check_receipt(self) -> None:
        txt = (HERE / "receipts" / "lean_proof_check.txt").read_text(encoding="utf-8")
        self.assertIn("Lean (version 4.19.0", txt)
        self.assertNotIn("sorryAx", txt)
        self.assertNotIn("error:", txt)
        expected = [
            "PqDlc05.tranche_risk_plus_retained_a",
            "PqDlc05.tranche_risk_plus_retained_b",
            "PqDlc05.tranche_outcome_a_conservation",
            "PqDlc05.tranche_outcome_b_conservation",
            "PqDlc05.tranche_neutral_conservation",
            "PqDlc05.example_50k_tranche_verified",
            "PqDlc05.quorum_intersection_ge_two",
            "PqDlc05.honest_quorum_excludes_conflicting_release",
            "PqDlc05.quorum_available_with_one_offline",
            "PqDlc05.two_equivocators_break_exclusivity",
            "PqDlc05.no_dual_beneficiary_spend_under_honest_quorum",
            "PqDlc05.phase3_owner_pool_single_disclosure",
            "PqDlc05.settle_pool_identical_byte_replay",
            "PqDlc05.phase3_immediate_recovery_before_expiry",
            "PqDlc05.oracle_outage_both_owners_refund",
            "PqDlc05.reorg_preserves_local_fences",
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
        bundle = HERE / "bundles" / "pq-dlc-05-bundle.tar.gz"
        self.assertTrue(bundle.exists())
        self.assertLessEqual(bundle.stat().st_size, 100 * 1024 * 1024)

    def test_no_local_paths_or_secrets_in_pq_dlc_05(self) -> None:
        pat = re.compile(r"/home/|C:[/\\]Users|hf_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}|BEGIN [A-Z ]*PRIVATE KEY")
        for dp, dn, fn in os.walk(HERE):
            dn[:] = [d for d in dn if d != "__pycache__"]
            for f in fn:
                p = Path(dp) / f
                if p.name == "test_pq_dlc_05.py" or p.suffix in (".gz", ".tar", ".sqlite"):
                    continue
                txt = p.read_text(encoding="utf-8", errors="ignore")
                m = pat.search(txt)
                if m is not None:
                    self.fail(f"Disallowed local path/secret pattern {m.group(0)!r} in {p.relative_to(HERE)}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
