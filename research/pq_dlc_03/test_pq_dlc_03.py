#!/usr/bin/env python3
"""Offline unit, custody-fence, receipt-integrity, Lean-axiom, and hygiene tests for PQ-DLC-03.

Designed to run cleanly via `python3 -m unittest discover -s research/pq_dlc_03 -p 'test_*.py' -v`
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
for folder in (HERE, RESEARCH / "pq_dlc_01", RESEARCH / "pqsb_01", RESEARCH / "pqsb_02"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from custody import CustodyError, digest as custody_digest
import split_collateral as sc
import split_model as sm


class _DummyLock:
    def __init__(self, coms: list[bytes], pub: bytes) -> None:
        self.coms = list(coms)
        self.pub = pub


class _DummyVault:
    """Minimal structural stand-in for SplitDualPoolVault in offline unit tests."""

    def __init__(
        self,
        owner: str,
        coms_settle: list[bytes],
        pub_settle: bytes,
        coms_refund: list[bytes],
        pub_refund: bytes,
        script: bytes,
    ) -> None:
        self.owner = owner
        self.coms_settle = list(coms_settle)
        self.pub_settle = pub_settle
        self.coms_refund = list(coms_refund)
        self.pub_refund = pub_refund
        self.script = script
        self.spk = sc.p2wsh_spk(script)
        self.script_sha256 = hashlib.sha256(script).hexdigest()

    def verify_branch_ownership(self, mode: str, pool: sc.PoolSecrets) -> bool:
        if mode == "settle":
            return pool.lock.coms == self.coms_settle and pool.lock.pub == self.pub_settle
        if mode == "refund":
            return pool.lock.coms == self.coms_refund and pool.lock.pub == self.pub_refund
        raise ValueError(mode)


def _make_dummy_contract():
    def mk_pool(role: str, tag: int) -> sc.PoolSecrets:
        coms = [hashlib.sha256(f"{role}-{tag}-{i}".encode()).digest()[:20] for i in range(4)]
        pub = b"\x02" + hashlib.sha256(f"pub-{role}-{tag}".encode()).digest()
        return sc.PoolSecrets(role=role, lock=_DummyLock(coms, pub))

    ps_a = mk_pool("settle_A", 1)
    pr_a = mk_pool("refund_A", 2)
    ps_b = mk_pool("settle_B", 3)
    pr_b = mk_pool("refund_B", 4)

    va = _DummyVault("A", ps_a.lock.coms, ps_a.lock.pub, pr_a.lock.coms, pr_a.lock.pub, b"\x51" * 40 + b"\x01")
    vb = _DummyVault("B", ps_b.lock.coms, ps_b.lock.pub, pr_b.lock.coms, pr_b.lock.pub, b"\x51" * 40 + b"\x02")
    spk_a = b"\x00\x14" + bytes([0x11]) * 20
    spk_b = b"\x00\x14" + bytes([0x22]) * 20
    terms = sc.ContractTerms(
        contract_id="unit-test-contract",
        collateral_a_sats=50_000,
        collateral_b_sats=50_000,
        cet_fee_sats=2_500,
        refund_fee_sats=2_000,
        expiry_height=120,
        recipient_spk_a=spk_a,
        recipient_spk_b=spk_b,
        payout_outcome_a=(90_000, 7_500),
        payout_outcome_b=(7_500, 90_000),
        vault_a_script_sha256=va.script_sha256,
        vault_b_script_sha256=vb.script_sha256,
    )
    ca = sc.ContributorSecrets(owner="A", refund_pool=pr_a)
    cb = sc.ContributorSecrets(owner="B", refund_pool=pr_b)
    funding_outputs = [(50_000, va.spk), (50_000, vb.spk)]
    return terms, va, vb, ca, cb, funding_outputs


class SplitCollateralUnitTests(unittest.TestCase):
    def test_compact_size_encoding(self) -> None:
        self.assertEqual(sc.compact_size(0), b"\x00")
        self.assertEqual(sc.compact_size(252), b"\xfc")
        self.assertEqual(sc.compact_size(253), b"\xfd\xfd\x00")
        self.assertEqual(sc.compact_size(3472), b"\xfd\x90\x0d")
        self.assertEqual(sc.compact_size(0x10000), b"\xfe\x00\x00\x01\x00")
        with self.assertRaises(ValueError):
            sc.compact_size(-1)

    def test_bip143_ref_matches_split_model_for_all_and_acp(self) -> None:
        inputs = [
            (bytes([1]) * 36, 50_000, 0xFFFFFFFE),
            (bytes([2]) * 36, 50_000, 0x80000007),
        ]
        outputs = [
            (90_000, b"\x00\x14" + bytes([0xAA]) * 20),
            (7_500, b"\x00\x14" + bytes([0xBB]) * 20),
            (0, b"\x6a\x20" + bytes(32)),
        ]
        stx = sm.Tx(
            version=2,
            inputs=tuple(sm.Input(o, a, s) for o, a, s in inputs),
            outputs=tuple(outputs),
            locktime=120,
        )
        for idx in (0, 1):
            for flag in (sm.ALL, sm.ACP_ALL):
                for script_code in (b"\x51\xac", b"\x63" + bytes(120) + b"\xac"):
                    self.assertEqual(
                        sc.bip143_sighash_ref(2, inputs, outputs, 120, idx, script_code, flag),
                        sm.sighash(stx, idx, script_code, flag),
                    )
        # Also verify >252-byte scriptCode works cleanly (where split_model.compact refuses)
        large_script = b"\x51" * 3472
        dig_all = sc.bip143_sighash_ref(2, inputs, outputs, 120, 0, large_script, sm.ALL)
        dig_acp = sc.bip143_sighash_ref(2, inputs, outputs, 120, 0, large_script, sm.ACP_ALL)
        self.assertEqual(len(dig_all), 32)
        self.assertEqual(len(dig_acp), 32)
        self.assertNotEqual(dig_all, dig_acp)

    def test_prefunding_gate_accepts_valid_and_rejects_violations(self) -> None:
        terms, va, vb, ca, cb, outs = _make_dummy_contract()
        res = sc.verify_prefunding_terms(terms, va, vb, ca, cb, outs)
        self.assertTrue(res["four_pools_pairwise_disjoint"])
        self.assertTrue(res["cross_contributor_refund_secrets_isolated"])
        self.assertEqual(res["total_distinct_commitments"], 16)

        # Duplicate recipient spk
        bad_terms = sc.ContractTerms(**{**terms.__dict__, "recipient_spk_b": terms.recipient_spk_a})
        with self.assertRaises(ValueError):
            sc.verify_prefunding_terms(bad_terms, va, vb, ca, cb, outs)

        # Value conservation violation
        bad_terms = sc.ContractTerms(**{**terms.__dict__, "payout_outcome_a": (90_001, 7_500)})
        with self.assertRaises(ValueError):
            sc.verify_prefunding_terms(bad_terms, va, vb, ca, cb, outs)

        # Wrong funding output amount
        with self.assertRaises(ValueError):
            sc.verify_prefunding_terms(terms, va, vb, ca, cb, [(49_999, va.spk), (50_000, vb.spk)])

        # Cross-owner secret leak / swap
        with self.assertRaises(ValueError):
            sc.verify_prefunding_terms(terms, va, vb, cb, ca, outs)

        # Non-disjoint pools
        vb_overlap = _DummyVault("B", va.coms_settle, vb.pub_settle, vb.coms_refund, vb.pub_refund, vb.script)
        with self.assertRaises(ValueError):
            sc.verify_prefunding_terms(terms, va, vb_overlap, ca, cb, [(50_000, va.spk), (50_000, vb_overlap.spk)])

    def test_custody_fences_crash_isolation_and_identical_replay(self) -> None:
        terms, va, vb, _, _, _ = _make_dummy_contract()
        with tempfile.TemporaryDirectory(prefix="pq_dlc_03_unit_") as td:
            cust = sc.SplitCollateralCustody(
                root_dir=Path(td),
                terms=terms,
                funding_txid="11" * 32,
                chain_genesis="22" * 32,
                vault_a=va,
                vault_b=vb,
            )
            # Simulate crash INSIDE settlement signer AFTER claiming Outcome A (no partial witness cached)
            plan_a = cust.settlement_plan("A")
            plan_b = cust.settlement_plan("B")
            with self.assertRaises(RuntimeError):
                def _crashing(_p: bytes) -> bytes:
                    raise RuntimeError("Simulated mid-signing settlement crash")
                cust.settle_store.generate_once(plan_a, _crashing, lambda _p, _a: True)

            # Settlement fence is burned: retry A, alt B, and release without artifact all fail
            with self.assertRaises(CustodyError):
                cust.settle_store.generate_once(plan_a, lambda _p: b"", lambda _p, _a: True)
            with self.assertRaises(CustodyError):
                cust.settle_store.generate_once(plan_b, lambda _p: b"", lambda _p, _a: True)
            with self.assertRaises(CustodyError):
                cust.settle_store.release("broadcaster")

            # Both independent owner refund fences remain completely unclaimed!
            st = cust.fence_statuses()
            self.assertTrue(st["settlement"]["claimed"])
            self.assertIsNone(st["settlement"]["artifact_sha256"])
            self.assertFalse(st["refund_A"]["claimed"])
            self.assertFalse(st["refund_B"]["claimed"])

            # Owner B refunds first, Owner A refunds second; identical-byte replay returns exact cached bytes
            ref_b_plan = cust.refund_plan("B", terms.recipient_spk_b)
            ref_a_plan = cust.refund_plan("A", terms.recipient_spk_a)
            calls_b = 0
            def _sign_b(_p: bytes) -> bytes:
                nonlocal calls_b
                calls_b += 1
                return b"mock-refund-b-bytes"

            cust.refund_b_store.generate_once(ref_b_plan, _sign_b, lambda _p, _a: True)
            art_b1 = cust.refund_b_store.release("broadcaster")
            art_b2 = cust.refund_b_store.release("broadcaster")
            self.assertEqual(art_b1, b"mock-refund-b-bytes")
            self.assertEqual(art_b1, art_b2)
            self.assertEqual(calls_b, 1)
            with self.assertRaises(CustodyError):
                cust.refund_b_store.release("unknown-audience")

            cust.refund_a_store.generate_once(ref_a_plan, lambda _p: b"mock-refund-a-bytes", lambda _p, _a: True)
            art_a = cust.refund_a_store.release("broadcaster")
            self.assertEqual(art_a, b"mock-refund-a-bytes")


class ReceiptAndIntegrityTests(unittest.TestCase):
    def test_regtest_split_collateral_receipt(self) -> None:
        p = HERE / "receipts" / "regtest_split_collateral.json"
        self.assertTrue(p.exists(), f"Missing {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        self.assertTrue(data["all_passed"])
        self.assertEqual(data["chain"], "regtest")
        self.assertFalse(data["networkactive"])
        self.assertEqual(data["core_version"], "/Satoshi:31.1.0/")
        self.assertEqual(data["upstream_pqsb_commit"], sc.UPSTREAM_PQSB_COMMIT)

        hyg = data["pool_hygiene"]
        self.assertEqual(hyg["total_contracts"], 7)
        self.assertEqual(hyg["total_fresh_disjoint_pools"], 28)
        self.assertFalse(hyg["multiple_disclosures_from_any_pool"])
        self.assertFalse(hyg["acp_0x81_enabled_in_custody"])

        # All 7 scenario entries (1, 2, 3, 4a, 4b, 5, 6) must have passed
        scens = data["scenarios"]
        self.assertEqual(len(scens), 7)
        for name, entry in scens.items():
            self.assertTrue(entry["passed"], f"Scenario failed: {name}")

        # Negative controls, both refund orders, races, reorg & identical-byte replay
        s1 = scens["scenario_1_atomic_settlement_altstack_74_8_6"]
        self.assertTrue(s1["cet_meta"]["bip143_parity"]["all_exact_match"])
        self.assertTrue(s1["negative_controls"]["all_negative_controls_passed"])
        self.assertTrue(s1["conflicting_outcome_b_refused_by_fence"])

        s2 = scens["scenario_2_offline_signer_refund_A_then_B"]
        self.assertEqual(s2["order"], "A_then_B")
        self.assertTrue(s2["settlement_signer_offline"])
        self.assertFalse(s2["fence_statuses"]["settlement"]["claimed"])

        s3 = scens["scenario_3_crashed_signer_refund_B_then_A"]
        self.assertEqual(s3["order"], "B_then_A")
        self.assertTrue(s3["settlement_crash_burned_fence"])
        self.assertTrue(s3["refund_fences_unclaimed_after_settlement_crash"])

        s4a = scens["scenario_4a_race_refund_invalidates_cet"]
        self.assertTrue(s4a["cached_cet_rejected_after_refund"])
        self.assertEqual(s4a["cached_cet_reject_reason"], "missing-inputs")

        s4b = scens["scenario_4b_race_cet_wins_post_expiry"]
        self.assertTrue(s4b["cached_cet_mined_after_expiry"])
        self.assertGreater(s4b["broadcast_height"], s4b["expiry_height"])
        self.assertTrue(s4b["subsequent_refund_A_rejected"])

        s5 = scens["scenario_5_reorg_and_identical_byte_replay"]
        self.assertTrue(s5["utxos_reopened_after_reorg"])
        self.assertTrue(s5["fence_refused_resign_after_reorg"])
        self.assertTrue(s5["replayed_bytes_identical"])
        self.assertEqual(s5["confirmations_after_replay"], 1)

        # Both CET and refund measured sizes recorded for both architectures
        meas = data["measured_transaction_sizes_and_costs"]
        self.assertEqual(len(meas), 4)
        kinds = {(m["architecture"], m["kind"]) for m in meas}
        self.assertEqual(
            kinds,
            {
                ("altstack", "atomic_two_input_cet"),
                ("altstack", "independent_owner_refund"),
                ("front_cosig", "atomic_two_input_cet"),
                ("front_cosig", "independent_owner_refund"),
            },
        )

    def test_acp_investigation_receipt(self) -> None:
        p = HERE / "receipts" / "acp_investigation.json"
        self.assertTrue(p.exists(), f"Missing {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        audit = data["upstream_compatibility_audit"]
        self.assertFalse(audit["upstream_supports_0x81_out_of_the_box"])
        self.assertTrue(audit["all_blockers_confirmed_in_pinned_source"])
        self.assertGreaterEqual(len(audit["blockers"]), 5)

        vt = data["synthetic_v1_v2_local_sequence_tests"]
        for key in ("tx_v1", "tx_v2"):
            self.assertTrue(vt[key]["bip143_0x01_parity_18_codeseps"])
            self.assertTrue(vt[key]["bip143_0x81_consensus_parity_both_inputs"])
            self.assertTrue(vt[key]["input0_digests_invariant_across_input1_sequence_search"])
            self.assertTrue(vt[key]["output_mutation_rejected_both_inputs"])
            self.assertTrue(vt[key]["core_mempool_allowed"])
            self.assertEqual(vt[key]["core_mined_confirmations"], 1)

        neg = data["negative_security_criterion_input_substitution"]
        self.assertEqual(neg["classification"], "NEGATIVE_SECURITY_CRITERION_NOT_OPTIMIZATION_SUCCESS")
        self.assertTrue(neg["original_cet_rejected_after_refund_b"])
        self.assertTrue(neg["vault_a_unmodified_0x81_witness_accepted_by_consensus"])
        self.assertTrue(neg["spliced_tx_accepted_by_core_mempool"])
        self.assertTrue(neg["vault_a_spent_after_vault_b_refunded"])
        self.assertTrue(neg["strict_exact_cet_atomicity_violated"])
        self.assertFalse(neg["enabled_in_custody"])

    def test_lean_proof_check_receipt(self) -> None:
        p = HERE / "receipts" / "lean_proof_check.txt"
        self.assertTrue(p.exists(), f"Missing {p}")
        txt = p.read_text(encoding="utf-8")
        self.assertIn("Lean (version 4.19.0", txt)
        self.assertNotIn("sorryAx", txt)
        expected_theorems = [
            "PqDlc03.cet_value_conservation",
            "PqDlc03.refund_a_conservation",
            "PqDlc03.refund_b_conservation",
            "PqDlc03.smoke_contract_valid",
            "PqDlc03.exact_cet_atomic",
            "PqDlc03.settlement_decision_immutable",
            "PqDlc03.identical_byte_replay",
            "PqDlc03.reorg_preserves_fences",
            "PqDlc03.settlement_ops_leave_refund_fences_untouched",
            "PqDlc03.crash_leaves_refund_fences_unclaimed",
            "PqDlc03.separate_refund_authority_A",
            "PqDlc03.separate_refund_authority_B",
            "PqDlc03.both_refund_orders_after_crash",
            "PqDlc03.prior_refund_blocks_exact_cet",
            "PqDlc03.post_expiry_cet_race_possible",
            "PqDlc03.acp_input_substitution_breaks_atomicity",
        ]
        for thm in expected_theorems:
            self.assertIn(f"'{thm}'", txt, f"Missing #print axioms output for {thm}")

    def test_top_level_receipt_and_sha256_manifest(self) -> None:
        rp = HERE / "receipt.json"
        self.assertTrue(rp.exists(), f"Missing {rp}")
        rec = json.loads(rp.read_text(encoding="utf-8"))
        self.assertEqual(rec["budget"]["cloud_spend_usd"], 0)
        self.assertLessEqual(rec["budget"]["total_cpu_regtest_seconds"], 1800)
        self.assertFalse(rec["custody_policy"]["production_custody_enabled"])
        self.assertFalse(rec["custody_policy"]["acp_0x81_enabled_in_custody"])

        # Verify SHA-256 of every listed deliverable file
        for rel, expected_sha in rec["deliverable_sha256"].items():
            fp = HERE / rel
            self.assertTrue(fp.exists(), f"Missing deliverable {rel}")
            actual = hashlib.sha256(fp.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_sha, f"SHA-256 mismatch for {rel}")

        # Verify bundle archive exists and is <= 100 MB
        bundle = HERE / "bundles" / "pq-dlc-03-bundle.tar.gz"
        self.assertTrue(bundle.exists(), "Missing reproducible bundle archive")
        self.assertLessEqual(bundle.stat().st_size, 100 * 1024 * 1024)

    def test_no_local_paths_or_secrets_in_pq_dlc_03(self) -> None:
        pat = re.compile(r"/home/|C:[/\\]Users|hf_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}|BEGIN [A-Z ]*PRIVATE KEY")
        for dp, dn, fn in os.walk(HERE):
            dn[:] = [d for d in dn if d != "__pycache__"]
            for f in fn:
                p = Path(dp) / f
                if p.name == "test_pq_dlc_03.py" or p.suffix in (".gz", ".tar", ".sqlite"):
                    continue
                txt = p.read_text(encoding="utf-8", errors="ignore")
                m = pat.search(txt)
                if m is not None:
                    self.fail(f"Disallowed local path/secret pattern {m.group(0)!r} in {p.relative_to(HERE)}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
