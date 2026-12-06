#!/usr/bin/env python3
"""Offline unit, contract-wide fence, receipt-integrity, Lean-axiom, and hygiene tests for PQ-DLC-04.

Runs cleanly via `python3 -m unittest discover -s research/pq_dlc_04 -p 'test_*.py' -v`
without requiring live bitcoind, OpenSSL >= 3.5, libbitcoinconsensus, Lean, or upstream PQSB.
"""
from __future__ import annotations

from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import unittest
from unittest import mock

HERE = Path(__file__).resolve().parent
RESEARCH = HERE.parent
for folder in (HERE, RESEARCH / "pq_dlc_03", RESEARCH / "pq_dlc_01", RESEARCH / "pqsb_01", RESEARCH / "pqsb_02"):
    if str(folder) not in sys.path:
        sys.path.insert(0, str(folder))

from custody import CustodyError
import net_transfer_settlement as nts
import policy as dlc01_policy


class _DummyVault:
    def __init__(self, script: bytes) -> None:
        self.script = script
        self.script_sha256 = hashlib.sha256(script).hexdigest()
        self.spk = b"\x00\x20" + hashlib.sha256(script).digest()


def _make_synthetic_terms(outcomes=None, dust_floor: int = nts.P2WSH_DUST_FLOOR_SATS):
    va = _DummyVault(b"\x51" * 32 + b"\x0a")
    vb = _DummyVault(b"\x51" * 32 + b"\x0b")
    oracle_keys = tuple(
        dlc01_policy.SPKI_PREFIX + hashlib.sha256(f"oracle-{i}".encode()).digest()
        for i in range(4)
    )
    spk_a = b"\x00\x20" + hashlib.sha256(b"recipient-A").digest()
    spk_b = b"\x00\x20" + hashlib.sha256(b"recipient-B").digest()
    if outcomes is None:
        outcomes = (("A", (90_000, 7_500)), ("B", (7_500, 90_000)), ("N", (48_750, 48_750)))
    terms = nts.NetTransferContractTerms(
        contract_label="unit-net-transfer",
        funding_txid="11" * 32,
        vout_a=0,
        vout_b=1,
        vault_a_script_sha256=va.script_sha256,
        vault_b_script_sha256=vb.script_sha256,
        genesis="22" * 32,
        event="33" * 32,
        collateral_a=50_000,
        collateral_b=50_000,
        fee_a=1_250,
        fee_b=1_250,
        maturity=120,
        expiry=140,
        script_a=spk_a,
        script_b=spk_b,
        outcomes=outcomes,
        oracle_keys=oracle_keys,
        dust_floor=dust_floor,
    )
    obs = nts.DualVaultObservation(
        height=125,
        genesis="22" * 32,
        txid="11" * 32,
        vout_a=0,
        amount_a=50_000,
        script_a_vault=va.spk,
        vout_b=1,
        amount_b=50_000,
        script_b_vault=vb.spk,
        confirmations=6,
        network="regtest",
    )
    return terms, va, vb, obs


def _fake_quorum(indices=(0, 1, 2)):
    return tuple((i, bytes([i + 1]) * 7856) for i in indices)


class NetTransferPolicyAndFenceTests(unittest.TestCase):
    def test_terms_decomposition_endpoint_and_dust_rejection(self) -> None:
        terms, va, vb, _ = _make_synthetic_terms(
            outcomes=(
                ("A", (90_000, 7_500)),
                ("B", (7_500, 90_000)),
                ("N", (48_750, 48_750)),
                ("ALL_A", (97_500, 0)),
            )
        )
        # Outcome A spends Vault B with 2 outputs (41250 -> A, 7500 -> B)
        self.assertEqual(terms.cet_outputs("A"), [(41_250, terms.script_a), (7_500, terms.script_b)])
        # Outcome B spends Vault A with 2 outputs (7500 -> A, 41250 -> B)
        self.assertEqual(terms.cet_outputs("B"), [(7_500, terms.script_a), (41_250, terms.script_b)])
        # Neutral requires zero CET outputs
        self.assertEqual(terms.cet_outputs("N"), [])
        self.assertTrue(terms.plan("N").startswith(nts.NEUTRAL_TAG))
        # Endpoint (97_500, 0) omits zero-valued B output -> 1 output only
        self.assertEqual(terms.cet_outputs("ALL_A"), [(48_750, terms.script_a)])

        # Per-output dust check: (97_171, 329) has B change = 329 < 330 P2WSH dust floor -> MUST reject!
        with self.assertRaises(ValueError):
            _make_synthetic_terms(outcomes=(("DUSTY", (97_171, 329)),), dust_floor=330)
        # 330 sat is at floor -> accepted
        t_ok, _, _, _ = _make_synthetic_terms(outcomes=(("AT_FLOOR", (97_170, 330)),), dust_floor=330)
        self.assertEqual(t_ok.cet_outputs("AT_FLOOR"), [(48_420, t_ok.script_a), (330, t_ok.script_b)])

        # Source scriptPubKey reuse as recipient rejected
        with self.assertRaises(ValueError):
            replace(terms, script_a=va.spk)
        # Duplicate oracle key rejected
        with self.assertRaises(ValueError):
            replace(terms, oracle_keys=(terms.oracle_keys[0],) * 4)

    def test_contract_wide_decision_fence_blocks_rival_claims_across_both_pools(self) -> None:
        """Explicit synthetic check: contract-wide decision fence blocks rival outcomes across Pool B and Pool A."""
        terms, va, vb, obs = _make_synthetic_terms()
        with tempfile.TemporaryDirectory(prefix="pqdlc04_fence_") as td:
            cust = nts.NetTransferCustody(Path(td), terms, va, vb)
            calls = {"A": 0, "B": 0}

            def _mock_signer(_plan: bytes, meta: dict) -> bytes:
                calls[meta["settlement_vault"]] += 1
                return f"signed-cet-{meta['outcome']}-{meta['settlement_vault']}".encode()

            with mock.patch.object(dlc01_policy, "verify_slh", return_value=True):
                # 1. Authorize Outcome A (targets Vault B settlement pool)
                art1, meta1 = cust.authorize_settlement(
                    "A", _fake_quorum((0, 1, 2)), obs, _mock_signer, lambda _p, _a, _m: True
                )
                self.assertEqual(meta1["settlement_vault"], "B")
                self.assertEqual(calls, {"A": 0, "B": 1})

                # 2. Rival Outcome B targets Vault A's DIFFERENT settlement pool -> MUST be blocked by contract-wide fence!
                with self.assertRaises(CustodyError):
                    cust.authorize_settlement(
                        "B", _fake_quorum((0, 2, 3)), obs, _mock_signer, lambda _p, _a, _m: True
                    )
                # 3. Rival Neutral also blocked; Pool A signer NEVER invoked!
                with self.assertRaises(CustodyError):
                    cust.authorize_settlement(
                        "N", _fake_quorum((1, 2, 3)), obs, _mock_signer, lambda _p, _a, _m: True
                    )
                self.assertEqual(calls, {"A": 0, "B": 1})

                # 4. Byte-identical replay returns exact cached artifact with 0 extra signer calls
                self.assertEqual(cust.replay_settlement("broadcaster"), art1)
                self.assertEqual(calls, {"A": 0, "B": 1})

                # 5. Independent owner refund fences remain completely unclaimed!
                st = cust.fence_statuses()
                self.assertTrue(st["contract_settlement"]["claimed"])
                self.assertFalse(st["refund_A"]["claimed"])
                self.assertFalse(st["refund_B"]["claimed"])

    def test_neutral_decision_and_crash_isolation_preserve_independent_refunds(self) -> None:
        terms, va, vb, obs = _make_synthetic_terms()
        with tempfile.TemporaryDirectory(prefix="pqdlc04_neutral_crash_") as td:
            # Part A: Neutral decision signs 0 CETs and blocks rival A/B on both pools
            cust_n = nts.NetTransferCustody(Path(td) / "neutral", terms, va, vb)
            signer_invoked = False

            def _should_not_sign(_p: bytes, _m: dict) -> bytes:
                nonlocal signer_invoked
                signer_invoked = True
                return b"nope"

            with mock.patch.object(dlc01_policy, "verify_slh", return_value=True):
                art_n, meta_n = cust_n.authorize_settlement(
                    "N", _fake_quorum((0, 1, 3)), obs, _should_not_sign, lambda _p, _a, _m: True
                )
                self.assertTrue(meta_n["neutral_no_cet_signed"])
                self.assertTrue(art_n.startswith(nts.NEUTRAL_TAG))
                self.assertFalse(signer_invoked)
                with self.assertRaises(CustodyError):
                    cust_n.authorize_settlement("A", _fake_quorum(), obs, _should_not_sign, lambda _p, _a, _m: True)
                with self.assertRaises(CustodyError):
                    cust_n.authorize_settlement("B", _fake_quorum(), obs, _should_not_sign, lambda _p, _a, _m: True)
                self.assertFalse(signer_invoked)

            # Part B: Settlement crash mid-claim burns contract fence but leaves BOTH refund fences unclaimed
            cust_c = nts.NetTransferCustody(Path(td) / "crash", terms, va, vb)
            with mock.patch.object(dlc01_policy, "verify_slh", return_value=True):
                with self.assertRaises(RuntimeError):
                    def _crash(_p: bytes, _m: dict) -> bytes:
                        raise RuntimeError("mid-claim crash")
                    cust_c.authorize_settlement("A", _fake_quorum(), obs, _crash, lambda _p, _a, _m: True)
                with self.assertRaises(CustodyError):
                    cust_c.authorize_settlement("B", _fake_quorum(), obs, _should_not_sign, lambda _p, _a, _m: True)
                with self.assertRaises(CustodyError):
                    cust_c.replay_settlement()

            st = cust_c.fence_statuses()
            self.assertTrue(st["contract_settlement"]["claimed"])
            self.assertIsNone(st["contract_settlement"]["artifact_sha256"])
            self.assertFalse(st["refund_A"]["claimed"])
            self.assertFalse(st["refund_B"]["claimed"])

            # Both owners independently fence & replay refunds
            cust_c.refund_b_store.generate_once(cust_c.refund_plan("B", terms.script_b), lambda _p: b"refB", lambda _p, _a: True)
            cust_c.refund_a_store.generate_once(cust_c.refund_plan("A", terms.script_a), lambda _p: b"refA", lambda _p, _a: True)
            self.assertEqual(cust_c.refund_b_store.release("broadcaster"), b"refB")
            self.assertEqual(cust_c.refund_a_store.release("broadcaster"), b"refA")
            with self.assertRaises(CustodyError):
                cust_c.refund_a_store.release("unknown-audience")


class ReceiptAndIntegrityTests(unittest.TestCase):
    def test_preflight_receipts(self) -> None:
        pt = (HERE / "receipts" / "preflight_tests.txt").read_text(encoding="utf-8")
        self.assertIn("Ran 10 tests", pt)
        self.assertIn("OK", pt)
        pm = json.loads((HERE / "receipts" / "preflight_model.json").read_text(encoding="utf-8"))
        self.assertEqual(pm["lifecycle"]["states"], 46)
        self.assertEqual(pm["lifecycle"]["edges"], 73)
        self.assertEqual(pm["lifecycle"]["max_transferred_vaults"], 1)

    def test_regtest_net_transfer_receipt(self) -> None:
        p = HERE / "receipts" / "regtest_net_transfer.json"
        self.assertTrue(p.exists(), f"Missing {p}")
        data = json.loads(p.read_text(encoding="utf-8"))
        self.assertTrue(data["all_passed"])
        self.assertEqual(data["chain"], "regtest")
        self.assertFalse(data["networkactive"])
        self.assertEqual(data["peer_connections"], 0)
        self.assertEqual(data["core_version"], "/Satoshi:31.1.0/")
        self.assertEqual(data["openssl"]["signature_algorithm"], "SLH-DSA-SHA2-128s")

        hyg = data["pool_hygiene"]
        self.assertEqual(hyg["total_contracts"], 11)
        self.assertEqual(hyg["total_fresh_disjoint_pools"], 44)
        self.assertFalse(hyg["multiple_disclosures_from_any_pool"])
        self.assertFalse(hyg["acp_0x81_used"])
        self.assertFalse(hyg["production_custody_enabled"])

        scens = data["scenarios"]
        self.assertEqual(len(scens), 10)
        for name, entry in scens.items():
            self.assertTrue(entry["passed"], f"Scenario failed: {name}")

        # Verify specific key assertions from EXECUTION_BUNDLE.md
        s1 = scens["scenario_1_outcome_A_altstack_and_negative_controls"]
        self.assertTrue(all(s1["pre_claim_negative_controls"].values()))
        self.assertTrue(all(s1["consensus_negative_controls"].values()))
        self.assertTrue(s1["conflicting_outcome_B_across_pool_A_blocked_by_contract_fence"])
        self.assertFalse(s1["pool_A_signer_invoked_on_conflict"])
        self.assertEqual(s1["realized_receipts"], {"A_sats": 90_000, "B_sats": 7_500, "total_fees_sats": 2_500})

        s3 = scens["scenario_3_neutral_outcome_zero_cets"]
        self.assertTrue(s3["neutral_no_cet_signed"])
        self.assertEqual(s3["pqsb_settlement_signer_calls"], 0)
        self.assertTrue(s3["neutral_decision_blocks_outcome_A"])
        self.assertTrue(s3["neutral_decision_blocks_outcome_B"])

        s4 = scens["scenario_4_endpoint_zero_omission_and_core_dust_policy"]
        self.assertEqual(s4["zero_output_omitted_payout_count"], 1)
        self.assertEqual(s4["per_output_dust_check"]["core_329_sat_p2wsh_rejected_reason"], "dust")
        self.assertTrue(s4["per_output_dust_check"]["core_330_sat_p2wsh_accepted"])

        s6b = scens["scenario_6b_loser_refund_before_transfer_cancels_cet"]
        self.assertEqual(s6b["cached_cet_reject_reason"], "missing-inputs")

        s7 = scens["scenario_7_reorg_and_identical_byte_replay"]
        self.assertTrue(s7["vault_B_reopened_after_reorg"])
        self.assertTrue(s7["replayed_bytes_identical"])
        self.assertEqual(s7["signer_calls_total"], 1)

        # PQ-DLC-03 comparison recorded for both architectures
        cmp3 = data["comparison_vs_pq_dlc_03"]
        self.assertIn("altstack", cmp3)
        self.assertIn("front_cosig", cmp3)

    def test_lean_proof_check_receipt(self) -> None:
        p = HERE / "receipts" / "lean_proof_check.txt"
        self.assertTrue(p.exists(), f"Missing {p}")
        txt = p.read_text(encoding="utf-8")
        self.assertIn("Lean (version 4.19.0", txt)
        self.assertNotIn("sorryAx", txt)
        self.assertNotIn("error:", txt)
        expected_theorems = [
            "PqDlc04.decompose_int_nonneg",
            "PqDlc04.decompose_vault_a_conservation",
            "PqDlc04.decompose_vault_b_conservation",
            "PqDlc04.decompose_global_payout_a",
            "PqDlc04.decompose_global_payout_b",
            "PqDlc04.decompose_global_fee_conservation",
            "PqDlc04.decompose_single_cross_owner_transfer",
            "PqDlc04.decompose_neutral_zero_transfers",
            "PqDlc04.decompose_endpoint_zero_omitted",
            "PqDlc04.example_50k_contract_verified",
            "PqDlc04.single_transfer_invariant",
            "PqDlc04.decision_fence_immutable",
            "PqDlc04.identical_byte_replay",
            "PqDlc04.reorg_preserves_all_fences",
            "PqDlc04.settlement_crash_leaves_refunds_unclaimed_and_available",
            "PqDlc04.winner_refund_preserves_loser_transfer",
            "PqDlc04.loser_refund_blocks_transfer",
            "PqDlc04.post_expiry_transfer_race_possible",
            "PqDlc04.separate_pool_fences_allow_double_transfer",
        ]
        for thm in expected_theorems:
            self.assertIn(f"'{thm}'", txt, f"Missing #print axioms output for {thm}")

    def test_top_level_receipt_and_bundle(self) -> None:
        rp = HERE / "receipt.json"
        self.assertTrue(rp.exists(), f"Missing {rp}")
        rec = json.loads(rp.read_text(encoding="utf-8"))
        self.assertEqual(rec["budget"]["cloud_spend_usd"], 0)
        self.assertLessEqual(rec["budget"]["total_cpu_regtest_seconds"], 1800)
        self.assertFalse(rec["custody_policy"]["production_custody_enabled"])
        self.assertFalse(rec["custody_policy"]["acp_0x81_used"])

        for rel, expected_sha in rec["deliverable_sha256"].items():
            fp = HERE / rel
            self.assertTrue(fp.exists(), f"Missing deliverable {rel}")
            actual = hashlib.sha256(fp.read_bytes()).hexdigest()
            self.assertEqual(actual, expected_sha, f"SHA-256 mismatch for {rel}")

        bundle = HERE / "bundles" / "pq-dlc-04-bundle.tar.gz"
        self.assertTrue(bundle.exists(), "Missing reproducible bundle archive")
        self.assertLessEqual(bundle.stat().st_size, 100 * 1024 * 1024)

    def test_no_local_paths_or_secrets_in_pq_dlc_04(self) -> None:
        pat = re.compile(r"/home/|C:[/\\]Users|hf_[A-Za-z0-9]{10,}|ghp_[A-Za-z0-9]{10,}|BEGIN [A-Z ]*PRIVATE KEY")
        for dp, dn, fn in os.walk(HERE):
            dn[:] = [d for d in dn if d != "__pycache__"]
            for f in fn:
                p = Path(dp) / f
                if p.name == "test_pq_dlc_04.py" or p.suffix in (".gz", ".tar", ".sqlite"):
                    continue
                txt = p.read_text(encoding="utf-8", errors="ignore")
                m = pat.search(txt)
                if m is not None:
                    self.fail(f"Disallowed local path/secret pattern {m.group(0)!r} in {p.relative_to(HERE)}")


if __name__ == "__main__":
    unittest.main(verbosity=2)
