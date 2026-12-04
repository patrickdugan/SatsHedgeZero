"""Adversarial lifecycle checks; these use synthetic bytes rather than signatures."""
import concurrent.futures
from dataclasses import replace
from pathlib import Path
import shutil
import sqlite3
import tempfile
import unittest
from unittest import mock

from custody import CustodyError, IndependentFence, VaultBinding, VaultStore, digest, required_child_fee


class CustodyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fence = IndependentFence.create(self.root / "separate" / "fence.sqlite")
        self.binding = VaultBinding("a" * 64, "b" * 64, 0, "c" * 64, "d" * 64, "e" * 64)
        self.path = self.root / "vault.sqlite"
        self.store = VaultStore.create(self.path, self.fence, self.binding)
        self.plan = b"synthetic-regtest-template: payout=95000, fee=5000"
        self.artifact = b"SYNTHETIC_SIGNED_ARTIFACT:" + self.plan
        self.calls = 0

    def signer(self, plan):
        self.calls += 1
        return b"SYNTHETIC_SIGNED_ARTIFACT:" + plan

    @staticmethod
    def validator(plan, artifact):
        return artifact == b"SYNTHETIC_SIGNED_ARTIFACT:" + plan

    def build(self):
        return self.store.generate_once(self.plan, self.signer, self.validator)

    def test_exact_rebroadcast_and_counterparty_delivery_consume_once(self):
        self.assertEqual(self.build(), digest(self.artifact))
        self.assertIsNone(self.store.status()["first_audience"])
        for audience in ["counterparty", "broadcaster", "watchtower", "broadcaster"]:
            self.assertEqual(self.store.release(audience), self.artifact)
        self.assertEqual(self.calls, 1)
        self.assertEqual(self.store.status()["first_audience"], "counterparty")

    def test_second_settlement_and_same_plan_regrind_are_blocked(self):
        self.build()
        for plan in [self.plan, b"alternative-CET", b"RBF-higher-fee", b"refund-after-timeout"]:
            with self.subTest(plan=plan), self.assertRaises(CustodyError):
                self.store.generate_once(plan, self.signer, self.validator)
        self.assertEqual(self.calls, 1)

    def test_parallel_signing_invokes_one_callback(self):
        def run(i):
            handle = VaultStore(self.path, self.fence, self.binding)
            try:
                handle.generate_once(self.plan + str(i).encode(), self.signer, self.validator)
                return True
            except CustodyError:
                return False
        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(run, range(8)))
        self.assertEqual(sum(results), 1)
        self.assertEqual(self.calls, 1)

    def test_signer_crash_burns_key_before_any_return(self):
        def failed(_):
            self.assertTrue(self.fence.status(self.binding)["claimed"])
            raise RuntimeError("simulated lost solver process")
        with self.assertRaises(RuntimeError):
            self.store.generate_once(self.plan, failed, self.validator)
        restarted = VaultStore(self.path, self.fence, self.binding)
        with self.assertRaises(CustodyError):
            restarted.generate_once(self.plan, self.signer, self.validator)
        with self.assertRaises(CustodyError):
            restarted.release("broadcaster")
        self.assertEqual(self.calls, 0)

    def test_cache_seal_gap_recovers_existing_bytes_only(self):
        original = self.fence.seal
        with mock.patch.object(self.fence, "seal", side_effect=OSError("simulated fsync outage")):
            with self.assertRaises(OSError):
                self.build()
        with self.assertRaises(CustodyError):
            self.store.release("counterparty")
        self.assertEqual(self.store.resume_seal(), digest(self.artifact))
        self.assertEqual(self.store.release("broadcaster"), self.artifact)
        self.assertEqual(self.calls, 1)
        self.assertEqual(self.fence.seal, original)

    def test_reject_invalid_signer_result_without_new_signature(self):
        with self.assertRaises(CustodyError):
            self.store.generate_once(self.plan, lambda _: b"wrong-transaction", self.validator)
        with self.assertRaises(CustodyError):
            self.build()
        self.assertTrue(self.fence.status(self.binding)["claimed"])

    def test_validator_truthy_value_does_not_authorize_release(self):
        with self.assertRaises(CustodyError):
            self.store.generate_once(self.plan, self.signer, lambda _p, _a: "passes")
        with self.assertRaises(CustodyError):
            self.store.release("broadcaster")

    def test_old_vault_backup_detected_by_separate_fence(self):
        backup = self.root / "old-vault.sqlite"
        shutil.copyfile(self.path, backup)
        self.build()
        self.store.release("counterparty")
        shutil.copyfile(backup, self.path)
        restored = VaultStore(self.path, self.fence, self.binding)
        with self.assertRaises(CustodyError):
            restored.status()
        with self.assertRaises(CustodyError):
            restored.generate_once(self.plan, self.signer, self.validator)
        self.assertEqual(self.calls, 1)
        self.assertEqual(self.fence.status(self.binding)["first_audience"], "counterparty")

    def test_cached_bytes_corruption_rejected(self):
        self.build()
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE vault SET artifact=?", (b"modified",))
        with self.assertRaises(CustodyError):
            self.store.release("broadcaster")

    def test_self_consistent_artifact_substitution_rejected_by_fence(self):
        self.build()
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE vault SET artifact=?,artifact_hash=?", (b"modified", digest(b"modified")))
        with self.assertRaises(CustodyError):
            self.store.release("broadcaster")
        with self.assertRaises(CustodyError):
            self.store.resume_seal()

    def test_second_funding_outpoint_cannot_reenroll_same_ots_key(self):
        for binding in [self.binding, replace(self.binding, funding_vout=1)]:
            with self.assertRaises(CustodyError):
                VaultStore.create(self.root / f"reuse-{binding.funding_vout}.sqlite", self.fence, binding)

    def test_binding_substitution_rejected_before_callback(self):
        altered = [replace(self.binding, funding_vout=2),
                   replace(self.binding, deployment="f" * 64),
                   replace(self.binding, witness_script_sha256="f" * 64),
                   replace(self.binding, key_id="f" * 64)]
        for binding in altered:
            with self.subTest(binding=binding), self.assertRaises(CustodyError):
                VaultStore(self.path, self.fence, binding).generate_once(self.plan, self.signer, self.validator)
        self.assertEqual(self.calls, 0)

    def test_confirmation_reorg_keeps_burn_and_original_artifact(self):
        artifact_hash = self.build()
        self.store.release("broadcaster")
        self.store.observe_confirmation(artifact_hash, 200)
        self.assertEqual(self.store.status()["confirmed_height"], 200)
        self.store.observe_reorg()
        self.assertIsNone(self.store.status()["confirmed_height"])
        self.assertTrue(self.store.status()["key_burned"])
        self.assertEqual(self.store.release("broadcaster"), self.artifact)
        with self.assertRaises(CustodyError):
            self.build()

    def test_false_confirmation_and_invalid_heights_rejected(self):
        artifact_hash = self.build()
        with self.assertRaises(CustodyError):
            self.store.observe_confirmation(artifact_hash, 100)
        self.store.release("broadcaster")
        with self.assertRaises(CustodyError):
            self.store.observe_confirmation("0" * 64, 100)
        for height in [0, -1, True, 2**32, 1.5]:
            with self.subTest(height=height), self.assertRaises(CustodyError):
                self.store.observe_confirmation(artifact_hash, height)

    def test_malformed_sqlite_confirmation_fails_closed(self):
        self.build()
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE vault SET confirmed_height=1.5")
        with self.assertRaises(CustodyError):
            self.store.release("broadcaster")

    def test_missing_store_cannot_reset_signing(self):
        self.build()
        self.path.unlink()
        with self.assertRaises(CustodyError):
            VaultStore(self.path, self.fence, self.binding).generate_once(self.plan, self.signer, self.validator)
        self.assertFalse(self.path.exists())
        self.assertEqual(self.calls, 1)

    def test_mainnet_and_malformed_binding_rejected(self):
        for changes in [{"network": "mainnet"}, {"funding_vout": True},
                        {"funding_vout": -1}, {"key_id": "bad"}]:
            with self.subTest(changes=changes), self.assertRaises(CustodyError):
                replace(self.binding, **changes)

    def test_invalid_audience_does_not_mark_exposed(self):
        self.build()
        with self.assertRaises(CustodyError):
            self.store.release("unrecognized")
        self.assertIsNone(self.store.status()["first_audience"])

    def test_cpfp_changes_child_fee_and_replays_exact_parent(self):
        self.build()
        before = self.store.release("broadcaster")
        child_fee = required_child_fee(1103, 1103, 150, 5000)
        self.assertEqual(child_fee, 5162)
        self.assertGreaterEqual((1103 + child_fee) * 1000, 5000 * (1103 + 150))
        self.assertEqual(self.store.release("broadcaster"), before)
        self.assertEqual(self.calls, 1)

    def test_fee_rounding_and_invalid_units(self):
        self.assertEqual(required_child_fee(100, 0, 101, 1001), 202)
        self.assertEqual(required_child_fee(100, 1000, 100, 1000), 0)
        for args in [(100, 1, 0, 1000), (100, -1, 150, 1000),
                     (True, 1, 150, 1000), (100, 1, 150, 1.5)]:
            with self.subTest(args=args), self.assertRaises(CustodyError):
                required_child_fee(*args)


if __name__ == "__main__":
    unittest.main()
