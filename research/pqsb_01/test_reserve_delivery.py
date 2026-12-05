"""Delivery failure/recovery checks using canonical synthetic transaction bytes.

These tests exercise persistence and observer behavior. Consensus and genuine
PQSB witnesses are exercised separately by run_delivery_regtest.py.
"""
import concurrent.futures
import hashlib
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest

from custody import CustodyError, IndependentFence, VaultBinding, VaultStore, digest
from reserve_delivery import DeliveryBusy, DeliveryError, DeliveryStore, SnapshotChanged, bitcoin_txid


def synthetic_transaction(witness=b"public-opening"):
    version = (2).to_bytes(4, "little")
    inputs = b"\x01" + bytes.fromhex("b" * 64)[::-1] + b"\0" * 4 + b"\x00" + b"\xfd\xff\xff\xff"
    outputs = b"\x01" + (98_000).to_bytes(8, "little") + b"\x01\x51"
    locktime = b"\0" * 4
    base = version + inputs + outputs + locktime
    raw = version + b"\x00\x01" + inputs + outputs + b"\x01" + bytes([len(witness)]) + witness + locktime
    return raw, base


class FakeNode:
    def __init__(self, genesis):
        self.genesis = genesis
        self.chain = [genesis]
        self.blocks = {genesis: {"hash": genesis, "height": 0, "tx": []}}
        self.mempool = {}
        self.transactions = {}
        self.sent = []
        self.send_behavior = "normal"
        self.network = "regtest"
        self.before_send = None
        self.block_hook = None
        self.raw_hook = None
        self.rpc_fault = None
        self.serial = 0
        for _ in range(3):
            self.mine([])

    def mine(self, txids=None):
        if txids is None:
            txids = list(self.mempool)
        self.serial += 1
        blockhash = digest(f"fake-block:{self.serial}:{self.chain[-1]}".encode())
        block = {"hash": blockhash, "height": len(self.chain), "previousblockhash": self.chain[-1], "tx": list(txids)}
        self.blocks[blockhash] = block
        self.chain.append(blockhash)
        for txid in txids:
            self.mempool.pop(txid, None)
        return blockhash

    def detach_tip(self, return_to_mempool=True):
        old = self.chain.pop()
        if return_to_mempool:
            for txid in self.blocks[old]["tx"]:
                self.mempool[txid] = self.transactions[txid]
        return old

    def call(self, method, *args):
        if self.rpc_fault == method:
            raise TimeoutError("simulated observation RPC outage")
        if method == "getblockchaininfo":
            return {"chain": self.network, "blocks": len(self.chain) - 1, "bestblockhash": self.chain[-1]}
        if method == "getblockhash":
            return self.genesis if args[0] == 0 else self.chain[args[0]]
        if method == "getrawmempool":
            return list(self.mempool)
        if method == "getblock":
            block = dict(self.blocks[args[0]])
            if self.block_hook:
                self.block_hook()
            return block
        if method == "getrawtransaction":
            txid = args[0]
            if len(args) == 3:
                blockhash = args[2]
                if txid not in self.blocks[blockhash]["tx"]:
                    raise RuntimeError("transaction absent from named block")
                result = {"txid": txid, "hex": self.transactions[txid].hex(), "blockhash": blockhash,
                          "confirmations": len(self.chain) - self.blocks[blockhash]["height"] if blockhash in self.chain else -1}
            else:
                result = {"txid": txid, "hex": self.mempool[txid].hex()}
            return self.raw_hook(result) if self.raw_hook else result
        if method == "sendrawtransaction":
            if self.before_send:
                self.before_send()
            raw = bytes.fromhex(args[0])
            txid = bitcoin_txid(raw)
            self.sent.append(raw)
            if self.send_behavior == "unaccepted_timeout":
                raise TimeoutError("reply never arrived, no acceptance")
            self.transactions[txid] = raw
            self.mempool[txid] = raw
            if self.send_behavior == "accepted_timeout":
                raise TimeoutError("node accepted bytes, reply was lost")
            if self.send_behavior == "process_death":
                raise KeyboardInterrupt("simulated process death after node acceptance")
            if self.send_behavior == "wrong_txid":
                return "f" * 64
            return txid
        raise AssertionError(f"unexpected fake RPC {method}")


class DeliveryTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.binding = VaultBinding("a" * 64, "b" * 64, 0, "c" * 64, "d" * 64, "e" * 64)
        self.fence = IndependentFence.create(self.root / "independent" / "fence.sqlite")
        self.vault = VaultStore.create(self.root / "vault.sqlite", self.fence, self.binding)
        self.raw, self.base = synthetic_transaction()
        self.txid = bitcoin_txid(self.raw)
        self.signer_calls = 0

        def sign(_template):
            self.signer_calls += 1
            return self.raw

        self.vault.generate_once(self.base, sign, lambda plan, raw: plan == self.base and raw == self.raw)
        self.path = self.root / "outbox.sqlite"
        self.store = DeliveryStore.create(self.path, self.vault, expected_txid=self.txid)
        self.node = FakeNode(self.binding.chain_genesis)

    def reopen(self, **kwargs):
        fence = IndependentFence(self.root / "independent" / "fence.sqlite")
        vault = VaultStore(self.root / "vault.sqlite", fence, self.binding)
        return DeliveryStore(self.path, vault, **kwargs)

    def assert_burned(self):
        self.assertEqual(self.signer_calls, 1)
        self.assertTrue(self.fence.status(self.binding)["claimed"])
        self.assertEqual(self.fence.status(self.binding)["artifact_sha256"], digest(self.raw))
        with self.assertRaises(CustodyError):
            self.vault.generate_once(self.base, lambda _p: self.raw, lambda _p, _a: True)

    def test_framing_txid_excludes_witness_and_rejects_malformed_bytes(self):
        expected = hashlib.sha256(hashlib.sha256(self.base).digest()).digest()[::-1].hex()
        self.assertEqual(bitcoin_txid(self.raw), expected)
        self.assertEqual(bitcoin_txid(self.base), expected)
        changed, _ = synthetic_transaction(b"different-public-opening")
        self.assertEqual(bitcoin_txid(changed), expected)
        for malformed in [self.raw[:-1], self.raw + b"x", self.raw[:5] + b"\x03" + self.raw[6:],
                          self.base[:4] + b"\xfd\x01\x00" + self.base[5:], b"synthetic"]:
            with self.subTest(malformed=malformed), self.assertRaises(DeliveryError):
                bitcoin_txid(malformed)

    def test_attempt_is_committed_before_rpc_and_exact_bytes_are_submitted(self):
        def inspect_attempt():
            state = self.reopen().status()
            self.assertEqual(state["state"], "attempting")
            self.assertEqual(state["attempts"], 1)
            self.assertEqual(state["events"][-1]["kind"], "send_attempted")
            self.assertEqual(self.fence.status(self.binding)["first_audience"], "broadcaster")
        self.node.before_send = inspect_attempt
        self.assertEqual(self.store.broadcast(self.node)["state"], "submitted")
        self.assertEqual(self.node.sent, [self.raw])
        self.assert_burned()

    def test_timeout_after_acceptance_reopen_reconciles_without_duplicate_send(self):
        self.node.send_behavior = "accepted_timeout"
        self.assertEqual(self.store.broadcast(self.node)["state"], "unknown")
        reopened = self.reopen()
        self.assertEqual(reopened.status()["last_error"], "TimeoutError")
        self.assertEqual(reopened.broadcast(self.node)["state"], "mempool")
        self.assertEqual(self.node.sent, [self.raw])
        self.assertEqual(reopened.status()["attempts"], 1)
        self.assert_burned()

    def test_timeout_without_acceptance_reconciles_then_retries_identical_bytes(self):
        self.node.send_behavior = "unaccepted_timeout"
        self.assertEqual(self.store.broadcast(self.node)["state"], "unknown")
        self.node.send_behavior = "normal"
        reopened = self.reopen()
        self.assertEqual(reopened.broadcast(self.node)["state"], "submitted")
        self.assertEqual(self.node.sent, [self.raw, self.raw])
        self.assertEqual(reopened.status()["attempts"], 2)
        self.assertTrue(any(event["kind"] == "reconciled" for event in reopened.status()["events"]))
        self.assert_burned()

    def test_process_death_leaves_attempting_and_reopen_recovers_by_txid(self):
        self.node.send_behavior = "process_death"
        with self.assertRaises(KeyboardInterrupt):
            self.store.broadcast(self.node)
        self.assertEqual(self.reopen().status()["state"], "attempting")
        self.assertEqual(self.reopen().reconcile(self.node)["state"], "mempool")
        self.assertEqual(len(self.node.sent), 1)
        self.assert_burned()

    def test_same_height_reorg_detaches_hash_and_preserves_one_use_fence(self):
        self.store.broadcast(self.node)
        first = self.node.mine()
        confirmed = self.store.reconcile(self.node)
        self.assertEqual(confirmed["confirmation"], {"height": 4, "blockhash": first})
        self.assertEqual(self.vault.status()["confirmed_height"], 4)
        self.node.detach_tip(return_to_mempool=False)
        replacement = self.node.mine([])
        self.assertNotEqual(first, replacement)
        reopened = self.reopen()
        result = reopened.reconcile(self.node)
        self.assertEqual(result["state"], "missing")
        self.assertIsNone(result["confirmation"])
        self.assertEqual(result["tip"], {"height": 4, "blockhash": replacement})
        self.assertIsNone(self.vault.status()["confirmed_height"])
        self.assertIn(first, result["events"][-1]["detail"])
        self.assertEqual(reopened.broadcast(self.node)["state"], "submitted")
        self.assertEqual(self.node.sent, [self.raw, self.raw])
        self.assert_burned()

    def test_same_height_reorg_reconfirmation_records_new_block_identity(self):
        self.store.broadcast(self.node)
        first = self.node.mine()
        self.store.reconcile(self.node)
        self.node.detach_tip()
        second = self.node.mine()
        state = self.reopen().reconcile(self.node)
        self.assertEqual(state["confirmation"], {"height": 4, "blockhash": second})
        self.assertIn(first, state["events"][-1]["detail"])
        self.assertTrue(any(event["kind"] == "reorg_observed" for event in self.vault.status()["events"]))
        self.assert_burned()

    def test_block_snapshot_moving_mid_observation_does_not_report_missing(self):
        self.node.send_behavior = "unaccepted_timeout"
        self.store.broadcast(self.node)

        def move_tip_once():
            self.node.block_hook = None
            self.node.mine([])
        self.node.block_hook = move_tip_once
        with self.assertRaises(SnapshotChanged):
            self.store.reconcile(self.node)
        self.assertEqual(self.store.status()["state"], "unknown")
        self.assertEqual(len(self.node.sent), 1)

    def test_node_network_or_genesis_mismatch_prevents_send(self):
        self.node.network = "main"
        with self.assertRaises(DeliveryError):
            self.store.broadcast(self.node)
        self.node.network = "regtest"
        self.node.genesis = "f" * 64
        with self.assertRaises(DeliveryError):
            self.store.broadcast(self.node)
        self.assertEqual(self.store.status()["state"], "queued")
        self.assertEqual(self.node.sent, [])

    def test_send_returning_wrong_txid_stays_unknown_until_reconciled(self):
        self.node.send_behavior = "wrong_txid"
        with self.assertRaises(DeliveryError):
            self.store.broadcast(self.node)
        self.assertEqual(self.store.status()["state"], "unknown")
        self.assertEqual(self.store.status()["last_error"], "mismatched_txid")
        self.assertEqual(self.store.reconcile(self.node)["state"], "mempool")
        self.assertEqual(len(self.node.sent), 1)

    def test_observer_rejects_txid_substitution_and_witness_mutation(self):
        self.store.broadcast(self.node)
        for change in [lambda result: {**result, "txid": "f" * 64},
                       lambda result: {**result, "hex": synthetic_transaction(b"mutated")[0].hex()}]:
            self.node.raw_hook = change
            with self.subTest(change=change), self.assertRaises(DeliveryError):
                self.store.reconcile(self.node)
        self.assertEqual(self.store.status()["state"], "submitted")
        self.assert_burned()

    def test_observation_error_keeps_ambiguous_state_and_prevents_retry(self):
        self.node.send_behavior = "unaccepted_timeout"
        self.store.broadcast(self.node)
        self.node.rpc_fault = "getblock"
        with self.assertRaises(TimeoutError):
            self.reopen().broadcast(self.node)
        self.assertEqual(self.store.status()["state"], "unknown")
        self.assertEqual(len(self.node.sent), 1)

    def test_scan_bound_is_an_error_and_never_proof_of_absence(self):
        self.node.send_behavior = "unaccepted_timeout"
        self.store.broadcast(self.node)
        with self.assertRaisesRegex(DeliveryError, "block-scan bound"):
            self.reopen(max_scan_blocks=2).broadcast(self.node)
        self.assertEqual(self.store.status()["state"], "unknown")
        self.assertEqual(len(self.node.sent), 1)

    def test_concurrent_workers_allow_one_live_submission(self):
        started, finish = threading.Event(), threading.Event()

        def pause_send():
            started.set()
            if not finish.wait(timeout=5):
                raise AssertionError("test worker did not release RPC")
        self.node.before_send = pause_send
        with concurrent.futures.ThreadPoolExecutor(max_workers=2) as executor:
            first = executor.submit(self.store.broadcast, self.node)
            self.assertTrue(started.wait(timeout=5))
            try:
                with self.assertRaises(DeliveryBusy):
                    self.reopen().broadcast(self.node)
                with self.assertRaises(DeliveryBusy):
                    self.reopen().reconcile(self.node)
            finally:
                finish.set()
            self.assertEqual(first.result(timeout=5)["state"], "submitted")
        self.assertEqual(self.node.sent, [self.raw])
        self.assert_burned()

    def test_corrupted_outbox_bytes_txid_or_block_metadata_fail_closed(self):
        for field, value in [("artifact", self.raw + b"x"), ("txid", "f" * 64),
                             ("confirmation_height", 4), ("tip_blockhash", "e" * 64),
                             ("state", "confirmed")]:
            with self.subTest(field=field):
                with sqlite3.connect(self.path) as db:
                    original = db.execute("SELECT " + field + " FROM delivery").fetchone()[0]
                    db.execute("UPDATE delivery SET " + field + "=?", (value,))
                with self.assertRaises(CustodyError):
                    self.reopen().broadcast(self.node)
                with sqlite3.connect(self.path) as db:
                    db.execute("UPDATE delivery SET " + field + "=?", (original,))
        self.assertEqual(self.node.sent, [])

    def test_missing_stores_and_invalid_expectation_cannot_reset_delivery(self):
        with self.assertRaises(CustodyError):
            DeliveryStore.create(self.root / "wrong.sqlite", self.vault, expected_txid="f" * 64)
        self.assertFalse((self.root / "wrong.sqlite").exists())
        missing = DeliveryStore(self.root / "missing.sqlite", self.vault)
        with self.assertRaises(CustodyError):
            missing.broadcast(self.node)
        self.assertFalse(missing.path.exists())
        with self.assertRaises(CustodyError):
            DeliveryStore(self.vault.path, self.vault)
        with self.assertRaises(CustodyError):
            DeliveryStore(self.fence.path, self.vault)

    def test_independent_fence_corruption_stops_replay(self):
        with sqlite3.connect(self.fence.path) as db:
            db.execute("UPDATE keys SET artifact=?", ("f" * 64,))
        with self.assertRaises(CustodyError):
            self.store.broadcast(self.node)
        self.assertEqual(self.node.sent, [])

    def test_unrelated_same_height_tip_change_preserves_confirmed_ancestor(self):
        self.store.broadcast(self.node)
        ancestor = self.node.mine()
        self.node.mine([])
        self.store.reconcile(self.node)
        self.node.detach_tip()
        replacement = self.node.mine([])
        result = self.store.reconcile(self.node)
        self.assertEqual(result["confirmation"], {"height": 4, "blockhash": ancestor})
        self.assertEqual(result["tip"], {"height": 5, "blockhash": replacement})
        self.assertEqual(sum(event["kind"] == "reorg_observed" for event in self.vault.status()["events"]), 0)


if __name__ == "__main__":
    unittest.main()
