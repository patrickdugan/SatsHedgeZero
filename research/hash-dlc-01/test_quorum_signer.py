import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from durable_signer import ReservationAuthority, DurableSigner
from quorum_signer import Replica, QuorumAuthority, QuorumUnavailable
from hash_dlc import verify

class Equivocator:
    def reserve(self, kid, message):
        pass

class Offline:
    def reserve(self, kid, message):
        raise OSError("offline")

class QuorumTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.replicas = tuple(Replica(str(i), ReservationAuthority(self.root / str(i))) for i in range(4))
        self.seed = bytes(32)  # public test fixture

    def authority(self, replicas=None):
        return QuorumAuthority(self.replicas if replicas is None else replicas, 3, 1)

    def test_one_rollback(self):
        a = DurableSigner(self.seed, self.authority())
        sig = a.sign(b"A")
        restored = (Replica("0", ReservationAuthority(self.root / "fresh")),) + self.replicas[1:]
        b = DurableSigner(self.seed, self.authority(restored))
        self.assertEqual(sig, b.sign(b"A"))
        with self.assertRaises(QuorumUnavailable):
            b.sign(b"B")

    def test_rollback_then_conflict_can_block_recovery(self):
        DurableSigner(self.seed, self.authority()).sign(b"A")
        restored = (Replica("0", ReservationAuthority(self.root / "fresh")),) + self.replicas[1:]
        b = DurableSigner(self.seed, self.authority(restored))
        # The rolled-back replica and previously unused replica lock B.
        # Neither outcome can now reach quorum; safety survives, liveness fails.
        for msg in (b"B", b"A"):
            with self.assertRaises(QuorumUnavailable):
                b.sign(msg)

    def test_one_offline(self):
        r = (Replica("0", Offline()),) + self.replicas[1:]
        s = DurableSigner(self.seed, self.authority(r))
        self.assertTrue(verify(s.public, b"A", s.sign(b"A")))

    def test_equivocation(self):
        r = (Replica("0", Equivocator()),) + self.replicas[1:]
        a = DurableSigner(self.seed, self.authority(r))
        a.sign(b"A")
        with self.assertRaises(QuorumUnavailable):
            DurableSigner(self.seed, self.authority(r[::-1])).sign(b"B")

    def test_split_lock_deadlock(self):
        for i, r in enumerate(self.replicas):
            r.authority.reserve("key", b"A" if i < 2 else b"B")
        for msg in (b"A", b"B"):
            with self.assertRaises(QuorumUnavailable):
                self.authority().reserve("key", msg)

    def test_two_equivocators_counterexample(self):
        r = (Replica("0", Equivocator()), Replica("1", Equivocator())) + self.replicas[2:]
        a = DurableSigner(self.seed, self.authority(r))
        b = DurableSigner(self.seed, self.authority(r[:2] + r[2:][::-1]))
        self.assertTrue(verify(a.public, b"A", a.sign(b"A")))
        self.assertTrue(verify(b.public, b"B", b.sign(b"B")))

    def test_concurrent_requests(self):
        def attempt(i):
            s = DurableSigner(self.seed, self.authority(self.replicas if i % 2 else self.replicas[::-1]))
            msg = b"A" if i % 2 else b"B"
            try:
                return msg, s.sign(msg)
            except QuorumUnavailable:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = [r for r in pool.map(attempt, range(8)) if r]
        self.assertLessEqual(len({r[0] for r in results}), 1)

    def test_unsafe_membership(self):
        with self.assertRaises(ValueError):
            QuorumAuthority(self.replicas, 2, 1)
        with self.assertRaises(ValueError):
            self.authority(self.replicas[:3] + self.replicas[:1])

if __name__ == "__main__":
    unittest.main()
