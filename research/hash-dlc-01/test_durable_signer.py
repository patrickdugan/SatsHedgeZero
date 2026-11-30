import tempfile
import unittest
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from durable_signer import DurableSigner, ReservationAuthority
from hash_dlc import verify

class DurableTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "authority.sqlite"
        self.seed = bytes(32)  # public fixture only

    def signer(self):
        return DurableSigner(self.seed, ReservationAuthority(self.path))

    def test_restart(self):
        first = self.signer()
        sig = first.sign(b"outcome A")
        restored = self.signer()
        self.assertEqual(sig, restored.sign(b"outcome A"))
        self.assertTrue(verify(restored.public, b"outcome A", sig))
        with self.assertRaises(ValueError):
            restored.sign(b"outcome B")

    def test_crash_after_commit(self):
        def crash():
            raise RuntimeError("simulated interruption before release")
        with self.assertRaises(RuntimeError):
            self.signer().sign(b"A", after_reserve=crash)
        restored = self.signer()
        with self.assertRaises(ValueError):
            restored.sign(b"B")
        self.assertTrue(verify(restored.public, b"A", restored.sign(b"A")))

    def test_concurrent_conflict(self):
        signers = [self.signer() for _ in range(8)]
        def attempt(pair):
            i, signer = pair
            msg = b"A" if i % 2 else b"B"
            try:
                return msg, signer.sign(msg)
            except ValueError:
                return None
        with ThreadPoolExecutor(max_workers=8) as pool:
            results = [r for r in pool.map(attempt, enumerate(signers)) if r]
        self.assertEqual(len(results), 4)
        self.assertEqual(len({r[0] for r in results}), 1)
        self.assertTrue(all(verify(signers[0].public, m, s) for m,s in results))

    def test_authority_rollback_limit(self):
        first = self.signer()
        first.sign(b"A")
        other = DurableSigner(self.seed, ReservationAuthority(self.path.with_name("fresh.sqlite")))
        # Different authorities can authorize conflicting messages: explicit trust boundary.
        self.assertTrue(verify(first.public, b"B", other.sign(b"B")))

if __name__ == "__main__":
    unittest.main()
