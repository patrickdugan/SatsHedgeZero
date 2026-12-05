import tempfile
import unittest
from pathlib import Path
from agreement_reference import Acceptor, Coordinator, NoQuorum

class AgreementTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.nodes = tuple(Acceptor(str(i), self.root / str(i)) for i in range(4))

    def test_decision_recovery(self):
        a = Coordinator(self.nodes).decide("key", 1, b"A")
        restored = tuple(Acceptor(str(i), self.root / str(i)) for i in range(4))
        b = Coordinator(restored).decide("key", 2, b"B")
        self.assertEqual(a.value, b.value)
        self.assertGreaterEqual(len(b.voters), 3)

    def test_partial_accept_recovery(self):
        def interrupt(count):
            if count == 2:
                raise RuntimeError("crash")
        with self.assertRaises(RuntimeError):
            Coordinator(self.nodes).decide("key", 1, b"A", after_accept=interrupt)
        decision = Coordinator(self.nodes[::-1]).decide("key", 2, b"B")
        self.assertEqual(decision.value, b"A")

    def test_stale_view(self):
        Coordinator(self.nodes).decide("key", 3, b"A")
        with self.assertRaises(NoQuorum):
            Coordinator(self.nodes).decide("key", 2, b"B")

    def test_interleaving(self):
        newer = []
        def race():
            newer.append(Coordinator(self.nodes).decide("key", 2, b"B"))
        with self.assertRaises(NoQuorum):
            Coordinator(self.nodes).decide("key", 1, b"A", after_prepare=race)
        self.assertEqual(newer[0].value, b"B")

    def test_isolation(self):
        c = Coordinator(self.nodes)
        self.assertEqual(c.decide("key1", 1, b"A").value, b"A")
        self.assertEqual(c.decide("key2", 1, b"B").value, b"B")

    def test_byzantine_proposer_counterexample(self):
        # Direct accept calls bypass the required prepare-and-adopt rule.
        c = Coordinator(self.nodes)
        self.assertEqual(c.decide("key", 1, b"A").value, b"A")
        self.assertEqual(sum(r.accept("key", 2, b"B") is True for r in self.nodes), 4)
        self.assertEqual(c.decide("key", 3, b"A").value, b"B")

if __name__ == "__main__":
    unittest.main()
