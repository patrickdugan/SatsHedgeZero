"""CPU tests for the custody integration and quantitative model."""
from concurrent.futures import ThreadPoolExecutor
import sys
import tempfile
from pathlib import Path
from threading import Event
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "pqsb_01"))
from capital import build, confirmation_quantile, frontier
from custody import CustodyError, IndependentFence, VaultBinding, digest
from reserve_manager import Registry


class Custody(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        directory = Path(temp.name)
        self.fence = IndependentFence.create(directory / "independent" / "fence.sqlite")
        self.registry = Registry.create(directory / "wallet", self.fence)
        self.bind = VaultBinding("01" * 32, "02" * 32, 0, "03" * 32, "04" * 32, "05" * 32)
        self.vault, _, _ = self.registry.enroll(self.bind, 100_000, bytes.fromhex("0020" + "03" * 32))
        self.template = b"synthetic verified transaction plan"
        self.instruction = dict(statement_sha256="06" * 32, template_sha256=digest(self.template),
                                deployment=self.bind.deployment, payout_sats=1000,
                                rollover_sats=98_000, fee_sats=1_000)

    def test_concurrent_requests_enter_only_one_signer(self):
        entered, complete = Event(), Event()

        def solve(_):
            entered.set()
            if not complete.wait(5):
                raise RuntimeError("test did not release the first signer")
            return b"immutable synthetic artifact"

        def validate(_, raw):
            return raw == b"immutable synthetic artifact"

        with ThreadPoolExecutor(max_workers=2) as pool:
            first = pool.submit(self.registry.authorize, self.bind.key_id, self.template, self.instruction, solve, validate)
            try:
                self.assertTrue(entered.wait(5))
                rival = pool.submit(self.registry.authorize, self.bind.key_id, self.template, self.instruction, solve, validate)
                with self.assertRaisesRegex(CustodyError, "already reserved"):
                    rival.result(5)
            finally:
                complete.set()
            artifact = first.result(5)
        self.assertEqual(digest(self.vault.release("broadcaster")), artifact)

    def test_crash_after_reservation_burns_and_invalid_terms_do_not(self):
        def crash(_):
            raise InterruptedError("simulated interruption")

        changed = dict(self.instruction, payout_sats=2000)
        with self.assertRaisesRegex(CustodyError, "does not conserve"):
            self.registry.authorize(self.bind.key_id, self.template, changed, crash, lambda *_: True)
        self.assertFalse(self.fence.status(self.bind)["claimed"])
        with self.assertRaises(InterruptedError):
            self.registry.authorize(self.bind.key_id, self.template, self.instruction, crash, lambda *_: True)
        reopened, _, _ = self.registry.open(self.bind.key_id)
        self.assertTrue(reopened.status()["key_burned"])
        with self.assertRaisesRegex(CustodyError, "no recoverable"):
            reopened.release("broadcaster")
        with self.assertRaisesRegex(CustodyError, "already reserved"):
            self.registry.authorize(self.bind.key_id, self.template, self.instruction, crash, lambda *_: True)


class Capital(unittest.TestCase):
    def test_confirmation_formula_and_frontier(self):
        import math
        self.assertAlmostEqual(confirmation_quantile(1, .995), -600 * math.log(.005), places=1)
        self.assertGreater(confirmation_quantile(2, .995), confirmation_quantile(1, .995))
        report = build()
        for scenario in report["scenarios"]:
            by_name = {row["profile"]: row for row in scenario["rows"]}
            self.assertIn("five_pins_85", by_name)
            self.assertGreater(by_name["reordered_95"]["classical_one_disclosure_bits"],
                               by_name["upstream_95"]["classical_one_disclosure_bits"])
            baseline = by_name["paper_80"]
            dominated = dict(baseline, profile="higher_fee", parent_fee_sats=baseline["parent_fee_sats"] + 1)
            self.assertEqual(frontier([baseline, dominated]), ["paper_80"])
            self.assertTrue(all(row["rtx5080_trials_per_second"] is None for row in scenario["rows"]))


if __name__ == "__main__":
    unittest.main()
