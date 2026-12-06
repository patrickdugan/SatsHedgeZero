"""CPU evidence for the persistent worker's unchanged CUDA candidate kernel."""
from __future__ import annotations

import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from persistent_nonce import PersistentWorker, build, invoke
from accelerated_nonce import invoke as fresh_invoke, job_bytes
import kernel_parity
from pinned_source import snapshot


class PersistentNonceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        source = os.environ.get("PQSB_SOURCE")
        if source is None:
            raise unittest.SkipTest("PQSB_SOURCE must name the pinned Espresso checkout")
        cls.temp = tempfile.TemporaryDirectory(prefix="pq04-worker-tests-")
        cls.root = Path(cls.temp.name)
        cls.worker_binary = cls.root / "worker"
        cls.baseline_binary = cls.root / "baseline"
        cls.build_worker = build(Path(source), "cpu", cls.worker_binary)
        cls.build_baseline = build(Path(source), "cpu", cls.baseline_binary, persistent=False)
        cls.source_context = snapshot(Path(source))
        cls.source_context.__enter__()
        lock = kernel_parity.public_lock(14, 2, 1, "persistent-repeated")
        tx, _ = kernel_parity.fixture_tx("p2wpkh", "persistent-repeated")
        cls.job = job_bytes(lock, tx, 100_000)

    @classmethod
    def tearDownClass(cls):
        cls.source_context.__exit__(None, None, None)
        cls.temp.cleanup()

    def test_independent_full_transaction_oracle(self):
        # Every candidate is checked from full BIP143 serialization in Python.
        # Digest probes include all-zero/all-ones nonce vectors and 1..4 blocks.
        cases = ((14, 2, 1, "nonce_only"), (14, 2, 1, "p2wpkh"),
                 (14, 3, 1, "three_blocks"), (14, 2, 1, "four_blocks_boundary"),
                 (81, 10, 1, "p2wpkh"))
        with patch.object(kernel_parity, "invoke", invoke):
            self.oracle_rows = [kernel_parity.run_case(self.worker_binary, *case, 4096, 2)
                                for case in cases]
        self.assertEqual(sum(row["tested_nonce_count"] for row in self.oracle_rows), 20480)
        self.assertTrue(all(row["full_candidate_sets_equal"] for row in self.oracle_rows))
        self.assertTrue(all(row["kernel_timing"]["backend"] == "cpu" for row in self.oracle_rows))

    def test_repeated_batches_match_fresh_process_and_reset_counters(self):
        samples = kernel_parity.public_nonces("repeat-worker", 4096)
        baseline = fresh_invoke(self.baseline_binary, self.job, samples, probes=64)
        with PersistentWorker(self.worker_binary, self.job, max_count=4096) as worker:
            for number in range(1, 4):
                hits, digests, done = worker.invoke(samples, probes=64 if number != 2 else 0)
                self.assertEqual(hits, baseline[0])
                self.assertEqual(digests, baseline[1] if number != 2 else [])
                self.assertEqual(done["request"], number)
                self.assertIsNone(done["kernel_event_seconds"])
            self.assertEqual(worker.setup["contexts"], 3)
        self.assertEqual(self.build_worker["flags"], self.build_baseline["flags"])
        self.assertEqual(self.build_worker["candidate_kernel_sha256"],
                         self.build_baseline["candidate_kernel_sha256"])

    def test_python_input_bounds_leave_worker_usable(self):
        with PersistentWorker(self.worker_binary, self.job, max_count=64) as worker:
            for nonces, probes in ((b"", 0), (bytes(33), 0), (bytes(65 * 32), 0),
                                   (bytes(32), 2), (bytes(32), -1)):
                with self.assertRaises(ValueError):
                    worker.invoke(nonces, probes=probes)
            result = worker.invoke(bytes(32), probes=1)
            self.assertEqual(result[2]["searched"], 1)
        with self.assertRaises(RuntimeError):
            worker.invoke(bytes(32))

    def _native_request(self, payload):
        path = self.root / "native-job.bin"
        path.write_bytes(self.job)
        return subprocess.run([str(self.worker_binary), str(path), "64", "2"],
                              input=payload, capture_output=True, timeout=5)

    def test_truncated_header_and_payload_are_rejected(self):
        for payload in (b"\x01", struct.pack("<II", 1, 0) + bytes(31)):
            result = self._native_request(payload)
            self.assertNotEqual(result.returncode, 0)
            self.assertNotIn(b"DONE", result.stdout)

    def test_native_request_bounds_are_rejected(self):
        for count, probes in ((65, 0), (0, 1), (1, 2)):
            result = self._native_request(struct.pack("<II", count, probes))
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(b"outside worker bounds", result.stderr)

    def test_eof_and_exit_command_close_cleanly(self):
        for payload in (b"", bytes(8)):
            result = self._native_request(payload)
            self.assertEqual(result.returncode, 0)
            self.assertIn(b"READY protocol=1", result.stdout)
            self.assertNotIn(b"DONE", result.stdout)

    def test_request_timeout_kills_worker_and_removes_private_job(self):
        fake = self.root / "stalled-worker"
        fake.write_text(f"#!{sys.executable}\nimport time\n"
                        "print('READY protocol=1 backend=cpu capacity=64 contexts=3 setup_seconds=0', flush=True)\n"
                        "time.sleep(20)\n")
        fake.chmod(0o700)
        worker = PersistentWorker(fake, self.job, max_count=64)
        private_path = Path(worker._temp.name)
        with self.assertRaises(TimeoutError):
            worker.invoke(bytes(32), timeout=0.05)
        self.assertIsNotNone(worker.process.poll())
        self.assertFalse(private_path.exists())

    def test_startup_timeout_is_bounded(self):
        fake = self.root / "stalled-startup"
        fake.write_text(f"#!{sys.executable}\nimport time\ntime.sleep(20)\n")
        fake.chmod(0o700)
        with self.assertRaises(TimeoutError):
            PersistentWorker(fake, self.job, max_count=64, timeout=0.05)


if __name__ == "__main__":
    unittest.main()
