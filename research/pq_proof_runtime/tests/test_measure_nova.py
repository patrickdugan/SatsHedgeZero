"""Synthetic subprocesses test evidence binding; these fixtures produce no proof."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(sys.platform.startswith("linux"), "Linux process accounting wrapper")
class MeasurementOutputTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.wrapper = Path(__file__).resolve().parents[1] / "measure_nova.py"
        self.export = self.root / "synthetic-export.json"
        self.export.write_text('{"synthetic_transport_fixture":true}\n')
        self.export_pin = hashlib.sha256(self.export.read_bytes()).hexdigest()
        self.attempts = 0

    def fixture(self, mode):
        self.attempts += 1
        executable = self.root / f"synthetic-prover-{self.attempts}"
        body = r'''
import hashlib
import json
from pathlib import Path
import sys
import time

source, export_pin, destination, action = sys.argv[1:]
assert action == "prove"
out = Path(destination)
(out / "child-ran.txt").write_text(MODE)
if MODE == "timeout":
    print("synthetic child started", flush=True)
    time.sleep(5)
    sys.exit(0)
if MODE == "exit_failure":
    print("synthetic child failed", file=sys.stderr, flush=True)
    sys.exit(7)
if MODE == "no_report":
    sys.exit(0)

blobs = {
    "proof.bin": b"synthetic proof transport fixture",
    "public-inputs.bin": b"synthetic public input fixture",
    "verifying-key.bin": b"synthetic key transport fixture",
}
report = {
    "schema": "shz-pq-prove-01/nova-v2-initial-batch/v1",
    "status": "proof_verified",
    "proof_verified": True,
    "persisted_proof_verified": True,
    "export_sha256": export_pin,
}
for filename, prefix in [
    ("proof.bin", "proof"),
    ("public-inputs.bin", "public_inputs"),
    ("verifying-key.bin", "verifier_key"),
]:
    blob = blobs[filename]
    if MODE != "missing_public_inputs" or filename != "public-inputs.bin":
        (out / filename).write_bytes(blob)
    report[prefix + "_sha256"] = hashlib.sha256(blob).hexdigest()
    report[prefix + "_bytes"] = len(blob)
    if MODE == prefix + "_hash_mismatch":
        report[prefix + "_sha256"] = "0" * 64
    if MODE == prefix + "_size_mismatch":
        report[prefix + "_bytes"] += 1
if MODE == "wrong_schema":
    report["schema"] = "unrelated-receipt/v1"
if MODE == "wrong_status":
    report["status"] = "synthesized"
if MODE == "false_proof":
    report["proof_verified"] = False
if MODE == "integer_proof_flag":
    report["proof_verified"] = 1
if MODE == "false_persisted":
    report["persisted_proof_verified"] = False
if MODE == "wrong_export":
    report["export_sha256"] = "0" * 64
if MODE == "tampered_proof_file":
    (out / "proof.bin").write_bytes(blobs["proof.bin"] + b"tampered")
if MODE == "invalid_json":
    (out / "report.json").write_text("{")
else:
    (out / "report.json").write_text(json.dumps(report))
'''
        executable.write_text(f"#!{sys.executable}\nMODE = {mode!r}\n" + body)
        executable.chmod(0o700)
        return executable

    def attempt(self, mode="valid", *, out=None, expected_pin=None, timeout=5):
        executable = self.fixture(mode)
        if out is None:
            out = self.root / f"attempt-{self.attempts}"
        result = subprocess.run([
            sys.executable, str(self.wrapper), "--binary", str(executable),
            "--export", str(self.export),
            "--expected-export-sha256", expected_pin or self.export_pin,
            "--out", str(out), "--memory-bytes", str(256 * 1024**2),
            "--timeout-seconds", str(timeout),
        ], capture_output=True, text=True, check=False, timeout=15)
        resource_path = out / "process-resource.json"
        status = json.loads(resource_path.read_text()) if resource_path.exists() else None
        return result, out, status

    def test_nonempty_output_rejects_before_child_or_resource_receipt(self):
        out = self.root / "existing-success"
        out.mkdir()
        original = json.dumps({"proof_verified": True}).encode()
        (out / "report.json").write_bytes(original)
        (out / "proof.bin").write_bytes(b"earlier-proof")
        result, _, status = self.attempt(out=out)
        self.assertEqual(result.returncode, 2)
        self.assertIn("output directory must be empty", result.stderr)
        self.assertEqual((out / "report.json").read_bytes(), original)
        self.assertEqual((out / "proof.bin").read_bytes(), b"earlier-proof")
        self.assertIsNone(status)
        self.assertFalse((out / "process.stdout.log").exists())
        self.assertFalse((out / "child-ran.txt").exists())

    def test_export_pin_mismatch_rejects_before_executing_child(self):
        result, out, _ = self.attempt(expected_pin="0" * 64)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((out / "child-ran.txt").exists())

    def test_consistent_fresh_transport_receipt_succeeds(self):
        result, out, status = self.attempt()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIs(status["success"], True)
        self.assertIs(status["artifact_receipt_validated"], True)
        self.assertIsNone(status["failure_reason"])
        self.assertEqual(status["exit_code"], 0)
        self.assertIs(status["timed_out"], False)
        self.assertEqual(status["export_sha256"], self.export_pin)
        self.assertTrue((out / "process.stdout.log").exists())
        self.assertTrue((out / "process.stderr.log").exists())

    def test_zero_exit_without_completed_receipt_fails_and_keeps_exit_code(self):
        modes = ["no_report", "invalid_json", "wrong_schema", "wrong_status",
                 "false_proof", "integer_proof_flag", "false_persisted", "wrong_export"]
        for mode in modes:
            with self.subTest(mode=mode):
                result, _, status = self.attempt(mode)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(status["exit_code"], 0)
                self.assertIs(status["success"], False)
                self.assertIs(status["artifact_receipt_validated"], False)
                self.assertIsInstance(status["failure_reason"], str)
                self.assertTrue(status["failure_reason"])

    def test_all_artifact_hashes_sizes_and_presence_are_required(self):
        modes = [f"{prefix}_{mismatch}_mismatch"
                 for prefix in ["proof", "public_inputs", "verifier_key"]
                 for mismatch in ["hash", "size"]]
        modes += ["missing_public_inputs", "tampered_proof_file"]
        for mode in modes:
            with self.subTest(mode=mode):
                result, _, status = self.attempt(mode)
                self.assertEqual(result.returncode, 1)
                self.assertEqual(status["exit_code"], 0)
                self.assertIs(status["success"], False)
                self.assertIs(status["artifact_receipt_validated"], False)
                self.assertTrue(status["failure_reason"])

    def test_failed_child_retains_its_exit_code_and_logs(self):
        result, out, status = self.attempt("exit_failure")
        self.assertEqual(result.returncode, 1)
        self.assertEqual(status["exit_code"], 7)
        self.assertIs(status["success"], False)
        self.assertIs(status["artifact_receipt_validated"], False)
        self.assertIn("synthetic child failed", (out / "process.stderr.log").read_text())

    def test_timeout_retains_resource_evidence_without_success(self):
        result, out, status = self.attempt("timeout", timeout=1)
        self.assertEqual(result.returncode, 1)
        self.assertIs(status["timed_out"], True)
        self.assertIsNone(status["exit_code"])
        self.assertIs(status["success"], False)
        self.assertIs(status["artifact_receipt_validated"], False)
        self.assertGreater(status["peak_rss_bytes"], 0)
        self.assertIn("synthetic child started", (out / "process.stdout.log").read_text())


if __name__ == "__main__":
    unittest.main()
