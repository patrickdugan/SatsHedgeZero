"""Regression checks for research provenance, deadlines, and honest test counts."""
from __future__ import annotations
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import pqb_worker
import run_pqb


class PqbRunnerTests(unittest.TestCase):
    def repository(self, root: Path) -> tuple[Path, str]:
        source = root / "source"
        module = source / "pqb/src/pqb/module.py"
        module.parent.mkdir(parents=True)
        module.write_text("COMMITTED = True\n")
        subprocess.run(["git", "init", "--quiet", str(source)], check=True)
        subprocess.run(["git", "-C", str(source), "add", "pqb"], check=True)
        subprocess.run(["git", "-C", str(source), "-c", "user.name=Fixture",
                        "-c", "user.email=fixture@example.invalid", "commit", "--quiet",
                        "-m", "Pinned fixture"], check=True)
        pin = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
        return source, pin

    def test_archive_uses_committed_source_and_excludes_untracked_bytecode(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            source, pin = self.repository(root)
            (source / "pqb/src/pqb/module.py").write_text("COMMITTED = False\n")
            (source / "pqb/src/pqb/module.pyc").write_bytes(b"untracked-cache")
            snapshot = root / "snapshot"
            snapshot.mkdir()
            with patch.object(run_pqb, "PIN", pin):
                provenance = run_pqb.extract_snapshot(source, snapshot)
            self.assertEqual((snapshot / "pqb/src/pqb/module.py").read_text(), "COMMITTED = True\n")
            self.assertFalse((snapshot / "pqb/src/pqb/module.pyc").exists())
            self.assertEqual(provenance["source_commit"], pin)
            self.assertEqual(provenance["tracked_files_extracted"], 1)
            self.assertFalse(provenance["working_tree_files_executed"])

    def test_archive_refuses_a_different_commit(self):
        with tempfile.TemporaryDirectory() as scratch:
            source, _ = self.repository(Path(scratch))
            with patch.object(run_pqb, "PIN", "0" * 40):
                with self.assertRaisesRegex(ValueError, "revision mismatch"):
                    run_pqb.extract_snapshot(source, Path(scratch) / "snapshot")

    def test_archive_refuses_tracked_importable_bytecode(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            source, _ = self.repository(root)
            (source / "pqb/src/pqb/module.pyc").write_bytes(b"tracked-cache")
            subprocess.run(["git", "-C", str(source), "add", "pqb"], check=True)
            subprocess.run(["git", "-C", str(source), "-c", "user.name=Fixture",
                            "-c", "user.email=fixture@example.invalid", "commit", "--quiet",
                            "-m", "Bad bytecode fixture"], check=True)
            pin = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
            with patch.object(run_pqb, "PIN", pin):
                with self.assertRaisesRegex(ValueError, "unsupported source archive entry"):
                    run_pqb.extract_snapshot(source, root / "snapshot")

    def test_dependencies_are_copied_without_bytecode(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            source = root / "deps"
            cache = source / "example/__pycache__"
            cache.mkdir(parents=True)
            (source / "example/__init__.py").write_text("VERSION = 'fixture'\n")
            (cache / "__init__.cpython-312.pyc").write_bytes(b"cache")
            (source / "example.pyc").write_bytes(b"sourceless-cache")
            staged = root / "staged"
            receipt = run_pqb.stage_dependencies(source, staged)
            self.assertEqual(receipt["bytecode_files_excluded"], 2)
            self.assertEqual(receipt["files_staged"], 1)
            self.assertEqual(list(staged.rglob("*.pyc")), [])
            self.assertFalse(receipt["bytecode_cache_files_executed"])

    def test_timeout_keeps_stdout_and_partial_evidence(self):
        with tempfile.TemporaryDirectory() as scratch:
            root = Path(scratch)
            program = "import pathlib,time; pathlib.Path('partial.json').write_text('{\"phase\":\"in-progress\"}'); print('checkpoint before deadline', flush=True); time.sleep(30)"
            result = run_pqb.run_worker([sys.executable, "-I", "-u", "-c", program],
                root, os.environ.copy(), root / "test.log", 0.5)
            self.assertEqual(result["returncode"], 124)
            self.assertTrue(result["timed_out"])
            self.assertIn("checkpoint before deadline", result["test_log"])
            self.assertEqual(json.loads((root / "partial.json").read_text())["phase"], "in-progress")
            self.assertEqual(result["log_sha256"], run_pqb.sha256_file(root / "test.log"))
            self.assertLess(result["elapsed_seconds"], 12)

    def test_python_socket_attempt_is_blocked_before_connecting(self):
        program = """
import json, socket
from pqb_worker import install_offline_guard
report = {'network_attempts_blocked': []}
install_offline_guard(report, lambda: None)
try:
    socket.getaddrinfo('example.invalid', 443)
except RuntimeError:
    pass
else:
    raise AssertionError('DNS audit guard did not fire')
print(json.dumps(report))
"""
        process = subprocess.run([sys.executable, "-S", "-B", "-c", program],
            cwd=Path(pqb_worker.__file__).parent, capture_output=True, text=True, timeout=5, check=True)
        report = json.loads(process.stdout)
        self.assertEqual(report["network_attempts_blocked"], ["socket.getaddrinfo"])
        self.assertFalse(report["network_guard"]["native_child_process_network_sandboxed"])

    def test_skips_and_subtest_failures_are_not_counted_as_passes(self):
        class Cases(unittest.TestCase):
            def test_pass(self):
                self.assertEqual(1, 1)

            @unittest.skip("missing optional Core fixture")
            def test_skip(self):
                raise AssertionError("skip failed")

            def test_subtest_failure(self):
                with self.subTest(outcome="adversarial"):
                    self.assertEqual(1, 2)

        report = {}
        result = unittest.TextTestRunner(stream=io.StringIO(), resultclass=lambda *a, **kw:
            pqb_worker.RecordingResult(*a, report=report, checkpoint=lambda: None, **kw)).run(
                unittest.defaultTestLoader.loadTestsFromTestCase(Cases))
        counts = report["unittest"]
        self.assertFalse(result.wasSuccessful())
        self.assertEqual(counts["tests_run"], 3)
        self.assertEqual(counts["tests_completed"], 3)
        self.assertEqual(counts["tests_passed"], 1)
        self.assertEqual(counts["tests_skipped"], 1)
        self.assertEqual([case["outcome"] for case in counts["cases"]],
                         ["passed", "skipped", "failed-subtest"])


if __name__ == "__main__":
    unittest.main()
