"""Provenance regressions use a tiny synthetic Git repository, without signing."""
import importlib._bootstrap_external
import importlib.util
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import run_shrincs


class SourcePinTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.source = self.root / "impl" / "shrincs.py"
        self.source.parent.mkdir()
        self.source.write_text('ORIGIN = "pinned source"\n')
        self.git("init", "-q")
        self.git("add", "impl/shrincs.py")
        self.git("-c", "user.name=Source Test", "-c", "user.email=source-test@example.invalid",
                 "commit", "-q", "-m", "Synthetic source fixture")
        self.pin = self.git("rev-parse", "HEAD").strip()

    def git(self, *arguments):
        return subprocess.check_output(["git", "-C", str(self.root), *arguments], text=True)

    def test_timestamp_valid_untracked_bytecode_cannot_replace_source(self):
        cache = Path(importlib.util.cache_from_source(str(self.source)))
        cache.parent.mkdir(exist_ok=True)
        stat = self.source.stat()
        poison = compile('ORIGIN = "untracked bytecode"\n', str(self.source), "exec")
        cache.write_bytes(importlib._bootstrap_external._code_to_timestamp_pyc(
            poison, int(stat.st_mtime), stat.st_size))
        # Establish that the ordinary loader would accept this exact cache.
        spec = importlib.util.spec_from_file_location("ordinary_cache_probe", self.source)
        ordinary = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(ordinary)
        self.assertEqual(ordinary.ORIGIN, "untracked bytecode")
        with patch.object(run_shrincs, "PIN", self.pin):
            module, actual, digest = run_shrincs.load_reference(self.root)
        self.assertEqual(module.ORIGIN, "pinned source")
        self.assertEqual(actual, self.pin)
        self.assertEqual(digest, run_shrincs.hashlib.sha256(self.source.read_bytes()).hexdigest())

    def test_assume_unchanged_cannot_hide_a_modified_module(self):
        self.git("update-index", "--assume-unchanged", "impl/shrincs.py")
        self.source.write_text('ORIGIN = "modified source"\n')
        self.assertEqual(self.git("diff", "HEAD", "--"), "")
        with patch.object(run_shrincs, "PIN", self.pin), self.assertRaises(ValueError):
            run_shrincs.load_reference(self.root)

    def test_wrong_commit_rejected_before_execution(self):
        with patch.object(run_shrincs, "PIN", "0" * 40), self.assertRaises(ValueError):
            run_shrincs.load_reference(self.root)


if __name__ == "__main__":
    unittest.main()
