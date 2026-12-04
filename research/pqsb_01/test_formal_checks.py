"""Checks for false evidence claims and out-of-pool witness handling."""
import io
from pathlib import Path
import subprocess
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import formal_audit
from formal_audit import audited_axioms, strip_comments_strings
from selection_conformance import pool_spec


class FormalEvidenceChecks(unittest.TestCase):
    def test_local_export_rules_cannot_change_pinned_formal_sources(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "repo"
            source.mkdir()
            subprocess.run(["git", "init", "-q", str(source)], check=True)
            subprocess.run(["git", "-C", str(source), "config", "user.name", "PQSB test"], check=True)
            subprocess.run(["git", "-C", str(source), "config", "user.email", "pqsb-test@example.invalid"], check=True)
            (source / "pqsb-lean").mkdir()
            (source / "pqsb-lean/fixture.lean").write_text("-- $Format:%H$\ntheorem fixture : True := by trivial\n")
            subprocess.run(["git", "-C", str(source), "add", "pqsb-lean"], check=True)
            subprocess.run(["git", "-C", str(source), "commit", "-qm", "public fixture"], check=True)
            commit = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
            for attribute in ("export-ignore", "export-subst"):
                (source / ".git/info/attributes").write_text(f"pqsb-lean/fixture.lean {attribute}\n")
                data = subprocess.check_output(["git", "-C", str(source), "archive", "HEAD", "pqsb-lean"])
                with tempfile.TemporaryDirectory() as destination:
                    with tarfile.open(fileobj=io.BytesIO(data)) as archive:
                        archive.extractall(destination, filter="data")
                    with patch.object(formal_audit, "UPSTREAM_COMMIT", commit):
                        with self.assertRaisesRegex(ValueError, "Formal archive"):
                            formal_audit.verify_archive(source, Path(destination))

    def test_comments_cannot_hide_real_placeholder(self):
        source = '/- sorry /- axiom -/ -/\ntheorem x : True := by sorry\n-- native_decide\n#eval "unsafe"'
        clean = strip_comments_strings(source)
        self.assertEqual(clean.count("sorry"), 1)
        self.assertNotIn("axiom", clean)
        self.assertNotIn("native_decide", clean)

    def test_axiom_report_distinguishes_unexpected_axioms(self):
        report = audited_axioms("'A' depends on axioms: [propext, Classical.choice, Quot.sound]\n"
                                "'B' depends on axioms: [sorryAx]\n")
        self.assertEqual(report["axiom_prints"], 2)
        self.assertEqual(report["unexpected_axioms"], ["sorryAx"])
        self.assertEqual(audited_axioms("")["axiom_prints"], 0)

    def test_pool_rejects_removed_opening_and_gate_tag(self):
        self.assertTrue(pool_spec(5, 1, (0, 0), (0, 2), (1,)))
        self.assertFalse(pool_spec(5, 1, (0, 0), (0, 1), (1,)))
        self.assertFalse(pool_spec(5, 1, (0, 0), (0, 2), (0,)))

    def test_pin_offset_tracks_position(self):
        self.assertTrue(pool_spec(6, 2, (0, 0), (0, 2), (1, 4)))
        self.assertFalse(pool_spec(6, 2, (0, 0), (0, 2), (1, 3)))
        self.assertFalse(pool_spec(6, 2, (-1, 0), (0, 2), (1, 4)))


if __name__ == "__main__":
    unittest.main()
