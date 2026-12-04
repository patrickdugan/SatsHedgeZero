"""Plan and independent receipt checks. No fake proof acceptance tests."""
import json
from pathlib import Path
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shard_suite import KEYS, SCHEMA, replay_receipt, sha, validate_plan


class ShardTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.plan = {"schema": SCHEMA, "fixture_keys_public": True,
                     "native_manifest_digest": "01" * 32,
                     "total_rows": 2, "rows_per_leaf": 1, "leaves": []}
        for i in range(2):
            d = self.root / f"leaf-{i:04}"
            d.mkdir()
            j = bytearray(276)
            j[:8] = b"LNMJNL01"
            j[8:40] = b"d" * 32
            j[48:80] = bytes([i + 1]) * 32
            j[88:92] = (1).to_bytes(4, "little")
            j[124:156] = bytes([i]) * 32
            j[156:188] = bytes([i + 1]) * 32
            t = bytes([i]) * 600
            e = {"journal": list(j), "external_verification_required": True,
                 "row_transcripts_hex": [t.hex()], "expected": {
                     "relation_version": "lnmarkets/sha256-transcript-accounting/v2",
                     "journal_sha256_hex": sha(j), "step_count": 1,
                     "row_transcript_digests_hex": [sha(t)]}}
            raw = json.dumps(e).encode()
            w = bytes([i]) * 32
            (d / "export.json").write_bytes(raw)
            (d / "journal.bin").write_bytes(j)
            (d / "witness.bin").write_bytes(w)
            self.plan["leaves"].append({"index": i, "rows": 1,
                                        "export_sha256": sha(raw), "witness_sha256": sha(w),
                                        "journal_sha256": sha(j)})

    def pin(self):
        raw = json.dumps(self.plan).encode()
        (self.root / "plan.json").write_bytes(raw)
        return sha(raw)

    def test_complete_plan(self):
        p, leaves = validate_plan(self.root, self.pin())
        self.assertEqual(p["total_rows"], 2)
        self.assertEqual(len(leaves), 2)

    def test_wrong_pin(self):
        self.pin()
        with self.assertRaises(ValueError):
            validate_plan(self.root, "00" * 32)

    def test_reorder(self):
        self.plan["leaves"].reverse()
        with self.assertRaises(ValueError):
            validate_plan(self.root, self.pin())

    def test_missing(self):
        self.plan["leaves"].pop()
        with self.assertRaises(ValueError):
            validate_plan(self.root, self.pin())

    def test_witness_tamper(self):
        (self.root / "leaf-0001/witness.bin").write_bytes(b"bad")
        with self.assertRaises(ValueError):
            validate_plan(self.root, self.pin())

    def test_repin_incoherent_root(self):
        folder = self.root / "leaf-0001"
        j = bytearray((folder / "journal.bin").read_bytes())
        j[124] ^= 1
        (folder / "journal.bin").write_bytes(j)
        e = json.loads((folder / "export.json").read_bytes())
        e["journal"] = list(j)
        e["expected"]["journal_sha256_hex"] = sha(j)
        raw = json.dumps(e).encode()
        (folder / "export.json").write_bytes(raw)
        self.plan["leaves"][1].update(export_sha256=sha(raw), journal_sha256=sha(j))
        with self.assertRaisesRegex(ValueError, "continuity"):
            validate_plan(self.root, self.pin())

    def test_duplicate_batch_even_if_repinned(self):
        folder = self.root / "leaf-0001"
        j = bytearray((folder / "journal.bin").read_bytes())
        j[48:80] = bytes([1]) * 32
        (folder / "journal.bin").write_bytes(j)
        e = json.loads((folder / "export.json").read_bytes())
        e["journal"] = list(j)
        e["expected"]["journal_sha256_hex"] = sha(j)
        raw = json.dumps(e).encode()
        (folder / "export.json").write_bytes(raw)
        self.plan["leaves"][1].update(export_sha256=sha(raw), journal_sha256=sha(j))
        with self.assertRaisesRegex(ValueError, "duplicate"):
            validate_plan(self.root, self.pin())

    def test_receipt_gate(self):
        leaf = self.plan["leaves"][0]
        pin = "ab" * 32
        r = {"schema": "shz-pq-prove-01/nova-v2-retained-proof/v1",
             "proof_verified": True, "verifier_key_regenerated_from_circuit": True,
             "external_native_validation_required": True, "recursive_accumulation": False,
             "quantum_security_bits_established": None, "rows": 1,
             "export_sha256": leaf["export_sha256"], "proof_sha256": pin,
             "verifier_key_sha256": KEYS[1]}
        replay_receipt(r, leaf, pin)
        for field, wrong in [("proof_verified", False), ("rows", 2),
                             ("recursive_accumulation", True), ("proof_sha256", "00" * 32),
                             ("verifier_key_sha256", "00" * 32), ("export_sha256", "00" * 32)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                replay_receipt(dict(r, **{field: wrong}), leaf, pin)


if __name__ == "__main__":
    unittest.main()
