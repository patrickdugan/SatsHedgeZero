"""Tests for larger-shape research key acceptance; no simulated proof success."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from scale_ladder import validate_key
from shard_suite import replay_receipt


class LargerShapeTests(unittest.TestCase):
    def setUp(self):
        self.leaf = {"rows": 8, "export_sha256": "11" * 32}
        self.key = "22" * 32
        self.receipt = {
            "schema": "shz-pq-prove-01/nova-v2-initial-batch/v1",
            "status": "key_derived", "rows": 8,
            "export_sha256": self.leaf["export_sha256"],
            "proof_verified": False, "persisted_proof_verified": False,
            "r1cs_satisfied": True, "external_native_validation_required": True,
            "verifier_key_sha256": self.key, "verifier_key_bytes": 600_000_000,
        }

    def test_independent_key_receipt(self):
        self.assertEqual(validate_key(self.receipt, self.leaf), self.key)

    def test_invalid_key_receipts(self):
        for field, val in [("status", "synthesized"), ("rows", 16),
                           ("export_sha256", "00" * 32), ("proof_verified", True),
                           ("r1cs_satisfied", False), ("verifier_key_sha256", "ZZ" * 32),
                           ("verifier_key_bytes", 3 * 1024**3)]:
            with self.subTest(field=field), self.assertRaises(ValueError):
                validate_key(dict(self.receipt, **{field: val}), self.leaf)

    def test_explicit_key_replay(self):
        proof_pin = "33" * 32
        r = {"schema": "shz-pq-prove-01/nova-v2-retained-proof/v1",
             "proof_verified": True, "verifier_key_regenerated_from_circuit": True,
             "external_native_validation_required": True, "recursive_accumulation": False,
             "quantum_security_bits_established": None, "rows": 8,
             "export_sha256": self.leaf["export_sha256"], "proof_sha256": proof_pin,
             "verifier_key_sha256": self.key}
        replay_receipt(r, self.leaf, proof_pin, key_pin=self.key)
        with self.assertRaises(ValueError):
            replay_receipt(r, self.leaf, proof_pin, key_pin="44" * 32)
