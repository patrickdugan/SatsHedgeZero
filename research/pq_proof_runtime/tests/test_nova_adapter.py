import copy
import importlib.util
import json
from pathlib import Path
import unittest

SPEC = importlib.util.spec_from_file_location("nova_verify", Path(__file__).parents[1] / "nova_verify.py")
nova = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(nova)


class NovaBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.journal = bytearray(b"LNMJNL01" + bytes(268))
        self.journal[88:92] = (3).to_bytes(4, "little")
        self.journal = bytes(self.journal)
        self.proof = b"synthetic adapter transport; no cryptographic verification"
        self.expected = {"schema": nova.SCHEMA, "relation": nova.RELATION,
            "nova_version": "0.76.0", "steps": 3,
            "verifier_key_sha256": "11" * 32,
            "journal_sha256": nova.digest(self.journal),
            "initial_state": ["00" * 32] * 8, "final_state": ["00" * 32] * 8}
        self.manifest = {"schema": "lnmarkets-nova-bundle/v2", "claim": self.expected,
                         "proof_sha256": nova.digest(self.proof)}

    def check(self, expected=None, manifest=None, journal=None, proof=None):
        nova.validate_inputs(expected or self.expected, manifest or self.manifest,
                             journal or self.journal, proof or self.proof, "11" * 32)

    def test_transport_consistency_only(self):
        self.check()

    def test_wrong_relation_rejects(self):
        changed = copy.deepcopy(self.expected)
        changed["relation"] = "arithmetic-only"
        with self.assertRaises(ValueError):
            self.check(expected=changed)

    def test_wrong_journal_rejects(self):
        journal = bytearray(self.journal)
        journal[100] ^= 1
        with self.assertRaises(ValueError):
            self.check(journal=bytes(journal))

    def test_wrong_proof_rejects(self):
        with self.assertRaises(ValueError):
            self.check(proof=self.proof + b"x")

    def test_extra_claim_rejects(self):
        manifest = copy.deepcopy(self.manifest)
        manifest["claim"]["extra"] = True
        with self.assertRaises(ValueError):
            self.check(manifest=manifest)

    def test_json_duplicate_rejects(self):
        with self.assertRaises(ValueError):
            nova.parse_json(b'{"verified":false,"verified":true}')

    def test_boolean_steps_rejects(self):
        expected = copy.deepcopy(self.expected)
        expected["steps"] = True
        with self.assertRaises(ValueError):
            self.check(expected=expected)

    def test_successful_exit_without_verification_flags_rejects(self):
        with self.assertRaises(ValueError):
            nova.validate_result({}, self.expected, self.proof)

    def test_claim_flags_do_not_substitute_for_matching_proof(self):
        result = {"nova_compressed_verified": True,
            "independently_supplied_expectations_matched": True,
            "relation": nova.RELATION, "nova_version": "0.76.0",
            "verifier_key_sha256": "11" * 32, "proof_sha256": "00" * 32,
            "rows": 3, "compressed_bytes": len(self.proof)}
        with self.assertRaises(ValueError):
            nova.validate_result(result, self.expected, self.proof)


if __name__ == "__main__":
    unittest.main()
