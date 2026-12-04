"""Bounded transaction-binding checks for the custody regtest adapter."""
from dataclasses import replace
import hashlib
import os
from pathlib import Path
from types import SimpleNamespace
import unittest
from unittest import mock

from custody import CustodyError, VaultBinding
from pinned_source import snapshot
from run_custody_regtest import key_identity, validate_adapter, validate_frozen_template


class PoolIdentityTests(unittest.TestCase):
    def test_commitment_identity_survives_pool_reordering(self):
        a = SimpleNamespace(coms=[b"a" * 20, b"b" * 20], key=1)
        b = SimpleNamespace(coms=list(reversed(a.coms)), key=2)
        self.assertEqual(key_identity(a), key_identity(b))
        b.coms[0] = b"c" * 20
        self.assertNotEqual(key_identity(a), key_identity(b))


@unittest.skipUnless(os.environ.get("PQSB_SOURCE"), "PQSB_SOURCE enables custody adapter checks")
class FrozenCustodyTemplateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.context = snapshot(Path(os.environ["PQSB_SOURCE"]))
        cls.context.__enter__()
        from qsb2 import check, model, tx
        cls.check, cls.model, cls.txmod = check, model, tx

    @classmethod
    def tearDownClass(cls):
        cls.context.__exit__(None, None, None)

    def setUp(self):
        self.base = self.txmod.Tx(2, 123)
        self.base.inputs = [self.txmod.Input("ab" * 32, 0, sequence=0xfffffffd)]
        self.base.outputs = [(98000, b"\x00\x20" + b"c" * 32)]
        self.template = self.base.serialize(False)
        self.actual = self.txmod.parse_tx(self.template)
        self.actual.outputs.append((0, b"\x6a\x20" + b"n" * 32))
        self.actual.inputs[0].witness = [b"synthetic witness", b"\x51"]

    def test_only_final_nonce_is_removed_for_template_comparison(self):
        checked = validate_frozen_template(self.template, self.actual.serialize())
        self.assertEqual(checked.outputs, self.actual.outputs)
        self.assertEqual(checked.locktime, self.base.locktime)
        self.assertEqual(checked.inputs[0].sequence, self.base.inputs[0].sequence)

    def test_changed_payment_outpoint_locktime_sequence_or_output_rejected(self):
        changes = [lambda t: t.outputs.__setitem__(0, (97999, t.outputs[0][1])),
                   lambda t: t.outputs.__setitem__(0, (98000, b"\x51")),
                   lambda t: setattr(t.inputs[0], "vout", 1),
                   lambda t: setattr(t, "locktime", 124),
                   lambda t: setattr(t.inputs[0], "sequence", 0xfffffffc),
                   lambda t: t.outputs.insert(0, (0, b"\x6a")),
                   lambda t: t.inputs.append(self.txmod.Input("cd" * 32, 1))]
        for change in changes:
            changed = self.txmod.parse_tx(self.actual.serialize())
            change(changed)
            with self.assertRaises(CustodyError):
                validate_frozen_template(self.template, changed.serialize())

    def test_nonce_width_value_and_position_enforced(self):
        for output in [(1, b"\x6a\x20" + bytes(32)),
                       (0, b"\x6a\x20" + bytes(31)),
                       (0, b"\x6a\x21" + bytes(33)),
                       (0, b"\x6a\x4c\x20" + bytes(32))]:
            changed = self.txmod.parse_tx(self.actual.serialize())
            changed.outputs[-1] = output
            with self.subTest(output=output), self.assertRaises(CustodyError):
                validate_frozen_template(self.template, changed.serialize())
        self.actual.outputs.reverse()
        with self.assertRaises(CustodyError):
            validate_frozen_template(self.template, self.actual.serialize())

    def test_noncanonical_count_and_witnessed_template_rejected(self):
        raw = self.actual.serialize()
        self.assertEqual(raw[4:7], b"\x00\x01\x01")
        noncanonical = raw[:6] + b"\xfd\x01\x00" + raw[7:]
        with self.assertRaises(CustodyError):
            validate_frozen_template(self.template, noncanonical)
        self.base.inputs[0].witness = [b"witness in template"]
        with self.assertRaises(CustodyError):
            validate_frozen_template(self.base.serialize(), raw)

    def adapter_fixture(self):
        lock = SimpleNamespace(coms=[b"a" * 20], script=b"\x51")
        spk = b"\x00\x20" + hashlib.sha256(lock.script).digest()
        binding = VaultBinding(key_identity(lock), "ab" * 32, 0,
                               hashlib.sha256(lock.script).hexdigest(), "d" * 64, "e" * 64)
        return lock, spk, binding

    def test_replaced_witness_script_or_funding_binding_rejected(self):
        lock, spk, binding = self.adapter_fixture()
        self.actual.inputs[0].witness[-1] = b"\x52"
        with self.assertRaises(CustodyError):
            validate_adapter(lock, self.template, self.template, self.actual.serialize(), binding, 100000, spk)
        self.actual.inputs[0].witness[-1] = lock.script
        with self.assertRaises(CustodyError):
            validate_adapter(lock, self.template, self.template, self.actual.serialize(),
                             replace(binding, funding_vout=1), 100000, spk)

    def test_model_and_consensus_library_are_both_required(self):
        lock, spk, binding = self.adapter_fixture()
        for model_result, consensus_result in [(False, True), (True, False), (True, None)]:
            with self.subTest(model=model_result, consensus=consensus_result), \
                    mock.patch.object(self.model, "run", return_value=(model_result, "fixture", 1)), \
                    mock.patch.object(self.model, "p2wsh_relay_rules", return_value=[]), \
                    mock.patch.object(self.check, "consensus_output", return_value=consensus_result), \
                    self.assertRaises(CustodyError):
                validate_adapter(lock, self.template, self.template, self.actual.serialize(), binding, 100000, spk)


if __name__ == "__main__":
    unittest.main()
