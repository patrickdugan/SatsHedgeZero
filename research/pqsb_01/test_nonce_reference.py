"""Nonce serialization, source provenance and solver transport regressions.

Pure checks run with the standard library. PQSB_SOURCE enables pinned upstream
checks. PQSB_NONCE_BINARY additionally enables bounded candidate-set and binary
parser checks against an already built CPU/CUDA executable.

From this directory, build with:
  python3 -c "from pathlib import Path; from run_accelerated import build; import os; build(Path(os.environ['PQSB_SOURCE']), 'cpu', Path(os.environ['PQSB_NONCE_BINARY']))"
Then run: python3 -m unittest test_nonce_reference -v
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

import accelerated_nonce
from nonce_reference import DigestCache, append_nonce, set_nonce
import pinned_source


def double_hash(raw):
    return hashlib.sha256(hashlib.sha256(raw).digest()).digest()


def compact(n):
    if n < 253:
        return bytes([n])
    return b"\xfd" + struct.pack("<H", n)


class MiniTx:
    """Independent BIP143 ALL serializer for cache-layout tests."""
    def __init__(self, script_length=22):
        self.version, self.locktime = 2, 123456
        self.inputs = [SimpleNamespace(txid=bytes.fromhex("ab" * 32), vout=2,
                                       sequence=0xfffffffd, script_sig=b"", witness=[])]
        self.outputs = [(98000, bytes([0x51]) * script_length)]

    @staticmethod
    def outpoint(txin):
        return txin.txid[::-1] + struct.pack("<I", txin.vout)

    def outputs_bytes(self):
        return b"".join(struct.pack("<q", amount) + compact(len(script)) + script
                        for amount, script in self.outputs)

    def serialize(self, witness=False):
        # Witness deliberately lies outside the cached transaction skeleton.
        raw = struct.pack("<i", self.version) + compact(len(self.inputs))
        for txin in self.inputs:
            raw += self.outpoint(txin) + compact(len(txin.script_sig)) + txin.script_sig
            raw += struct.pack("<I", txin.sequence)
        return raw + compact(len(self.outputs)) + self.outputs_bytes() + struct.pack("<I", self.locktime)

    def bip143_preimage(self, index, script_code, amount):
        txin = self.inputs[index]
        return (struct.pack("<i", self.version)
                + double_hash(b"".join(self.outpoint(x) for x in self.inputs))
                + double_hash(b"".join(struct.pack("<I", x.sequence) for x in self.inputs))
                + self.outpoint(txin) + compact(len(script_code)) + script_code
                + struct.pack("<qI", amount, txin.sequence)
                + double_hash(self.outputs_bytes()) + struct.pack("<II", self.locktime, 1))


def mini_lock():
    return SimpleNamespace(script=bytes(range(128)) * 3, codes=[0, 1, 63, 128, 253, 331])


class CacheTests(unittest.TestCase):
    def test_cached_hashes_match_full_serialization_across_boundaries(self):
        lock = mini_lock()
        # Includes CompactSize's 252/253 boundary and SHA256 block boundaries.
        for length in [0, 12, 13, 20, 21, 22, 55, 56, 63, 64, 127, 128, 252, 253]:
            tx = MiniTx(length)
            idx = append_nonce(tx)
            cache = DigestCache(lock, tx, 100000, idx)
            for nonce in [bytes(32), bytes([255]) * 32, hashlib.sha256(str(length).encode()).digest()]:
                set_nonce(tx, idx, nonce)
                expected = {i: int.from_bytes(double_hash(tx.bip143_preimage(0, lock.script[at:], 100000)), "big")
                            for i, at in enumerate(lock.codes)}
                self.assertEqual(cache.digests(nonce), expected)
            cache.assert_unchanged()

    def test_unsigned_skeleton_mutations_invalidate_cache(self):
        lock = mini_lock()
        edits = {
            "version": lambda t: setattr(t, "version", 1),
            "locktime": lambda t: setattr(t, "locktime", t.locktime + 1),
            "sequence": lambda t: setattr(t.inputs[0], "sequence", 12),
            "prevout": lambda t: setattr(t.inputs[0], "vout", 7),
            "input-txid": lambda t: setattr(t.inputs[0], "txid", bytes(32)),
            "scriptsig": lambda t: setattr(t.inputs[0], "script_sig", b"\x51"),
            "amount": lambda t: t.outputs.__setitem__(0, (97000, t.outputs[0][1])),
            "recipient": lambda t: t.outputs.__setitem__(0, (98000, b"\x00\x14" + bytes(20))),
            "new-output": lambda t: t.outputs.insert(0, (1, b"\x51")),
        }
        for label, edit in edits.items():
            with self.subTest(label=label):
                tx = MiniTx()
                idx = append_nonce(tx)
                cache = DigestCache(lock, tx, 100000, idx)
                edit(tx)
                with self.assertRaises(ValueError):
                    cache.assert_unchanged()

    def test_nonce_and_witness_updates_preserve_skeleton(self):
        tx = MiniTx()
        fixed = (tx.locktime, tx.inputs[0].sequence, tx.outputs[0])
        idx = append_nonce(tx)
        cache = DigestCache(mini_lock(), tx, 100000, idx)
        nonce = b"x" * 32
        set_nonce(tx, idx, nonce)
        tx.inputs[0].witness = [b"public test witness"]
        cache.assert_unchanged()
        self.assertEqual(tx.outputs[idx], (0, b"\x6a\x20" + nonce))
        self.assertEqual((tx.locktime, tx.inputs[0].sequence, tx.outputs[0]), fixed)

    def test_nonce_shape_and_last_output_are_enforced(self):
        for output in [(1, b"\x6a\x20" + bytes(32)), (0, b"\x6a\x21" + bytes(32)),
                       (0, b"\x6a\x20" + bytes(31))]:
            tx = MiniTx()
            tx.outputs.append(output)
            with self.assertRaises(ValueError):
                set_nonce(tx, 1, bytes(32))
        tx = MiniTx()
        idx = append_nonce(tx)
        for nonce in [b"", bytes(31), bytes(33)]:
            with self.assertRaises(ValueError):
                set_nonce(tx, idx, nonce)
        tx.outputs.append((0, b"\x6a"))
        with self.assertRaises(ValueError):
            DigestCache(mini_lock(), tx, 100000, idx)

    def test_sha256_padding_includes_complete_big_endian_length(self):
        for n in range(0, 260):
            data = bytes((i % 251 for i in range(n)))
            padded = accelerated_nonce.padded(data)
            self.assertEqual(len(padded) % 64, 0)
            self.assertEqual(padded[:n], data)
            self.assertEqual(padded[n], 128)
            self.assertEqual(set(padded[n + 1:-8]) - {0}, set())
            self.assertEqual(int.from_bytes(padded[-8:], "big"), n * 8)
            tail = accelerated_nonce.padded(data, n + 128)
            self.assertEqual(int.from_bytes(tail[-8:], "big"), (n + 128) * 8)


class TransportTests(unittest.TestCase):
    def execute_mock(self, records, *, hits=(), candidate=None, items=True):
        done = {"searched": 2, "hits": len(hits), "backend": "cpu",
                "kernel_seconds": 0.001, "transfer_and_kernel_seconds": 0.002}
        lock = SimpleNamespace(h=1, digests=lambda tx, amount: [1, 2],
                               try_tx=lambda tx, amount: candidate,
                               items_ok=lambda tx, amount, selected: items)
        fake_package = SimpleNamespace(predicate=SimpleNamespace(N=2**256 - 1))
        with mock.patch.dict(sys.modules, {"qsb2": fake_package}), \
                mock.patch.object(accelerated_nonce, "job_bytes", return_value=b"job"), \
                mock.patch.object(accelerated_nonce, "invoke", return_value=(list(hits), records, done)):
            return accelerated_nonce.make_search(Path("/unused-test-binary"), batch=2)(
                lock, MiniTx(), 100000, max_trials=2, timeout_seconds=1)

    def test_duplicate_missing_and_out_of_range_probe_coordinates_are_rejected(self):
        proper = [(0, 0, 1), (0, 1, 2), (1, 0, 1), (1, 1, 2)]
        bad_records = [proper[:3], [(0, 0, 1)] * 4,
                       proper[:3] + [(2, 1, 2)], proper[:3] + [(1, 2, 2)],
                       proper[:3] + [(-1, 1, 2)]]
        for records in bad_records:
            with self.subTest(records=records), self.assertRaises(AssertionError):
                self.execute_mock(records)

    def test_wrong_probe_value_is_rejected(self):
        with self.assertRaises(AssertionError):
            self.execute_mock([(0, 0, 1), (0, 1, 2), (1, 0, 1), (1, 1, 3)])

    def test_kernel_hit_requires_complete_host_recheck(self):
        records = [(0, 0, 1), (0, 1, 2), (1, 0, 1), (1, 1, 2)]
        for candidate, items in [(None, True), ([(0, 1)], False)]:
            with self.subTest(candidate=candidate, items=items):
                selected, receipt = self.execute_mock(records, hits=[0], candidate=candidate, items=items)
                self.assertIsNone(selected)
                self.assertFalse(receipt["found"])
                self.assertEqual(receipt["kernel_digest_comparisons"], 4)

    def test_malformed_solver_completion_is_rejected(self):
        outputs = ["HIT index=2\nDONE backend=cpu searched=2 hits=1 kernel_seconds=1 transfer_and_kernel_seconds=1\n",
                   "DONE backend=cpu searched=1 hits=0 kernel_seconds=1 transfer_and_kernel_seconds=1\n",
                   "DONE backend=cpu searched=2 hits=0 kernel_seconds=1 transfer_and_kernel_seconds=1\n" * 2,
                   "HIT index=0\nHIT index=0\nDONE backend=cpu searched=2 hits=2 kernel_seconds=1 transfer_and_kernel_seconds=1\n"]
        for output in outputs:
            fake = SimpleNamespace(stdout=output)
            with self.subTest(output=output), mock.patch.object(subprocess, "run", return_value=fake), \
                    self.assertRaises(RuntimeError):
                accelerated_nonce.invoke(Path("/unused-test-binary"), b"job", bytes(64), probes=0)


class SourceIntegrityTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pqsb-pin-fixture-")
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name)
        self.git("init", "-q")
        self.pkg = self.repo / "app" / "qsb2"
        self.pkg.mkdir(parents=True)
        self.original = b"VALUE = 'pinned-source'\n# $Format:%H$\n"
        (self.pkg / "__init__.py").write_bytes(self.original)
        (self.repo / "app" / "README.md").write_text("Pinned fixture\n")
        self.git("add", "app")
        self.git("-c", "user.name=PQSB Fixture", "-c", "user.email=fixture@example.invalid",
                 "commit", "-qm", "pinned test source")
        self.pin = self.git("rev-parse", "HEAD").strip()
        self.pin_patch = mock.patch.object(pinned_source, "PIN", self.pin)
        self.app_patch = mock.patch.object(pinned_source, "APP", "app")
        self.pin_patch.start()
        self.app_patch.start()
        self.addCleanup(self.pin_patch.stop)
        self.addCleanup(self.app_patch.stop)

    def git(self, *args):
        return subprocess.check_output(["git", "-C", str(self.repo), *args], text=True, stderr=subprocess.PIPE)

    def test_modified_worktree_and_untracked_bytecode_are_excluded(self):
        (self.pkg / "__init__.py").write_text("raise RuntimeError('worktree executed')\n")
        (self.pkg / "__pycache__").mkdir()
        (self.pkg / "__pycache__" / "__init__.cpython-312.pyc").write_bytes(b"poisoned test bytes")
        with pinned_source.snapshot(self.repo, import_modules=False) as (app, provenance):
            self.assertEqual((app / "qsb2" / "__init__.py").read_bytes(), self.original)
            self.assertFalse((app / "qsb2" / "__pycache__").exists())
            self.assertEqual(provenance["git_blob_files_verified"], 2)

    def test_local_export_ignore_cannot_remove_pinned_package(self):
        (self.repo / ".git" / "info" / "attributes").write_text("app/qsb2 export-ignore\n")
        with self.assertRaisesRegex(ValueError, "file set"):
            with pinned_source.snapshot(self.repo, import_modules=False):
                pass

    def test_local_export_subst_cannot_rewrite_pinned_bytes(self):
        (self.repo / ".git" / "info" / "attributes").write_text("app/qsb2/__init__.py export-subst\n")
        with self.assertRaisesRegex(ValueError, "bytes differ"):
            with pinned_source.snapshot(self.repo, import_modules=False):
                pass

    def test_wrong_head_is_rejected(self):
        with mock.patch.object(pinned_source, "PIN", "0" * 40), self.assertRaises(ValueError):
            pinned_source.verify_source(self.repo)


@unittest.skipUnless(os.environ.get("PQSB_SOURCE"), "PQSB_SOURCE enables upstream integration tests")
class UpstreamNonceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.context = pinned_source.snapshot(Path(os.environ["PQSB_SOURCE"]))
        cls.app, cls.provenance = cls.context.__enter__()
        from qsb2 import ecc, p2wsh, p2wsh_pins, predicate, tx
        cls.ecc, cls.p2wsh, cls.pins, cls.pr, cls.txmod = ecc, p2wsh, p2wsh_pins, predicate, tx
        # Public deterministic fixture; all nine positions use low-work test lengths.
        n, h, pins = 79, 9, 4
        limit = predicate.bounds(59)[1]
        low, high = limit + 1, (predicate.N - 1) // 2 - limit
        width = (high - low + 1) // n
        spread = width - 2 * limit - 1
        cells = sorted(range(n), key=lambda i: hashlib.sha256(b"PQSB/cell" + bytes([i])).digest())
        scalars = [low + cell * width + int.from_bytes(
            hashlib.sha256(b"PQSB/scalar" + bytes([i])).digest(), "big") % spread
            for i, cell in enumerate(cells)]
        cls.lock = p2wsh_pins.PinLock(scalars, 1, (59,) * h, pins)

    @classmethod
    def tearDownClass(cls):
        cls.context.__exit__(None, None, None)

    def make_tx(self):
        tx = self.txmod.Tx(2, 12345)
        tx.inputs.append(self.txmod.Input("12" * 32, 4, sequence=0xfffffffd))
        tx.outputs = [(98000, b"\x00\x14" + bytes(20))]
        return tx

    def test_all_pinned_bip143_contexts_match_cached_hashes(self):
        from nonce_reference import digest_parity
        receipt = digest_parity(self.lock, self.make_tx(), 100000, count=16)
        self.assertEqual(receipt["exact_digest_comparisons"], 16 * (self.lock.h + 1))
        self.assertTrue(receipt["all_equal"])

    def test_prefilter_keeps_exact_boundary_solutions(self):
        s = self.lock.s[0]
        for length in range(54, 60):
            lo, hi = self.pr.bounds(length)
            n, prefixes = self.pr.near_keys([s, self.pr.N - s], hi)
            shift = 256 - 8 * n
            for distance in [lo, lo + 1, hi - 1, hi]:
                for sign in [-1, 1]:
                    d = (distance - sign * s) % self.pr.N
                    z_next = d * self.pr.K % self.pr.N
                    self.assertEqual(self.pr.sign_of(z_next, 0, s, length), sign)
                    self.assertIn((-z_next) % self.pr.N >> shift, prefixes)

    def test_mutation_controls_repair_ordinary_signature(self):
        from run_reference import mutate_spend
        tx = self.make_tx()
        append_nonce(tx)
        tx.inputs[0].witness = [b"synthetic placeholder", self.lock.script]
        controls = mutate_spend(self.lock, tx, 100000)
        self.assertEqual(len(controls), 7)
        for name, changed, amount in controls:
            r, s, hash_type = self.ecc.parse_der(changed.inputs[0].witness[0])
            self.assertEqual(hash_type, 1, name)
            self.assertTrue(self.ecc.verify(self.ecc.mul(self.lock.key),
                self.lock.digests(changed, amount)[-1], r, s), name)
            self.assertEqual(changed.inputs[0].witness[1:], tx.inputs[0].witness[1:])

    @unittest.skipUnless(os.environ.get("PQSB_NONCE_BINARY"), "PQSB_NONCE_BINARY enables native kernel tests")
    def test_kernel_candidate_set_and_digest_bytes_match_reference(self):
        tx = self.make_tx()
        idx = append_nonce(tx)
        job = accelerated_nonce.job_bytes(self.lock, tx, 100000)
        samples = b"".join(hashlib.sha256(b"PQSB/native-candidate-parity" + struct.pack("<I", i)).digest()
                           for i in range(2048))
        hits, digests, done = accelerated_nonce.invoke(Path(os.environ["PQSB_NONCE_BINARY"]), job,
                                                      samples, probes=16, threads=2)
        expected = []
        for i in range(2048):
            set_nonce(tx, idx, samples[32*i:32*(i+1)])
            # The native filter deliberately defers pins to the final host check.
            if self.p2wsh.Lock.try_tx(self.lock, tx, 100000):
                expected.append(i)
        self.assertGreater(len(expected), 0, "public corpus must exercise successful gate candidates")
        self.assertEqual(hits, expected)
        self.assertEqual(done["searched"], 2048)
        self.assertEqual(len(digests), 16 * (self.lock.h + 1))
        for i, context, value in digests:
            set_nonce(tx, idx, samples[32*i:32*(i+1)])
            self.assertEqual(value, self.lock.digests(tx, 100000)[context] % self.pr.N)

    @unittest.skipUnless(os.environ.get("PQSB_NONCE_BINARY"), "PQSB_NONCE_BINARY enables native kernel tests")
    def test_native_job_parser_rejects_wrapping_offsets(self):
        tx = self.make_tx()
        append_nonce(tx)
        job = bytearray(accelerated_nonce.job_bytes(self.lock, tx, 100000))
        output_header = 16 + 4*self.lock.h + 36*(2*self.lock.n) + 64*self.lock.h
        blocks = struct.unpack_from("<I", job, output_header)[0]
        hash_offset_field = output_header + 8 + 64*blocks + 32 + 4
        for label, offset in [("output nonce", output_header + 4), ("hashOutputs", hash_offset_field)]:
            changed = bytearray(job)
            struct.pack_into("<I", changed, offset, 0xffffffe0)
            with self.subTest(field=label), self.assertRaises(subprocess.CalledProcessError):
                accelerated_nonce.invoke(Path(os.environ["PQSB_NONCE_BINARY"]), bytes(changed), bytes(32))


if __name__ == "__main__":
    unittest.main()
