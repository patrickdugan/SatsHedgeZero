import unittest
from dataclasses import replace
from hashlib import sha384
from statement import GENESIS, MAGIC, ROOTS, SIZE, Statement, require_expected


def fixture():
    roots = [sha384(n.encode("ascii")).digest() for n in ROOTS]
    return Statement(0, 7, 10, 12, 5, GENESIS[0], bytes(range(32)), *roots)


class CodecTests(unittest.TestCase):
    def test_round_trip(self):
        s = fixture()
        b = s.encode()
        self.assertEqual(len(b), SIZE)
        self.assertEqual(Statement.decode(b), s)
        self.assertEqual(len(s.digest()), 48)
        self.assertEqual(require_expected(b, s), s)

    def test_all_single_byte_mutations_rejected_against_pin(self):
        s = fixture()
        b = s.encode()
        for i in range(len(b)):
            with self.subTest(offset=i):
                m = bytearray(b)
                m[i] ^= 1
                with self.assertRaises(ValueError):
                    require_expected(bytes(m), s)

    def test_bad_inputs(self):
        s = fixture()
        for kwargs in ({"network": 2}, {"network": 1}, {"epoch": 0},
                       {"first_seq": 13}, {"row_count": 0},
                       {"row_count": 2**32}, {"epoch": True},
                       {"auth_root": bytes(48)}, {"auth_root": bytes(32)},
                       {"settlement_txid": bytes(32)}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                replace(s, **kwargs).encode()
        for b in (s.encode()[:-1], s.encode()+b"\0",
                  b"UTXOREF_L2_SETTLEMENT_GROTH16_V0\0".ljust(SIZE, b"\0")):
            with self.assertRaises(ValueError):
                Statement.decode(b)

    def test_testnet_and_scope(self):
        s = fixture()
        t = replace(s, network=1, genesis=GENESIS[1])
        self.assertNotEqual(t.digest(), s.digest())
        self.assertEqual(Statement.decode(t.encode()), t)
        with self.assertRaises(ValueError):
            require_expected(t.encode(), s)

    def test_commitments_are_independent_pins(self):
        s = fixture()
        for name in ROOTS:
            t = replace(s, **{name: sha384(b"mutation"+name.encode()).digest()})
            self.assertNotEqual(t.digest(), s.digest())
            with self.assertRaises(ValueError):
                require_expected(t.encode(), s)


if __name__ == "__main__":
    unittest.main()
