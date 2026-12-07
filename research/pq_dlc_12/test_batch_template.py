import unittest
from dataclasses import replace
from batch_template import Payout, serialize, parse, check_exact, MAX_MONEY

TXID = '0123456789abcdef'*4
FUNDING = '0020' + 'ff'*32
NONCE = bytes(range(32))


def fixture(n):
    payouts = tuple(Payout('0020'+format(i+1,'064x'), 10000+i) for i in range(n))
    fee = 2500
    return TXID, 7, payouts, sum(p.amount for p in payouts)+fee, fee, FUNDING, NONCE, 123


class Tests(unittest.TestCase):
    def test_roundtrip_and_sizes(self):
        for n in range(1,33):
            args = fixture(n)
            raw = serialize(*args)
            self.assertEqual(len(raw), 137+43*(n-1))
            self.assertEqual(parse(raw), (args[0],args[1],args[2],args[6],args[7]))
            self.assertTrue(check_exact(raw,*args))

    def test_single_output_legacy_template_parity(self):
        args = fixture(1)
        p = args[2][0]
        expected = (bytes.fromhex('0200000001') + bytes.fromhex(TXID)[::-1] + bytes.fromhex('0700000000feffffff02')
                    + p.amount.to_bytes(8,'little') + bytes.fromhex('22'+p.destination)
                    + bytes.fromhex('0000000000000000226a20') + NONCE + bytes.fromhex('7b000000'))
        self.assertEqual(serialize(*args),expected)

    def test_every_byte_mutation(self):
        for n in (1,2,3,8,32):
            args = fixture(n)
            raw = serialize(*args)
            for i in range(len(raw)):
                bad = raw[:i]+bytes([raw[i]^1])+raw[i+1:]
                with self.assertRaises(ValueError): check_exact(bad,*args)

    def test_order_and_value_mutation(self):
        args = fixture(3)
        p = args[2]
        for new in (p[::-1],(replace(p[0],amount=p[0].amount+1),replace(p[1],amount=p[1].amount-1),p[2])):
            mutated = serialize(*args[:2],new,*args[3:])
            self.assertNotEqual(mutated,serialize(*args))
            with self.assertRaises(ValueError): check_exact(mutated,*args)

    def test_invalid_policy(self):
        args = fixture(2)
        p = args[2]
        for new in ((),list(p),p*17,(p[0],p[0]),(replace(p[0],destination=FUNDING),p[1]),
                    (replace(p[0],destination='0014'+'ab'*20),p[1]),(replace(p[0],amount=True),p[1]),
                    (replace(p[0],amount=329),p[1]),(replace(p[0],amount=MAX_MONEY+1),p[1]),
                    (replace(p[0],amount=p[0].amount+1),p[1])):
            with self.assertRaises(ValueError): serialize(*args[:2],new,*args[3:])
        for i,value in ((0,'x'),(1,True),(1,-1),(3,MAX_MONEY+1),(4,0),(4,True),(5,'x'),(6,b'x'),(7,500_000_000),(7,-1)):
            bad=list(args);bad[i]=value
            with self.assertRaises(ValueError): serialize(*bad)

    def test_parser_rejects_malformed(self):
        raw=serialize(*fixture(3))
        for bad in (raw[:-1],raw+b'\x00',raw[:4]+b'\xfd\x01\x00'+raw[5:],raw[:46]+b'\xfd\x04\x00'+raw[47:],raw[:4]+b'\x00'+raw[5:]):
            with self.assertRaises(ValueError): parse(bad)


if __name__ == '__main__': unittest.main()
