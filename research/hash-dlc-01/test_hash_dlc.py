import itertools
import unittest
from dataclasses import replace
from hash_dlc import Contract, LamportSigner, Ledger, certificate


class HashDLCTest(unittest.TestCase):
    def setUp(self):
        # PUBLIC, predictable seeds solely for reproducible tests. Never fund these keys.
        self.signers = [LamportSigner(bytes([i])*32) for i in range(4)]
        self.c = Contract('research-test','outpoint:0','price/event','A','B',500,500,100,10,200,10,20,3,1,tuple(s.public for s in self.signers))

    def votes(self, price=110, indices=(0,1,2)):
        return tuple((i,self.signers[i].sign(self.c.message(price))) for i in indices)

    def ledger(self):
        l = Ledger(); self.assertTrue(l.fund(self.c)); return l

    def test_exhaustive_payout(self):
        last = -1
        for p in range(201):
            a,b = self.c.payout(p)
            self.assertEqual(a[1]+b[1],1000)
            self.assertGreaterEqual(a[1],last)
            self.assertGreaterEqual(b[1],0)
            last = a[1]
        self.assertEqual(self.c.payout(0),(('A',0),('B',1000)))
        self.assertEqual(self.c.payout(200),(('A',1000),('B',0)))

    def test_valid_settlement_and_double_spend(self):
        l=self.ledger(); args=dict(height=15,price=110,votes=self.votes(),outputs=self.c.payout(110))
        self.assertTrue(l.spend(self.c.outpoint,**args))
        self.assertFalse(l.spend(self.c.outpoint,**args))
        self.assertFalse(l.fund(self.c))
        self.assertFalse(l.spend(self.c.outpoint,height=20,outputs=self.c.refund()))

    def test_reject_redirect_and_wrong_amount(self):
        v=self.votes(); l=self.ledger()
        for out in [(('attacker',600),('B',400)),(('A',601),('B',399)),(('A',600),('B',401)),(('A',600.0),('B',400))]:
            self.assertFalse(l.spend(self.c.outpoint,height=15,price=110,votes=v,outputs=out))
        self.assertTrue(l.spend(self.c.outpoint,height=15,price=110,votes=v,outputs=self.c.payout(110)))

    def test_certificate_rejections(self):
        v=self.votes()
        self.assertTrue(certificate(self.c,110,v))
        for bad in [v[:2],(v[0],v[0],v[1]),((4,v[0][1]),v[1],v[2]),((True,v[0][1]),v[1],v[2]),((0,(b'\x00'*32,)*256),v[1],v[2]),((0,v[0][1][:-1]),v[1],v[2])]:
            self.assertFalse(certificate(self.c,110,bad))
        for bad_price in [111,-1,201,True,110.0]:
            self.assertFalse(certificate(self.c,bad_price,v))

    def test_context_replay(self):
        v=self.votes()
        for update in [dict(chain='another-chain'),dict(outpoint='other:1'),dict(event='other-event'),dict(strike=101),dict(a_address='other-A'),dict(expiry=21)]:
            self.assertFalse(certificate(replace(self.c,**update),110,v))

    def test_refund_boundary(self):
        v=self.votes(); out=self.c.payout(110)
        for height, expected in [(9,False),(10,True),(19,True),(20,False),(21,False)]:
            self.assertEqual(self.ledger().spend(self.c.outpoint,height=height,price=110,votes=v,outputs=out),expected)
        for height in (9,10,19):
            self.assertFalse(self.ledger().spend(self.c.outpoint,height=height,outputs=self.c.refund()))
        l=self.ledger()
        self.assertFalse(l.spend(self.c.outpoint,height=20,outputs=out))
        self.assertTrue(l.spend(self.c.outpoint,height=20,outputs=self.c.refund()))
        self.assertFalse(l.spend(self.c.outpoint,height=21,outputs=self.c.refund()))

    def test_one_time_guard_and_rollback_limit(self):
        s=self.signers[0]; m=self.c.message(110)
        self.assertEqual(s.sign(m),s.sign(m))
        with self.assertRaises(ValueError): s.sign(self.c.message(111))
        # Cloning or restoring the same seed bypasses the volatile guard.
        restored=LamportSigner(bytes([0])*32)
        self.assertEqual(restored.public,s.public)
        self.assertNotEqual(restored.sign(self.c.message(111)),s.sign(m))

    def test_unsafe_params(self):
        for update in [dict(quorum=2),dict(quorum=4),dict(faults=2),dict(expiry=10),dict(a=-1),dict(oracle_keys=(self.c.oracle_keys[0],)*4)]:
            with self.assertRaises(ValueError): replace(self.c,**update)

    def test_quorum_exhaustive(self):
        n=4; q=3; f=1
        committees=list(map(set,itertools.combinations(range(n),q)))
        faults=[set()]+[{i} for i in range(n)]
        for a,b,c in itertools.product(committees,committees,faults):
            self.assertTrue((a&b)-c)
        # Unsafe 2-of-4 admits disjoint certificates.
        self.assertFalse({0,1}&{2,3})

if __name__=='__main__': unittest.main(verbosity=2)
