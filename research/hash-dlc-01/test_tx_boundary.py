import unittest
from dataclasses import replace
from hash_dlc import Contract,LamportSigner
from tx_boundary import Policy

class TxTests(unittest.TestCase):
    def setUp(self):
        self.signers=[LamportSigner(bytes([i])*32) for i in range(4)]
        self.c=Contract('test','logical-commit','event','A','B',500,500,100,10,200,10,20,3,1,tuple(s.public for s in self.signers))
        self.p=Policy(self.c,bytes(32),0,b'\x51',b'\x52',100)
        self.v=tuple((i,s.sign(self.c.message(110))) for i,s in enumerate(self.signers[:3]))
    def test_conservation_all_prices(self):
        for x in range(201): self.assertEqual(sum(v for v,_ in self.p.template(x).outputs)+self.p.fee,self.p.funding_amount)
        self.assertEqual(self.p.template_counts(),(101,0))
    def test_mutations(self):
        t=self.p.template(110)
        self.assertTrue(self.p.accepts(t,15,1100,110,self.v))
        for bad in (replace(t,outputs=((600,b'\x53'),(400,b'\x52'))),replace(t,outputs=((599,b'\x51'),(401,b'\x52'))),replace(t,index=1),replace(t,txid=bytes([1])*32),replace(t,sequence=0xffffffff),replace(t,locktime=0),replace(t,version=1),replace(t,outputs=t.outputs+((0,b'\x53'),)),replace(t,outputs=((600.0,b'\x51'),(400,b'\x52'))),replace(t,index=False)):
            self.assertFalse(self.p.accepts(bad,15,1100,110,self.v))
        self.assertFalse(self.p.accepts(t,15,1101,110,self.v))
    def test_race(self):
        t,r=self.p.template(110),self.p.template()
        self.assertFalse(self.p.accepts(t,9,1100,110,self.v))
        self.assertFalse(self.p.accepts(r,19,1100))
        self.assertTrue(self.p.accepts(t,19,1100,110,self.v))
        self.assertTrue(self.p.accepts(r,20,1100))
        self.assertFalse(self.p.accepts(t,20,1100,110,self.v))
        self.assertTrue(self.p.accepts(t,20,1100,110,self.v,strict_cutoff=False))
    def test_ctv_boundary(self):
        t=self.p.template(110)
        self.assertEqual(t.ctv(),replace(t,txid=bytes([2])*32,index=1).ctv())
        self.assertNotEqual(t.ctv(),replace(t,outputs=t.outputs[::-1]).ctv())
        self.assertEqual(len(t.serialize()),71)
    def test_terms_commitment(self):
        self.assertNotEqual(self.p.terms_digest,replace(self.p,fee=101).terms_digest)
        self.assertEqual(self.p.terms_digest,replace(self.p,txid=bytes([2])*32).terms_digest)
    def test_dust(self):
        self.assertEqual(replace(self.p,min_output=330).template_counts(),(37,64))

if __name__=='__main__': unittest.main()
