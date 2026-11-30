import tempfile
import unittest
from pathlib import Path
from dataclasses import replace
from hash_dlc import Contract,key_id,certificate,LamportSigner
from hash_agreement import Book,Member
from threshold_custody import deal,combine
from tx_boundary import Policy
from template_tree import intervals,root,proof,verify_interval

class EndToEnd(unittest.TestCase):
    def test_threshold_oracles_to_settlement(self):
        with tempfile.TemporaryDirectory() as tmp:
            deals=[deal() for _ in range(4)]
            c=Contract('test','logical-id','price','A','B',500,500,100,10,200,10,20,3,1,tuple(p for p,_ in deals))
            policy=Policy(c,bytes(32),0,b'\x51',b'\x52',100)
            msg=c.message(110); votes=[]
            for i,(pub,holders) in enumerate(deals[:3]):
                seeds=[bytes([4*i+j+1])*32 for j in range(4)]
                book=Book.fixture('contract-oracle',key_id(pub),1,seeds)
                nodes=[Member(book,j,s,Path(tmp)/f'{i}-{j}') for j,s in enumerate(seeds)]
                ch=tuple(n.vote(1,'change') for n in nodes[:3]); pr=tuple(n.vote(1,'prepare',msg,ch) for n in nodes[:3]); cm=tuple(n.vote(1,'commit',msg,pr) for n in nodes[:3])
                shares=tuple(h.enroll(book).release(book,1,msg,cm) for h in holders[:2]); votes.append((i,combine(pub,msg,shares)))
            votes=tuple(votes); tx=policy.template(110)
            self.assertTrue(certificate(c,110,votes))
            self.assertTrue(policy.accepts(tx,15,1100,110,votes))
            self.assertFalse(policy.accepts(tx,15,1100,110,votes[:2]))
            self.assertFalse(policy.accepts(policy.template(111),15,1100,111,votes))
            self.assertFalse(certificate(replace(c,event='other'),110,votes))

    def test_template_intervals(self):
        ss=[LamportSigner(bytes([i])*32) for i in range(4)]
        c=Contract('test','logical-id','price','A','B',500,500,100,10,200,10,20,3,1,tuple(s.public for s in ss))
        p=Policy(c,bytes(32),0,b'\x51',b'\x52',100)
        for min_output,expected,covered in ((1,101,201),(330,37,137)):
            pol=replace(p,min_output=min_output); entries=intervals(pol); commitment=root(entries)
            self.assertEqual(len(entries),expected)
            count=0
            for price in range(201):
                matches=[(i,e) for i,e in enumerate(entries) if e.lo<=price<=e.hi]
                try: h=pol.template(price).ctv()
                except ValueError:
                    self.assertFalse(matches); continue
                self.assertEqual(len(matches),1); i,e=matches[0]; pr=proof(entries,i)
                self.assertTrue(verify_interval(commitment,e,price,h,pr))
                self.assertFalse(verify_interval(commitment,e,price,bytes(32),pr))
                self.assertFalse(verify_interval(commitment,e,e.hi+1,h,pr)); count+=1
            self.assertEqual(count,covered)

if __name__=='__main__': unittest.main()
