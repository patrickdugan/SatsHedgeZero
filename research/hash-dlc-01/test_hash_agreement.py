import json
import tempfile
import unittest
from pathlib import Path
from hash_dlc import LamportSigner, key_id, verify
from hash_agreement import Book, Member, authorize

class AuthTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup); self.root=Path(t.name)
        self.seeds=[bytes([i+1])*32 for i in range(4)]
        self.signer=LamportSigner(bytes(32)); self.key=key_id(self.signer.public)
        self.book=Book.fixture('test',self.key,3,self.seeds)
        self.members=[self.member(i) for i in range(4)]
    def member(self,i): return Member(self.book,i,self.seeds[i],self.root/str(i))
    def changes(self,v,ids=(0,1,2)): return tuple(self.members[i].vote(v,'change') for i in ids)
    def phase(self,v,p,x,e,ids=(0,1,2)): return tuple(self.members[i].vote(v,p,x,e) for i in ids)
    def decide(self):
        c=self.changes(1); p=self.phase(1,'prepare',b'A',c); return p,self.phase(1,'commit',b'A',p)
    def test_restart_and_gate(self):
        p,c=self.decide()
        self.assertTrue(verify(self.signer.public,b'A',authorize(self.book,self.signer,1,b'A',c)))
        self.assertEqual(self.member(0).vote(1,'commit',b'A',p),c[0])
        with self.assertRaises(ValueError): authorize(self.book,self.signer,1,b'A',p)
    def test_view_change(self):
        self.decide(); self.members[1]=self.member(1)
        c=self.changes(2,(1,2,3))
        with self.assertRaises(ValueError): self.phase(2,'prepare',b'B',c,(1,2,3))
        p=self.phase(2,'prepare',b'A',c,(1,2,3)); self.phase(2,'commit',b'A',p,(1,2,3))
    def test_crash_after_reserve(self):
        def crash(): raise RuntimeError('interruption')
        c=self.changes(1)
        with self.assertRaises(RuntimeError): self.members[0].vote(1,'prepare',b'A',c,after_commit=crash)
        m=self.member(0)
        with self.assertRaises(ValueError): m.vote(1,'prepare',b'B',c)
        self.assertEqual(self.book.check(m.vote(1,'prepare',b'A',c))['value'],'41')
    def test_tamper_and_duplicate(self):
        p,c=self.decide(); w=json.loads(c[0]); w['body']['value']='42'
        with self.assertRaises(ValueError): self.book.check(json.dumps(w))
        with self.assertRaises(ValueError): self.book.quorum((c[0],c[0],c[1]),1,'commit',b'A')
        with self.assertRaises(ValueError): self.book.quorum(c,2,'commit',b'A')
    def test_split_recovery(self):
        c=self.changes(1); self.members[1].vote(1,'prepare',b'A',c); self.members[2].vote(1,'prepare',b'B',c)
        c=self.changes(2,(1,2,3)); p=self.phase(2,'prepare',b'B',c,(1,2,3)); self.phase(2,'commit',b'B',p,(1,2,3))
    def test_stale_view(self):
        c=self.changes(1); p=self.phase(1,'prepare',b'A',c); self.members[0].vote(2,'change')
        with self.assertRaises(ValueError): self.members[0].vote(1,'commit',b'A',p)

if __name__=='__main__': unittest.main()
