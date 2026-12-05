import unittest
import tempfile
from pathlib import Path
from hash_dlc import key_id, verify
from hash_agreement import Book, Member
from threshold_custody import deal, combine, P

class CustodyTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup)
        self.public,self.holders=deal()
        seeds=[bytes([i+1])*32 for i in range(4)]
        self.book=Book.fixture('test',key_id(self.public),1,seeds)
        self.holders=tuple(h.enroll(self.book) for h in self.holders)
        self.members=[Member(self.book,i,s,Path(t.name)/str(i)) for i,s in enumerate(seeds)]
        c=tuple(m.vote(1,'change') for m in self.members[:3]); p=tuple(m.vote(1,'prepare',b'A',c) for m in self.members[:3]); self.commits=tuple(m.vote(1,'commit',b'A',p) for m in self.members[:3])
    def shares(self): return tuple(h.release(1,b'A',self.commits) for h in self.holders)
    def test_all_pairs(self):
        from itertools import combinations
        shares=self.shares()
        for pair in combinations(shares,2): self.assertTrue(verify(self.public,b'A',combine(self.public,b'A',pair)))
    def test_invalid_share(self):
        a,b,c,d=self.shares(); bad=(a[0],tuple((y+1)%P for y in a[1]))
        with self.assertRaises(ValueError): combine(self.public,b'A',(bad,b))
        self.assertTrue(verify(self.public,b'A',combine(self.public,b'A',(bad,b,c))))
    def test_threshold_and_duplicates(self):
        a,*_=self.shares()
        for x in ((a,),(a,a)):
            with self.assertRaises(ValueError): combine(self.public,b'A',x)
    def test_gate(self):
        for msg,q in ((b'B',self.commits),(b'A',self.commits[:2])):
            with self.assertRaises(ValueError): self.holders[0].release(1,msg,q)
    def test_substitute_roster(self):
        seeds=[bytes([i+5])*32 for i in range(4)]
        other=Book.fixture('test',key_id(self.public),1,seeds)
        with tempfile.TemporaryDirectory() as t:
            ms=[Member(other,i,s,Path(t)/str(i)) for i,s in enumerate(seeds[:3])]
            c=tuple(m.vote(1,'change') for m in ms); p=tuple(m.vote(1,'prepare',b'B',c) for m in ms); q=tuple(m.vote(1,'commit',b'B',p) for m in ms)
            with self.assertRaises(ValueError): self.holders[0].release(1,b'B',q)
        with self.assertRaises(ValueError): self.holders[0].enroll(other)
    def test_wrong_key(self):
        _,other=deal()
        with self.assertRaises(ValueError): other[0].release(1,b'A',self.commits)

if __name__=='__main__': unittest.main()
