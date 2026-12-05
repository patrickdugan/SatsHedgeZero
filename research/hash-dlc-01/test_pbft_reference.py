import unittest
from dataclasses import replace
from pbft_reference import Model
from hash_dlc import LamportSigner, key_id, verify

class PBFTTests(unittest.TestCase):
    def setUp(self):
        self.model = Model(faults=(0,))
        self.signer = LamportSigner(bytes(32))
        self.key = key_id(self.signer.public)

    def changes(self, view, ids=(0,1,2)):
        return tuple(self.model.change(i,self.key,view) for i in ids)

    def prepared(self, view, value, changes, ids=(0,1,2)):
        return tuple(self.model.prepare(i,self.key,view,value,changes) for i in ids)

    def commits(self, view, value, prepares, ids=(0,1,2)):
        return tuple(self.model.commit(i,self.key,view,value,prepares) for i in ids)

    def test_commit_gate(self):
        changes = self.changes(1)
        prepares = self.prepared(1,b"A",changes)
        with self.assertRaises(ValueError):
            self.model.sign(self.signer,b"A",1,prepares)
        commits = self.commits(1,b"A",prepares)
        sig = self.model.sign(self.signer,b"A",1,commits)
        self.assertTrue(verify(self.signer.public,b"A",sig))
        with self.assertRaises(ValueError):
            self.model.sign(self.signer,b"B",1,commits)

    def test_view_change_preserves_committed_value(self):
        c = self.changes(1)
        p = self.prepared(1,b"A",c)
        self.commits(1,b"A",p)
        c2 = (self.model.corrupt_vote(0,self.key,2,"change",b""),
              self.model.change(1,self.key,2),
              self.model.change(3,self.key,2))
        with self.assertRaises(ValueError):
            self.model.prepare(3,self.key,2,b"B",c2)
        p2 = self.prepared(2,b"A",c2,(0,1,3))
        self.assertTrue(self.model.qc(self.commits(2,b"A",p2,(0,1,3)),self.key,2,"commit",b"A"))

    def test_split_prepare_recovery(self):
        c = self.changes(1)
        self.model.prepare(1,self.key,1,b"A",c)
        self.model.prepare(2,self.key,1,b"B",c)
        c2 = self.changes(2,(1,2,3))
        p2 = self.prepared(2,b"B",c2,(1,2,3))
        self.assertTrue(self.model.qc(self.commits(2,b"B",p2,(1,2,3)),self.key,2,"commit",b"B"))

    def test_stale_commit(self):
        c = self.changes(1)
        p = self.prepared(1,b"A",c)
        self.model.change(1,self.key,2)
        with self.assertRaises(ValueError):
            self.model.commit(1,self.key,1,b"A",p)

    def test_forgery_and_duplicates(self):
        c = self.changes(1)
        p = self.prepared(1,b"A",c)
        self.assertFalse(self.model.qc((p[0],p[0],p[1]),self.key,1,"prepare",b"A"))
        self.assertFalse(self.model.qc((replace(p[0],epoch="other"),p[1],p[2]),self.key,1,"prepare",b"A"))
        self.assertFalse(self.model.qc(p,"different-key",1,"prepare",b"A"))

    def test_double_prepare(self):
        c = self.changes(1)
        self.model.prepare(1,self.key,1,b"A",c)
        with self.assertRaises(ValueError):
            self.model.prepare(1,self.key,1,b"B",c)
        with self.assertRaises(ValueError):
            self.model.corrupt_vote(1,self.key,1,"prepare",b"B")

if __name__ == "__main__":
    unittest.main()
