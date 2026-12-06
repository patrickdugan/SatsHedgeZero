"""Real registry/fence integration, synthetic artifacts only; run in the repository checkout."""
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from threading import Event
import shutil
import sys
import tempfile
import unittest
import test_policy as fixtures
from policy import authorize, Observation, digest

ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"pqsb_01"),str(ROOT/"pqsb_02")]
from custody import IndependentFence, VaultBinding, VaultStore, CustodyError
from reserve_manager import Registry


class RegistryIntegration(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixtures.PolicyTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        fixtures.PolicyTests.tearDownClass()

    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.t=fixtures.PolicyTests.t
        t=self.t
        self.binding=VaultBinding(t.pool,t.txid,t.vout,t.script_hash,t.genesis,t.contract_id)
        self.fence=IndependentFence.create(self.root/"independent"/"fence.sqlite")
        self.registry=Registry.create(self.root/"ledger",self.fence)
        self.vault,_,_=self.registry.enroll(self.binding,t.amount,bytes.fromhex("0020"+t.script_hash))
        self.calls=0

    def observe(self,height):
        t=self.t
        return Observation(height,t.genesis,t.txid,t.vout,t.amount,bytes.fromhex("0020"+t.script_hash),6)

    def votes(self,outcome):
        return () if outcome=="refund" else tuple((i,fixtures.PolicyTests.sigs[outcome,i]) for i in range(3))

    def sign(self,plan):
        self.assertTrue(self.fence.status(self.binding)["claimed"])
        self.calls+=1
        return b"synthetic:"+plan

    def verify(self,plan,raw):
        return raw==b"synthetic:"+plan

    def request(self,outcome,height,signer=None):
        return authorize(self.registry,self.t,outcome,self.votes(outcome),
                         lambda:self.observe(height),signer or self.sign,self.verify)

    def test_claim_reorg_and_exact_replay(self):
        stale=self.root/"stale.sqlite"
        shutil.copyfile(self.vault.path,stale)
        artifact=self.request("A",200)
        raw=self.vault.release("broadcaster")
        self.assertEqual(digest(raw),artifact)
        self.vault.observe_confirmation(artifact,201)
        self.vault.observe_reorg()
        self.assertTrue(self.fence.status(self.binding)["claimed"])
        self.assertEqual(raw,self.vault.release("broadcaster"))
        with self.assertRaises(CustodyError): self.request("refund",220)
        with self.assertRaises(CustodyError): self.request("B",200)
        rolled=VaultStore(stale,self.fence,self.binding)
        with self.assertRaises(CustodyError): rolled.status()
        self.assertEqual(self.calls,1)

    def test_refund_before_and_after_maturity(self):
        with self.assertRaises(ValueError): self.request("refund",219)
        self.assertFalse(self.fence.status(self.binding)["claimed"])
        artifact=self.request("refund",220)
        self.assertEqual(digest(self.vault.release("broadcaster")),artifact)
        with self.assertRaises(CustodyError): self.request("A",200)

    def test_crash_burns(self):
        def crash(plan):
            raise InterruptedError("simulated after claim")
        with self.assertRaises(InterruptedError): self.request("A",200,crash)
        self.assertTrue(self.fence.status(self.binding)["claimed"])
        with self.assertRaises(CustodyError): self.request("refund",220)
        with self.assertRaises(CustodyError): self.vault.release("broadcaster")

    def test_conflicting_quorums_race(self):
        # The fixture deliberately supplies conflicting quorum certificates.
        # Real oracle safety assumes at most one equivocator.
        entered,done=Event(),Event()
        def slow(plan):
            entered.set()
            if not done.wait(10): raise RuntimeError("test timeout")
            return self.sign(plan)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first=pool.submit(self.request,"A",200,slow)
            try:
                self.assertTrue(entered.wait(10))
                rival=pool.submit(self.request,"B",200)
                with self.assertRaises(CustodyError): rival.result(10)
            finally:
                done.set()
            first.result(10)
        self.assertEqual(self.calls,1)


if __name__=="__main__": unittest.main()
