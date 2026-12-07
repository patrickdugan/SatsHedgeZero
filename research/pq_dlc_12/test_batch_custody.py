"""Pinned SQLite integration tests; synthetic witness/verifier fixtures only."""
from dataclasses import asdict, replace
from pathlib import Path
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
import os
import signal
import unittest

from batch_custody import BatchPolicy, Payout, prepare_batch
from prepared_custody import Policy, Observation, Finalizer, CustodyError, digest, validate_structure
from custody import IndependentFence, VaultStore
from test_prepared_custody import SCRIPT, SECRET, synthetic_artifact


class Tests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(); self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.old = Policy('01'*32,'02'*32,2,digest(SCRIPT),'03'*32,'04'*32,'05'*32,
                          250000,2000,'0020'+'06'*32,100,120,True,'compressed_imm_rec_6a','owner',
                          digest(SECRET),(56,59,59),2)
        self.p = BatchPolicy(**asdict(self.old), payouts=(Payout(self.old.destination,100000),
                             Payout('0020'+'07'*32,100000),Payout('0020'+'08'*32,48000)))
        self.fence = IndependentFence.create(self.root/'independent'/'fence.sqlite')
        self.store = VaultStore.create(self.root/'vault.sqlite',self.fence,self.p.binding)
        self.obs = Observation(self.p.genesis,self.p.txid,self.p.vout,self.p.spk,self.p.amount,110,6)
        self.calls = 0
        self.policy_ok = True
        self.c = prepare_batch(self.p,'immediate_recovery',b'\x22'*32,lambda _:True)
        self.r = prepare_batch(self.p,'refund',b'\x33'*32,lambda _:True)

    def assemble(self,c,secret):
        self.assertEqual(self.fence.status(self.p.binding)['plan_sha256'],self.store.plan_hash(c.plan))
        self.calls += 1
        return synthetic_artifact(self.p,c,secret)

    def adapter(self,**overrides):
        args = dict(policy=self.p,store=self.store,script=SCRIPT,observe=lambda:self.obs,
                    check_candidate=lambda _:True,assemble=self.assemble,consensus=lambda *_:True,
                    policy_accept=lambda _:self.policy_ok)
        args.update(overrides)
        return Finalizer(**args)

    def test_one_payout_bytes_and_new_domain(self):
        p = BatchPolicy(**asdict(self.old),payouts=(Payout(self.old.destination,self.old.amount-self.old.fee),))
        self.assertEqual(p.unsigned('refund',self.r.nonce),self.old.unsigned('refund',self.r.nonce))
        self.assertNotEqual(p.identity,self.old.identity)
        self.assertNotEqual(p.binding,self.old.binding)

    def test_pool_cannot_reenroll_for_changed_outputs(self):
        p = replace(self.p,payouts=(self.p.payouts[0],self.p.payouts[2],self.p.payouts[1]))
        self.assertNotEqual(p.identity,self.p.identity)
        with self.assertRaises(CustodyError): self.fence.enroll(p.binding)
        with self.assertRaises(CustodyError): self.fence.enroll(self.old.binding)
        self.assertFalse(self.fence.status(self.p.binding)['claimed'])

    def test_mutated_unsigned_and_wrong_oracle_preclaim(self):
        a = self.adapter()
        for i in range(len(self.c.unsigned)):
            raw = self.c.unsigned
            bad = replace(self.c,unsigned=raw[:i]+bytes([raw[i]^1])+raw[i+1:])
            with self.assertRaises(CustodyError): a.finalize(bad,SECRET)
        with self.assertRaises(CustodyError): a.finalize(self.c,b'\x44'*32)
        self.assertFalse(self.fence.status(self.p.binding)['claimed'])
        self.assertEqual(self.calls,0)

    def test_mutated_signed_prefix_rejected(self):
        raw = synthetic_artifact(self.p,self.c,SECRET)
        for i in range(len(self.c.unsigned)-4):
            j = i if i < 4 else i+2
            bad = raw[:j]+bytes([raw[j]^1])+raw[j+1:]
            with self.assertRaises(CustodyError): validate_structure(self.p,self.c,SCRIPT,bad,SECRET)

    def test_release_policy_retry_reorg_and_refund_fence(self):
        a = self.adapter()
        ah = a.finalize(self.c,SECRET)
        self.policy_ok = False
        with self.assertRaises(CustodyError): a.release(self.c)
        self.assertIsNone(self.fence.status(self.p.binding)['first_audience'])
        self.policy_ok = True
        raw = a.release(self.c)
        self.store.observe_confirmation(ah,111);self.store.observe_reorg()
        reopened = VaultStore(self.store.path,IndependentFence(self.fence.path),self.p.binding)
        self.assertEqual(self.adapter(store=reopened).release(self.c),raw)
        self.obs = replace(self.obs,height=120)
        with self.assertRaises(CustodyError): a.finalize(self.r)
        self.assertEqual(self.calls,1)

    def test_racing_prepared_nonces(self):
        rival = prepare_batch(self.p,self.c.branch,b'\x55'*32,lambda _:True)
        def run(c):
            try: return self.adapter().finalize(c,SECRET)
            except CustodyError: return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run,(self.c,rival)))
        self.assertEqual(sum(r is not None for r in results),1)
        self.assertEqual(self.calls,1)

    @unittest.skipUnless(hasattr(os,'fork'),'requires POSIX fork')
    def test_kill_after_claim_burns(self):
        def die(*_): os.kill(os.getpid(),signal.SIGKILL)
        self.kill(lambda:self.adapter(assemble=die).finalize(self.c,SECRET))
        self.assertTrue(self.fence.status(self.p.binding)['claimed'])
        with self.assertRaises(CustodyError): self.adapter().release(self.c)
        self.obs=replace(self.obs,height=120)
        with self.assertRaises(CustodyError): self.adapter().finalize(self.r)

    @unittest.skipUnless(hasattr(os,'fork'),'requires POSIX fork')
    def test_kill_after_cache_resumes(self):
        def run():
            with patch.object(self.fence,'seal',side_effect=lambda *_:os.kill(os.getpid(),signal.SIGKILL)):
                self.adapter().finalize(self.c,SECRET)
        self.kill(run)
        self.assertIsNone(self.fence.status(self.p.binding)['artifact_sha256'])
        raw=self.adapter().release(self.c)
        self.assertEqual(raw,synthetic_artifact(self.p,self.c,SECRET))
        self.assertEqual(self.calls,0)

    def kill(self,fn):
        pid=os.fork()
        if pid==0:
            try: fn()
            except BaseException: os._exit(90)
            os._exit(91)
        _,status=os.waitpid(pid,0)
        self.assertTrue(os.WIFSIGNALED(status))
        self.assertEqual(os.WTERMSIG(status),signal.SIGKILL)


if __name__ == '__main__': unittest.main()
