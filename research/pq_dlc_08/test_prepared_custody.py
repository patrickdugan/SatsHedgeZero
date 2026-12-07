"""Real pinned SQLite fence tests, synthetic witness bytes and verifier doubles.
No Bitcoin consensus or cryptographic signing claims.
"""
import shutil
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from threading import Event
from unittest.mock import patch

from prepared_custody import (Policy, Observation, Finalizer, prepare, compact,
                              digest, validate_structure, CustodyError)
from custody import IndependentFence, VaultStore

SCRIPT = b"\x51" * 301  # public synthetic script; never funds or signs
SECRET = b"\x11" * 32


def synthetic_artifact(p, c, secret=None, flag=1):
    stack = []
    for pos in reversed(range(len(p.limits))):
        if pos < p.pins:
            stack.append(bytes(32))
        stack.extend([bytes(p.limits[pos]-1)+bytes([flag]), bytes(33),
                      bytes(58)+bytes([flag]), bytes(33), b"\x01"])
    stack.append(bytes(70)+bytes([flag]))
    if c.branch == "settle":
        stack.extend([secret, b"\x01"])
    elif c.branch == "immediate_recovery":
        stack.extend([secret, b"\x01", b""])
    else:
        stack.extend([b""] if p.mode == "compressed_direct" else [b"", b""])
    stack.append(SCRIPT)
    u = c.unsigned
    return u[:4]+b"\x00\x01"+u[4:-4]+compact(len(stack))+b"".join(compact(len(x))+x for x in stack)+u[-4:]


class Integration(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory(); self.addCleanup(td.cleanup)
        self.root = Path(td.name)
        self.p = Policy("01"*32,"02"*32,2,digest(SCRIPT),"03"*32,"04"*32,"05"*32,
                        250000,2000,"0020"+"06"*32,100,120,True,"compressed_imm_rec_6a","owner",
                        digest(SECRET),(56,59,59),2)
        self.fence = IndependentFence.create(self.root/"independent"/"fence.sqlite")
        self.store = VaultStore.create(self.root/"vault.sqlite",self.fence,self.p.binding)
        self.obs = Observation(self.p.genesis,self.p.txid,self.p.vout,self.p.spk,self.p.amount,110,6)
        self.candidate_ok = self.consensus_ok = self.policy_ok = True
        self.sign_calls = self.consensus_calls = self.policy_calls = 0
        self.r = prepare(self.p,"immediate_recovery",b"\x22"*32,self.candidate_check)
        self.f = prepare(self.p,"refund",b"\x33"*32,self.candidate_check)
        self.adapter = self.new_adapter()

    def candidate_check(self, c):
        return self.candidate_ok

    def assemble(self, c, secret):
        self.assertTrue(self.fence.status(self.p.binding)["claimed"])
        self.assertEqual(self.fence.status(self.p.binding)["plan_sha256"], self.store.plan_hash(c.plan))
        self.sign_calls += 1
        return synthetic_artifact(self.p,c,secret)

    def consensus(self, raw, spk, amount):
        self.assertEqual((spk,amount),(self.p.spk,self.p.amount))
        self.assertTrue(self.fence.status(self.p.binding)["claimed"])
        self.consensus_calls += 1
        return self.consensus_ok

    def policy(self, raw):
        self.assertIsNotNone(self.fence.status(self.p.binding)["artifact_sha256"])
        self.policy_calls += 1
        return self.policy_ok

    def new_adapter(self, **overrides):
        args=dict(policy=self.p,store=self.store,script=SCRIPT,observe=lambda:self.obs,
                  check_candidate=self.candidate_check,assemble=self.assemble,consensus=self.consensus,policy_accept=self.policy)
        args.update(overrides)
        return Finalizer(**args)

    def unclaimed(self):
        self.assertFalse(self.fence.status(self.p.binding)["claimed"])
        self.assertEqual(self.sign_calls,0)

    def test_prepare_both_private(self):
        self.unclaimed()
        self.assertNotEqual(self.r.plan,self.f.plan)
        self.assertNotIn("22"*32,repr(self.r))
        self.assertEqual(int.from_bytes(self.r.unsigned[-4:],"little"),100)
        self.assertEqual(int.from_bytes(self.f.unsigned[-4:],"little"),120)

    def test_wrong_secret_and_candidate_preclaim(self):
        for secret in (None,b"\x44"*32,b"x"):
            with self.assertRaises(CustodyError): self.adapter.finalize(self.r,secret)
        self.candidate_ok=False
        with self.assertRaises(CustodyError): self.adapter.finalize(self.r,SECRET)
        self.unclaimed()

    def test_template_corruption(self):
        for c in (replace(self.r,nonce=b"\x55"*32),replace(self.r,unsigned=self.r.unsigned[:-1]+b"\xff"),replace(self.r,policy_id="ff"*32),replace(self.r,branch="refund")):
            with self.assertRaises(CustodyError): self.adapter.finalize(c,SECRET)
        self.unclaimed()

    def test_stale_and_wrong_chain(self):
        initial=self.obs
        for obs in (replace(initial,confirmations=0),replace(initial,amount=250001),replace(initial,txid="ff"*32),replace(initial,script=b"x"),replace(initial,genesis="ff"*32),replace(initial,network_active=True),replace(initial,peers=1),replace(initial,network="test")):
            self.obs=obs
            with self.assertRaises(CustodyError): self.adapter.finalize(self.r,SECRET)
        self.unclaimed()

    def test_height_windows(self):
        for h in (99,120,121):
            self.obs=replace(self.obs,height=h)
            with self.assertRaises(CustodyError): self.adapter.finalize(self.r,SECRET)
        self.obs=replace(self.obs,height=119)
        with self.assertRaises(CustodyError): self.adapter.finalize(self.f)
        self.unclaimed()
        self.obs=replace(self.obs,height=120)
        self.adapter.finalize(self.f)
        self.assertEqual(self.sign_calls,1)

    def test_seal_before_release_and_retry_fee(self):
        ah=self.adapter.finalize(self.r,SECRET)
        self.assertEqual(self.consensus_calls,1)
        self.assertEqual(self.policy_calls,0)
        self.assertIsNone(self.fence.status(self.p.binding)["first_audience"])
        self.policy_ok=False
        with self.assertRaises(CustodyError): self.adapter.release(self.r)
        self.assertEqual(self.fence.status(self.p.binding)["artifact_sha256"],ah)
        self.assertIsNone(self.fence.status(self.p.binding)["first_audience"])
        self.policy_ok=True
        self.assertEqual(digest(self.adapter.release(self.r)),ah)
        self.assertEqual(self.sign_calls,1)
        self.assertEqual(self.policy_calls,2)

    def test_independent_consensus_false_burns(self):
        self.consensus_ok=False
        with self.assertRaises(CustodyError): self.adapter.finalize(self.r,SECRET)
        self.assertTrue(self.fence.status(self.p.binding)["claimed"])
        self.assertIsNone(self.fence.status(self.p.binding)["artifact_sha256"])
        with self.assertRaises(CustodyError): self.adapter.release(self.r)
        self.obs=replace(self.obs,height=120)
        with self.assertRaises(CustodyError): self.adapter.finalize(self.f)
        self.assertEqual(self.sign_calls,1)

    def test_policy_and_consensus_exact_bool(self):
        # An integer truthy result is not a verifier verdict.
        a=self.new_adapter(consensus=lambda *_:1)
        with self.assertRaises(CustodyError): a.finalize(self.r,SECRET)
        self.assertTrue(self.fence.status(self.p.binding)["claimed"])

    def test_assembler_changes_unsigned(self):
        def bad(c,s):
            raw=self.assemble(c,s)
            return raw[:15]+bytes([raw[15]^1])+raw[16:]
        with self.assertRaises(CustodyError): self.new_adapter(assemble=bad).finalize(self.r,SECRET)
        self.assertEqual(self.consensus_calls,0)
        self.assertTrue(self.fence.status(self.p.binding)["claimed"])

    def test_assembler_wrong_flag(self):
        def bad(c,s): return synthetic_artifact(self.p,c,s,flag=0x81)
        with self.assertRaises(CustodyError): self.new_adapter(assemble=bad).finalize(self.r,SECRET)
        self.assertEqual(self.consensus_calls,0)

    def test_malformed_witness_encoding(self):
        raw=synthetic_artifact(self.p,self.r,SECRET)
        offset=len(self.r.unsigned)-2
        for bad in (raw[:offset]+b"\xfd"+bytes([raw[offset],0])+raw[offset+1:],raw[:-5]+raw[-4:],raw[:-4]+b"\x00"+raw[-4:]):
            with self.assertRaises(CustodyError): validate_structure(self.p,self.r,SCRIPT,bad)

    def test_wrong_witness_secret_and_selector(self):
        raw=synthetic_artifact(self.p,self.r,b"\x44"*32)
        with self.assertRaises(CustodyError): validate_structure(self.p,self.r,SCRIPT,raw)
        raw=synthetic_artifact(self.p,self.r,SECRET)
        # Change one selector in the actual serialized tail, leaving unsigned bytes intact.
        offset=raw.index(SECRET,len(self.r.unsigned)-2)+32
        bad=raw[:offset+1]+b"\x00"+raw[offset+2:]
        with self.assertRaises(CustodyError): validate_structure(self.p,self.r,SCRIPT,bad)

    def test_claim_before_assembly_crash(self):
        def crash(c,s):
            self.assertTrue(self.fence.status(self.p.binding)["claimed"])
            raise InterruptedError("synthetic injected fault")
        with self.assertRaises(InterruptedError): self.new_adapter(assemble=crash).finalize(self.r,SECRET)
        self.obs=replace(self.obs,height=120)
        with self.assertRaises(CustodyError): self.adapter.finalize(self.f)
        with self.assertRaises(CustodyError): self.adapter.release(self.r)
        self.assertEqual(self.sign_calls,0)

    def test_crash_after_assembly_before_cache(self):
        def crash(*args):
            raise InterruptedError("synthetic verifier interruption")
        with self.assertRaises(InterruptedError): self.new_adapter(consensus=crash).finalize(self.r,SECRET)
        self.assertEqual(self.sign_calls,1)
        self.assertTrue(self.fence.status(self.p.binding)["claimed"])
        self.assertIsNone(self.fence.status(self.p.binding)["artifact_sha256"])
        with self.assertRaises(CustodyError): self.adapter.release(self.r)

    def test_cache_to_seal_gap(self):
        with patch.object(self.fence,"seal",side_effect=InterruptedError("synthetic seal interruption")):
            with self.assertRaises(InterruptedError): self.adapter.finalize(self.r,SECRET)
        self.assertIsNone(self.fence.status(self.p.binding)["artifact_sha256"])
        self.assertEqual(self.sign_calls,1)
        self.consensus_ok=False
        with self.assertRaises(CustodyError): self.adapter.release(self.r)
        self.assertIsNone(self.fence.status(self.p.binding)["artifact_sha256"])
        self.consensus_ok=True
        self.assertEqual(digest(self.adapter.release(self.r)),self.fence.status(self.p.binding)["artifact_sha256"])
        self.assertEqual(self.sign_calls,1)

    def test_concurrent_recovery_refund(self):
        # Let the recovery claim begin before changing the observed height.
        started,done=Event(),Event()
        def slow(c,s):
            started.set()
            if not done.wait(5): raise RuntimeError("test timed out")
            return self.assemble(c,s)
        adapter=self.new_adapter(assemble=slow)
        with ThreadPoolExecutor(max_workers=2) as pool:
            first=pool.submit(adapter.finalize,self.r,SECRET)
            try:
                self.assertTrue(started.wait(5))
                self.obs=replace(self.obs,height=120)
                rival=pool.submit(self.adapter.finalize,self.f)
                with self.assertRaises(CustodyError): rival.result(5)
            finally: done.set()
            first.result(5)
        self.assertEqual(self.sign_calls,1)

    def test_reorg_restart_and_rollback(self):
        stale=self.root/"stale.sqlite"; shutil.copyfile(self.store.path,stale)
        ah=self.adapter.finalize(self.r,SECRET); raw=self.adapter.release(self.r)
        self.store.observe_confirmation(ah,111);self.store.observe_reorg()
        reopened=VaultStore(self.store.path,IndependentFence(self.fence.path),self.p.binding)
        self.assertEqual(self.new_adapter(store=reopened).release(self.r),raw)
        rolled=VaultStore(stale,IndependentFence(self.fence.path),self.p.binding)
        with self.assertRaises(CustodyError): rolled.status()
        with self.assertRaises(CustodyError): self.new_adapter(store=rolled).finalize(self.r,SECRET)
        self.assertEqual(self.sign_calls,1)

    def test_reorg_below_maturity_defers_release(self):
        self.adapter.finalize(self.r,SECRET)
        self.obs=replace(self.obs,height=99)
        with self.assertRaises(CustodyError): self.adapter.release(self.r)
        self.assertIsNone(self.fence.status(self.p.binding)["first_audience"])
        self.obs=replace(self.obs,height=110)
        self.adapter.release(self.r)
        self.assertEqual(self.sign_calls,1)

    def test_wrong_enrollment(self):
        p=replace(self.p,transcript="ff"*32)
        with self.assertRaises(CustodyError): self.new_adapter(policy=p)
        self.unclaimed()

    def test_late_cached_replay(self):
        self.adapter.finalize(self.r,SECRET)
        self.obs=replace(self.obs,height=121)
        self.adapter.release(self.r)
        with self.assertRaises(CustodyError): self.adapter.finalize(self.f)
        self.assertEqual(self.sign_calls,1)

    def test_direct_and_beneficiary_shapes(self):
        for mode,role,branch in (("compressed_direct","owner","refund"),("compressed_direct","beneficiary","settle"),("compressed_imm_rec_6a","beneficiary","settle")):
            p=replace(self.p,mode=mode,role=role,maturity_gate=False,oracle_hash=None if role=="owner" else digest(SECRET))
            c=prepare(p,branch,bytes(32),lambda _:True)
            raw=synthetic_artifact(p,c,None if role=="owner" else SECRET)
            self.assertTrue(validate_structure(p,c,SCRIPT,raw))
            self.assertEqual(int.from_bytes(c.unsigned[-4:],"little"),120 if role=="owner" else 0)

    def test_reobserve_after_claim(self):
        calls=[]
        def observe():
            calls.append(1)
            return self.obs if len(calls)==1 else replace(self.obs,confirmations=0)
        with self.assertRaises(CustodyError): self.new_adapter(observe=observe).finalize(self.r,SECRET)
        self.assertTrue(self.fence.status(self.p.binding)["claimed"])
        self.assertEqual(self.sign_calls,0)


if __name__=="__main__": unittest.main()
