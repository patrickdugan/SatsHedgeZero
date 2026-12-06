import itertools
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from policy import Terms, Observation, authorize, instruction, digest, verify_slh


class PolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=tempfile.TemporaryDirectory()
        cls.root=Path(cls.tmp.name)
        keys=[]
        for i in range(4):
            priv=cls.root/f"k{i}"
            subprocess.run(["openssl","genpkey","-algorithm","SLH-DSA-SHA2-128s","-out",str(priv)],check=True,capture_output=True)
            keys.append(subprocess.check_output(["openssl","pkey","-in",str(priv),"-pubout","-outform","DER"]))
        cls.t=Terms("01"*32,"02"*32,0,"03"*32,"04"*32,"05"*32,100000,2500,200,220,
                    bytes.fromhex("0020"+"06"*32),bytes.fromhex("0020"+"07"*32),
                    ((90000,7500),(7500,90000),(48750,48750)),tuple(keys))
        cls.sigs={}
        for outcome in ("A","B"):
            for i in range(4):
                p=cls.root/"msg"; p.write_bytes(cls.t.message(outcome))
                cls.sigs[outcome,i]=subprocess.check_output(["openssl","pkeyutl","-sign","-rawin","-inkey",str(cls.root/f"k{i}"),"-in",str(p)])

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def obs(self,height):
        return Observation(height,self.t.genesis,self.t.txid,self.t.vout,self.t.amount,bytes.fromhex("0020"+self.t.script_hash),6)

    def votes(self,outcome,ids=(0,1,2)):
        return tuple((i,self.sigs[outcome,i]) for i in ids)

    def test_all_quorums_both_outcomes(self):
        for outcome in ("A","B"):
            for ids in itertools.combinations(range(4),3):
                p,i=instruction(self.t,outcome,self.votes(outcome,ids),self.obs(200))
                self.assertEqual(i["template_sha256"],digest(p))
                self.assertEqual(i["payout_sats"]+i["fee_sats"],100000)

    def test_windows_and_refund(self):
        for h in (199,220,221):
            with self.assertRaises(ValueError): instruction(self.t,"A",self.votes("A"),self.obs(h))
        with self.assertRaises(ValueError): instruction(self.t,"refund",(),self.obs(219))
        p,_=instruction(self.t,"refund",(),self.obs(220))
        self.assertEqual(int.from_bytes(p[-4:],"little"),220)

    def test_invalid_approvals(self):
        for votes in (self.votes("A",(0,1)),self.votes("A",(0,0,1)),self.votes("B"),((0,b"x"),*self.votes("A")[1:])):
            with self.assertRaises(ValueError): instruction(self.t,"A",votes,self.obs(200))
        sig=self.sigs["A",0]
        self.assertFalse(verify_slh(self.t.oracle_keys[0],self.t.message("A"),bytes([sig[0]^1])+sig[1:]))

    def test_contract_and_funding_binding(self):
        for t in (replace(self.t,event="08"*32),replace(self.t,expiry=221),replace(self.t,payouts=((89000,8500),*self.t.payouts[1:]))):
            self.assertNotEqual(t.contract_id,self.t.contract_id)
            with self.assertRaises(ValueError): instruction(t,"A",self.votes("A"),self.obs(200))
        for o in (replace(self.obs(200),amount=99999),replace(self.obs(200),network="main"),replace(self.obs(200),confirmations=0),replace(self.obs(200),genesis="09"*32)):
            with self.assertRaises(ValueError): instruction(self.t,"A",self.votes("A"),o)

    def test_terms_validation(self):
        for kw in (dict(oracle_keys=(self.t.oracle_keys[0],)*4),dict(fee=1),dict(expiry=200),dict(script_b=self.t.script_a),dict(payouts=((0,97500),*self.t.payouts[1:]))):
            with self.assertRaises(ValueError): replace(self.t,**kw)

    def test_registry_interface_mock(self):
        t=self.t
        b=SimpleNamespace(key_id=t.pool,funding_txid=t.txid,funding_vout=t.vout,witness_script_sha256=t.script_hash,chain_genesis=t.genesis,deployment=t.contract_id,network="regtest")
        class RegistryMock:
            claim=None
            def open(self,pool): return SimpleNamespace(binding=b),dict(sats=t.amount,script="0020"+t.script_hash,scheme="pqsb_segwit"),None
            def authorize(self,pool,plan,ins,signer,validator):
                if self.claim is not None: raise ValueError("already claimed")
                self.claim=ins["statement_sha256"]
                raw=signer(plan)
                if not validator(plan,raw): raise ValueError("invalid artifact")
                return digest(raw)
        r=RegistryMock()
        with self.assertRaises(ValueError): authorize(r,replace(t,event="08"*32),"A",self.votes("A"),lambda:self.obs(200),lambda p:p,lambda p,w:p==w)
        self.assertIsNone(r.claim)
        self.assertEqual(authorize(r,t,"A",self.votes("A"),lambda:self.obs(200),lambda p:p,lambda p,w:p==w),digest(t.plan("A")))
        with self.assertRaises(ValueError): authorize(r,t,"refund",(),lambda:self.obs(220),lambda p:p,lambda p,w:p==w)

    def test_quorum_intersection(self):
        qs=list(map(set,itertools.combinations(range(4),3)))
        self.assertEqual(min(len(a&b) for a in qs for b in qs),2)
        for faulty in range(4):
            self.assertTrue(all((a&b)-{faulty} for a in qs for b in qs))
            self.assertIn(set(range(4))-{faulty},qs)


if __name__=="__main__": unittest.main()
