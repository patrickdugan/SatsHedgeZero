"""Test RPC guard semantics with a synthetic RPC double, not a Core node."""
import unittest
from decimal import Decimal
from dataclasses import replace
from types import SimpleNamespace
from core_bridge import observe_core, accept_core, bind_finalizer
import test_prepared_custody as fixture
from prepared_custody import CustodyError, prepare


class Node:
    def __init__(self, p):
        self.p=p; self.networkactive=False; self.connections=0; self.chain='regtest'
        self.tip='tip'; self.utxo_tip='tip'; self.height=110; self.value=Decimal(p.amount)/100000000
        self.missing=False; self.allowed=True; self.rpc=[]

    def call(self, method, *args):
        self.rpc.append(method)
        if method=='getnetworkinfo': return dict(networkactive=self.networkactive,connections=self.connections)
        if method=='getblockchaininfo': return dict(chain=self.chain,bestblockhash=self.tip,blocks=self.height)
        if method=='getblockhash': return self.p.genesis
        if method=='gettxout':
            assert args==(self.p.txid,self.p.vout,True)
            return None if self.missing else dict(bestblock=self.utxo_tip,value=self.value,scriptPubKey={'hex':self.p.spk.hex()},confirmations=6)
        if method=='testmempoolaccept': return [dict(allowed=self.allowed)]
        raise AssertionError(method)


class Tests(unittest.TestCase):
    def setUp(self):
        self.f=fixture.Integration('test_prepare_both_private'); self.f.setUp(); self.addCleanup(self.f.doCleanups)
        self.p=self.f.p; self.node=Node(self.p)

    def test_consistent_snapshot(self):
        o=observe_core(self.node,self.p)
        self.assertEqual((o.amount,o.txid,o.height),(self.p.amount,self.p.txid,110))

    def test_tip_drift(self):
        self.node.utxo_tip='stale'
        with self.assertRaises(CustodyError): observe_core(self.node,self.p)

    def test_invalid_funding(self):
        for value in (Decimal('0.000000001'),Decimal('NaN')):
            self.node.value=value
            with self.assertRaises(CustodyError): observe_core(self.node,self.p)
        self.node.missing=True
        with self.assertRaises(CustodyError): observe_core(self.node,self.p)

    def test_policy_no_remote_witness(self):
        for name,value in (('networkactive',True),('connections',1),('chain','main')):
            n=Node(self.p);setattr(n,name,value)
            with self.assertRaises(CustodyError): accept_core(n,b'public synthetic')
            self.assertNotIn('testmempoolaccept',n.rpc)

    def test_policy_verdict(self):
        for value,want in ((True,True),(False,False),(1,False)):
            self.node.allowed=value
            self.assertIs(accept_core(self.node,b'public synthetic'),want)

    def test_bridge_orchestration_with_doubles(self):
        # Proves callback separation/interface, not actual PQSB arithmetic.
        f=self.f; p=self.p; build=[]; checks=[]
        class Tx:
            def __init__(self, raw): self.raw=raw;self.inputs=[SimpleNamespace(witness=[])]
            def serialize(self, witness=True): return self.raw if not self.inputs[0].witness else self.inputs[0].witness[0]
        def make_witness(**kw):
            self.assertTrue(f.fence.status(p.binding)['claimed'])
            build.append(kw['branch']); return [fixture.synthetic_artifact(p,f.r,kw['oracle_secret'])],1
        vault=SimpleNamespace(mode=p.mode,limits=p.limits,k=p.pins,expiry=p.expiry,maturity_cltv=p.maturity,
                              hash_settle=b'x'*32,hash_recover=fixture.SECRET,script=fixture.SCRIPT,
                              counted_ops=201,spk=p.spk,cross_check_upstream_separators=lambda:True,
                              verify_branch_ownership=lambda *_:True,verify_bip143_parity=lambda *_:{'all_exact_match':True},build_witness=make_witness)
        vault.hash_recover=bytes.fromhex(p.oracle_hash)
        pool=SimpleNamespace(pool_id=p.pool,lock=SimpleNamespace(n=10,k=2,h=3,cutoff=1))
        def solution(*args): checks.append(1);return [(0,0),(1,0),(2,0)]
        sc=SimpleNamespace(_try_full_input_solution=solution,verify_consensus_input=lambda *_:True)
        qtx=SimpleNamespace(parse_tx=Tx); pins=SimpleNamespace(picks=lambda *_:([0,1,2],[3,4]),arrangements=lambda *_:1)
        a=bind_finalizer(p,f.store,vault,pool,self.node,'dummy',sc,qtx,pins)
        c=prepare(p,f.r.branch,f.r.nonce,a.check_candidate)
        self.assertEqual(build,[]);self.assertFalse(f.fence.status(p.binding)['claimed'])
        a.finalize(c,fixture.SECRET);self.assertEqual(build,['immediate_recovery'])
        self.assertGreaterEqual(len(checks),3)
        self.assertEqual(a.release(c),fixture.synthetic_artifact(p,c,fixture.SECRET))
        self.assertEqual(build,['immediate_recovery'])
        with self.assertRaises(CustodyError): bind_finalizer(p,f.store,replace_bad(vault),pool,self.node,'dummy',sc,qtx,pins)


def replace_bad(v):
    return SimpleNamespace(**dict(vars(v),expiry=v.expiry+1))


if __name__=='__main__': unittest.main()
