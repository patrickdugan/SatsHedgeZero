import unittest
from dataclasses import replace
from split_model import *

class Tests(unittest.TestCase):
    def test_atomic_model(self):
        self.assertTrue(explore()['exact_cet_atomic'])

    def test_sighash_other_sequence(self):
        t=fixture(); u=replace(t,inputs=(t.inputs[0],replace(t.inputs[1],sequence=0x80000003)))
        for code in (b'\x51',b'\xab\x51'):
            self.assertNotEqual(sighash(t,0,code,ALL),sighash(u,0,code,ALL))
            self.assertEqual(sighash(t,0,code,ACP_ALL),sighash(u,0,code,ACP_ALL))
            self.assertNotEqual(sighash(t,1,code,ACP_ALL),sighash(u,1,code,ACP_ALL))

    def test_sighash_output_binding(self):
        t=fixture(); u=replace(t,outputs=((89999,t.outputs[0][1]),*t.outputs[1:]))
        for flag in (ALL,ACP_ALL):
            for i in range(2): self.assertNotEqual(sighash(t,i,b'\x51',flag),sighash(u,i,b'\x51',flag))

    def test_acp_input_substitution(self):
        t=fixture(); u=replace(t,inputs=(t.inputs[0],replace(t.inputs[1],outpoint=bytes(36))))
        self.assertEqual(sighash(t,0,b'\x51',ACP_ALL),sighash(u,0,b'\x51',ACP_ALL))
        self.assertNotEqual(sighash(t,0,b'\x51',ALL),sighash(u,0,b'\x51',ALL))
        single=replace(t,inputs=(t.inputs[0],))
        self.assertEqual(sighash(t,0,b'\x51',ACP_ALL),sighash(single,0,b'\x51',ACP_ALL))
        self.assertGreater(sum(v for v,_ in single.outputs),single.inputs[0].amount)

    def test_version_and_locktime_bound(self):
        t=fixture()
        for flag in (ALL,ACP_ALL):
            for u in (replace(t,version=2),replace(t,locktime=201)):
                self.assertNotEqual(sighash(t,0,b'\x51',flag),sighash(u,0,b'\x51',flag))

    def test_geometric_math(self):
        r=epoch_work(1,1,1)
        self.assertAlmostEqual(r['p_epoch'],.25)
        self.assertAlmostEqual(r['a_first_work'],6.)
        self.assertAlmostEqual(r['a_first_work'],r['common_nonce_work'])
        self.assertLess(epoch_work(34.228,34.228,2**32-1)['a_first_work'],epoch_work(34.228,34.228,2**31-1)['a_first_work'])

    def test_crash_refund(self):
        s=State(expired=True,decision='A',burned=True)
        a=dict(successors(s))['refund_A']
        b=dict(successors(a))['refund_B']
        self.assertEqual((b.a,b.b),('refunded','refunded'))
        self.assertNotIn('mine_CET',dict(successors(b)))

    def test_post_expiry_cet_race(self):
        s=State(expired=True,decision='A',cached=True)
        self.assertIn('mine_CET',dict(successors(s)))
        a=dict(successors(s))['refund_A']
        self.assertNotIn('mine_CET',dict(successors(a)))

if __name__=='__main__': unittest.main()
