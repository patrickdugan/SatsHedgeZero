import unittest
from math import log
from preparation_model import *

class Tests(unittest.TestCase):
    def test_one_job_quantile(self): self.assertAlmostEqual(quantile(10,1,.99),-10*log(.01))
    def test_two_job_quantile(self): self.assertAlmostEqual(gamma_cdf(quantile(10,2,.99),10,2),.99)
    def test_serial_cost(self): self.assertGreater(quantile(10,4,.99),quantile(10,2,.99))
    def test_random_blocks(self):
        self.assertAlmostEqual(before_expiry(1,600),.5)
        self.assertAlmostEqual(before_expiry(2,600),.75)
    def test_preparation_no_claim(self):
        s=dict(steps(State()))['prepare_recovery'];s=dict(steps(s))['prepare_refund']
        self.assertFalse(s.claim or s.cached or s.exposed)
        self.assertNotIn('claim_recovery',dict(steps(s)))
    def test_outage_refund(self):
        s=State(recovery_ready=True,refund_ready=True,expired=True)
        r=dict(steps(s))['claim_refund']
        self.assertEqual(r.claim,'refund')
        self.assertNotIn('claim_recovery',dict(steps(r)))
    def test_recovery_excludes_refund(self):
        s=State(recovery_ready=True,refund_ready=True,outcome='owner')
        r=dict(steps(s))['claim_recovery'];r=dict(steps(r))['expire']
        self.assertNotIn('claim_refund',dict(steps(r)))
    def test_crash_burn(self):
        s=State(recovery_ready=True,refund_ready=True,outcome='owner',claim='recovery')
        r=dict(steps(s))['crash_after_claim']
        self.assertTrue(r.burned);self.assertNotIn('assemble_and_validate',dict(steps(r)))
    def test_reorg(self):
        s=State(claim='refund',cached=True,exposed=True,confirmed=True)
        r=dict(steps(s))['reorg'];self.assertTrue(r.exposed and r.cached);self.assertEqual(r.claim,'refund')
    def test_exhaustive(self): self.assertGreater(explore()['states'],0)

if __name__=='__main__': unittest.main()
