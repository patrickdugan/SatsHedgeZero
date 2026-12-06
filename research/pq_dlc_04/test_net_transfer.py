import unittest
from net_transfer import Terms, State, decompose, transitions, explore, terminal_entitlement


class NetTransferTests(unittest.TestCase):
    def test_example(self):
        t=Terms(50000,50000,1250,1250)
        p=decompose(t,(90000,7500))
        self.assertEqual(p['vault_A_outputs'],(48750,0))
        self.assertEqual(p['vault_B_outputs'],(41250,7500))
        self.assertEqual(p['settlement_vault'],'B')

    def test_exhaustive_integer_conservation(self):
        count=0
        for a in range(2,15):
            for b in range(2,15):
                for fa in range(1,a):
                    for fb in range(1,b):
                        t=Terms(a,b,fa,fb); base=t.baseline; total=sum(base)
                        for pa in range(total+1):
                            p=(pa,total-pa); r=decompose(t,p)
                            self.assertEqual(tuple(sum(r[k][i] for k in ('vault_A_outputs','vault_B_outputs')) for i in range(2)),p)
                            self.assertEqual(sum(r['vault_A_outputs'])+fa,a)
                            self.assertEqual(sum(r['vault_B_outputs'])+fb,b)
                            self.assertLessEqual(sum(x>0 for x in (r['vault_A_outputs'][1],r['vault_B_outputs'][0])),1)
                            count+=1
        self.assertEqual(count,91091)

    def test_neutral(self):
        t=Terms(100,200,1,2)
        self.assertIsNone(decompose(t,t.baseline)['settlement_vault'])

    def test_endpoints(self):
        t=Terms(100,200,1,2)
        self.assertEqual(decompose(t,(0,297))['vault_A_outputs'],(0,99))
        self.assertEqual(decompose(t,(297,0))['vault_B_outputs'],(198,0))

    def test_reject_bad_terms(self):
        for vals in ((1,2,1,1),(2,2,0,1),(2,2,True,1)):
            with self.assertRaises(ValueError): Terms(*vals)
        t=Terms(100,200,1,2)
        for p in ((100,200),(-1,298),(True,296)):
            with self.assertRaises(ValueError): decompose(t,p)
        with self.assertRaises(ValueError): decompose(t,(100,197),dust_floor=2)

    def test_lifecycle(self):
        self.assertEqual(explore()['max_transferred_vaults'],1)

    def test_winner_refund_does_not_cancel_transfer(self):
        s=State(expired=True,decision='B',cached=True)
        a=dict(transitions(s))['refund_A']
        self.assertIn('confirm_transfer_B',dict(transitions(a)))
        b=dict(transitions(a))['confirm_transfer_B']
        self.assertEqual((b.a,b.b),('refunded','transferred'))
        t=Terms(50000,50000,1250,1250)
        self.assertEqual(terminal_entitlement(t,(90000,7500),b),(90000,7500))

    def test_loser_refund_cancels_transfer(self):
        s=State(expired=True,decision='B',cached=True)
        b=dict(transitions(s))['refund_B']
        self.assertNotIn('confirm_transfer_B',dict(transitions(b)))
        a=dict(transitions(b))['refund_A']
        t=Terms(50000,50000,1250,1250)
        self.assertEqual(terminal_entitlement(t,(90000,7500),a),t.baseline)

    def test_crash_isolation(self):
        s=State(expired=True,decision='A',burned=True)
        self.assertEqual(set(dict(transitions(s))),{'refund_A','refund_B'})
        a=dict(transitions(s))['refund_A']; b=dict(transitions(a))['refund_B']
        self.assertEqual((b.a,b.b),('refunded','refunded'))

    def test_conflicting_decision_blocked(self):
        s=dict(transitions(State()))['claim_A']
        self.assertFalse(any(k.startswith('claim') for k,_ in transitions(s)))


if __name__=='__main__': unittest.main()
