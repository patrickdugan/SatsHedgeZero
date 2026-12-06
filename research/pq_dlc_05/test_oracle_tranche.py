import itertools
import unittest
from hashlib import sha256
from oracle_tranche import *

class Tests(unittest.TestCase):
    def test_example(self):
        r=tranches(50000,50000,1250,1250,41250,41250)
        self.assertEqual((r['risk_a'],r['risk_b'],r['retained_a'],r['retained_b']),(42500,42500,7500,7500))
        self.assertEqual(r['outcome_a'],(90000,7500))
        self.assertEqual(r['outcome_b'],(7500,90000))
        self.assertEqual(r['neutral'],(48750,48750))

    def test_conservation(self):
        for a,b in itertools.product(range(2,13),repeat=2):
            for fa,fb in itertools.product(range(1,a),range(1,b)):
                for ga,gb in itertools.product(range(1,b-fb+1),range(1,a-fa+1)):
                    r=tranches(a,b,fa,fb,ga,gb)
                    self.assertEqual(r['risk_a']+r['retained_a'],a)
                    self.assertEqual(r['risk_b']+r['retained_b'],b)
                    for k in ('outcome_a','outcome_b','neutral'): self.assertEqual(sum(r[k])+fa+fb,a+b)
                    self.assertEqual(r['outcome_a'][0],a-fa+ga)
                    self.assertEqual(r['outcome_b'][1],b-fb+gb)

    def test_gate_truth_table(self):
        for outcome in (b'A',b'B'):
            s=[sha256(outcome+bytes([i])).digest() for i in range(4)]
            hashes=[sha256(x).digest() for x in s]
            g=oracle_gate(hashes)
            self.assertEqual((len(g),opcount(g)),(149,16))
            for mask in range(16):
                witness=[s[i] if mask>>i&1 else b'' for i in range(4)]
                self.assertEqual(gate_eval(g,[b'base',*witness]),[b'base'] if mask.bit_count()>=3 else None)
            other=[sha256(b'other'+bytes([i])).digest() for i in range(4)]
            self.assertIsNone(gate_eval(g,[b'base',*other]))
            self.assertIsNone(gate_eval(g,[b'base',*reversed(s)]))

    def test_duplicate_commitments(self):
        with self.assertRaises(ValueError): oracle_gate([bytes(32)]*4)

    def test_quorum_intersection(self):
        q=[set(c) for c in itertools.combinations(range(4),3)]
        for a,b in itertools.product(q,repeat=2):
            self.assertGreaterEqual(len(a&b),2)

    def test_reference_resources(self):
        self.assertEqual(resources(67,9,4,0,0)[:2],(201,3178))
        self.assertEqual(resources(76,8,6,0,0)[:2],(201,3558))

    def test_frontier(self):
        a,b=frontier(0,0),frontier()
        self.assertEqual((a['n'],a['h'],a['c']),(76,8,6))
        self.assertLess(b['advantage_upper_bits'],a['advantage_upper_bits'])
        self.assertLessEqual(b['ops'],201)
        self.assertLessEqual(b['script_bytes'],3600)

if __name__=='__main__': unittest.main()
