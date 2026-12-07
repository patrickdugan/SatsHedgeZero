import unittest
from batch_probe import check_reply

READY='READY protocol=batch-seeded-v1 backend=cpu capacity=4 contexts=2 setup_seconds=0'
D0='DIGEST index=0 context=0 value='+'0'*63+'1'
D1='DIGEST index=0 context=1 value='+'0'*63+'2'
H='HIT index=3'
DONE='DONE backend=cpu request=1 searched=4 hits=1'
EXPECTED={(0,0):1,(0,1):2}


class Tests(unittest.TestCase):
    def test_complete(self):
        hits,_=check_reply('\n'.join((READY,H,D0,D1,DONE)),4,EXPECTED,2)
        self.assertEqual(hits,[3])

    def test_fail_closed(self):
        for lines in ((READY,H,D0,DONE),(READY,H,D0,D0,D1,DONE),
                      (READY,H,D0,D1.replace('context=1','context=2'),DONE),
                      (READY,H,D0,D1[:-1]+'3',DONE),(READY,H,H,D0,D1,DONE),
                      (READY,H.replace('index=3','index=4'),D0,D1,DONE),
                      (READY,H,D0,D1,DONE.replace('searched=4','searched=3')),
                      (READY.replace('batch-seeded','seeded'),H,D0,D1,DONE),
                      (READY,H,D0,D1,DONE,D0),(READY,H,D0,D1,DONE.replace('request=1','request=2'))):
            with self.assertRaises(ValueError):check_reply('\n'.join(lines),4,EXPECTED,2)


if __name__=='__main__':unittest.main()
