"""PQSB-06N: finalized-order-first ML-DSA-65 receipts. Ideal sequencer pilot."""
import json
import shutil
import sys
import tempfile
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'pqsb_06m'))
from quorum_pin import Pin, Denied, toy, ZERO, encode, sha, openssl, public_key, sign

ALG = 'ML-DSA-65'
SPKI_PREFIX = bytes.fromhex('308207b2300b0609608648016503040312038207a100')
SIG_BYTES = 3309


def pq_key(key):
    return isinstance(key, bytes) and len(key) == 1974 and key.startswith(SPKI_PREFIX)


def verify(key, msg, sig):
    if not pq_key(key) or not isinstance(sig, bytes) or len(sig) != SIG_BYTES:
        return False
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)
        (p/'key').write_bytes(key); (p/'msg').write_bytes(msg); (p/'sig').write_bytes(sig)
        try:
            openssl('pkeyutl','-verify','-rawin','-pubin','-keyform','DER',
                    '-inkey',p/'key','-in',p/'msg','-sigfile',p/'sig')
            return True
        except __import__('subprocess').CalledProcessError:
            return False


class Context:
    def __init__(self, genesis, order_key, keys, epoch='epoch1'):
        self.keys = {sha(k): k for k in keys}
        if len(keys) != 4 or len(self.keys) != 4 or not all(map(pq_key, keys)) or not pq_key(order_key) or sha(order_key) in self.keys:
            raise Denied('wrong suite or duplicate key')
        self.order_key = order_key
        self.id = sha(encode(['PQSB06N/context/v1',ALG,'regtest','fixture-policy',epoch,
                              sha(genesis),sha(order_key),3,sorted(self.keys)]))

    def order_message(self, claim):
        return encode(['PQSB06N/finalized-order/v1',self.id,*claim])

    def order_ok(self, claim, sig, evidence):
        if not isinstance(claim,tuple) or len(claim)!=5:
            return False
        seq,prior,prior_bytes,digest,body=claim
        def valid(x):return isinstance(x,str) and len(x)==64 and all(c in '0123456789abcdef' for c in x)
        return (type(seq) is int and 1<=seq<=128 and all(map(valid,(prior,prior_bytes,digest,body)))
                and digest!=ZERO and body==sha(evidence)
                and verify(self.order_key,self.order_message(claim),sig))

    def receipt(self, claim):
        return encode(['PQSB06N/durable-receipt/v1',self.id,*claim])

    def certificate(self, claim, order_sig, evidence, votes):
        if not self.order_ok(claim,order_sig,evidence) or not 3<=len(votes)<=4:
            return False
        seen=set()
        for ident,sig in votes:
            if ident in seen or ident not in self.keys or not verify(self.keys[ident],self.receipt(claim),sig):
                return False
            seen.add(ident)
        return True


class IdealOrder:
    """Centralized signed finality oracle: deliberately NOT a BFT protocol."""
    def __init__(self, context, private, genesis):
        self.context=context;self.private=private;self.state=(0,ZERO,genesis)
        if public_key(private)!=context.order_key:raise Denied('wrong order key')

    def preview(self,evidence):
        seq,digest,old=self.state
        result=toy(old,evidence,seq,digest)
        return (result['sequence'],digest,sha(old),result['digest'],sha(evidence))

    def finalize(self,evidence):
        claim=self.preview(evidence);sig=sign(self.private,self.context.order_message(claim))
        self.state=(claim[0],claim[3],evidence)
        return claim,sig


class Replica:
    def __init__(self,pin,private,context):
        self.pin=pin;self.private=private;self.context=context;self.ident=sha(public_key(private))
        if self.ident not in context.keys:raise Denied('unknown replica')

    def accept(self,claim,order_sig,evidence):
        if not self.context.order_ok(claim,order_sig,evidence):raise Denied('unfinalized order')
        seq,digest,old=self.pin.read()
        if (seq,digest,old)!=(claim[0],claim[3],evidence):
            if (seq+1,digest,sha(old))!=claim[:3]:raise Denied('prior mismatch; no unlock')
            expected=self.pin.verify(old,evidence,seq,digest)
            if expected!={'sequence':claim[0],'digest':claim[3]}:raise Denied('wrong derived head')
        _,seq,digest=self.pin.advance(evidence)
        if (seq,digest)!=(claim[0],claim[3]):raise Denied('durable head mismatch')
        return self.ident,sign(self.private,self.context.receipt(claim))


class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.root=Path(self.tmp.name)
        self.g=b'PQSB06J1'+b'g'*32;self.a=self.g+b'a'*32;self.b=self.g+b'b'*32
        self.private=[];self.pins=[]
        for i in range(5):
            k=self.root/f'{i}.pem';openssl('genpkey','-algorithm',ALG,'-out',k);self.private.append(k)
        self.ctx=Context(self.g,public_key(self.private[4]),[public_key(k) for k in self.private[:4]])
        self.order=IdealOrder(self.ctx,self.private[4],self.g)
        for i in range(4):
            db=self.root/f'{i}.db';p=Pin(db,self.g,toy);p.provision();self.pins.append(p)
            shutil.copyfile(db,self.root/f'{i}.stale')
        self.r=[Replica(p,k,self.ctx) for p,k in zip(self.pins,self.private[:4])]
    def tearDown(self):self.tmp.cleanup()
    def votes(self,claim,sig,e,indices=(0,1,2)):
        return [self.r[i].accept(claim,sig,e) for i in indices]
    def test_split_previews_then_one_finalization(self):
        for i in range(4):
            e=self.a if i<2 else self.b;claim=self.order.preview(e)
            with self.assertRaises(Denied):self.r[i].accept(claim,b'',e)
        self.assertTrue(all(p.read()==(0,ZERO,self.g) for p in self.pins))
        c,s=self.order.finalize(self.b);v=self.votes(c,s,self.b)
        self.assertTrue(self.ctx.certificate(c,s,self.b,v))
    def test_binding_and_suite(self):
        c,s=self.order.finalize(self.a);v=self.votes(c,s,self.a)
        self.assertTrue(self.ctx.certificate(c,s,self.a,v))
        self.assertFalse(self.ctx.certificate(c,s,self.b,v))
        self.assertFalse(self.ctx.certificate(c,s,self.a,[v[0],v[0],v[1]]))
        self.assertFalse(self.ctx.certificate(c,s,self.a,[v[0],(v[1][0],bytes(SIG_BYTES)),v[2]]))
        self.assertFalse(self.ctx.order_ok(c,bytes(SIG_BYTES),self.a))
        bad=self.root/'classical.pem';openssl('genpkey','-algorithm','ED25519','-out',bad)
        with self.assertRaises(Denied):Context(self.g,public_key(bad),list(self.ctx.keys.values()))
    def test_concurrent_exact_order(self):
        c,s=self.order.finalize(self.a)
        with ThreadPoolExecutor(4) as ex:v=list(ex.map(lambda r:r.accept(c,s,self.a),self.r))
        self.assertTrue(self.ctx.certificate(c,s,self.a,v))
    def test_lagging_replica_catches_up(self):
        c,s=self.order.finalize(self.a);self.votes(c,s,self.a)
        new=self.a+b'c'*32;d,t=self.order.finalize(new);self.votes(d,t,new)
        with self.assertRaises(Denied):self.r[3].accept(d,t,new)
        self.r[3].accept(c,s,self.a);self.r[3].accept(d,t,new)
        self.assertEqual(self.pins[3].read(),(2,sha(new),new))
        with self.assertRaises(Denied):self.r[3].accept(c,s,self.a)
    def test_stale_epoch(self):
        c,s=self.order.finalize(self.a)
        other=Context(self.g,self.ctx.order_key,list(self.ctx.keys.values()),'epoch2')
        self.assertFalse(other.order_ok(c,s,self.a))
    def test_legacy_split_is_not_unlocked(self):
        self.pins[0].advance(self.a);self.pins[1].advance(self.a)
        self.pins[2].advance(self.b);self.pins[3].advance(self.b)
        c,s=self.order.finalize(self.a)
        v=self.votes(c,s,self.a,(0,1))
        for i in (2,3):
            with self.assertRaises(Denied):self.r[i].accept(c,s,self.a)
        self.assertFalse(self.ctx.certificate(c,s,self.a,v))
    def test_wrong_derived_digest_precommit(self):
        c=self.order.preview(self.a);bad=(*c[:3],'f'*64,c[4]);s=sign(self.private[4],self.ctx.order_message(bad))
        with self.assertRaises(Denied):self.r[0].accept(bad,s,self.a)
        self.assertEqual(self.pins[0].read(),(0,ZERO,self.g))
    def test_equivocating_oracle_one_rollback(self):
        c,s=self.order.finalize(self.a);v=self.votes(c,s,self.a)
        other=IdealOrder(self.ctx,self.private[4],self.g);d,t=other.finalize(self.b)
        shutil.copyfile(self.root/'0.stale',self.pins[0].path)
        w=self.votes(d,t,self.b,(0,3))
        self.assertTrue(self.ctx.certificate(c,s,self.a,v));self.assertFalse(self.ctx.certificate(d,t,self.b,w))
    def test_equivocating_oracle_two_rollbacks_negative_control(self):
        c,s=self.order.finalize(self.a);v=self.votes(c,s,self.a)
        other=IdealOrder(self.ctx,self.private[4],self.g);d,t=other.finalize(self.b)
        for i in (0,1):shutil.copyfile(self.root/f'{i}.stale',self.pins[i].path)
        w=self.votes(d,t,self.b,(0,1,3))
        self.assertTrue(self.ctx.certificate(c,s,self.a,v) and self.ctx.certificate(d,t,self.b,w))
    def test_signature_sizes(self):
        c,s=self.order.finalize(self.a);v=self.votes(c,s,self.a)
        self.assertEqual(len(s),SIG_BYTES)
        self.assertTrue(all(len(sig)==SIG_BYTES for _,sig in v))
        self.assertTrue(all(len(k)==1974 for k in self.ctx.keys.values()))


def benchmark():
    with tempfile.TemporaryDirectory() as tmp:
        key=Path(tmp)/'bench.pem';openssl('genpkey','-algorithm',ALG,'-out',key)
        pub=public_key(key);msg=b'PQSB06N synthetic receipt benchmark';sign_ms=[];verify_ms=[]
        for _ in range(30):
            t=time.perf_counter();sig=sign(key,msg);sign_ms.append((time.perf_counter()-t)*1000)
            t=time.perf_counter();assert verify(pub,msg,sig);verify_ms.append((time.perf_counter()-t)*1000)
        import statistics
        return {'algorithm':ALG,'samples':30,'der_public_bytes':len(pub),'signature_bytes':len(sig),
                'sign_ms_median':statistics.median(sign_ms),'verify_ms_median':statistics.median(verify_ms),
                'scope':'CLI process + temporary files + primitive, single host'}

if __name__=='__main__':
    if sys.argv[1:]==['--bench']:print(json.dumps(benchmark(),sort_keys=True))
    else:unittest.main(verbosity=2)
