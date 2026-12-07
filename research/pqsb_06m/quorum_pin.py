"""PQSB-06M: signed receipts over separate verified-pin databases.
Experimental first-write quorum, not a consensus or recovery protocol.
"""
import hashlib
import json
import shutil
import subprocess
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "pqsb_06l"))

from verified_pin import Pin, Denied, toy, ZERO


def encode(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True).encode('ascii')


def sha(data):
    return hashlib.sha256(data).hexdigest()


def openssl(*args):
    return subprocess.run(['openssl', *map(str, args)], capture_output=True,
                          timeout=10, check=True).stdout


def public_key(private):
    return openssl('pkey', '-in', private, '-pubout', '-outform', 'DER')


def sign(private, message):
    with tempfile.TemporaryDirectory() as temp:
        data = Path(temp) / 'message'; data.write_bytes(message)
        return openssl('pkeyutl', '-sign', '-rawin', '-inkey', private, '-in', data)


def verify(public, message, signature):
    if len(signature) != 64:
        return False
    with tempfile.TemporaryDirectory() as temp:
        p = Path(temp); (p/'key').write_bytes(public)
        (p/'message').write_bytes(message); (p/'sig').write_bytes(signature)
        try:
            openssl('pkeyutl', '-verify', '-rawin', '-pubin', '-keyform', 'DER',
                    '-inkey', p/'key', '-in', p/'message', '-sigfile', p/'sig')
            return True
        except subprocess.CalledProcessError:
            return False


class Membership:
    def __init__(self, registry, policy, epoch, public_keys):
        self.keys = {sha(k): k for k in public_keys}
        if len(public_keys) != 4 or len(self.keys) != 4:
            raise Denied('four distinct keys required')
        if any(not isinstance(x,str) or not x for x in (registry,policy,epoch)):
            raise Denied('membership context')
        self.context = sha(encode(['PQSB06M/membership/v1',registry,policy,epoch,3,sorted(self.keys)]))

    def message(self, seq, digest, evidence):
        return encode(['PQSB06M/receipt/v1',self.context,seq,digest,sha(evidence)])

    def certificate(self, seq, digest, evidence, votes):
        if type(seq) is not int or not 1<=seq<=128 or not isinstance(digest,str) or len(digest)!=64 or digest==ZERO or any(c not in '0123456789abcdef' for c in digest):
            return False
        if len(votes)<3 or len(votes)>4:
            return False
        seen=set(); message=self.message(seq,digest,evidence)
        for ident,sig in votes:
            if ident in seen or ident not in self.keys or not verify(self.keys[ident],message,sig):
                return False
            seen.add(ident)
        return len(seen)>=3


class Replica:
    def __init__(self, pin, private, membership):
        self.pin=pin; self.private=Path(private); self.membership=membership
        self.ident=sha(public_key(private))
        if self.ident not in membership.keys:
            raise Denied('unregistered replica')

    def advance(self, evidence):
        _,seq,digest=self.pin.advance(evidence)
        # Only sign after the intact local DB durably accepts the exact bytes.
        # Old signed receipts remain valid historical evidence, not fresh reads.
        msg=self.membership.message(seq,digest,evidence)
        return seq,digest,(self.ident,sign(self.private,msg))


class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.root=Path(self.temp.name)
        self.g=b'PQSB06J1'+b'g'*32; self.a=self.g+b'a'*32;self.b=self.g+b'b'*32
        self.paths=[];self.keys=[];self.pins=[]
        for i in range(4):
            db=self.root/f'{i}.db';key=self.root/f'{i}.pem'
            openssl('genpkey','-algorithm','ED25519','-out',key)
            pin=Pin(db,self.g,toy);pin.provision()
            self.paths.append(db);self.keys.append(key);self.pins.append(pin)
            shutil.copyfile(db,self.root/f'{i}.stale')
        self.m=Membership('regtest','synthetic-policy','epoch1',[public_key(k) for k in self.keys])
        self.r=[Replica(p,k,self.m) for p,k in zip(self.pins,self.keys)]
    def tearDown(self):self.temp.cleanup()
    def votes(self,indices,evidence):
        return [self.r[i].advance(evidence)[2] for i in indices]
    def cert(self,evidence,votes):return self.m.certificate(1,sha(evidence),evidence,votes)
    def reset(self,i):
        shutil.copyfile(self.root/f'{i}.stale',self.paths[i])
    def test_quorum_and_exact_retry(self):
        self.assertTrue(self.cert(self.a,self.votes([0,1,2],self.a)))
        self.assertTrue(self.cert(self.a,self.votes([0,1,3],self.a)))
    def test_signatures_bind_bytes_context_and_signer(self):
        v=self.votes([0,1,2],self.a)
        self.assertFalse(self.cert(self.b,v))
        self.assertFalse(self.m.certificate(1,'f'*64,self.a,v))
        self.assertFalse(self.m.certificate(2,sha(self.a),self.a,v))
        self.assertFalse(self.cert(self.a,[v[0],v[0],v[2]]))
        self.assertFalse(self.cert(self.a,[v[0],(v[1][0],bytes(64)),v[2]]))
        other=Membership('regtest','synthetic-policy','epoch2',[public_key(k) for k in self.keys])
        self.assertFalse(other.certificate(1,sha(self.a),self.a,v))
    def test_single_rollback(self):
        a=self.votes([0,1,2],self.a);self.reset(0)
        b=self.votes([0,3],self.b)
        self.assertTrue(self.cert(self.a,a));self.assertFalse(self.cert(self.b,b))
        with self.assertRaises(Denied):self.r[1].advance(self.b)
    def test_two_rollbacks_negative_control(self):
        a=self.votes([0,1,2],self.a);self.reset(0);self.reset(1)
        b=self.votes([0,1,3],self.b)
        self.assertTrue(self.cert(self.a,a) and self.cert(self.b,b))
    def test_sequential_rollback_negative_control(self):
        a=self.votes([0,1,2],self.a);self.reset(0)
        b=self.votes([0],self.b);self.reset(1);b+=self.votes([1,3],self.b)
        self.assertTrue(self.cert(self.a,a) and self.cert(self.b,b))
    def test_split_vote_deadlock(self):
        a=self.votes([0,1],self.a);b=self.votes([2,3],self.b)
        self.assertFalse(self.cert(self.a,a) or self.cert(self.b,b))
        for i,e in [(0,self.b),(1,self.b),(2,self.a),(3,self.a)]:
            with self.assertRaises(Denied):self.r[i].advance(e)
    def test_concurrent_releases(self):
        def go(task):
            i,e=task
            try:return e,self.r[i].advance(e)[2]
            except Denied:return e,None
        with ThreadPoolExecutor(8) as executor:
            rows=list(executor.map(go,[(i,e) for i in range(4) for e in (self.a,self.b)]))
        aa=[v for e,v in rows if e==self.a and v];bb=[v for e,v in rows if e==self.b and v]
        self.assertEqual(len(aa)+len(bb),4)
        self.assertFalse(self.cert(self.a,aa) and self.cert(self.b,bb))
    def test_bad_extension_never_signed(self):
        for r in self.r:
            with self.assertRaises(Denied):r.advance(self.g+bytes(32))
        self.assertTrue(all(p.read()==(0,ZERO,self.g) for p in self.pins))
    def test_restart_and_replica_catchup(self):
        self.votes([0,1,2],self.a)
        new=self.a+b'c'*32
        self.votes([0,1,2],new)
        with self.assertRaises(Denied):self.r[3].advance(new)
        self.r[3].advance(self.a)
        seq,digest,v=self.r[3].advance(new)
        self.assertEqual((seq,digest),(2,sha(new)))
        p=Pin(self.paths[3],self.g,toy);r=Replica(p,self.keys[3],self.m)
        self.assertEqual(r.advance(new),(seq,digest,v))
    def test_epoch_switch_negative_control(self):
        a=self.votes([0,1,2],self.a)
        for i in range(4):self.reset(i)
        other=Membership('regtest','synthetic-policy','epoch2',[public_key(k) for k in self.keys])
        votes=[Replica(self.pins[i],self.keys[i],other).advance(self.b)[2] for i in (0,1,2)]
        self.assertTrue(self.cert(self.a,a))
        self.assertTrue(other.certificate(1,sha(self.b),self.b,votes))

if __name__=='__main__':unittest.main(verbosity=2)
