import hashlib
import struct
import unittest
from types import SimpleNamespace
from batch_digest import (IV,Q,MAGIC,midstate,hash256,patch,output_patch,bip143_preimage,context_patch,encode_job)
from batch_template import parse
from test_batch_template import fixture
from batch_template import serialize
from build_worker import transform


def make(n, nonce):
    args=list(fixture(n));args[6]=nonce
    return serialize(*args),args[3]


def nonce(i):
    return hashlib.sha256(b'public-test'+struct.pack('<I',i)).digest()


class Tests(unittest.TestCase):
    def test_midstate_padding(self):
        self.assertEqual(midstate(b''),IV)
        for size in range(32,192):
            data=hashlib.shake_256(b'padding').digest(size)
            p=patch(data,size-32)
            self.assertEqual(p.apply(nonce(size)),hash256(data[:-32]+nonce(size)))

    def test_all_batch_counts(self):
        for n in range(1,33):
            zero,amount=make(n,bytes(32));op=output_patch(zero[47:-4])
            self.assertIn(len(op.tail),(64,128))
            for i in range(16):
                raw,_=make(n,nonce(i));self.assertEqual(op.apply(nonce(i)),hash256(raw[47:-4]))

    def test_all_context_boundaries(self):
        # 32 batches x 8 contexts x 4 public nonces = 1024 full double-hash comparisons.
        for n in range(1,33):
            zero,amount=make(n,bytes(32));op=output_patch(zero[47:-4]);outpoint=zero[5:41]
            for length in (0,1,31,63,127,252,253,3600):
                script=b'\x51'*length
                pre=bip143_preimage(outpoint,0xfffffffe,zero[47:-4],script,amount,123)
                cp=context_patch(pre)
                for i in range(4):
                    raw,_=make(n,nonce(i));out=hash256(raw[47:-4])
                    expected=hash256(pre[:-40]+out+pre[-8:])
                    self.assertEqual(cp.apply(op.apply(nonce(i))),expected)

    def test_changes_bind(self):
        zero,amount=make(8,bytes(32));out=zero[47:-4]
        p=bip143_preimage(zero[5:41],0xfffffffe,out,b'\x51',amount,123)
        for i in range(len(out)-32):
            mutated=out[:i]+bytes([out[i]^1])+out[i+1:]
            q=bip143_preimage(zero[5:41],0xfffffffe,mutated,b'\x51',amount,123)
            self.assertNotEqual(hash256(p),hash256(q))

    def test_job_wire_and_corruption(self):
        for n in (1,3,8,32):
            raw,amount=make(n,bytes(32));out=raw[47:-4]
            tx=SimpleNamespace(serialize=lambda _:raw,inputs=[SimpleNamespace(witness=[])],outputs_bytes=lambda:out,
                bip143_preimage=lambda i,s,a:bip143_preimage(raw[5:41],0xfffffffe,out,s,a,123))
            lock=SimpleNamespace(h=2,n=3,D=[56,59],s=[1,2,3],codes=[0,1,2],script=b'\xab\xab\x51')
            pr=SimpleNamespace(N=Q,bounds=lambda d:(1,2))
            job=encode_job(lock,tx,amount,pr);self.assertEqual(job[:8],MAGIC)
            at=16+8+6*36+2*64
            blocks,offset,*state=struct.unpack_from('<II8I',job,at)
            op=output_patch(out)
            self.assertEqual((blocks,offset,tuple(state)),(len(op.tail)//64,op.at,op.state))
            self.assertEqual(job[at+40:at+40+64*blocks],op.tail)
            at+=40+64*blocks
            for code in lock.codes:
                state=struct.unpack_from('<8I',job,at);b,k=struct.unpack_from('<II',job,at+32)
                cp=context_patch(tx.bip143_preimage(0,lock.script[code:],amount))
                self.assertEqual((state,b,k,job[at+40:at+40+b*64]),(cp.state,len(cp.tail)//64,cp.at,cp.tail));at+=40+b*64
            self.assertEqual(at,len(job))
            tx.bip143_preimage=lambda *_:bytes(200)
            with self.assertRaises(ValueError):encode_job(lock,tx,amount,pr)

    def test_bad_output_shapes(self):
        raw,_=make(3,bytes(32));o=raw[47:-4]
        for bad in (o[:-1],o+b'\0',o[:-1]+b'\x01',o[:8]+b'\x21'+o[9:]):
            with self.assertRaises(ValueError):output_patch(bad)

    def test_transform_fixture(self):
        # Exact replacement boundaries tested on snippets; full source pins checked on execution host.
        lib='uint8_t outputs[256];\nuint32_t w[64], st[8];\nsha256_init(st);\n    for (uint32_t b = 0; b < j->out_blocks;\n"PQSB256\\0"\nj->out_blocks > 4\nrd(f, j->outputs, j->out_blocks*64);'
        worker='#include "../pqsb_01/nonce_search.cu"\nprotocol=seeded-v1'
        a,b=transform(lib,worker)
        self.assertIn('output_mid[8]',a);self.assertIn('"PQSB13\\0\\0"',a);self.assertIn('protocol=batch-seeded-v1',b)
        with self.assertRaises(ValueError):transform(lib+lib,worker)


if __name__=='__main__':unittest.main()
