"""Pure CPU reference and private batch-job encoder; no signing or network."""
from dataclasses import dataclass
import hashlib
import struct

IV = (0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19)
K = tuple(int(x,16) for x in '''428a2f98 71374491 b5c0fbcf e9b5dba5 3956c25b 59f111f1 923f82a4 ab1c5ed5
 d807aa98 12835b01 243185be 550c7dc3 72be5d74 80deb1fe 9bdc06a7 c19bf174
 e49b69c1 efbe4786 0fc19dc6 240ca1cc 2de92c6f 4a7484aa 5cb0a9dc 76f988da
 983e5152 a831c66d b00327c8 bf597fc7 c6e00bf3 d5a79147 06ca6351 14292967
 27b70a85 2e1b2138 4d2c6dfc 53380d13 650a7354 766a0abb 81c2c92e 92722c85
 a2bfe8a1 a81a664b c24b8b70 c76c51a3 d192e819 d6990624 f40e3585 106aa070
 19a4c116 1e376c08 2748774c 34b0bcb5 391c0cb3 4ed8aa4a 5b9cca4f 682e6ff3
 748f82ee 78a5636f 84c87814 8cc70208 90befffa a4506ceb bef9a3f7 c67178f2'''.split())
MASK = 0xffffffff
Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
MAGIC = b'PQSB13\0\0'


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def rr(x, n):
    return ((x >> n) | (x << (32-n))) & MASK


def compress(s, block):
    w = list(struct.unpack('>16I', block))
    for i in range(16,64):
        x,y = w[i-15],w[i-2]
        w.append((w[i-16]+(rr(x,7)^rr(x,18)^(x>>3))+w[i-7]+(rr(y,17)^rr(y,19)^(y>>10)))&MASK)
    a,b,c,d,e,f,g,h = s
    for k,x in zip(K,w):
        t1=(h+(rr(e,6)^rr(e,11)^rr(e,25))+((e&f)^((~e)&g))+k+x)&MASK
        t2=((rr(a,2)^rr(a,13)^rr(a,22))+((a&b)^(a&c)^(b&c)))&MASK
        a,b,c,d,e,f,g,h=(t1+t2)&MASK,a,b,c,(d+t1)&MASK,e,f,g
    return tuple((x+y)&MASK for x,y in zip(s,(a,b,c,d,e,f,g,h)))


def midstate(data, state=IV):
    require(len(data)%64 == 0,'unaligned SHA256 block input')
    for off in range(0,len(data),64):
        state=compress(state,data[off:off+64])
    return tuple(state)


def hash256(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def compact(n):
    require(type(n) is int and 0 <= n <= 65535,'CompactSize outside research range')
    return bytes([n]) if n<253 else b'\xfd'+struct.pack('<H',n)


@dataclass(frozen=True)
class Patch:
    state: tuple
    tail: bytes
    at: int
    total: int

    def apply(self, value):
        require(type(value) is bytes and len(value)==32,'32-byte replacement required')
        block=self.tail[:self.at]+value+self.tail[self.at+32:]
        first=struct.pack('>8I',*midstate(block,self.state))
        return hashlib.sha256(first).digest()


def patch(data, at):
    require(type(data) is bytes and type(at) is int and 0<=at<=len(data)-32,'invalid patch position')
    cut=at//64*64
    suffix=data[cut:]
    tail=suffix+b'\x80'+bytes((55-len(suffix))%64)+struct.pack('>Q',len(data)*8)
    require(1<=len(tail)//64<=2 and at-cut+32<=len(tail)-9,'unsupported SHA256 suffix')
    return Patch(midstate(data[:cut]),tail,at-cut,len(data))


def output_patch(outputs):
    """1..32 fixed P2WSH payouts plus last, zero-valued OP_RETURN nonce."""
    require(type(outputs) is bytes and len(outputs)%43==0 and 2<=len(outputs)//43<=33,'invalid batch output size')
    for off in range(0,len(outputs)-43,43):
        require(outputs[off+8:off+11]==b'\x22\x00\x20','non-P2WSH payout')
    require(outputs[-43:]==bytes(8)+b'\x22\x6a\x20'+bytes(32),'last output must contain zero nonce')
    return patch(outputs,len(outputs)-32)


def bip143_preimage(outpoint, sequence, outputs, script_code, amount, locktime):
    """Independent narrow one-input SIGHASH_ALL reference."""
    require(type(outpoint) is bytes and len(outpoint)==36,'invalid outpoint')
    require(type(sequence) is int and sequence==0xfffffffe,'unexpected sequence')
    require(type(amount) is int and 0<amount<=2100000000000000,'invalid amount')
    require(type(locktime) is int and 0<=locktime<500000000,'invalid locktime')
    require(type(script_code) is bytes and len(script_code)<=3600,'invalid scriptCode')
    seq=struct.pack('<I',sequence)
    return (struct.pack('<I',2)+hash256(outpoint)+hash256(seq)+outpoint+compact(len(script_code))+
            script_code+struct.pack('<Q',amount)+seq+hash256(outputs)+struct.pack('<II',locktime,1))


def context_patch(pre):
    require(type(pre) is bytes and len(pre)>=157 and pre[-4:]==b'\x01\0\0\0','invalid ALL preimage')
    return patch(pre,len(pre)-40)


def encode_job(lock, tx, amount, predicate):
    """New wire format. Host must already validate BatchPolicy and source pins."""
    from batch_template import parse
    raw=tx.serialize(False)
    txid,vout,payouts,nonce,locktime=parse(raw)
    require(nonce==bytes(32) and len(tx.inputs)==1 and not tx.inputs[0].witness,'nonempty nonce or witness')
    outputs=tx.outputs_bytes()
    require(outputs==raw[47:-4],'output serialization mismatch')
    op=output_patch(outputs)
    require(type(lock.h) is int and 1<=lock.h<=10 and type(lock.n) is int and 1<=lock.n<=127,'invalid job dimensions')
    require(len(lock.D)==lock.h and len(lock.s)==lock.n and len(lock.codes)==lock.h+1,'invalid job vectors')
    require(all(type(d) is int and 30<=d<=59 for d in lock.D),'invalid DER length')
    require(predicate.N==Q and len(set(lock.s))==lock.n,'unexpected scalar parameters')
    require(all(type(s) is int and 0<s<Q for s in lock.s),'invalid scalar')
    require(type(lock.script) is bytes and 0<len(lock.script)<=3600,'invalid witness script')
    require(lock.codes[0]==0 and all(type(x) is int and 0<=x<=len(lock.script) for x in lock.codes) and all(a<b for a,b in zip(lock.codes,lock.codes[1:])),'invalid separator offsets')
    order=sorted(range(lock.h),key=lambda i:lock.D[i])
    targets=sorted((s%Q,j*2+neg) for j,value in enumerate(lock.s) for s,neg in ((value,0),(-value,1)))
    require(len(set(v for v,_ in targets))==len(targets),'duplicate lookup targets')
    out=bytearray(MAGIC+struct.pack('<II',lock.h,len(targets)))
    out+=struct.pack('<'+'I'*lock.h,*order)
    for value,index in targets:
        out+=value.to_bytes(32,'little')+struct.pack('<I',index)
    for d in lock.D:
        low,high=predicate.bounds(d)
        require(0<low<=high<Q,'invalid predicate bounds')
        out+=high.to_bytes(32,'little')+(low-1).to_bytes(32,'little')
    out+=struct.pack('<II8I',len(op.tail)//64,op.at,*op.state)+op.tail
    outpoint=bytes.fromhex(txid)[::-1]+struct.pack('<I',vout)
    for at in lock.codes:
        script_code=lock.script[at:]
        pre=tx.bip143_preimage(0,script_code,amount)
        require(pre==bip143_preimage(outpoint,0xfffffffe,outputs,script_code,amount,locktime),'BIP143 reference mismatch')
        cp=context_patch(pre)
        out+=struct.pack('<8III',*cp.state,len(cp.tail)//64,cp.at)+cp.tail
    return bytes(out)


def batch_job_bytes(lock,tx,amount):
    from qsb2 import predicate
    return encode_job(lock,tx,amount,predicate)
