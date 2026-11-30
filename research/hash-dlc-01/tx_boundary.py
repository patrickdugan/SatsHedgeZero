"""HD-03: exact one-input transaction templates and ideal payout enforcement.
No script execution, witness construction, Bitcoin network or consensus changes.
Fee reserve is supplied in addition to collateral. Dust is a local policy knob.
"""
from dataclasses import dataclass
from hashlib import sha256
from struct import pack
from hash_dlc import Contract, certificate, canonical, digest

MAX_MONEY=21_000_000*100_000_000
SEQ=0xfffffffe


def compact(n):
    if n<253: return bytes([n])
    if n<=65535: return b'\xfd'+pack('<H',n)
    if n<=0xffffffff: return b'\xfe'+pack('<I',n)
    return b'\xff'+pack('<Q',n)


@dataclass(frozen=True)
class Tx:
    txid: bytes  # conventional display byte order
    index: int
    locktime: int
    outputs: tuple
    sequence: int=SEQ
    version: int=2

    def wellformed(self):
        return (type(self.txid) is bytes and len(self.txid)==32 and type(self.index) is int and 0<=self.index<=0xffffffff
                and all(type(v) is int for v in (self.locktime,self.sequence,self.version))
                and 0<=self.locktime<500_000_000 and 0<=self.sequence<=0xffffffff and -2**31<=self.version<2**31
                and type(self.outputs) is tuple and bool(self.outputs)
                and all(type(o) is tuple and len(o)==2 and type(o[0]) is int and 0<o[0]<=MAX_MONEY
                        and type(o[1]) is bytes and 0<len(o[1])<=10000 for o in self.outputs)
                and sum(v for v,_ in self.outputs)<=MAX_MONEY)

    def output_bytes(self):
        return b''.join(pack('<Q',amount)+compact(len(script))+script for amount,script in self.outputs)

    def serialize(self):
        return (pack('<i',self.version)+b'\x01'+self.txid[::-1]+pack('<I',self.index)+b'\x00'
                +pack('<I',self.sequence)+compact(len(self.outputs))+self.output_bytes()+pack('<I',self.locktime))

    def ctv(self):
        # BIP119 default template hash, specialized to one empty scriptSig input.
        return sha256(pack('<iII',self.version,self.locktime,1)+sha256(pack('<I',self.sequence)).digest()
                      +pack('<I',len(self.outputs))+sha256(self.output_bytes()).digest()+pack('<I',0)).digest()

    def final_at(self,height):
        return self.locktime==0 or self.sequence==0xffffffff or self.locktime<height


@dataclass(frozen=True)
class Policy:
    c: Contract
    txid: bytes
    index: int
    a_script: bytes
    b_script: bytes
    fee: int
    min_output: int=1

    def __post_init__(self):
        if (type(self.txid) is not bytes or len(self.txid)!=32 or type(self.index) is not int or not 0<=self.index<=0xffffffff
            or not 1<=self.c.start<self.c.expiry<500_000_000 or type(self.fee) is not int or not 0<=self.fee<=MAX_MONEY-self.c.collateral
            or type(self.min_output) is not int or self.min_output<1 or self.a_script==self.b_script
            or any(type(s) is not bytes or not s or len(s)>10000 for s in (self.a_script,self.b_script))):
            raise ValueError('invalid policy')

    @property
    def terms_digest(self):
        return digest(b"HDLC/terms/v1",canonical([self.c.cid,self.a_script.hex(),self.b_script.hex(),self.fee,self.min_output]))

    @property
    def funding_amount(self): return self.c.collateral+self.fee

    def template(self,price=None):
        balances=self.c.refund() if price is None else self.c.payout(price)
        outputs=tuple((v,s) for (_,v),s in zip(balances,(self.a_script,self.b_script)) if v)
        if any(v<self.min_output for v,_ in outputs): raise ValueError('dust policy')
        return Tx(self.txid,self.index,(self.c.expiry if price is None else self.c.start)-1,outputs)

    def accepts(self,tx,height,prevout_value,price=None,votes=(),*,strict_cutoff=True):
        if (type(height) is not int or height<1 or type(prevout_value) is not int or prevout_value!=self.funding_amount
            or type(tx) is not Tx or not tx.wellformed()): return False
        try:
            if price is None:
                if height<self.c.expiry or votes: return False
            elif height<self.c.start or (strict_cutoff and height>=self.c.expiry) or not certificate(self.c,price,votes): return False
            return tx==self.template(price) and tx.final_at(height) and prevout_value-sum(v for v,_ in tx.outputs)==self.fee
        except (ValueError,TypeError): return False

    def template_counts(self):
        accepted=set(); rejected=0
        for p in range(self.c.max_price+1):
            try: accepted.add(self.template(p).ctv())
            except ValueError: rejected+=1
        return len(accepted),rejected
