"""PQ-DLC-03: synthetic split-vault lifecycle and BIP143/work-factor screen.
No Bitcoin signer, consensus verifier, oracle implementation, or network access.
"""
from dataclasses import dataclass, replace
from hashlib import sha256
from collections import deque
from math import expm1, log1p, log2, prod
import json
import struct

ALL, ACP_ALL = 1, 0x81


def dsha(x):
    return sha256(sha256(x).digest()).digest()


def compact(n):
    if not 0 <= n < 253:
        raise ValueError('small synthetic fixture only')
    return bytes([n])


@dataclass(frozen=True)
class Input:
    outpoint: bytes  # 36 bytes in serialization order
    amount: int
    sequence: int


@dataclass(frozen=True)
class Tx:
    version: int
    inputs: tuple
    outputs: tuple  # (sats, script bytes)
    locktime: int


def sighash(tx, index, code, flag):
    """Independent BIP143 reference for ALL and ALL|ANYONECANPAY only."""
    if flag not in (ALL, ACP_ALL):
        raise ValueError('unsupported flag')
    i = tx.inputs[index]
    u32 = lambda v: struct.pack('<I', v)
    u64 = lambda v: struct.pack('<Q', v)
    zero = bytes(32)
    prev = dsha(b''.join(x.outpoint for x in tx.inputs)) if flag == ALL else zero
    seq = dsha(b''.join(u32(x.sequence) for x in tx.inputs)) if flag == ALL else zero
    outs = dsha(b''.join(u64(v)+compact(len(s))+s for v,s in tx.outputs))
    return dsha(u32(tx.version)+prev+seq+i.outpoint+compact(len(code))+code+
                u64(i.amount)+u32(i.sequence)+outs+u32(tx.locktime)+u32(flag))


def fixture():
    return Tx(1,(Input(bytes([1])*32+bytes(4),50000,0x80000001),
                 Input(bytes([2])*32+bytes(4),50000,0x80000002)),
              ((90000,b'\x00\x20'+bytes([3])*32),(7500,b'\x00\x20'+bytes([4])*32),
               (0,b'\x6a\x20'+bytes(32))),200)


@dataclass(frozen=True)
class State:
    # Model at/after maturity, one settlement authorization or independent refunds.
    expired: bool = False
    decision: str = ''
    cached: bool = False
    burned: bool = False
    a: str = 'open'
    b: str = 'open'


def successors(s):
    if not s.expired:
        yield 'expire', replace(s,expired=True)
    if not s.expired and not s.decision and s.a==s.b=='open':
        for outcome in ('A','B'):
            yield 'claim_'+outcome,replace(s,decision=outcome)
    if s.decision and not s.cached and not s.burned:
        yield 'cache',replace(s,cached=True)
        yield 'crash',replace(s,burned=True)
    if s.cached and s.a==s.b=='open':
        # Exact full-input-set CET, may race with refunds after expiry.
        yield 'mine_CET',replace(s,a='settled',b='settled')
    if s.expired:
        if s.a=='open': yield 'refund_A',replace(s,a='refunded')
        if s.b=='open': yield 'refund_B',replace(s,b='refunded')


def explore():
    seen={State()}; todo=deque(seen); edges=0
    while todo:
        s=todo.popleft()
        for action,t in successors(s):
            edges+=1
            assert (t.a=='settled')==(t.b=='settled')
            assert not (t.cached and t.burned)
            if s.decision: assert s.decision==t.decision
            if s.a!='open': assert s.a==t.a
            if s.b!='open': assert s.b==t.b
            if action.startswith('refund_'): assert s.expired
            if t not in seen: seen.add(t);todo.append(t)
    # An expired, unspent owner can refund even after a settlement signer crash.
    for s in seen:
        if s.expired:
            actions=dict(successors(s))
            if s.a=='open': assert 'refund_A' in actions
            if s.b=='open': assert 'refund_B' in actions
    return {'states':len(seen),'edges':edges,'exact_cet_atomic':True,
            'refund_available_after_expiry_if_own_output_unspent':True,
            'scope':'abstract exact-CET honest settlement policy, no reorg or adversarial witness forging'}


def epoch_work(work_a,work_b,M):
    """Independent uniform Bernoulli model, exhaustive sequence space per shared nonce.
    A first, skip B on failure, stop each input search on first hit. Work units
    are input-predicate evaluations, not full transaction signing or GPU time.
    """
    a,b=2.**(-work_a),2.**(-work_b)
    pa,pb=(-expm1(M*log1p(-q)) if q<1 else 1. for q in (a,b))
    return {'p_a':pa,'p_b':pb,'p_epoch':pa*pb,
            'expected_epochs':1/(pa*pb),
            'a_first_work':1/(a*pb)+1/b,
            'b_first_work':1/(b*pa)+1/a,
            'common_nonce_work':1/(a*b)+1/b}


def report():
    rows=[]
    # PQ-DLC-02 front-cosig model rows; retained fraction is empirical.
    for nominal,w in ((80,34.228),(88,42.228)):
        for version,M in ((2,2**31-1),(1,2**32-1)):
            r=epoch_work(w,w,M)
            rows.append(dict(nominal_bits=nominal,log2_single_work=w,version=version,
                             sequences=M,**r,projected_seconds_borrowed_1_335Gs=min(r['a_first_work'],r['b_first_work'])/1.335e9,
                             common_nonce_projected_seconds_borrowed_1_335Gs=r['common_nonce_work']/1.335e9))
    return {'schema':'shz-pq-dlc-03/screen/v1','state_model':explore(),'rows':rows,
            'scope':'conditional iid model only; no ACP PQSB proof, Script test, GPU rate, or deployment'}


if __name__=='__main__': print(json.dumps(report(),indent=2))
