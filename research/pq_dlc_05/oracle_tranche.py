"""PQ-DLC-05 finite tranche and oracle-gate model; no wallet or network access."""
from fractions import Fraction
from hashlib import sha256
from itertools import combinations
from math import factorial, log2, prod
import json


def tranches(a, b, fa, fb, gain_a, gain_b):
    """Fixed binary outcomes around refund baselines; fees for each risk spend."""
    if any(type(x) is not int for x in (a,b,fa,fb,gain_a,gain_b)):
        raise ValueError('integer amounts required')
    if not (0 < fa < a and 0 < fb < b and 0 < gain_a <= b-fb and 0 < gain_b <= a-fa):
        raise ValueError('invalid contributions, fees, or binary gains')
    ra, rb = gain_b+fa, gain_a+fb
    pa, pb = a-ra, b-rb
    # Each risk output is assigned entirely to either its owner or its beneficiary.
    return dict(risk_a=ra,risk_b=rb,retained_a=pa,retained_b=pb,
                outcome_a=(pa+gain_b+gain_a,pb),
                outcome_b=(pa,pb+gain_a+gain_b),
                neutral=(pa+gain_b,pb+gain_a),fees=(fa,fb))


def oracle_gate(hashes):
    """Consumes four witness items (one per slot), accepts at least three matches.
    Caller inserts after OP_IF and before the settlement cosig in PQ-DLC-02.
    This returns only the standalone gate, not a complete spending script.
    """
    if len(hashes)!=4 or any(type(h) is not bytes or len(h)!=32 for h in hashes) or len(set(hashes))!=4:
        raise ValueError('four distinct SHA256 commitments required')
    # OP_SHA256=0xa8, direct push32, OP_EQUAL=0x87, SWAP=0x7c, ADD=0x93.
    compare=lambda h: b'\xa8\x20'+h+b'\x87'
    result=compare(hashes[3])
    for h in reversed(hashes[:3]):
        result+=b'\x7c'+compare(h)+b'\x93'
    # OP_3, OP_GREATERTHANOREQUAL, OP_VERIFY.
    return result+b'\x53\xa2\x69'


def opcount(script):
    """Count nonpush opcodes in direct-push-only fixture scripts."""
    p=count=0
    while p<len(script):
        op=script[p];p+=1
        if 1<=op<=75:
            p+=op
            if p>len(script): raise ValueError('truncated push')
        elif 76<=op<=78:
            raise ValueError('PUSHDATA unsupported in this fixture counter')
        elif op>0x60: count+=1
    return count


def gate_eval(script, items):
    """Small independent stack evaluator for the gate's opcode subset only."""
    stack=list(items);p=0
    try:
        while p<len(script):
            op=script[p];p+=1
            if op==0x20:
                stack.append(script[p:p+32]);p+=32
            elif op==0xa8: stack.append(sha256(stack.pop()).digest())
            elif op==0x87:
                a,b=stack.pop(),stack.pop();stack.append(int(a==b))
            elif op==0x7c: stack[-1],stack[-2]=stack[-2],stack[-1]
            elif op==0x93: stack.append(stack.pop()+stack.pop())
            elif op==0x53: stack.append(3)
            elif op==0xa2:
                b,a=stack.pop(),stack.pop();stack.append(int(a>=b))
            elif op==0x69:
                if not stack.pop(): return None
            else: raise ValueError('unexpected opcode')
        return stack
    except (IndexError, TypeError): return None


def number_bytes(x):
    return 1 if 0<=x<=16 else 1+(x.bit_length()+8)//8


def base_bytes(n,h,c):
    """Mirror PQSB-01 stack-depth byte model at D=54..59 (same push width)."""
    below=[]
    for i in reversed(range(h)):
        if i<c: below.append(('tag',i))
        below.extend((k,i) for k in ('T','A','opening','B','index'))
    pool,top,size=n,0,21*n
    def depth(k): return top+pool+len(below)-1-below.index(k)
    for i in range(h):
        size+=number_bytes(depth(('index',i)))+1
        if i>=c: below.remove(('index',i))
        size+=1;pool-=1;top=1
        size+=number_bytes(depth(('opening',i)))+3;top=0
        if i<c:
            size+=number_bytes(depth(('index',i)))+1;below.remove(('index',i))
            if i: size+=number_bytes(i)+1
            size+=1;pool-=1;top=1
            size+=number_bytes(depth(('tag',i)))+3;below.remove(('tag',i));top=0
    return size+(pool+1)//2+15*h+35


def resources(n,h,c,gate_ops=16,gate_bytes=149,expiry=1_000_000):
    ops=6+16*h+6*c+(n-h-c+1)//2+int(c==0)+gate_ops
    size=base_bytes(n,h,c)+21*n+40+number_bytes(expiry)+gate_bytes
    return ops,size,1+5*h+c+1+1+(4 if gate_ops else 0) # cosig, gates, pins, selector, script, oracle slots


def frontier(gate_ops=16,gate_bytes=149):
    best=None;count=0
    for h in range(1,13):
        for c in range(h+1):
            for n in range(h+c,403):
                f=[n-3*i+2 for i in range(1,c+1)]+[n-c-i+1 for i in range(c+1,h+1)]
                if min(f)<=0: continue
                ops=6+16*h+6*c+(n-h-c+1)//2+int(c==0)+gate_ops
                if ops>201: break
                ops,size,items=resources(n,h,c,gate_ops,gate_bytes)
                if size>3600 or items>100: continue
                ratio=Fraction(prod(f),factorial(h-c));count+=1
                if best is None or ratio>best[0]: best=(ratio,n,h,c,ops,size,items)
    ratio,n,h,c,ops,size,items=best
    return dict(feasible_layouts=count,n=n,h=h,c=c,ops=ops,script_bytes=size,witness_items_including_script=items,
                ratio=str(ratio),advantage_upper_bits=log2(ratio),
                illustrative_80bit_seconds_lower_bound=2**(80-log2(ratio))/1.335e9)


def report():
    return dict(schema='pq-dlc-05/screen/v1',example=tranches(50000,50000,1250,1250,41250,41250),
                ungated=frontier(0,0),gated=frontier(),
                scope='symmetric old single-position model; optimistic W/mu bound, borrowed locktime rate, no full script or cryptographic proof')


if __name__=='__main__': print(json.dumps(report(),indent=2))
