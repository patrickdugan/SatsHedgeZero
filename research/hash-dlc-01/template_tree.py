"""HD-04: committed payout intervals; off-chain research verifier only."""
from dataclasses import dataclass
from hash_dlc import canonical,digest

@dataclass(frozen=True)
class Interval:
    lo: int
    hi: int
    template: bytes

    def hash(self):
        return digest(b'HDLC/interval/v1',canonical([self.lo,self.hi,self.template.hex()]))


def intervals(policy):
    out=[]
    for p in range(policy.c.max_price+1):
        try: h=policy.template(p).ctv()
        except ValueError: continue
        if out and out[-1].hi+1==p and out[-1].template==h:
            old=out[-1]; out[-1]=Interval(old.lo,p,h)
        else: out.append(Interval(p,p,h))
    return tuple(out)


def parent(a,b): return digest(b'HDLC/template-node/v1',a+b)


def levels(entries):
    if not entries: raise ValueError('empty tree')
    rows=[[e.hash() for e in entries]]
    while len(rows[-1])>1:
        row=rows[-1]; rows.append([parent(row[i],row[min(i+1,len(row)-1)]) for i in range(0,len(row),2)])
    return rows


def root(entries): return levels(entries)[-1][0]


def proof(entries,index):
    if not 0<=index<len(entries): raise ValueError('index')
    siblings=[]
    for row in levels(entries)[:-1]:
        siblings.append((bool(index%2),row[min(index^1,len(row)-1)])); index//=2
    return tuple(siblings)


def verify_interval(commitment,entry,price,template,siblings):
    if type(price) is not int or not entry.lo<=price<=entry.hi or entry.template!=template: return False
    h=entry.hash()
    for right,s in siblings:
        if type(right) is not bool or type(s) is not bytes or len(s)!=32: return False
        h=parent(s,h) if right else parent(h,s)
    return h==commitment
