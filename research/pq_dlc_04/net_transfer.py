"""PQ-DLC-04: exact integer payout decomposition and finite lifecycle model.
No signing, wallet access, network, or Bitcoin consensus validation.
"""
from dataclasses import dataclass, replace
from collections import deque
import json


@dataclass(frozen=True)
class Terms:
    a: int
    b: int
    fee_a: int
    fee_b: int

    def __post_init__(self):
        vals = (self.a, self.b, self.fee_a, self.fee_b)
        if any(type(x) is not int for x in vals) or not (0 < self.fee_a < self.a and 0 < self.fee_b < self.b):
            raise ValueError('positive integer contributions and fees required')

    @property
    def baseline(self):
        return (self.a-self.fee_a, self.b-self.fee_b)


def decompose(t, payout, dust_floor=0):
    """Each output is (owner A sats, owner B sats), zero means omitted.
    dust_floor is a caller's illustrative policy floor, not a Core verdict.
    """
    if type(dust_floor) is not int or dust_floor < 0:
        raise ValueError('invalid floor')
    if len(payout) != 2 or any(type(x) is not int or x < 0 for x in payout):
        raise ValueError('invalid payout')
    a,b = t.baseline
    if sum(payout) != a+b:
        raise ValueError('payout does not conserve value net of both fees')
    delta = payout[0]-a
    if delta >= 0:
        plans = ((a,0),(delta,b-delta))
        loser = 'B' if delta else None
    else:
        plans = ((a+delta,-delta),(0,b))
        loser = 'A'
    if any(x < 0 or (0 < x < dust_floor) for row in plans for x in row):
        raise ValueError('output violates nonnegative amount or selected floor')
    assert tuple(map(sum,plans)) == (a,b)
    assert tuple(sum(row[i] for row in plans) for i in range(2)) == tuple(payout)
    return {'delta_to_A':delta,'settlement_vault':loser,'vault_A_outputs':plans[0],
            'vault_B_outputs':plans[1],'payout':tuple(payout),'fees':(t.fee_a,t.fee_b)}


@dataclass(frozen=True)
class State:
    expired: bool = False
    decision: str = ''  # identifies which vault transfers; A, B, or neutral N
    cached: bool = False
    burned: bool = False
    a: str = 'open'  # open/refunded/transferred
    b: str = 'open'


def transitions(s):
    if not s.expired:
        yield 'expire',replace(s,expired=True)
    if not s.expired and not s.decision and s.a==s.b=='open':
        for d in ('A','B','N'):
            yield 'claim_'+d,replace(s,decision=d)
    if s.decision in ('A','B') and not s.cached and not s.burned:
        yield 'cache',replace(s,cached=True)
        yield 'crash',replace(s,burned=True)
    if s.cached and s.decision=='A' and s.a=='open':
        yield 'confirm_transfer_A',replace(s,a='transferred')
    if s.cached and s.decision=='B' and s.b=='open':
        yield 'confirm_transfer_B',replace(s,b='transferred')
    if s.expired:
        if s.a=='open': yield 'refund_A',replace(s,a='refunded')
        if s.b=='open': yield 'refund_B',replace(s,b='refunded')


def explore():
    seen={State()}; todo=deque(seen); edges=0
    while todo:
        s=todo.popleft()
        actions=dict(transitions(s))
        if s.expired:
            for v in ('a','b'):
                if getattr(s,v)=='open': assert 'refund_'+v.upper() in actions
        for action,t in actions.items():
            edges+=1
            assert not (t.a==t.b=='transferred')
            assert not (t.cached and t.burned)
            assert t.a!='transferred' or t.decision=='A' and t.cached
            assert t.b!='transferred' or t.decision=='B' and t.cached
            if s.decision: assert t.decision==s.decision
            for v in ('a','b'):
                if getattr(s,v)!='open': assert getattr(s,v)==getattr(t,v)
            if action.startswith('refund'): assert s.expired
            if t not in seen: seen.add(t); todo.append(t)
    return {'states':len(seen),'edges':edges,'max_transferred_vaults':1,
            'scope':'honest contract-level fence, monotone confirmations; reorgs, fees and signer liveness outside state abstraction'}


def terminal_entitlement(t,payout,state):
    """Both original deposits accounted for, including unspent owner refund claims.
    Pending transfer is ignored until confirmed. This is not spendable-balance accounting.
    """
    a,b=t.baseline
    plan=decompose(t,payout)
    if state.a=='transferred':
        if plan['settlement_vault']!='A': raise ValueError('wrong plan')
        return tuple(payout)
    if state.b=='transferred':
        if plan['settlement_vault']!='B': raise ValueError('wrong plan')
        return tuple(payout)
    return (a,b)


def report():
    t=Terms(50000,50000,1250,1250)
    return {'schema':'pq-dlc-04.net-transfer/v1','example':[decompose(t,p) for p in ((90000,7500),(7500,90000),t.baseline)],
            'lifecycle':explore(),'projected_signing':{'80_nominal_seconds':2**34.228/1.335e9,'88_nominal_seconds':2**42.228/1.335e9,
            'scope':'single shared-verifier predicate, borrowed locktime rate; no device measurements'},
            'limitations':['strict joint input consumption absent','winner refund may remain pending','prior authorized losing-vault CET can race with refund after expiry','fixed-fee entitlement model only','trusted settlement signer and contract-level monotone fence required']}


if __name__=='__main__': print(json.dumps(report(),indent=2))
