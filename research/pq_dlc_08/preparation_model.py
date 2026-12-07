"""Synthetic scheduling and lifecycle model; no signer or Bitcoin execution."""
from dataclasses import dataclass, replace
from collections import deque
from math import exp, expm1, log, factorial, isfinite
import json


def gamma_cdf(t, mean, jobs):
    """IID exponential jobs, one GPU serial; search time only."""
    if not isfinite(t) or t < 0 or not isfinite(mean) or mean <= 0 or type(jobs) is not int or not 1 <= jobs <= 16:
        raise ValueError('invalid time, mean or job count')
    x = t / mean
    if x > 750:
        return 1.0
    return max(0., min(1., 1 - exp(-x) * sum(x**i/factorial(i) for i in range(jobs))))


def quantile(mean, jobs, p):
    if not 0 < p < 1:
        raise ValueError('probability outside (0,1)')
    lo, hi = 0., mean * jobs
    while gamma_cdf(hi, mean, jobs) < p:
        hi *= 2
    for _ in range(80):
        mid = (lo + hi)/2
        if gamma_cdf(mid, mean, jobs) < p:
            lo = mid
        else:
            hi = mid
    return hi


def before_expiry(nblocks, mean_search, mean_block=600.):
    """P(exponential search beats n exponential block intervals), no confirmation time."""
    if type(nblocks) is not int or nblocks < 0 or min(mean_search, mean_block) <= 0:
        raise ValueError('invalid inputs')
    return -expm1(-nblocks * log(1 + mean_block/mean_search))


@dataclass(frozen=True)
class State:
    # Owner pool only. Beneficiary pool has a different fence.
    recovery_ready: bool = False
    refund_ready: bool = False
    outcome: str = ''  # owner, other; no outcome yet is empty
    expired: bool = False
    claim: str = ''
    cached: bool = False
    exposed: bool = False
    burned: bool = False
    confirmed: bool = False


def steps(s):
    if not s.claim:
        # Ready means a private selected nonce, not a signed witness.
        if not s.recovery_ready: yield 'prepare_recovery',replace(s,recovery_ready=True)
        if not s.refund_ready: yield 'prepare_refund',replace(s,refund_ready=True)
        if s.outcome=='owner' and s.recovery_ready:
            yield 'claim_recovery',replace(s,claim='recovery')
        if s.expired and s.refund_ready:
            yield 'claim_refund',replace(s,claim='refund')
    if not s.outcome:
        for outcome in ('owner','other'):
            yield 'release_'+outcome,replace(s,outcome=outcome)
    if not s.expired: yield 'expire',replace(s,expired=True)
    if s.claim and not s.cached and not s.burned:
        yield 'assemble_and_validate',replace(s,cached=True)
        yield 'crash_after_claim',replace(s,burned=True)
    if s.cached and not s.exposed: yield 'release',replace(s,exposed=True)
    if s.exposed and not s.confirmed: yield 'confirm',replace(s,confirmed=True)
    if s.confirmed: yield 'reorg',replace(s,confirmed=False)


def explore():
    seen={State()};todo=deque(seen);edges=0
    while todo:
        s=todo.popleft()
        for action,t in steps(s):
            edges+=1
            assert not (t.burned and t.cached)
            assert not t.exposed or t.cached and bool(t.claim)
            assert not t.confirmed or t.exposed
            if s.claim: assert t.claim==s.claim
            if s.cached: assert t.cached
            if s.exposed: assert t.exposed
            if action=='claim_recovery': assert s.outcome=='owner' and s.recovery_ready
            if action=='claim_refund': assert s.expired and s.refund_ready
            if action=='reorg': assert t.claim==s.claim and t.cached==s.cached
            if t not in seen: seen.add(t);todo.append(t)
    return dict(states=len(seen),edges=edges,scope='private preparation abstraction, ideal durable fence and honest oracle; no actual signing or cryptographic proof')


def report():
    rows=[]
    # PQ-DLC-07 model means at measured target-80 rates; target-88 values are projected.
    for name,mean80,hours88 in [('direct',87.10,14.7),('direct_maturity',199.54,28.4),('6a',631.93,91.9),('6a_maturity',1128.27,180.3)]:
        for bits,mean in ((80,mean80),(88,hours88*3600)):
            rows.append(dict(config=name,bits=bits,mean_seconds=mean,p99_one_job_seconds=quantile(mean,1,.99),p99_two_serial_seconds=quantile(mean,2,.99),p99_three_serial_seconds=quantile(mean,3,.99),p99_four_serial_seconds=quantile(mean,4,.99),one_job_before_13_blocks=before_expiry(13,mean),scope='conditional IID exponential search, excludes oracle/network/confirmation, 88 projected from bounded probes'))
    return dict(schema='pq-dlc-08/preflight/v1',lifecycle=explore(),projections=rows)


if __name__=='__main__': print(json.dumps(report(),indent=2))
