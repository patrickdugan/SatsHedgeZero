"""Measure local SQLite orchestration with public synthetic fixtures only."""
import gc
import json
import platform
import statistics
import time
import warnings
from test_prepared_custody import Integration, SECRET


def stats(xs):
    s=sorted(xs)
    return dict(min_ms=s[0],p50_ms=statistics.median(s),p90_ms=s[(9*len(s)+9)//10-1],max_ms=s[-1])


def run(n=50):
    rows=[]
    with warnings.catch_warnings(record=True) as seen:
        warnings.simplefilter('always',ResourceWarning)
        for i in range(n):
            f=Integration('test_prepare_both_private');f.setUp()
            try:
                t=time.perf_counter_ns(); h=f.adapter.finalize(f.r,SECRET); u=time.perf_counter_ns()
                raw=f.adapter.release(f.r); v=time.perf_counter_ns()
                assert f.sign_calls==1 and f.consensus_calls==2 and f.policy_calls==1
                assert f.fence.status(f.p.binding)['artifact_sha256']==h
                rows.append(dict(index=i,finalize_ms=(u-t)/1e6,release_ms=(v-u)/1e6,total_ms=(v-t)/1e6))
            finally:
                f.doCleanups()
        gc.collect()
    return dict(schema='pq-dlc-08/cpu-orchestration-timing/v1',python=platform.python_version(),trials=n,
                scope='SQLite claim, synthetic assembly, simulated consensus/policy, cache/seal and release; excludes real PQSB, Core RPC, GPU, oracle, network and confirmation',
                timings={k:stats([r[k] for r in rows]) for k in ('finalize_ms','release_ms','total_ms')},
                resource_warnings=sum(issubclass(w.category,ResourceWarning) for w in seen),raw=rows)


if __name__=='__main__': print(json.dumps(run(),indent=2))
