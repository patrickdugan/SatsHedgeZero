# PQB local grinder adapter

The adapter targets Fireblocks PQB at commit
`e99da3d2ed5d7e248bfdadb6f935ca837214572d`. It imports the checked-out Python
library, generates fresh synthetic stage problems, and invokes the standalone
grinder. Every reported gate hit is checked with the upstream `gpu.HitChecker`.
The best hit is also re-derived from the ephemeral lock through `grind.verify`.

## Run on WSL2

From the SatsHedgeZero root, after cloning and checking out the pinned upstream:

```bash
python -m venv /tmp/pqb-local-venv
/tmp/pqb-local-venv/bin/python -m pip install -e /path/to/pqb/pqb
/tmp/pqb-local-venv/bin/python research/pq_gpu_04/pqb_local.py build \
  --upstream /path/to/pqb --binary /tmp/pqb-local/grind-sm120 --backend cuda
/tmp/pqb-local-venv/bin/python research/pq_gpu_04/pqb_local.py kat \
  --upstream /path/to/pqb --binary /tmp/pqb-local/grind-sm120 --backend cuda \
  --out /tmp/pqb-local/kat
/tmp/pqb-local-venv/bin/python research/pq_gpu_04/pqb_local.py bench \
  --upstream /path/to/pqb --binary /tmp/pqb-local/grind-sm120 --backend cuda \
  --out /tmp/pqb-local/baseline --seconds 20 --repeats 3 --wall-budget 300
```

Native Blackwell compilation uses `-arch=sm_120`; the installed toolkit must
support that architecture. The upstream build helper associates it with CUDA
12.8 or later. Driver and toolkit installation belong to the machine's existing
setup workflow. Switching `--backend` to `cpu` builds the same kernels through
upstream `QG_EMU` and a C++ compiler. The adapter requires Python 3.9 or newer.

Build receipts bind the source commit, compile arguments, backend and binary
SHA-256. Raw stage records append to `raw_runs.jsonl`; `bench_receipt.json`
summarizes completed runs. Use a fresh output directory for each experiment.
The Python import path comes from a fresh `git archive` of `pqb/src` at the
pinned commit, which excludes worktree additions and cached bytecode. Each CLI
invocation requires a fresh Python process and rejects already-loaded PQB or
vendored reference modules. Normal editable-install `.egg-info` files can stay
in the upstream checkout.

## What is measured

| Upstream track | Stage | Trials per z-block | Published shape |
| --- | --- | ---: | --- |
| `pin` | Pinning | 72 | K=12, 2 recovery points, 3 encodings |
| `round0` | First round | 192 | K=16, 4 recovery points, 3 encodings, t=8, n=109 |
| `round1` | Second round | 64 | K=16, 4 recovery points, 1 encoding, t=9, n=101 |

The grinder's `@batch.z` counts transaction-digest candidates, which upstream
calls z-blocks. Each z-block generates several DER-predicate trials. Keeping
both units prevents a factor-of-192 accounting error.

This benchmark uses the published 24-bit reporting gate. Gate hits still need
the remaining DER checks; an accepted reporting prefix alone is a partial hit.
The known-answer tests deliberately use an 8-bit reporting gate to exercise
all expected hits in small, fixed round ranges. Their timings remain separate
from the full-parameter throughput records.

Two CUDA streams overlap. Throughput uses the sum of host completion intervals,
with the first completed batch omitted for the steady estimate. CUDA event
durations are retained as a separate field. A process-level wall timer also
captures setup, comb-table construction and process launch. The upstream
`--seconds` clock starts before setup and can overrun by submitted batches;
the adapter enforces an outer process-group deadline and records timeouts.

Round fixtures carry arbitrary synthetic choices for earlier stages. This is
the same kind of fixture used by upstream `_synthetic_packets`. The timing
result describes an individual stage's workload. A complete signing run still
needs solved earlier stages, fresh one-time commitments, transaction assembly,
and Core validation. The receipt records zero completed Bitcoin spends.

## Expected signing time

The adapter calls the live source model `fleet.expected_hours` only when all
three stage rates are present. It uses median measured rates and includes
empty-round re-pins. The underlying estimate assumes the measured random-search
rate carries over to queue-driven enumeration. Setup and CPU hit verification
costs require separate accounting before treating the estimate as wall latency.

With per-stage mean solve times u0, u1, u2 and q1, q2 denoting the probabilities
that the finite round spaces contain a solution, the upstream approximation is:

`E[T] = (u0 + q1*u1 + q1*q2*u2) / (q1*q2)`.

It derives `q_i = 1 - exp(-lambda_i)` from a Poisson model over the round space.
At upstream reference RTX 4090 rates, the live model reports about 7.977 hours.
The older figures under `data/published.json.cost` use a different GPU unit;
that file itself documents the mismatch. Preserve the live source model and
the measured rates in any comparison.

The pinned config declares `nullfail_dependence: true`. Benchmark receipts
retain that field with the upstream security metadata. Its meaning and the
conditions behind the advertised security level require a separate review of
the construction and Bitcoin verification flags. This adapter checks search
work and returned hits; those checks add no evidence to that security claim.

## First tuning experiments

The build command supports `--zb {2,4,8}`, `--tpb {64,128,256}` and
`--lanes {8192,16384,32768,65536}`. Change one setting per candidate, retain the
default baseline, and run known-answer tests for each new binary before timing.
Use fresh synthetic packets across repetitions and record temperatures and
clocks with the surrounding GPU supervisor.

| Experiment | Existing source handle | What the profiler should resolve |
| --- | --- | --- |
| Work per EC thread | `QG_ZB`, default 4 | Inversion amortization versus registers and occupancy |
| Threads per block | `QG_TPB`, default 128 | Occupancy, spills and scheduling on SM 120 |
| Persistent SHA lanes | `QG_LANES`, default 65536 | Round prefix/tail imbalance and available work |
| SHA tail schedules | `hash_point` and `sha_blk` | Benefit of precomputed fixed message schedules, inspired by the Metal implementation |
| Launch bounds | `QG_LB_COMB`, `QG_LB_MENU` | Register limits versus spill traffic after measuring the default |

Keep `QG_NSLOT=2`. Table construction indexes the second slot's scratch buffer,
so a one-slot sweep needs an explicit source change and a fresh correctness
review. The adapter leaves `QG_FUSE=1`: disabling fusion with the default
2^21-z-block allocation adds about 16 GiB of point buffers for the two round
streams, before their other allocations. The 12 GiB GPU budget excludes that
configuration. `@setup.tg_used` is hardcoded to 128 upstream; actual block size
comes from the build receipt.

The source already batches inversions, reuses prefix SHA midstates, fuses EC
output with hashing, and keeps two batches in flight. Profiling determines which
of those choices merits changing on the 5080. Stage-cut builds through
`QG_STAGE` are diagnostic workloads and should have their own result labels.

## Source references

- [Standalone CUDA CLI, build guidance, rates and units](https://github.com/fireblocks-labs/pqb/blob/e99da3d2ed5d7e248bfdadb6f935ca837214572d/grinder/README.md)
- [CUDA kernels and host loop](https://github.com/fireblocks-labs/pqb/blob/e99da3d2ed5d7e248bfdadb6f935ca837214572d/grinder/grind.cu)
- [Public problems and independent hit verification](https://github.com/fireblocks-labs/pqb/blob/e99da3d2ed5d7e248bfdadb6f935ca837214572d/pqb/src/pqb/gpu.py)
- [Live cost model and exact known-answer fixtures](https://github.com/fireblocks-labs/pqb/blob/e99da3d2ed5d7e248bfdadb6f935ca837214572d/pqb/src/pqb/fleet.py)
- [Synthetic stage fixtures](https://github.com/fireblocks-labs/pqb/blob/e99da3d2ed5d7e248bfdadb6f935ca837214572d/pqb/src/pqb/cloudcli.py)
- [Mathematical cost model](https://github.com/fireblocks-labs/pqb/blob/e99da3d2ed5d7e248bfdadb6f935ca837214572d/whitepaper/whitepaper.tex)

All local fixture locks stay in memory. Their scripts remain unfunded; the
adapter never contacts Bitcoin RPC, a broadcaster, or a rental service. It
saves telemetry and aggregate receipts, and removes temporary problem and hit
files on normal exit. GPU measurements belong in the later local execution
receipt. Throughput tests provide no additional evidence for the security
assumptions attached to either signature construction.
