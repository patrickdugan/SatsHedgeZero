# PQ-GPU-04: persistent search and a local PQB baseline

This experiment adds a persistent worker around the existing PQSB-01 nonce
kernel and a local adapter for Fireblocks' standalone grinder. CPU checks and
the first paired measurements are complete. CUDA compilation, RTX 5080 timing,
and full-signing integration of the new persistent worker remain pending.

The branch starts at PQ-GPU-03 commit
`2bb1ebd0a6078f15d93f53c28e13fa6c5edf7ada`. The upstream commits and layout
identities are recorded in [upstream-lock.json](upstream-lock.json).

## What ran

| Work | Observed result | Receipt |
|---|---|---|
| Persistent worker protocol | Eight tests passed, including repeated batches, malformed input, EOF, and timeout cleanup | [Worker tests](receipts/worker_cpu_validation.json) |
| Full candidate oracle through the new runner | 20,480 nonce cases, 1,536 full BIP143 digest comparisons, 180 positive candidates; all matched | [Individual oracle cases](receipts/worker_cpu_oracle.json) |
| Persistent request reuse | Ten completed requests, 40,960 kernel nonce evaluations including repeats; matching hit sets | [Oracle receipt](receipts/worker_cpu_oracle.json) |
| Matched CPU transport benchmark | Five paired windows at each of two batch sizes | [Raw rows](receipts/cpu_transport/raw_runs.jsonl), [summary](receipts/cpu_transport/summary.json) |
| Fireblocks CPU emulation | Both upstream round KATs passed, with 192 and 47 expected hits | [PQB preflight](receipts/pqb_cpu_preflight.json) |
| Fireblocks stage smoke | All three full-parameter stage workloads completed; three reporting-gate hits were checked | [PQB preflight](receipts/pqb_cpu_preflight.json) |
| Work-factor calculator | Eight tests passed; source-derived values and conditional projections recorded | [Frontier](receipts/frontier.json) |

The remaining test modules check eight measurement-accounting conditions and
nine PQB telemetry/accounting conditions. The complete test inventory contains
33 tests. Each module passed on this host.

The paired CPU experiment gave these observations:

| Nonces per batch | Median of paired fresh-process / persistent elapsed-time ratios | Observed ratio range |
|---:|---:|---:|
| 4,096 | 1.76 | 1.69 to 2.30 |
| 65,536 | 1.39 | 1.00 to 2.38 |

These short samples came from a shared CPU host. They measure the Python call,
transport, and candidate-filter execution. The receipt records session startup
and random-byte generation separately. The ratio statistic uses each matched
pair, so dividing the two marginal medians can produce a different value.
Stable device performance requires the local run below.

The stage smoke produced 227,072 pin z-blocks, 101,018 first-round z-blocks, and
185,276 second-round z-blocks. Their corresponding trial multipliers are 72,
192, and 64. Each stage ran for about two seconds in CPU emulation. Those
observations validate the adapter's execution path. This work produced zero
complete signatures and made zero Core verification calls.

## Worker design

`persistent_nonce.cu` includes the unchanged `nonce_kernel` from PQSB-01. It
loads one frozen job, allocates buffers once, and accepts successive batches of
caller-supplied 256-bit nonces. A process owns one job for its lifetime. The
Python driver caps requests, checks every completion record, and removes its
private job files when the process closes. Timeouts terminate the worker's own
process group.

`validate_worker.py` checks positive and negative candidates against independent
Python serialization of full BIP143 messages. Each fixture runs twice in the
same session. Use this runner on CUDA before interpreting a timing result;
the level-80 throughput fixture will usually return an empty hit set.

`bench_nonce.py` builds the original and persistent wrappers with matching
compiler flags. Both arms see the same random samples, and their order
alternates. Only complete pairs with equal counts and equal results contribute
to the summary. Host elapsed time is the primary comparison because the native
transfer timers have slightly different printing boundaries. CUDA event timing
is available in the new worker's own records.

The public fixture uses the released single-position-pin level-80 lengths.
Its OP_RETURN nonce changes `hashOutputs` on every trial. That hashing workload
has its own rate. The upstream locktime solver's rate belongs to its own row.
Full signing through this worker still needs the existing host pin checks,
witness assembly, Core validation, and one-use custody path.

## Layout and optimization findings

[SOURCE_AUDIT.md](SOURCE_AUDIT.md) separates the released single-position-pin
layouts from the December 5 multi-position announcement. At the fetched source,
the nominal 88-bit released setting needs about `2^39.79` trials. The announcement
reports `2^36.73` for its newer layout. Its matching implementation is absent
from the pinned tree.

The upstream CUDA breakdown makes persistent process reuse the first experiment:
it measured 1.36 seconds in solver starts and finishes within a 2.02-second
legacy search. That measurement describes upstream's legacy workload. Our new
worker exercises the custody nonce path, whose benefit must be measured on the
5080. Compare nvcc's default target, explicit PTX, and `sm_120`; the upstream
5090 experiment found the native target slower on its particular toolchain.

The conditional 128-bit screen keeps the announced selection advantage fixed
at 51.27 bits. It gives `log2(expected trials) = target bits - 51.27`, hence
`2^76.73` trials for a hypothetical 128-bit row. The corresponding construction
and security bound remain research work. [frontier_model.py](frontier_model.py)
records that assumption and keeps projections separate from device evidence.

## Reproduce and continue

[EXECUTION_BUNDLE.md](EXECUTION_BUNDLE.md) contains the complete WSL2 commands,
budgets, parameter checks, and result requirements. [PQB_NOTES.md](PQB_NOTES.md)
explains the standalone grinder, trial units, cost model, and tuning knobs.

Run the local tests from the repository root:

```bash
PQSB_SOURCE=/path/to/pinned/PQSB python3 -m unittest discover \
  -s research/pq_gpu_04 -p 'test_*.py' -v
```

Set `PQSB_SOURCE` to the exact checkout in the lock file so the eight native
worker tests execute. Without it, unittest records that class as skipped.
The CPU benchmark has its own CLI:

```bash
python3 research/pq_gpu_04/bench_nonce.py \
  --source /path/to/pinned/PQSB --backend cpu \
  --counts 4096 65536 --repeats 5 --budget-seconds 240 \
  --out /tmp/pq-gpu-04-cpu-run
```

Use fresh output paths. The committed receipts preserve the observed runs,
including the source hashes in effect at execution.
