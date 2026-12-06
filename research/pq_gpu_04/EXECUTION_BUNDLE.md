# PQ-GPU-04 local execution

Repository: `patrickdugan/SatsHedgeZero`

Branch: `research/pq-gpu-04`

Bundle: [pq-gpu-04-source.tar.gz](https://github.com/patrickdugan/SatsHedgeZero/blob/research/pq-gpu-04/research/pq_gpu_04/bundles/pq-gpu-04-source.tar.gz)

Run from the repository root. The archive also contains `research/pqsb_01`,
which the new worker imports, and records its source commit in the adjacent
manifest. Keep active local work in its existing checkout; use a new worktree
for this branch when needed.

## Goal and budget

Measure the persistent nonce worker on the local RTX 5080, establish the native
PQB stage baseline, then choose the next optimization from the measured cost.
The first run has a shared two-hour wall budget from preflight through final
receipts, a 12 GiB GPU memory cap, and zero cloud spend. Inspect current GPU
jobs before starting. Retain partial measurements when the budget expires.
Use fresh synthetic inputs and private regtest for completed Bitcoin spends.

The new worker has CPU evidence. CUDA compilation and execution are outstanding.
Its tests preserve the candidate kernel and the explicit random nonce samples.
Integration into complete signing is a later step after device parity passes.
The original PQ-GPU-03 matrix remains the target for full-signing baselines;
the layout and CLI corrections in this document apply to that matrix.

## Preflight and source pins

Read `README.md`, `SOURCE_AUDIT.md`, and `PQB_NOTES.md`. Capture Windows/WSL,
CPU/RAM, GPU, driver, CUDA, compiler, and Core versions. Keep the existing
Windows driver. Confirm that the installed toolkit can build the selected
architectures. Record failed targets and continue with the working target.

Place checkouts outside the result directory and set these task-specific
variables to their actual paths:

```bash
export PQSB_SOURCE=/path/to/PQSB
export PQB_SOURCE=/path/to/pqb
export PQ04_RESULTS=/path/to/new/pq-gpu-04-results
mkdir -p "$PQ04_RESULTS"
git -C "$PQSB_SOURCE" checkout --detach 944bc932151ea61bfd4774b6855a36a2b96b62bb
git -C "$PQB_SOURCE" checkout --detach e99da3d2ed5d7e248bfdadb6f935ca837214572d
```

Clone the URLs in `upstream-lock.json` if either source is absent. Preserve
existing source changes through separate checkouts. Use Python 3.12 or later;
PQB requires `coincurve==21.0.0`, which can be installed in a dedicated venv.
The adapter imports the pinned PQB Python source itself. The worker compiles
against a Git archive whose paths and blob hashes are checked.

Run all four test modules with `PQSB_SOURCE` set:

```bash
python3 -m unittest discover -s research/pq_gpu_04 -p 'test_*.py' -v
```

Expect 33 tests and zero skips. The CPU receipt in this bundle supplies the
earlier reference; save a fresh local log with host metadata.

## A. CUDA positive-candidate parity

Run the oracle before timing each compiler target. The fixtures cover one to
four output hash blocks and up to ten positions, including accepted candidates.
The same nonce buffer is processed twice per session to check persistent state.

```bash
python3 research/pq_gpu_04/validate_worker.py \
  --source "$PQSB_SOURCE" --backend cuda --cuda-arch default \
  --receipt "$PQ04_RESULTS/worker-default-oracle.json" --count 4096

python3 research/pq_gpu_04/validate_worker.py \
  --source "$PQSB_SOURCE" --backend cuda --cuda-arch sm_86 \
  --receipt "$PQ04_RESULTS/worker-ptx86-oracle.json" --count 4096

python3 research/pq_gpu_04/validate_worker.py \
  --source "$PQSB_SOURCE" --backend cuda --cuda-arch sm_120 \
  --receipt "$PQ04_RESULTS/worker-sm120-oracle.json" --count 4096
```

The `sm_86` option emits `compute_86` PTX for the driver to compile. The
`default` option leaves architecture selection to nvcc. Each receipt carries
the actual flags. Resolve a failed oracle before taking performance numbers
from that build.

## B. Matched persistent-worker experiment

The command below measures the published single-position-pin level-80 lengths
on a public fixture, using identical fresh random buffers for both arms.

```bash
python3 research/pq_gpu_04/bench_nonce.py \
  --source "$PQSB_SOURCE" --backend cuda --cuda-arch default \
  --level 80 --counts 4096 65536 1048576 --repeats 15 \
  --budget-seconds 300 --out "$PQ04_RESULTS/nonce-default"
```

Repeat for `sm_86` and `sm_120`, with new output directories. Run the target
order in reverse in a second short pass if temperatures or clock drift change
materially. Record cold JIT time separately from the warmed measurements.
The runner warms both binaries, alternates arm order, saves every window, and
checks matching results. Its idle check expects one installed NVIDIA device;
on a machine with several cards, select the 5080 explicitly in both CUDA and
the telemetry checks and record that small runner change.

Use `host_seconds` for the paired comparison. The worker also reports startup,
upload, kernel, download and IPC time. RNG time is recorded once per paired
buffer. The fixed-work benchmark leaves pin selection and transaction assembly
outside its timing scope. Monitor total GPU memory, temperature and power
throughout; stop this experiment's processes at the declared cap.

Profile a representative run with Nsight if available. Collect register use,
spills, occupancy and transfer costs. Keep the existing predicate, commitment
counts, one-use rules and nonce distribution while tuning this implementation.

## C. Native PQB baseline and bounded tuning

Use the dedicated venv's Python for these commands. The adapter directly calls
the standalone native grinder and requires a successful build receipt before
executing a binary.

```bash
python3 research/pq_gpu_04/pqb_local.py build \
  --upstream "$PQB_SOURCE" --binary "$PQ04_RESULTS/build/grind-default" \
  --backend cuda

python3 research/pq_gpu_04/pqb_local.py kat \
  --upstream "$PQB_SOURCE" --binary "$PQ04_RESULTS/build/grind-default" \
  --backend cuda --out "$PQ04_RESULTS/pqb-kat"

python3 research/pq_gpu_04/pqb_local.py bench \
  --upstream "$PQB_SOURCE" --binary "$PQ04_RESULTS/build/grind-default" \
  --backend cuda --out "$PQ04_RESULTS/pqb-baseline" \
  --seconds 20 --repeats 3 --wall-budget 300
```

The known-answer tests use an 8-bit reporting gate. Throughput rows retain the
upstream 24-bit reporting gate. For each completed stage the adapter checks
gate hits and the best candidate against the reference. The native CLI's
`--seconds` includes setup, and already-submitted batches can overrun it; the
outer process timeout bounds the run.

Preserve z-blocks and predicate trials as distinct fields. Their multipliers
are 72 for `pin`, 192 for `round0`, and 64 for `round1`. The CUDA stream event
times overlap. Aggregate throughput therefore uses host completion intervals.
Complete signing projections use the live `fleet.expected_hours` model,
including empty-round re-pins. Its security assumptions remain identified in
the receipt.

After the baseline, try `--zb 2` and `--zb 8` with the other build defaults
held fixed. Run KATs for every new binary. Use the profiler to choose one
subsequent block-size or lane-count change. Keep `QG_NSLOT=2` and `QG_FUSE=1`;
the reasons and memory calculation are in `PQB_NOTES.md`.

## D. Published full-signing baselines

Reuse PQ-GPU-03's private-regtest infrastructure and the existing PQSB-01/02
custody checks. Build the upstream consensus verifier and require an explicit
successful result. The CLI can print an unavailable-verifier status if that
binary is missing, so receipt parsing must record the observed value.

The pinned Espresso executable exposes SegWit levels 64, 72, 80, 87, 88 and 95.
Its source uses single-position pins. Keep the announced multi-position rows
in the projection section until a matching source commit is available.

Upstream `legacy demo` defaults to reduced `D=58`, even when its level label is
124. Use the real lengths explicitly and check the printed lock description:

| Legacy target | Arguments for the upstream demo |
|---:|---|
| 124 | `legacy demo --level 124 --D 56 56 56 56 --solver solver/search` |
| 132 | `legacy demo --level 132 --D 55 56 56 56 --solver solver/search` |
| 140 | `legacy demo --level 140 --D 56 56 55 55 --solver solver/search` |

Run those from `pqai-btc-everything/implementation-app` through `python3 -m qsb2`.
For SegWit use `p2wsh demo --level 80 --real` or level 88; `--real` selects the
published lengths. Set `BITCOIN_BIN` to the Core binary directory and preserve
the temporary node's regtest identity.

Aim for the original counts while respecting the shared two-hour cap. Record
every completed spend and every interrupted search. Timeouts give censored
search observations. Distinguish Core consensus checks, mempool policy, and
block inclusion. Legacy direct-block fixtures use the existing regtest path.
Each signing attempt owns fresh one-time material; the custody replay checks
reuse the exact completed bytes.

## E. Return the evidence

Save machine information, compiler flags, source pins, raw JSONL, oracle
receipts, KATs, profiles, full-signing receipts and a report under
`research/pq_gpu_04/results/<run-id>/`. Private ephemeral jobs and unfunded key
material stay outside the result archive. Scrub source problem files and
secrets before pushing. Retain failures with their scope and elapsed budget.

The report should answer how much time process reuse saves on the 5080, which
compiler target performs best, what limits each kernel, and how the local
rates affect expected complete signing time under the pinned layouts.
Classify each number as measured, author-reported, or projected.

Push the results and a reproducible source/results archive to a child of
`research/pq-gpu-04`. Return the commit SHA, branch URL, archive URI, exact rerun
command and ranked next experiments. Keep deployment and custody integration
as explicit later work. Ordinary local fixes and toolchain adjustments can
proceed within this budget; document them in the receipts.
