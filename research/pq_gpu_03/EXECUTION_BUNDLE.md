# PQ-GPU-03: paired local CUDA benchmark

Base: SatsHedgeZero PQSB-02, commit 25a1a03653c556de95c2f6fd0678b7997768a18d (PR #51). All work in isolated regtest with synthetic fresh secrets; no mainnet/testnet, cloud rental, production keys, or external wallet access. This is research code.

Upstreams:
- https://github.com/EspressoSystems/PQSB (current implementation-app; record exact SHA and layout)
- https://github.com/fireblocks-labs/pqb (grinder/ and pqb/; record exact SHA)
- https://delvingbitcoin.org/t/practical-quantum-safe-bitcoin/3228
- https://github.com/patrickdugan/SatsHedgeZero/pull/51

## A. Preflight
Use RTX 5080 16 GB on WSL2, native CUDA, Blackwell target sm_120 if supported by installed toolkit. Capture driver, CUDA/nvcc, GPU clocks/power/temperature, CPU/RAM, compiler flags, upstream and Core versions. Check GPU occupancy before starting. Keep existing driver; install toolkit only if needed and compatible. No cloud spend. No destructive changes or interruption of other jobs. Cap GPU memory at 12 GiB and wall time at 2 hours for first pass; save partial results on cap. Use existing PQSB-01/02 CPU oracle, custody fence, regtest fixtures and scripts where applicable.

## B. Reference and validation
Pin both upstream commits; run unmodified upstream tests first. For Espresso use pqai-btc-everything/implementation-app and its solver/build.sh, tests/run.py, tests/pins.py, and qsb2 count. Inspect Fireblocks grinder build/docs and implement local-only adapter if cloud orchestration is the default. Build consensus checker and use stock Bitcoin Core. Compare CPU and CUDA results on synthetic fixtures, including boundaries, byte order, digest serialization, valid solutions and invalid mutations. Keep exact parameter choices and script layout. Reduced-work fixtures must be labelled separately from full-security runs; no extrapolated security claim from them.

## C. Benchmark matrix
- Espresso Legacy: 92/108 smoke; 124 and 132 full published parameters, target 30 fresh independent vaults each subject to cap; 140 fixed-work throughput and at most one bounded full attempt if time remains.
- Espresso SegWit: 64 smoke; 80 full (target 30), 88 full (target 10), highest supported published layout (95/96 only if present) fixed-work throughput and bounded optional full attempt. Record exact layout and author-provided security figure.
- Fireblocks PQB: upstream known-answer and reduced-work fixtures; measure each of three signing stages separately with unmodified full-parameter candidate distribution, several fixed-work windows and independent fresh inputs; attempt one full sign only if remaining time makes it feasible. A timeout is a right-censored result, never a failed signature or a measured full signing time. No assumption that a published 4090-hour estimate transfers directly to a 5080.
- CPU reference: matched fixed-work runs and a small full-sign subset where practical.

Warm up kernels, use CUDA event time and synchronized host wall time; separate setup, table generation, H2D/D2H, GPU kernel, per-stage search, transaction assembly and verification. Collect candidates/s with explicit units, EC ops/s where applicable, trials to solution, peak VRAM, power/energy, temperatures and wall time. Log every run including timeouts. Report p50/p90 and uncertainty where sample counts justify them; report censored counts and measured vs projected separately. Use stage-specific published expected trials for projections, state assumptions, and never treat candidate counts from unlike predicates as equal work.

## D. Regtest
Construct and fund fresh synthetic vaults; use local Core consensus verification for each completed spend, record weight/vsize, scripts, policy acceptance and block inclusion separately. For nonstandard legacy paths, use existing isolated block fixture/direct mining path; policy rejection is expected and must not be represented as consensus rejection. Verify exact-byte replays and custody fence; no second distinct spend from any exposed one-time pool. Never publish secrets, lock.json, seed, wallet files or real signing material. Retain public synthetic transaction fixtures only after secret-scrubbing review.

## E. Optimization reconnaissance (baseline first)
Use Nsight or available lightweight counters to identify compute vs memory vs launch bottlenecks, register pressure, spills, occupancy, and per-stage cost. Produce a ranked next-experiment list: batching/kernel launch amortization, table layout and coalescing, divergence, register pressure, host/device overlap, SHA implementation efficiency, and arithmetic representation. Keep predicates, commitment counts and security parameters unchanged for baseline tuning; any protocol change belongs to separate reviewed branch. Do not attempt forgery or test third-party funds.

## F. Deliverables
Under research/pq_gpu_03/ add README, reproducible build/run scripts, machine.json, upstream-lock.json, raw_runs.jsonl, summary.csv, receipt.json, report.md, tests and redacted regtest receipts. Include per-stage counts, timeouts, observed vs projected metrics, source SHAs, commands, and failures. Record whether Core accepted/mempool relayed/mined each completed fixture. Keep baseline and modified builds separate. Add comparison with reported upstream results at same layout; note differences in scope. Keep all custody paths disabled by default. No need to rerun whole project if unavailable; run affected regression tests and report what ran.
Push results and a reproducible bundle on research/pq-gpu-03 (or a child results branch if local work is already in progress); return commit SHA, branch URL, bundle URI and exact rerun command. Do not merge or enable deployment.
