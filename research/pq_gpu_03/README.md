# PQ-GPU-03: Paired Local CUDA Benchmark (Espresso PQSB vs Fireblocks PQB)

Reproducible local Blackwell (`sm_120`, RTX 5080 Laptop 16 GB under WSL2) benchmark tournament, Nsight/stage optimization reconnaissance, and isolated Bitcoin Core 31.1 regtest verification comparing:

- **EspressoSystems/PQSB** pinned at `944bc932151ea61bfd4774b6855a36a2b96b62bb` (`pqai-btc-everything/implementation-app`)
- **fireblocks-labs/pqb** pinned at `e99da3d2ed5d7e248bfdadb6f935ca837214572d` (`grinder/` and `pqb/`)

All runs use fresh synthetic secrets on isolated private regtest (`-listen=0 -noconnect`), \$0.00 cloud spend, 12 GiB VRAM cap (peak observed: 5.27 GiB), 2-hour GPU wall-time cap (used: 98.58 min), and keep production custody disabled.

## Deliverables

| File | Purpose |
|---|---|
| [`report.md`](report.md) | Full comparative analysis, measured vs projected tables, Phase C ranked optimizations, Phase D regtest & custody verification |
| [`machine.json`](machine.json) | Captured RTX 5080 `cudaDeviceProp`, driver/CUDA/CPU/Core/Lean toolchains, and budget caps |
| [`upstream-lock.json`](upstream-lock.json) | Pinned upstream SHAs, clean-tree status, source digests, build flags, and binary SHA-256s |
| [`raw_runs.jsonl`](raw_runs.jsonl) | All 192 raw measurement records (170 GPU, 22 CPU, including 4 right-censored runs) with telemetry |
| [`summary.csv`](summary.csv) | Normalized 78-row summary table (63 measured, 15 projected — strictly separated) |
| [`receipt.json`](receipt.json) | Master verification receipt, budget/VRAM audit, secret-scrub audit (0 findings), artifact SHA-256s |
| [`receipts/fireblocks_projection.json`](receipts/fireblocks_projection.json) | Fireblocks `PQB-v1` per-stage expected trials, re-pin probabilities, `fleet.expected_hours`, and 20k Monte Carlo percentiles |
| [`receipts/phase_c_profiling.json`](receipts/phase_c_profiling.json) | `ptxas` static register/stack/occupancy audit, `nsys` API traces, `ncu` status, and PQB `-DQG_STAGE=k` diagnostic ablations |
| [`receipts/regtest_phase_d.json`](receipts/regtest_phase_d.json) | Isolated Bitcoin Core 31.1 live regtest receipts (policy vs consensus), offline fixture checks, and PQSB-01/02 custody fence receipts |
| [`fixtures/`](fixtures/) | Public redacted regtest transaction fixtures (no secrets, seeds, or lock keys) |
| [`build_solvers.sh`](build_solvers.sh) | Reproducible Phase A pinned build script (`sm_120`, PTX baselines, CPU builds, `qsb_verify`) |
| [`bench_espresso.py`](bench_espresso.py) | Phase B Espresso Legacy & SegWit CUDA/CPU benchmark tournament |
| [`bench_fireblocks.py`](bench_fireblocks.py) | Phase B Fireblocks PQB local CUDA stage benchmark, projection, and bounded full-sign runner |
| [`profile_nsight.py`](profile_nsight.py) | Phase C `ptxas`/`nsys`/`ncu` + PQB `-DQG_STAGE=k` diagnostic profiler |
| [`run_regtest_phase_d.py`](run_regtest_phase_d.py) | Phase D isolated Bitcoin Core 31.1 regtest & PQSB-01/02 custody fence verification |
| [`aggregate_results.py`](aggregate_results.py) | Builds `summary.csv` and `receipt.json` from raw records and phase receipts |
| [`test_pq_gpu_03.py`](test_pq_gpu_03.py) | Automated regression, schema, budget/VRAM cap, and secret-scrubbing test suite |

## Exact Rerun Commands (WSL2 Ubuntu 24.04, CUDA 12.8+, Bitcoin Core 31.1)

```bash
# 1. Pin upstreams and build sm_120, PTX baselines, CPU builds, and qsb_verify
bash research/pq_gpu_03/build_solvers.sh

# 2. Capture machine.json and upstream-lock.json
python3 research/pq_gpu_03/collect_metadata.py

# 3. Install Fireblocks pqb editable package in a throwaway venv
python3 -m venv ~/pq-gpu-03/.venv
~/pq-gpu-03/.venv/bin/pip install -e ~/pq-gpu-03/upstreams/pqb/pqb

# 4. Run Phase B Espresso Legacy & SegWit tournament (GPU sm_120 + PTX + CPU ref)
python3 research/pq_gpu_03/bench_espresso.py

# 5. Run Phase B Fireblocks PQB native CUDA stage matrix, projection & bounded attempt
~/pq-gpu-03/.venv/bin/python research/pq_gpu_03/bench_fireblocks.py --full-attempt-seconds 360

# 6. Run Phase C Nsight & PQB stage-ablation profiling
~/pq-gpu-03/.venv/bin/python research/pq_gpu_03/profile_nsight.py

# 7. Run Phase D isolated Bitcoin Core 31.1 regtest & PQSB-01/02 custody verification
~/pq-gpu-03/.venv/bin/python research/pq_gpu_03/run_regtest_phase_d.py

# 8. Aggregate summary.csv / receipt.json and run integrity & secret-scrubbing tests
python3 research/pq_gpu_03/aggregate_results.py
python3 -m unittest discover -s research/pq_gpu_03 -p 'test_*.py' -v
```
