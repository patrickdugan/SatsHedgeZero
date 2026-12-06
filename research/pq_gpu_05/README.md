# PQ-GPU-05: Baseline-Driven CUDA Optimization Bundle (RTX 5080 `sm_120`)

Reproducible patches, harnesses, parity receipts, raw measurements, Stage 3 frontier model update, protocol design note, and scrubbed archive for **PQ-GPU-05** executed on a local NVIDIA GeForce RTX 5080 Laptop GPU (`sm_120`, 16 GB, WSL2 Ubuntu 24.04, CUDA 12.8, Bitcoin Core v31.1.0 regtest).

## Key Artifacts

- [`report.md`](report.md) — Full empirical report (Stages 0, 1A, 1B, 2, 3), including neutral/negative findings and resource audit.
- [`PROTOCOL_RESEARCH_NOTE.md`](PROTOCOL_RESEARCH_NOTE.md) — Separate Stage 3 protocol design note (formal threat model, Bitcoin Script resource budgets, proof obligations, one-use binding). No deployment.
- [`receipt.json`](receipt.json) — Machine-readable receipt binding source/patch/receipt SHA-256 hashes, GPU wall budget (`33.2 min <= 120 min`), peak VRAM (`5,398 MiB <= 12,288 MiB`), and `$0` cloud spend.
- [`patches/`](patches/) — Unified diffs against pinned upstreams (`espresso_search_daemon.patch`, individual `fireblocks_opt*.patch`, and combined `fireblocks_opt_combined.patch`).
- [`receipts/`](receipts/) — Complete raw JSONL runs and structured JSON receipts for Stages 0, 1A, 1B, 2, and 3.
- [`bundles/pq-gpu-05-bundle.tar.gz`](bundles/pq-gpu-05-bundle.tar.gz) + [`bundles/SHA256SUMS`](bundles/SHA256SUMS) — Scrubbed reproducible archive (`<= 100 MB`).
- [`test_pq_gpu_05.py`](test_pq_gpu_05.py) — Offline deliverable, parity, unit-separation, receipt-hash, and secret/path-scrubbing test suite.

## Exact Rerun Commands (Linux / WSL2 with CUDA 12.8 `sm_120` & Stock Core 31.1)

```bash
# 1. Verify offline receipts, hashes, frontier arithmetic, and scrubbing (0 GPU)
python3 -m unittest discover -s research/pq_gpu_04 -p 'test_*.py' -v
python3 -m unittest discover -s research/pq_gpu_05 -p 'test_*.py' -v

# 2. Stage 0: Re-audit PQ-GPU-03 baseline artifacts (0 GPU)
python3 research/pq_gpu_05/audit_baseline.py

# 3. Stage 1A: PQ-GPU-04 persistent OP_RETURN CUDA worker parity + paired benchmark
python3 research/pq_gpu_04/validate_worker.py --backend cuda --cuda-arch sm_120 --count 4096 \
  --out research/pq_gpu_05/receipts/pq04_worker_cuda_oracle.json
python3 research/pq_gpu_04/bench_nonce.py --backend cuda --cuda-arch sm_120 \
  --counts 4096 65536 262144 --repeats 5 --budget-seconds 120 \
  --out research/pq_gpu_05/receipts/pq04_cuda_transport

# 4. Stage 1B: Apply patches/espresso_search_daemon.patch to pinned PQSB (944bc932),
#    compile with `nvcc -O3 -arch=sm_120 -Xptxas -v`, and run parity + tournament + Core 31.1 regtest
python3 -u research/pq_gpu_05/stage1_legacy_bench.py \
  --l124-per-arm 15 --l132-per-arm 8 --stage1-budget-s 3000

# 5. Stage 2: Fireblocks PQB one-at-a-time CUDA optimizations + KAT [192,47] + head-to-head
python3 -u research/pq_gpu_05/stage2_fireblocks_opt.py \
  --screen-vaults 2 --screen-seconds 10 \
  --final-vaults 3 --final-seconds 20 --budget-s 2400

# 6. Stage 3: Regenerate RTX 5080 mathematical frontier projections (0 GPU)
python3 research/pq_gpu_05/frontier_update.py
```

## Safety Boundary

All signing tests use fresh synthetic secrets on isolated Bitcoin Core v31.1.0 regtest only. Production custody remains disabled; no mainnet/testnet funds, third-party keys, or forgery searches are performed.
