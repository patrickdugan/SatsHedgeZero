# SHZ-AUCTION-01: High-TPS DLC Batch Auction and Settlement Gym

> **Safety & Status Flags**: `production_ready: false` | `funded_verdict_binding: false` | `paid_cloud_resources: 0` | `synthetic_public_fixtures_only: true`
>
> All measurements below were produced locally on a single **NVIDIA GeForce RTX 5080 Laptop GPU** (`sm_120`, WSL2 Ubuntu-24.04) under enforced `<= 6 GiB` (`6,144 MiB`) aggregate host RSS and `<= 12 GiB` (`12,288 MiB`) GPU VRAM budgets. Every generated Spartan-WHIR SPARK proof was independently cold-verified in a separate pure-CPU process whose binary was verified (`ldd`) to carry **zero CUDA linkage**.

---

## 1. Provenance & Reproducibility

| Repository | Branch | Exact Parent Commit | Reconciled ZOO-03 Refs |
|---|---|---|---|
| `patrickdugan/SatsHedgeZero` | `research/shz-auction-01` | `fd9d61b70c84d90b945bc0bc5d94a2f3fd146a58` (`research/whir-gpu-zoo-02`) | None present on remotes |
| `patrickdugan/zk-rusto-no-bitcoino` | `research/shz-auction-01` | `6493936544c882364ae1a47e7de87ec2407be4c8` (`research/whir-gpu-zoo-02`) | None present on remotes |
| `patrickdugan/BitVMArena` | `research/shz-auction-01` | `5ce3414559b5b9c9d511068500854d31178565ec` (`research/whir-gpu-zoo-02`) | None present on remotes |

### Pinned Binary & Lockfile SHA-256 Digests

- Pure-CPU verifier (`whir_shard_prover_cpu`, `cpu_verifier_cuda_linkage_detected: false`): `15a58773436849329094d9541ef4c3cf5961151f941fb9afc1ad9b7494f5c8a9`
- CUDA RTX 5080 prover (`whir_shard_prover_gpu`): `36cc08f13fade07747ee88fb58027fc94fed4ab40c1f184e489d5c486baa0f01`
- `SatsHedgeZero/research/whir_batch_settlement/Cargo.lock` (unchanged from parent): verified via manifest
- `zk-rusto-no-bitcoino/integrations/bitvm3-nova/whir-bitvm/Cargo.lock` (unchanged from parent): verified via manifest
- Compact public proof reproducibility bundle (`BitVMArena/verifier_zoo/evidence/shz_auction_01_repro_bundle/`): **`4,519,276` bytes (`4.31 MiB`, well within the `<= 100 MiB` Git limit)** containing `spark_proof.bin`, `public_inputs.bin`, `spark_vk_compact.json`, and scrubbed receipts for 6 representative Phase C/E fixtures across Relations 1–4 and JohnsonBound / UniqueDecoding profiles (zero private keys, witnesses, or proving keys).

---

## 2. Executive Summary of Findings

1. **Matching is not the bottleneck (Phase A)**: The Rust frequent batch auction engine clears **3.93M–44.31M actual orders/sec** across all 17 simulated 60-second sessions (`1k`, `10k`, `100k` simulated orders/sec; `10 ms`, `100 ms`, `1,000 ms` intervals; `2,000` and `10,000` accounts; 4 market regimes). Every session met real-time interval deadlines (`p99 <= interval`) and passed exact integer-satoshi collateral conservation (`17/17`).
2. **Multilateral netting collapses Bitcoin L1 weight by up to 251× (Phase B)**: On `8,192`-fill batches across 3 isolated contract maturities, bilateral DLC CET settlement consumes **`5,046,272 WU` (`126.16%` of a 4 MWU Bitcoin block)**. Account-level netting cuts transfers by `75.2%–87.4%` and worst-case locked collateral by **`24.2%–61.6%`** (`61.6%` in concentrated liquidity). Real `shz-utxoref` Edmonds-Karp multilateral clearing reduces on-chain weight to `4.98%–9.10%` of a block (full cashout) and **`20,094 WU` (`0.50%` of a block, `99.7%` transfer reduction, `251.1×` weight reduction)** when vault-retained.
3. **Shared-oracle contiguous hashing cuts R1CS constraints by 10× and proof bytes by 13.5× (Phase C)**: Over `99%` of Relation 1's `443,699` constraints/fill stem from hashing 600-byte per-trade transcripts rather than financial math (bit-exact `round_half_even` inverse BTC/USD DLC payoff + clamping costs only `~1.4k` constraints/fill in 13-bit KoalaBear limbs). Batching `M=8` fills under one shared oracle header commitment drops constraints to **`44,450` cons/fill (`9.98×` reduction)** in Relation 2 (`experimental/shz-auction-shared-oracle-batch/v1`) and **`58,832` cons/fill** including full trade-validity & hierarchical epoch aggregation in Relation 4 (`experimental/shz-auction-hierarchical-epoch/v1`), reducing proof bandwidth from `1,116.4 KB/fill` to **`82.9 KB/fill` (`13.5×` smaller)** under `r2_f6_4_p24`.
4. **RTX 5080 GPU proving scales to 1,024 trades cleanly, but proving throughput dominates exchange backlog (Phase D)**: All **29 RTX 5080 GPU runs** (16, 64, 128, and 1,024 trades) passed 100% pure-CPU cold verification (`18.5–36.2 ms`/shard on uncontended runs) within `<= 4,202.2 MiB` aggregate RSS and `<= 12 GiB` VRAM. Peak uncontended throughput reached **`2.332 trades/sec`** (`rel2_128_r1_f6_4_p16`, `19.4×` faster than `rel1_64_r1p16`'s `0.120 trades/sec`) and **`1.075 trades/sec`** with full zero-conjecture `UniqueDecoding` (`rel4_128_r2p24_unique`). Nonetheless, sustaining a `100k` ops volatility-shock stream (`45,297 fills/sec`) with zero backlog still requires **`~19,425` RTX 5080 equivalents** under Relation 2 (`~235` GPUs at `1k` ops / `546 fills/sec`), proving that **SNARK proving throughput—not matching or L1 weight—is the binding bottleneck for high-TPS ZK-proved DLC exchanges**.
5. **BitVM3 garbling & stock Bitcoin Core v31.1.0 regtest controls quantify the remaining settlement gap (Phase E)**: All 10/10 audited proofs passed Trace-VM V2 verification (`3.42M–7.19M` trace steps). Six fresh actual streaming `W=64` Fused-64 garbled ciphertext measurements (`247.25 MB` per `2^19` leaf, `370.62 MB` for the `2^20` Tier-2 epoch) all verified `honest_verdict=true` and `exit_tamper_verdict=false`. While the `r2_f6_4_p24` Tier-2 epoch proof alone projects to **`11.16 TiB` Fused-64 (`11.2 GiB/fill`)**, because Tier-2 is **non-recursive**, complete 1,024-trade setup across all `128` Tier-1 leaves plus Tier-2 remains **`1,353.2 TiB`** (`1,342.0 TiB` leaves + `11.16 TiB` epoch). On stock Bitcoin Core `/Satoshi:31.1.0/` regtest (bounded 16-trade slice), vault-retained UTXORef cut consensus weight by `80.74%` (`9,856 -> 1,898 WU`), and BitVM3 optimistic dispute controls verified at `1,440 WU` (honest) and `2,314 WU` (fraud reject-label slash) with both negative consensus controls rejected.

---

## 3. Phase A: Frequent Batch Auction Engine (17 × 60-Second Sessions)

Implemented in `SatsHedgeZero/research/shz_auction_gym/` (`uniform-price` clearing, deterministic price-time FIFO allocation, partial fills, cancellations, self-trade prevention, exact integer-satoshi collateral reservation & inverse BTC/USD DLC payoff via `shz-margin`, shared oracle events, and 3 contract maturities: `BTCUSD-INV-1H`, `BTCUSD-INV-24H`, `BTCUSD-INV-7D`).

**Important methodology separation**: `Simulated Orders/s` and `Simulated Fills/s` describe the synthetic 60-second exchange arrival stream; `Actual Match Orders/s` and `p50`/`p99` measure true single-node Rust wall-clock clearing performance.

| Session ID | Regime | Sim Orders/s | Interval | Accts | Actual Match Orders/s | Total Fills (60s) | Sim Fills/s | Clearing p50 | Clearing p99 | Real-Time Met | Conservation |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|:---:|:---:|
| `a01_bal_1k_10ms_2k` | `balanced` | 1,000 | 10 ms | 2,000 | 3,934,047 | 37,227 | 620.45 | 2.2 µs | 7.7 µs | PASS | PASS |
| `a02_bal_1k_100ms_2k` | `balanced` | 1,000 | 100 ms | 2,000 | 6,112,861 | 32,757 | 545.95 | 14.9 µs | 43.3 µs | PASS | PASS |
| `a03_bal_1k_1000ms_2k` | `balanced` | 1,000 | 1,000 ms | 2,000 | 11,682,002 | 29,019 | 483.65 | 80.2 µs | 127.0 µs | PASS | PASS |
| `a04_bal_10k_10ms_2k` | `balanced` | 10,000 | 10 ms | 2,000 | 5,591,385 | 330,047 | 5,500.78 | 16.5 µs | 40.6 µs | PASS | PASS |
| `a05_bal_10k_100ms_2k` | `balanced` | 10,000 | 100 ms | 2,000 | 7,446,001 | 294,983 | 4,916.38 | 121.2 µs | 372.6 µs | PASS | PASS |
| `a06_bal_10k_1000ms_2k` | `balanced` | 10,000 | 1,000 ms | 2,000 | 9,785,652 | 241,724 | 4,028.73 | 909.0 µs | 1,967.2 µs | PASS | PASS |
| `a07_bal_10k_100ms_10k` | `balanced` | 10,000 | 100 ms | 10,000 | 9,392,540 | 299,905 | 4,998.42 | 98.5 µs | 232.1 µs | PASS | PASS |
| `a08_bal_100k_10ms_2k` | `balanced` | 100,000 | 10 ms | 2,000 | 33,853,013 | 422,729 | 7,045.48 | 8.9 µs | 170.7 µs | PASS | PASS |
| `a09_bal_100k_100ms_2k` | `balanced` | 100,000 | 100 ms | 2,000 | 44,311,986 | 244,839 | 4,080.65 | 86.5 µs | 1,260.8 µs | PASS | PASS |
| `a10_bal_100k_1000ms_10k` | `balanced` | 100,000 | 1,000 ms | 10,000 | 7,842,385 | 1,198,293 | 19,971.55 | 12.97 ms | 27.72 ms | PASS | PASS |
| `a11_bal_100k_100ms_10k` | `balanced` | 100,000 | 100 ms | 10,000 | 7,088,246 | 1,702,353 | 28,372.55 | 1.09 ms | 10.50 ms | PASS | PASS |
| `a12_imb_10k_100ms_2k` | `directional_imbalance` | 10,000 | 100 ms | 2,000 | 11,277,085 | 191,451 | 3,190.85 | 91.4 µs | 160.3 µs | PASS | PASS |
| `a13_imb_100k_100ms_10k` | `directional_imbalance` | 100,000 | 100 ms | 10,000 | 14,641,999 | 825,919 | 13,765.32 | 693.7 µs | 1,892.1 µs | PASS | PASS |
| `a14_vol_10k_100ms_2k` | `volatility_shock` | 10,000 | 100 ms | 2,000 | 7,888,410 | 330,166 | 5,502.77 | 120.4 µs | 222.7 µs | PASS | PASS |
| `a15_vol_100k_100ms_10k` | `volatility_shock` | 100,000 | 100 ms | 10,000 | 6,260,815 | 2,717,840 | 45,297.33 | 1.51 ms | 3.14 ms | PASS | PASS |
| `a16_conc_10k_100ms_2k` | `concentrated_liquidity` | 10,000 | 100 ms | 2,000 | 15,389,090 | 99,039 | 1,650.65 | 59.1 µs | 139.1 µs | PASS | PASS |
| `a17_conc_100k_100ms_10k` | `concentrated_liquidity` | 100,000 | 100 ms | 10,000 | 12,829,829 | 679,742 | 11,329.03 | 717.4 µs | 1,451.2 µs | PASS | PASS |

---

## 4. Phase B: Settlement Netting Comparison (`8,192` Fills × 3 Isolated Maturities)

Evaluated using `shz-margin::payoff::max_loss` (exact worst-case collateral per account-maturity portfolio) and real `shz-utxoref::pnl_batch::solve_and_verify_pnl_batch` (Edmonds-Karp multilateral vault routing). Every regime strictly enforced maturity/oracle isolation, participant authorization commitments, collateral conservation, and passed **4/4 negative security controls** (`cross_maturity_netting_rejected`, `unauthorized_payout_script_rejected`, `replay_obligation_rejected`, `spent_outpoint_replay_rejected`).

| Scenario (`8,192` Fills) | Unique Accts | Gross Coll. (BTC) | Net Coll. (BTC) | Coll. Red. | Bilateral (WU / % Blk / Lat) | Account Netting (Xfer Red / Out / WU / % Blk / Lat) | UTXORef Full Cashout (Xfer Red / Out / WU / % Blk / Lat) | UTXORef Vault-Retained (Xfer Red / Out / WU / % Blk) |
|---|---:|---:|---:|---:|---|---|---|---|
| `a05_bal_10k_100ms_2k` | 1,962 | 88.73 | 67.24 | **24.2%** | 5,046,272 / 126.16% / 0.44 ms | 75.2% / 4,090 / 1,642,566 / 41.06% / 35.5 ms | 87.5% / 2,054 / 364,094 / 9.10% / 62.1 ms | **99.7%** / 54 / **20,094** / **0.50%** |
| `a12_imb_10k_100ms_2k` | 1,972 | 89.34 | 67.03 | **25.0%** | 5,046,272 / 126.16% / 0.41 ms | 75.7% / 3,999 / 1,605,984 / 40.15% / 29.5 ms | 87.8% / 1,997 / 354,290 / 8.86% / 62.4 ms | **99.7%** / 54 / **20,094** / **0.50%** |
| `a14_vol_10k_100ms_2k` | 1,973 | 89.87 | 65.86 | **26.7%** | 5,046,272 / 126.16% / 0.42 ms | 75.6% / 4,019 / 1,614,024 / 40.35% / 24.6 ms | 87.5% / 2,048 / 363,062 / 9.08% / 66.7 ms | **99.7%** / 54 / **20,094** / **0.50%** |
| `a16_conc_10k_100ms_2k` | 1,477 | 90.97 | 34.92 | **61.6%** | 5,046,272 / 126.16% / 0.41 ms | 87.4% / 2,093 / 839,772 / 20.99% / 11.7 ms | 93.3% / 1,096 / 199,318 / 4.98% / 25.5 ms | **99.7%** / 54 / **20,094** / **0.50%** |
| `a17_conc_100k_100ms_10k` | 2,417 | 88.86 | 49.47 | **44.3%** | 5,046,272 / 126.16% / 0.44 ms | 82.2% / 2,934 / 1,177,854 / 29.45% / 22.7 ms | 90.9% / 1,498 / 268,462 / 6.71% / 45.1 ms | **99.7%** / 54 / **20,094** / **0.50%** |

---

## 5. Phase C: Four Proof Relations Comparison

Every experimental relation carries a distinct versioned `relation_id` and explicitly marks `equivalent_to_shz_v2_600b_transcript: false` until formal equivalence to the 600-byte `LNMJNL01` journal transcript format is established.

| # | Relation ID | Semantics & Scope | Fills / Shard | Cons / Shard (Domain) | Cons / Fill | Proof Bytes / Fill (`r2_f6_4_p24`) | Trace-VM V2 Steps (`r2_f6_4_p24`) | Native Verify (`r2_f6_4_p24`) | Extrap. Fused-64 Garbling / Fill |
|---:|---|---|---:|---|---:|---:|---:|---:|---:|
| **1** | `lnmarkets/sha256-transcript-accounting/v2` | Existing SHZ per-trade 600B transcript baseline (`k=1`) | 1 | 443,699 (`2^19`) | 443,699 | 663,730 B *(1,099 KB `r1p16`)* | 3,419,662 *(7.19M `r1p16`)* | 26.66 ms | 10,719.5 GiB *(20,972 GiB `r1p16`)* |
| **2** | `experimental/shz-auction-shared-oracle-batch/v1` | Contiguous-shard SHA-256 trade batch under one shared oracle header | 8 | 355,603 (`2^19`) | **44,450** (**9.98× less**) | **82,938 B** (**13.5× vs `r1p16`**) | 3,425,736 | 23.91 ms | **1,341.6 GiB** (**8.0× less**) |
| **3** | `experimental/shz-auction-account-accum-validity/v1` | Complete trade validity (`bid>=P*>=ask`, STP, bit-exact inverse DLC payoff + clamp) + authenticated `pre_acct_root -> post_acct_root` zero-sum accumulation | 4 | 441,796 (`2^19`) | 110,449 (**4.02× less**) | 166,065 B | 3,431,909 | 19.29 ms | 2,687.0 GiB |
| **4a** | `experimental/shz-auction-leaf/v1` | Hierarchical Tier-1 auction leaf with full trade validity + shared oracle | 8 | 465,667 (`2^19`) | 58,208 (**7.62× less**) | 83,026 B | 3,433,351 | 21.70 ms | 1,342.0 GiB |
| **4b** | `experimental/shz-auction-epoch-agg/v1` | Hierarchical Tier-2 epoch aggregator (`128` leaves / `1,024` trades via 16-group Merkle folding; **non-recursive**) | 1,024 | ~639k (`2^20`) | 58,832 *(incl. 128 leaves)* | **706 B** *(epoch alone)* / 83,653 B *(total)* | 3,636,354 | **15.61 ms** | **11.2 GiB** *(epoch alone)* / **1,353.2 GiB** *(all 129 proofs)* |

**Key structural finding**: Implementing exact integer-satoshi inverse BTC/USD DLC payoff (`round_half_even` division + margin clamping + zero-sum conservation + limit-price & STP checks) in KoalaBear R1CS using 13-bit overflow-free limbs adds only **`~1.4k` constraints per fill**—confirming that **`>99%` of Relation 1's cost is redundant per-trade SHA-256 hashing of 600-byte records**, and explaining why Relation 4 Tier-1 leaves (`M=8` with full trade validity) fit cleanly inside `2^19` (`465,667 <= 524,288` constraints).

---

## 6. Phase D: RTX 5080 GPU Benchmarks, Shared Computation & Backlog

### 6.1 Complete 29-Run RTX 5080 Benchmark Ledger (100% Pure-CPU Cold-Verified)

All 29 runs enforced `<= 6,144 MiB` aggregate host RSS and `<= 12,288 MiB` GPU VRAM via the Linux `/proc` process-tree & `nvidia-smi` watchdog, with zero memory breaches.

| Run Name | Fills | Shards | Par | Cons/Fill | Proof B/Fill | Wall (s) | Eff. Trades/s | Peak Agg RSS (MiB) | Peak VRAM Δ (MiB) | Cold CPU Verify (ms) | Notes |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| `rel1_16_r1p16` | 16 | 16 | 2 | 457,452 | 1,164,000 | 81.2 | 0.197 | 3,474.6 | 970 | 32.51 | Baseline `r1_f6_4_p16` |
| `rel1_16_r2p24` | 16 | 16 | 2 | 457,452 | 702,196 | 73.8 | 0.217 | 4,157.1 | 1,546 | 19.71 | Rate-2 JohnsonBound |
| `rel1_16_r2p24_unique` | 16 | 16 | 1 | 457,452 | 1,138,309 | 293.5 | 0.055 | 2,085.4 | 2,069 | 136.20 | Rate-2 UniqueDecoding |
| `rel1_64_r1p16` | 64 | 64 | 2 | 447,137 | 1,116,420 | 534.1 | 0.120 | 3,530.7 | 7,100 | 126.05 | 64-trade Rel1 control |
| `rel2_16_r1_f6_4_p16` | 16 | 2 | 2 | 44,450 | 137,319 | 107.6 | 0.149 | 1,680.1 | 2,229 | 32.92 | Cold PK hydrate |
| `rel2_16_r2_f6_4_p24` | 16 | 2 | 2 | 44,450 | 82,968 | 57.6 | 0.278 | 2,039.7 | 773 | 32.19 | Cold PK hydrate |
| `rel2_16_r2_f6_4_p24_unique` | 16 | 2 | 2 | 44,450 | 134,739 | 40.6 | 0.394 | 2,039.7 | 773 | 43.75 | Cold PK hydrate |
| `rel3_16_r1_f6_4_p16` | 16 | 4 | 2 | 110,449 | 274,951 | 37.7 | 0.424 | 3,392.4 | 970 | 40.37 | Full validity + acct root |
| `rel3_16_r2_f6_4_p24` | 16 | 4 | 2 | 110,449 | 166,065 | 111.3 | 0.144 | 3,992.5 | 1,546 | 100.01 | Full validity + acct root |
| `rel3_16_r2_f6_4_p24_unique` | 16 | 4 | 2 | 110,449 | 269,749 | 88.2 | 0.181 | 4,117.5 | 5,522 | 182.12 | UniqueDecoding |
| `rel4_16_r1_f6_4_p16` | 16 | 2+1 | 2 | 69,996 | 201,163 | 45.1 | 0.355 | 1,699.9 | 485 | 43.13 | 2 leaves + epoch |
| `rel4_16_r2_f6_4_p24` | 16 | 2+1 | 2 | 69,996 | 121,323 | 60.1 | 0.266 | 2,063.4 | 2,684 | 23.75 | 2 leaves + epoch |
| `rel4_16_r2_f6_4_p24_unique` | 16 | 2+1 | 2 | 69,996 | 195,798 | 330.2 | 0.048 | 2,063.2 | 0 | 42.31 | Transient GPU contention |
| `rel2_64_r1_f6_4_p16` | 64 | 8 | 2 | 44,450 | 137,627 | 190.0 | 0.337 | 3,013.1 | 970 | 132.15 | 64 trades, M=8 |
| `rel2_64_r2_f6_4_p24` | 64 | 8 | 2 | 44,450 | 83,082 | 61.0 | 1.049 | 3,985.0 | 2,321 | 34.74 | 64 trades, M=8 |
| `rel2_64_r2_f6_4_p24_unique` | 64 | 8 | 2 | 44,450 | 134,729 | 51.8 | 1.236 | 4,003.3 | 1,546 | 28.21 | UniqueDecoding 2w |
| `rel3_64_r2p24` | 64 | 16 | 2 | 110,449 | 165,985 | 660.8 | 0.097 | 3,872.5 | 1,546 | 88.54 | Host GPU contended |
| `rel4_64_r1_f6_4_p16` | 64 | 8+1 | 2 | 64,172 | 154,910 | 115.7 | 0.553 | 3,261.0 | 970 | 47.64 | 8 leaves + epoch |
| `rel4_64_r2_f6_4_p24` | 64 | 8+1 | 2 | 64,172 | 93,315 | 172.0 | 0.372 | 4,026.8 | 2,234 | 139.26 | 8 leaves + epoch |
| `rel4_64_r2_f6_4_p24_unique` | 64 | 8+1 | 2 | 64,172 | 151,573 | 76.6 | 0.835 | 4,177.8 | 1,546 | 34.12 | UniqueDecoding |
| `rel2_volshock_heldout_64_r2p24` | 64 | 8 | 2 | 44,450 | 82,986 | 386.4 | 0.166 | 4,079.1 | 1,546 | 18.82 | Held-out volshock (contended) |
| `rel4_volshock_heldout_64_r2p24` | 64 | 8+1 | 2 | 64,172 | 93,209 | 61.6 | **1.039** | 4,172.3 | 1,546 | 22.58 | Held-out volshock (uncontended) |
| `rel2_128_r1_f6_4_p16` | 128 | 16 | 2 | 44,450 | 137,559 | 54.9 | **2.332** | 3,404.1 | 3,132 | 34.47 | **Peak uncontended throughput** |
| `rel2_128_r2_f6_4_p24` | 128 | 16 | 2 | 44,450 | **82,938** | 66.0 | **1.940** | 4,118.4 | 1,546 | **19.67** | Best bytes/fill & verify ms |
| `rel2_128_r2_f6_4_p24_unique` | 128 | 16 | 2 | 44,450 | 134,744 | 378.5 | 0.338 | 4,092.1 | 1,546 | 305.00 | Host GPU contended |
| `rel4_128_r2p24` | 128 | 16+1 | 2 | 63,201 | 88,559 | 127.3 | **1.005** | 4,166.2 | 1,546 | 20.70 | 16 leaves + epoch |
| `rel4_128_r2p24_unique` | 128 | 16+1 | 1 | 63,201 | 144,506 | 119.1 | **1.075** | 3,787.6 | 2,129 | 29.86 | **1w UniqueDecoding beats 2w JB** |
| `rel2_1024_r1p16` | **1,024** | 128 | 2 | 44,450 | 137,549 | 847.1 | **1.209** | 3,404.1 | 970 | 36.19 | 45.52M cons, 128/128 verified |
| `rel4_1024_r2p24` | **1,024** | 128+1 | 2 | 58,832 | 83,653 | 461.0* | *1.380†* | 4,202.2 | 1,672 | **18.51** | *Resumed after 78/128 VRAM pause* |

*\*`rel4_1024_r2p24` note (honest resume accounting)*: On the initial pass (`parallel=1`), `78/128` shards proved cleanly before an unrelated host GPU process spiked device VRAM to `15,891 MiB`; our fail-closed watchdog immediately halted without OOM or silent fallback. Resuming with `parallel=2` reused all 78 memoized shards and completed the remaining 50 leaves + Tier-2 epoch proof (`2^20`, solo peak RSS `3,785.8 MiB`) + all 129 cold CPU verifies in `460.97s`. Its full summed GPU prove time across all 129 proofs was `1,484.53s` (`0.690 tps` single-worker; `†1.380 tps` 2-worker steady-state). Backlog modeling below strictly uses **non-resumed** measured runs (`rel4_128_r2p24` = `1.005 tps`, `rel2_128_r1_f6_4_p16` = `2.332 tps`) to avoid resume inflation.

### 6.2 Shared Computation Across Same-Auction / Same-Oracle Trades

Three concrete levels of shared computation were benchmarked and quantified:
1. **Circuit-level oracle header amortization**: Binding `oracle_event_id`, `oracle_pubkey`, `maturity_id`, `settlement_price_usd`, and `clearing_price_usd` once per `M=8` shard instead of repeating per fill eliminated `87.5%` of oracle metadata hashing and, paired with contiguous-shard SHA-256 framing, reduced constraints/fill by **`9.98×`** (`443,699 -> 44,450`).
2. **Warm GPU worker PK/VK & fixed-table residency**: Across `128` shards sharing one circuit shape (`rel2_1024_r1p16`, `rel4_1024_r2p24`), key-cache v3 + in-memory `WarmProverState` reused the `~48.8 MB` verifying key and GPU-resident SPARK fixed polynomial tables across all shards, amortizing `6.7–11.3s` of cold setup once per worker rather than per trade (`13–15` in-memory cache hits per 16-shard batch).
3. **16-group hierarchical leaf hashing in Tier-2**: Folding 128 Tier-1 leaf digests into 16 8-leaf groups kept the `1,024`-trade Tier-2 epoch circuit inside `<= 2^20` constraints (`3,785.8 MiB` solo peak RSS), avoiding a `2^21` OOM breach under the `6 GiB` cap.

### 6.3 Simulated Exchange Backlog & Settlement-Lag Model (Non-Resumed Measured Rates)

| Phase A Session (60s) | Sim Fills/s | Rel1 `r1p16` (`0.120 tps`) Backlog / GPUs for RT | Rel2 `r1p16` (`2.332 tps`) Backlog / GPUs for RT | Rel2 `r2p24` (`1.940 tps`) Backlog / GPUs for RT | Rel4 `r2p24` (`1.005 tps`) Backlog / GPUs for RT |
|---|---:|---|---|---|---|
| `a02_bal_1k_100ms_2k` (`1k` ops) | 545.95 | 32,750 fills / **4,550 GPUs** | 32,618 fills / **235 GPUs** | 32,641 fills / **282 GPUs** | 32,697 fills / **544 GPUs** |
| `a16_conc_10k_100ms_2k` (`10k` ops) | 1,650.65 | 99,032 fills / **13,756 GPUs** | 98,900 fills / **708 GPUs** | 98,923 fills / **851 GPUs** | 98,979 fills / **1,643 GPUs** |
| `a05_bal_10k_100ms_2k` (`10k` ops) | 4,916.38 | 294,976 fills / **40,970 GPUs** | 294,844 fills / **2,109 GPUs** | 294,867 fills / **2,535 GPUs** | 294,923 fills / **4,892 GPUs** |
| `a17_conc_100k_100ms_10k` (`100k` ops) | 11,329.03 | 679,735 fills / **94,409 GPUs** | 679,603 fills / **4,859 GPUs** | 679,626 fills / **5,840 GPUs** | 679,682 fills / **11,273 GPUs** |
| `a11_bal_100k_100ms_10k` (`100k` ops) | 28,372.55 | 1,702,346 fills / **236,438 GPUs** | 1,702,214 fills / **12,167 GPUs** | 1,702,237 fills / **14,626 GPUs** | 1,702,293 fills / **28,232 GPUs** |
| `a15_vol_100k_100ms_10k` (`100k` ops) | 45,297.33 | 2,717,833 fills / **377,478 GPUs** | 2,717,701 fills / **19,425 GPUs** | 2,717,724 fills / **23,350 GPUs** | 2,717,780 fills / **45,072 GPUs** |

---

## 7. Phase E: BitVM Trace-VM V2, Fused-64 Garbling & Stock Bitcoin Core Regtest

### 7.1 Trace-VM V2 & Actual Streaming Fused-64 Garbled Ciphertext Measurements (10/10 Accepted)

Measured vs extrapolated costs and sampled-leaf vs single-shard vs complete-settlement costs are strictly separated:

| Audited Artifact | Profile (Soundness) | Proof Bytes | Trace-VM V2 Steps | Native Verify | Fused-64 Leaves | Fused-64 vs Naive | **Measured** `W=64` Leaf Ciphertext (Time, H/T Parity) | **Extrapolated** Single Shard (GiB) | **Extrapolated** Per Fill (GiB) | **Extrapolated** Complete Settlement Setup (TiB) |
|---|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| `rel1_k1_r1_f6_4_p16` | `r1_f6_4_p16` (JB) | 1,099,130 | 7,187,479 | 25.84 ms | 586,468 | 16.25× | — | 20,972.1 | 20,972.1 | 327.69 *(16 sh)* |
| `rel1_k1_r2_f6_4_p24` | `r2_f6_4_p24` (JB) | 663,730 | 3,419,662 | 26.66 ms | 312,024 | 15.09× | **247.25 MB** (5.25s, H=T, T=F) | 10,719.5 | 10,719.5 | 167.49 *(16 sh)* |
| `rel1_k1_r2_f6_4_p24_unique` | `r2_f6_4_p24_unique` (UD) | 1,077,178 | 6,021,272 | 30.46 ms | 486,405 | 16.15× | — | 17,684.2 | 17,684.2 | 276.32 *(16 sh)* |
| `rel2_m8_r1_f6_4_p16` | `r1_f6_4_p16` (JB) | 1,098,506 | 7,133,561 | 101.61 ms | 585,620 | 16.22× | — | 20,860.8 | 2,607.6 | 2,607.60 *(128 sh / 1024f)* |
| `rel2_m8_r2_f6_4_p24` | `r2_f6_4_p24` (JB) | 664,514 | 3,425,736 | 23.91 ms | 312,165 | 15.10× | **247.25 MB** (4.62s, H=T, T=F) | 10,733.1 | 1,341.6 | 1,341.63 *(128 sh / 1024f)* |
| `rel2_m8_r2_f6_4_p24_unique` | `r2_f6_4_p24_unique` (UD) | 1,078,250 | 6,016,010 | 30.75 ms | 486,378 | 16.15× | **247.25 MB** (3.01s, H=T, T=F) | 17,675.9 | 2,209.5 | 2,209.49 *(128 sh / 1024f)* |
| `rel3_m4_r2_f6_4_p24` | `r2_f6_4_p24` (JB) | 664,066 | 3,431,909 | 19.29 ms | 312,485 | 15.10× | **247.25 MB** (3.07s, H=T, T=F) | 10,748.2 | 2,687.0 | 167.94 *(16 sh / 64f)* |
| `rel4_leaf_m8_r2_f6_4_p24` | `r2_f6_4_p24` (JB) | 664,210 | 3,433,351 | 21.70 ms | 311,609 | 15.13× | **247.25 MB** (3.37s, H=T, T=F) | 10,736.2 | 1,342.0 | 1,342.03 *(128 leaves)* |
| `rel4_leaf_m8_r2_f6_4_p24_unique` | `r2_f6_4_p24_unique` (UD) | 1,079,578 | 6,031,180 | 32.93 ms | 486,037 | 16.17× | — | 17,700.4 | 2,212.6 | 276.57 *(16 leaves / 128f)* |
| `rel4_epoch_1024_r2_f6_4_p24` | `r2_f6_4_p24` (JB) | 722,732 | 3,636,354 | **15.61 ms** | 329,752 | 15.05× | **370.62 MB** (5.41s, H=T, T=F) | 11,432.6 | **11.2*** | **11.16** *(epoch alone)* / **1,353.2*** *(all 129 proofs)* |

*\*Non-recursive separation*: `11.16 TiB` (`11.2 GiB/fill`) covers **only** the Tier-2 epoch proof (`rel4_epoch_1024_r2_f6_4_p24`). Because Tier-2 does not recursively verify Tier-1 WHIR proofs inside R1CS, full settlement dispute coverage over all `1,024` fills requires `128` Tier-1 leaves (`1,342.03 TiB`) + `1` Tier-2 epoch (`11.16 TiB`) = **`1,353.19 TiB`**.

### 7.2 Stock Bitcoin Core `/Satoshi:31.1.0/` Regtest Settlement & Dispute Controls (Synthetic Funds)

Bound to real `rel4_epoch_1024_r2_f6_4_p24` commitments (`vk_sha256: 8299ba67...`, `trace_root: 469b466e...`, `epoch_settlement_root: 81753b3a...`) on a bounded 16-trade slice (`17` active accounts, `6` net winners, `4` vaults):

| Regtest Control | Tx Count | Inputs | Outputs | Consensus Weight (WU) | Vsize (vB) | Witness Bytes | Weight vs Bilateral | Status |
|---|---:|---:|---:|---:|---:|---:|---:|:---:|
| Bilateral DLC CETs (16 P2TR txs) | 16 | 16 | 32 | **9,856** | 2,464 | 1,088 | baseline | PASS |
| Account-Level Netted Atomic Tx | 1 | 17 | 19 | **7,124** | 1,781 | 1,124 | -27.72% | PASS |
| UTXORef Multilateral Full Cashout | 1 | 4 | 12 | **2,930** | 733 | 266 | **-70.27%** | PASS |
| UTXORef Multilateral Vault-Retained | 1 | 4 | 6 | **1,898** | 475 | 266 | **-80.74%** | PASS |
| BitVM3 Honest Settlement (`Assert + CSV Payout`) | 2 | 2 | 4 | **1,440** (`892 + 548`) | — | — | — | PASS *(premature CSV rejected)* |
| BitVM3 Fraud Dispute (`Assert + Kickoff + Reject Slash`) | 3 | 3 | 6 | **2,314** (`892 + 793 + 629`) | — | — | — | PASS *(wrong preimage rejected)* |
| BitVM3 Equivocation Slash (`eq_label_0 + eq_label_1`) | 1 | 1 | 1 | **649** | — | — | — | PASS |

---

## 8. Negative Results & Unresolved Proof / Authorization Obligations

### Negative Results Preserved
1. **High-TPS real-time proving remains out of reach on single-GPU SHA-256 R1CS**: Even with `9.98×` fewer constraints/fill (`rel2_128_r1_f6_4_p16` at `2.332 trades/sec`), proving `10k–100k` ops exchanges (`1,651–45,297 fills/sec`) creates unbounded proof backlogs on a single RTX 5080 without recursive folding, Poseidon2-native transcript hashing (replacing SHA-256), or large GPU clusters (`235–19,425` GPUs).
2. **Naive per-fill `M=8` Relation 3 exceeded `2^19` and linear 128-leaf Relation 4 exceeded `2^22`**: First-draft designs forced `2^21`+ domains that would breach the `6 GiB` host RSS cap; switching to contiguous-shard SHA-256 (`Rel3 M=4 = 441,796 <= 2^19`) and 16-group hierarchical folding (`Rel4-Epoch 128 leaves <= 2^20`, `3.79 GiB` solo RSS) was required to stay inside the compute envelope.
3. **External GPU contention triggered fail-closed VRAM abort during `rel4_1024_r2p24`**: When an external Windows workload pushed device VRAM to `15,891 MiB`, our watchdog aborted cleanly at `78/128` shards (proving zero silent CPU fallback and validating resumability), and shared-GPU periods slowed `rel3_64_r2p24` and `rel2_volshock_heldout_64_r2p24` by `3–6×` relative to uncontended runs.
4. **Non-recursive BitVM3 setup remains `>1,350 TiB` for 1,024 trades**: Fused-64 reduces whole-trace ciphertext by `15.1–16.3×` over naive generic garbling, yet proving 128 independent `2^19` leaves still totals `1,353.2 TiB` until recursive WHIR aggregation compresses verification to one `~11 TiB` proof (and even then requires multi-operator/deferred setup economics).

### Unresolved Obligations (`production_ready: false`, `funded_verdict_binding: false`)
1. **Non-recursive Tier-2 epoch proof**: `experimental/shz-auction-epoch-agg/v1` authenticates leaf commitment Merkle roots and conservation sums without verifying Tier-1 WHIR proofs inside R1CS; full soundness requires checking all `L` leaf proofs or implementing a funded hierarchical leaf-bisection dispute game.
2. **External signatures & authorizations**: Participant BIP-340/FROST order authorizations, net-settlement consents, and DLC oracle attestation signatures are verified natively prior to proving and remain outside R1CS.
3. **Experimental relation non-equivalence**: Relations 2, 3, and 4 carry distinct experimental relation IDs and do not claim semantic equivalence to SatsHedgeZero's 600-byte `lnmarkets/sha256-transcript-accounting/v2` schema.
4. **Stock Bitcoin Core consensus & funded verdict binding**: Regtest controls use synthetic test reject-label and equivocation hashlocks; funded garbled-circuit verdict binding remains unbuilt.
5. **Post-quantum digest ceiling**: Spartan-WHIR's 8-element KoalaBear Poseidon2 digest caps composed security at 116-bit classical (`~75.6`-bit quantum BHT); 128-bit post-quantum collision resistance requires widening digests to 13 KoalaBear elements.

---

## 9. Exact Test Counts Across All Repositories

| Repository | Test Suite | Result |
|---|---|---|
| `SatsHedgeZero` | `research/shz_auction_gym` (`cargo test --release --locked`) | **2/2 PASS** (0 warnings) |
| `SatsHedgeZero` | `research/whir_batch_settlement` pure-CPU (`cargo test --release --locked --lib`) | **8/8 PASS** (0 warnings) |
| `SatsHedgeZero` | `research/whir_batch_settlement` CUDA GPU (`cargo test --release --locked --features gpu --lib`) | **10/10 PASS** |
| `zk-rusto-no-bitcoino` | `whir-bitvm/scripts/test_whir_proving_shards.py` (`unittest`) | **6/6 PASS** |
| `zk-rusto-no-bitcoino` | `whir-bitvm` pure-CPU (`cargo test --release --locked --lib`) | **7/7 PASS** (+ 10/10 Phase E1 audit entries PASS) |
| `BitVMArena` | `verifier_zoo/tests` full discovery (incl. `test_auction_manifest.py` 11-mutation fail-closed suite) | **41/41 PASS** (1 skipped: optional external bundle path) |
