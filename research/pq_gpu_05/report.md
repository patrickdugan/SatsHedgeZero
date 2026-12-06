# PQ-GPU-05: Baseline-Driven CUDA Optimization Report (RTX 5080 Laptop `sm_120`, WSL2)

- **Repository:** `patrickdugan/SatsHedgeZero`
- **Base commit:** `c207253bd850fca34099a38985af0c6e4ba30fb7` (`research/pq-gpu-05-baseline-adapt`, derived from PQ-GPU-04 `de55fb041a0773b7f1ace3d148e19794d8401cb0`)
- **Integrated PQ-GPU-03 baseline commit:** `e2ea27fc348501a88d1254bd9007082a9b61a62c`
- **Pinned upstreams (unchanged security parameters & predicates):**
  - Espresso PQSB: `944bc932151ea61bfd4774b6855a36a2b96b62bb`
  - Fireblocks PQB: `e99da3d2ed5d7e248bfdadb6f935ca837214572d`
- **Hardware / software:** NVIDIA GeForce RTX 5080 Laptop GPU (GB203M, `sm_120`, 60 SMs, 16,303 MiB GDDR7, 48 MiB L2, 135.7 W TDP / 87 °C thermal target), AMD Ryzen AI 9 365 (10c/20t), WSL2 Ubuntu 24.04, CUDA `12.8.93`, driver `577.05`, stock Bitcoin Core `v31.1.0` isolated regtest.
- **Budget & safety compliance:** **`33.2 min` (`1,989.5 s`) total GPU wall time** (`<= 120 min` cap), **`5,398 MiB` peak VRAM** (`<= 12,288 MiB` cap), **`$0.00` cloud spend**, **production custody disabled**, fresh synthetic regtest keys only, thermal pause guard (`<= 84 °C` start / `76 °C` cool target) active between runs.

---

## Executive Summary

| Stage | Workload / Target | Validation Gate | Key Measured Result on RTX 5080 (`sm_120`) |
|---|---|---|---|
| **Stage 0** | PQ-GPU-03 Baseline Audit (`e2ea27fc`) | 7/7 artifact SHA-256s verified (`summary.csv` LF-normalized note) | Confirmed 192 raw rows (4 censored, 170 GPU), exact L124/L132/SW80/SW88 medians, and SW88 run 4 censor (`115.138 s`, cap `114.657 s`). |
| **Stage 1A** | PQ-GPU-04 `OP_RETURN` Persistent CUDA Worker (distinct from Legacy Mode 7/8) | 5/5 oracle parity cases (`20,480` nonces, `1,536` exact digests, `180` positives) | Paired transport speedups: **`301.04x`** (`4,096`), **`76.32x`** (`65,536`), **`25.71x`** (`262,144`; `26.10 M cand/s`). |
| **Stage 1B** | **Upstream Espresso Legacy Mode 7/8 Persistent Daemon** (`search.cu --daemon`, zero kernel edits) | **12/12** deterministic parity cases (`baseline == CLI == daemon == Python`) + live Core 31.1 regtest + `IndependentFence` | **Fixed-work paired (`n=5`):** `4-call` **`1.84x` cold / `2.29x` warm** (`1.751 s` -> `0.955 / 0.766 s`); `8-call` **`2.00x` cold / `2.31x` warm** (`3.501 s` -> `1.741 / 1.516 s`). **Full-sign L124 (`15/arm`):** median E2E `3.195 s` -> **`1.352 s` cold (`2.36x`) / `1.432 s` warm (`2.23x`)**, amortized mean **`1.744 s` (`1.83x`)**, overhead `1.540 s` -> `0.014 s` (**`107x`** reduction). **Full-sign L132 (`8/arm`):** overhead `5.15–9.82 s` -> `0.043 s`; cold median **`2.17x`**, warm median `0.55x` due to independent lock trial variance (`2^36.59` vs `2^35.59`). |
| **Stage 2** | **Fireblocks PQB CUDA Optimizations** (`grind.cu` + `common.cuh`, `QG_FUSE=1`, `PQB-v1` unchanged) | **All 10 builds** passed KAT `[192, 47]` exact hit-set parity, `--queue` parity, `HitChecker`, `grind.verify`, `0/0 B` spills | **Combined winner** (`opt1_sha_s01_lop3` + `opt4_ztail_wk` + `opt6_zb8`) head-to-head (`3` vaults x `3` stages x `20 s`, alternating): **Pin `+3.74%`**, **Round 0 `+3.34%`**, **Round 1 `+10.52%`**. Separate model projection (`fleet.expected_hours()`): **`24.06 h` -> `22.70 h` (`1.0598x`, `-1.36 h`)**. `0` Bitcoin spends; `ncu` PMU counters unavailable (`ERR_NVGPUCTRPERM`). |
| **Stage 3** | CPU Mathematical Frontier Update & Protocol Research Note (separate from GPU benchmarks) | Exact rational PQSB-01 + PQ-GPU-04 `frontier_model.py` | Updated for measured RTX 5080 locktime rates **`1.335 G/s` (L80)** and **`1.102 G/s` (L88)**. 128-bit classical target requires **`91.78 / 84.87` bits** (L80 rate) or **`92.06 / 85.15` bits** (L88 rate) of selection advantage at `60 s / 7200 s` — pure budget arithmetic, zero achievability claim. Separate note: [`PROTOCOL_RESEARCH_NOTE.md`](PROTOCOL_RESEARCH_NOTE.md). |

---

## Stage 0: Baseline Audit (`research/pq_gpu_03` @ `e2ea27fc`)

Executed via [`audit_baseline.py`](audit_baseline.py) and saved to [`receipts/baseline_audit.json`](receipts/baseline_audit.json).

- **Integrity:** All 7 artifacts recorded in `research/pq_gpu_03/receipt.json` verified. Six matched byte-for-byte; `summary.csv` matched its exact pre-Git CRLF hash (`2cf66586...`) after accounting for Git LF normalization of `csv.DictWriter` CRLF line endings.
- **Row counts:** `192` total raw rows, `4` right-censored rows, `170` GPU records. Native `sm_120` outperformed PTX JIT in PQ-GPU-03 on CUDA 12.8 / driver 577.05 and is retained as baseline.
- **Reproduced completed `sm_120` full-sign medians (descriptive only — not uncensored population quantiles where censoring occurred):**

| Baseline Workload (`sm_120`) | Completed `n` | Median `e2e_wall_s` | Median `overhead / e2e` | Optimistic Median `e2e - overhead` |
|---|---:|---:|---:|---:|
| Espresso Legacy L124 | 30 | `3.4763725 s` | `0.607223` | `1.3560555 s` |
| Espresso Legacy L132 | 22 | `54.1863815 s` | `0.471078` | `26.856405 s` |
| Espresso SegWit L80 | 30 | `4.0817235 s` | `0.319130` | `2.950713 s` |
| Espresso SegWit L88 | 4 (+1 censored) | `422.529402 s` | `0.066268` | `393.582344 s` |

- **Censoring & thermal caveats preserved verbatim:**
  - SegWit L88 `run_idx=4` was right-censored at `wall_s = 115.138086 s` under remaining outer stage budget `timeout_cap_s = 114.657167725 s` (not the nominal `1800 s` per-attempt cap). Kaplan–Meier survival estimates carry a small-sample (`n = 5`, 4 events) caveat in `baseline_audit.json`.
  - Baseline PQ-GPU-03 peak temperatures reached `92 °C`; all PQ-GPU-05 benchmarks enforce thermal cool-down pauses (`<= 84 °C` start, `76 °C` cool target) so improvements are never obtained by running hotter.
  - PQ-GPU-03's Fireblocks `23.92 h` figure is a stage-rate model projection (`fleet.expected_hours()`), not a full-parameter spend.

---

## Stage 1: Persistent Process Reuse (Priority)

### Stage 1A: PQ-GPU-04 Persistent `OP_RETURN` CUDA Worker (`sm_120`)

Reused `research/pq_gpu_04/validate_worker.py` and `bench_nonce.py` directly on RTX 5080 `sm_120`. **Scope distinction:** This worker grinds 256-bit OS-random `OP_RETURN` nonces (recomputing BIP143 `hashOutputs` per candidate); it is **not** the upstream Espresso Legacy Mode 7/8 solver.

- **Oracle parity ([`receipts/pq04_worker_cuda_oracle.json`](receipts/pq04_worker_cuda_oracle.json)):** `passed = true`, `gpu_executed = true`, `5/5` cases, `20,480` nonces tested, `1,536` exact digest comparisons, `180` positive candidates.
- **Matched paired transport ([`receipts/pq04_cuda_transport/summary.json`](receipts/pq04_cuda_transport/summary.json), 5 complete pairs per batch):**

| Batch Count | Fresh Median Host Time | Persistent Median Host Time | Median Paired Speedup (Min–Max) | Persistent Rate |
|---:|---:|---:|---:|---:|
| `4,096` | `0.281387 s` | `0.000857 s` | **`301.04x`** (`262.31x–468.76x`) | `4.78 M cand/s` |
| `65,536` | `0.272216 s` | `0.003591 s` | **`76.32x`** (`68.72x–95.96x`) | `18.25 M cand/s` |
| `262,144` | `0.261620 s` | `0.010042 s` | **`25.71x`** (`23.17x–30.42x`) | `26.10 M cand/s` |

### Stage 1B: Upstream Espresso Legacy Mode 7/8 Persistent Daemon (`search.cu --daemon`)

Implemented a clean `--daemon` stdin/stdout server mode in upstream `solver/search.cu` ([`patches/espresso_search_daemon.patch`](patches/espresso_search_daemon.patch)) with **zero edits to any CUDA kernel**. One CUDA context and reusable `SubJob`/`DevJob`/`hit_cnt`/`hits` device buffers serve `RUN <jobs...> <args...>` requests delimited by `END_RUN status=0`. Built with identical `nvcc -O3 -arch=sm_120` flags; `ptxas -v` confirmed **byte-identical register counts, stack frames, and `0/0 B` spills** across all 13 kernels (`kernel_subset_tiles<3,4,5>`, `kernel_subset_runs<3,4,5,7>`, `kernel_nonce`, `kernel_nonce4`, `kernel_pool`). Driver and benchmark harness: [`legacy_persistent.py`](legacy_persistent.py) and [`stage1_legacy_bench.py`](stage1_legacy_bench.py).

#### 1B.1 Deterministic Parity Validation ([`receipts/stage1_parity.json`](receipts/stage1_parity.json))
**12/12 cases passed** with exact `JOB`/`HIT`/`searched` identity across **(a) unmodified baseline `search_sm120`**, **(b) patched binary one-shot CLI**, **(c) persistent warm `--daemon`**, and **(d) independent Python verification**:
- Legacy L124 Mode 7 all-hits (`200/200` Python-verified) & early-stop `--max-hits 1` (`1/1`).
- Legacy L124 Mode 8 (`t=4`) components `c1/c2/c3` (`200/200` each) & multi-job early-stop (`1/1`).
- Legacy L140 Mode 8 exercising all template kernels `t=3` (`110/110`), `t=4` (`125/125`), `t=5` (`117/117`).
- SegWit L64 Mode 4 (`41` identical GPU hits across all 3 paths; `24` valid full witnesses passing `try_tx` + `items_ok`, `17` filtered by exact pin distinctness as upstream `solver.py` expects).
- Repeat Mode 7 & Mode 8 jobs at end of the same daemon session (`200/200` each) proving zero stale device/host buffer state.

#### 1B.2 Identical Fixed-Work Paired Benchmark ([`receipts/stage1_summary.json`](receipts/stage1_summary.json))
Eliminates geometric lock-luck variance by running identical pre-generated L124 Mode 7 + Mode 8 job streams across `n = 5` alternating pairs with exact canonical output-digest equality checked on every pair:

| Fixed-Work Workload (`n = 5` pairs) | Baseline Fresh Median | Persistent Cold (incl. startup) | Persistent Warm | Paired Speedup Cold vs Fresh (Median, CI95) | Paired Speedup Warm vs Fresh (Median, CI95) |
|---|---:|---:|---:|---:|---:|
| `fixed_4calls_l124_shape` (1 Mode 7 + 3 Mode 8) | `1.751 s` | `0.955 s` | `0.766 s` | **`1.839x`** (`±0.058`) | **`2.292x`** (`±0.029`) |
| `fixed_8calls_l124_restart_shape` (2x4 calls) | `3.501 s` | `1.741 s` | `1.516 s` | **`2.002x`** (`±0.028`) | **`2.308x`** (`±0.018`) |

#### 1B.3 Full-Signing Randomized Tournament on Fresh Independent Locks ([`receipts/stage1_raw_runs.jsonl`](receipts/stage1_raw_runs.jsonl))
Randomized execution order across fresh independent locks; cold-start (`persistent_cold`: fresh daemon spawn + teardown per signature), warm-session (`persistent_warm`: single `0.241 s` startup shared across completed warm spends), and amortized warm E2E are reported separately. Zero runs censored (`0/46`).

| Level | Arm | `n` (Censored) | Median E2E (incl. startup) | Mean E2E (incl. startup) | Amortized Mean E2E | Median Overhead | Mean Calls | Median `tries_log2` | Measured Speedup vs Fresh |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| **L124** | `baseline_fresh` | 15 (0) | `3.195 s` | `3.192 s` | `3.192 s` | `1.540 s` | `6.27` | `28.75` | `1.00x` (baseline) |
| **L124** | `persistent_cold` | 5 (0) | **`1.352 s`** | `1.749 s` | `1.749 s` | `0.014 s` | `6.20` | `29.05` | **`2.36x` med / `1.82x` mean** |
| **L124** | `persistent_warm` | 10 (0) | **`1.432 s`** | `1.720 s` | **`1.744 s`** | `0.014 s` | `7.90` | `28.49` | **`2.23x` med / `1.86x` mean (`1.83x` amort.)** |
| **L124** | `persistent_all` | 15 (0) | **`1.352 s`** | `1.730 s` | — | `0.014 s` | `7.33` | `28.86` | **`2.36x` med / `1.85x` mean** |
| **L132** | `baseline_fresh` | 8 (0) | `56.788 s` | `50.381 s` | `50.381 s` | `5.15–9.82 s` (p50 `~5.2 s`) | `18.75` | `35.60` | `1.00x` (baseline) |
| **L132** | `persistent_cold` | 3 (0) | **`26.197 s`** | `49.154 s` | `49.154 s` | `0.036 s` | `23.00` | `34.55` | **`2.17x` med / `1.02x` mean** |
| **L132** | `persistent_warm` | 5 (0) | `102.381 s` | `71.714 s` | `71.762 s` | `0.049 s` | `27.80` | **`36.59`** | `0.55x` med / `0.70x` mean *(see variance note)* |
| **L132** | `persistent_all` | 8 (0) | `64.288 s` | `63.254 s` | — | **`0.043 s`** | `26.00` | `35.62` | *Overhead cut `>100x`; raw E2E dominated by geometric trial draw* |

- **L132 variance & overhead note:** At L132, independent fresh locks exhibit heavy geometric trial variance (`2^29.76` to `2^36.87`, a `138x` span across `n=16` runs). By chance, `persistent_warm` (`n=5`) drew three heavy locks (`2^36.59`, `2^36.61`, `2^36.87`, median `2^36.59` — **`2.0x` more trials** than `baseline_fresh`'s median `2^35.60`). Across all L132 runs, persistent reuse reduced per-spend process/IPC overhead from **`~265 ms/call` (`1.84–9.82 s`/spend)** to **`~1.6 ms/call` (`0.021–0.070 s`/spend)** (`>150x` overhead reduction), while total L132 runtime is ~87–90% GPU kernel time when WSL2 driver context stays warm back-to-back.

#### 1B.4 Isolated Bitcoin Core v31.1.0 Regtest & Custody Fence ([`receipts/stage1_regtest_custody.json`](receipts/stage1_regtest_custody.json))
- **Mined spends via persistent daemon (`Bitcoin Core v31.1.0`):**
  - Legacy L124 (`txid = ba187bfc8a7755699efbf99e14a711f1568433eb3f4a9043905d1c4b78071e0e`): `consensus_accepted = true`, `block_included = true`, `confirmations = 1`, `weight = 6,976 WU`, `vsize = 1,744 vB` (`policy_accepted = false`, `scriptsig-size`, matching PQ-GPU-03 expected bare-legacy policy behavior).
  - Legacy L132 (`txid = 9862c2b8f7538905f2a3ccebd9df07857c410581cec5d1e672351caae75d5f47`): `consensus_accepted = true`, `block_included = true`, `confirmations = 1`, `weight = 6,976 WU`, `vsize = 1,744 vB`.
- **PQSB-01 `IndependentFence` + `VaultStore` check on L124:** `signer_invocations = 1`, exact-byte replay (`broadcaster` audience) returned byte-identical artifact (`sha256 = e11c3794...`), and a conflicting second spend (fee mutation) was refused with `CustodyError` before invoking the signer.

---

## Stage 2: Fireblocks PQB Correctness-Preserving CUDA Optimizations

Implemented and evaluated in [`stage2_fireblocks_opt.py`](stage2_fireblocks_opt.py); full structured receipt in [`receipts/stage2_fireblocks.json`](receipts/stage2_fireblocks.json) and raw records in [`receipts/stage2_raw_runs.jsonl`](receipts/stage2_raw_runs.jsonl).

- **Strict invariants maintained on every build:**
  - Published `PQB-v1` security parameters, DER predicate, candidate distribution, and kernel fusion (`QG_FUSE=1`) **unchanged**.
  - **10/10 builds** (baseline + 8 single-change variants + `opt_combined`) passed **exact KAT hit-set equality (`hits = [192, 47]`, `0` missing, `0` unexpected, identical sorted hit SHA-256)**, deterministic `--queue` `[0, 300)` round parity, independent `gpu.HitChecker` verification on every benchmark gate hit, and `grind.verify` re-derivation on the best hit.
  - **Hardware PMU counters (`ncu`):** Explicitly **`unavailable`** (`ERR_NVGPUCTRPERM` under WSL2 host driver). No cache-residency or achieved-occupancy conclusions are inferred from static register counts or L2 capacity alone; every verdict rests strictly on matched measured wall throughput and `ptxas -v` regs/spills.
  - **Unit discipline:** `zblocks/s` (`@batch.z`) and `predicate_trials/s` (`72/z` Pin, `192/z` Round 0, `64/z` Round 1) are reported separately. `completed_bitcoin_spends = 0`.

### 2.1 One-at-a-Time Ablation Screening (Including Neutral & Negative Findings)

Shared deterministic synthetic `PQB-v1` vaults (`2` vaults x `3` stages x `10 s`, randomized build order per vault/stage, thermal guard active):

| Variant (Single Change vs Native `sm_120` Baseline) | Patch / Flag | `ec_menu` Regs (`pin/r0/r1`) | Spills (Stores/Loads) | Pin Delta | Round 0 Delta | Round 1 Delta | Screening Model Speedup (`fleet.expected_hours`) | Outcome |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `baseline` | Unmodified (`ZB=4, TPB=128, FUSE=1`) | `168 / 168 / 95` | `0 / 0 B` | `0.00%` | `0.00%` | `0.00%` | `1.0000x` (`21.99 h`) | Baseline |
| **`opt1_sha_s01_lop3`** | [`fireblocks_opt1_sha_s01_lop3.patch`](patches/fireblocks_opt1_sha_s01_lop3.patch) — unchain Metal-derived `SHA_S0/S1/s0/s1` into 3-way PTX `lop3.b32 0x96` | `254 / 255 / 95` | `0 / 0 B` | `+0.01%` | **`+1.06%`** | **`+7.62%`** | **`1.0304x`** (`21.34 h`) | **Winner (#1) — kept** |
| **`opt4_ztail_wk`** | [`fireblocks_opt4_ztail_wk.patch`](patches/fireblocks_opt4_ztail_wk.patch) — port Metal host-precomputed Region-T `K+W` schedules (`sha_wk`) to CUDA `ztail` | `168 / 168 / 95` | `0 / 0 B` | `-0.50%` | `-1.63%` | **`+7.51%`** | **`1.0205x`** (`21.55 h`) | **Winner (#2) — kept** |
| **`opt6_zb8`** | `-DQG_ZB=8` (upstream knob halving `fe_inv_sg` frequency per z-block) | `168 / 168 / 95` | `0 / 0 B` | **`+0.85%`** | `-1.00%` | **`+2.70%`** | **`1.0103x`** (`21.76 h`) | **Winner (#3) — kept** |
| `opt2a_blk2_shared_alu` | [`fireblocks_opt2a_blk2_shared_alu.patch`](patches/fireblocks_opt2a_blk2_shared_alu.patch) — shared sparse Block-2 schedule + interleaved `s1/s2` | `128 / 128 / 95` | `0 / 0 B` | `-2.95%` | `-0.50%` | `+3.88%` | `1.0018x` (`21.95 h`) | Neutral (dropped) |
| `opt2b_blk2_lut64k` | [`fireblocks_opt2b_blk2_lut64k.patch`](patches/fireblocks_opt2b_blk2_lut64k.patch) — 64 KiB `blk2_wk[256][64]` LUT via `__ldg` | `255 / 255 / 95` | `0 / 0 B` | `-2.53%` | `-1.60%` | `+4.15%` | `1.0014x` (`21.96 h`) | Neutral (dropped) |
| `opt7_tpb256` | `-DQG_TPB=256` | `168 / 168 / 95` | `0 / 0 B` | `-2.51%` | `-2.00%` | `+4.21%` | `1.0006x` (`21.98 h`) | Neutral (dropped) |
| `opt5_signed_comb` | [`fireblocks_opt5_signed_comb.patch`](patches/fireblocks_opt5_signed_comb.patch) — Booth signed-digit 16-bit comb (`64 MiB -> 32 MiB`) | `168 / 168 / 95` | `0 / 0 B` | `-2.31%` | `+0.89%` | `+1.76%` | `1.0004x` (`21.98 h`) | Neutral (dropped) |
| `opt3_ec_menu_reg_defer` | [`fireblocks_opt3_ec_menu_reg_defer.patch`](patches/fireblocks_opt3_ec_menu_reg_defer.patch) — defer `(x1,y1)` + `#pragma unroll 1` | **`119 / 119 / 80`** | `0 / 0 B` | **`-9.65%`** | **`-3.04%`** | `+3.97%` | **`0.9689x`** (`22.70 h`) | **Regression (dropped)** |

- **Key negative-result insights:**
  1. **`opt3_ec_menu_reg_defer`** cut `ec_menu` static registers from `168 -> 119` (`0` spills), yet **regressed Pin by `-9.65%` and Round 0 by `-3.04%`** because preventing unrolling broke compile-time constant folding across `e=0` vs `e=1,2` SHA-256 blocks — directly validating why static register count cannot be equated with achieved throughput.
  2. **`opt5_signed_comb`** cut the comb table from `64 MiB` to `32 MiB` (below the RTX 5080's 48 MiB L2) with exact KAT parity, yet delivered neutral steady-state throughput (`+0.04%`) because Booth recoding + conditional `fe_neg_norm(t.y)` + carry point addition offset memory footprint savings — validating why cache residency cannot be assumed from static capacity alone.

### 2.2 Head-to-Head Alternating Benchmark: `baseline` vs `opt_combined` (`opt1 + opt4 + opt6`)

Combined patch [`patches/fireblocks_opt_combined.patch`](patches/fireblocks_opt_combined.patch) compiled with `-DQG_ZB=8` (`ec_menu` regs `254 / 255 / 95`, `0 / 0 B` spills, KAT `[192, 47]` exact match, `--queue` parity exact match). Evaluated across `3` fresh deterministic `PQB-v1` vaults x `3` stages x `20 s`, strictly alternating (`AB`, `BA`, `AB`) under matched thermal/power envelopes (`87–90 °C`, `94–115 W` sustained laptop TDP, `578–648 MHz` reported clock):

| Stage (`trials/z`) | Baseline Steady Median (`zblocks/s` / `trials/s`) | `opt_combined` Steady Median (`zblocks/s` / `trials/s`) | Paired Ratios (v0, v1, v2) | Median Speedup (`Delta %`) | Peak VRAM (Base / Opt) |
|---|---:|---:|---|---:|---:|
| **Pin** (`72`) | `27.64 Mz/s` / **`1.990 G/s`** | `28.67 Mz/s` / **`2.065 G/s`** | `0.9693x, 1.0374x, 1.0327x` | **`1.0374x` (`+3.74%`)** | `2,834 / 2,818 MiB` |
| **Round 0** (`192`) | `11.26 Mz/s` / **`2.161 G/s`** | `11.63 Mz/s` / **`2.233 G/s`** | `1.0573x, 1.0334x, 1.0291x` | **`1.0334x` (`+3.34%`)** | `5,394 / 5,378 MiB` |
| **Round 1** (`64`) | `23.62 Mz/s` / **`1.511 G/s`** | `26.10 Mz/s` / **`1.671 G/s`** | `1.0687x, 1.0934x, 1.1510x` | **`1.1052x` (`+10.52%`)** | `5,394 / 5,378 MiB` |

- **Separate Model Projection (`fleet.expected_hours()`, NOT a full-parameter spend):**
  - Unmodified `sm_120` baseline: **`24.0625 h`** (consistent with PQ-GPU-03's `23.9230 h` within `0.6%`).
  - `opt_combined` (`opt1_sha_s01_lop3` + `opt4_ztail_wk` + `-DQG_ZB=8`): **`22.7050 h`** — **`1.0598x`** projected speedup (**`1.3575` projected GPU-hours saved per signature**) while reducing peak VRAM by `16 MiB` (`5,378` vs `5,394 MiB`).

---

## Stage 3: CPU Mathematical Frontier Update & Protocol Research Note (Separate from GPU Performance)

Generated by [`frontier_update.py`](frontier_update.py) into [`receipts/frontier_5080.json`](receipts/frontier_5080.json) reusing `research/pq_gpu_04/frontier_model.py`, alongside standalone [`PROTOCOL_RESEARCH_NOTE.md`](PROTOCOL_RESEARCH_NOTE.md).

- **Explicit measured RTX 5080 locktime rates (from PQ-GPU-03 `e2ea27fc`):**
  - **SegWit L80 full-sign median (`n=30/30`):** `1,334,646,782.7` locktime tries/s (**`1.335 G/s`**).
  - **SegWit L88 full-sign median (`n=4` completed + `1` right-censored at `115.14 s`):** `1,102,315,508.0` locktime tries/s (**`1.102 G/s`**).
  - *(Contrast: PQ-GPU-04 `OP_RETURN` persistent CUDA worker measured `26.10 M cand/s` — `51.1x` slower because `hashOutputs` changes every trial; locktime rates do not transfer to `OP_RETURN` nonces.)*
- **Strict layout separation:** Released single-position-pin rows (`runnable_single_position_pins_*`, pinned commit `944bc932`) and announced multi-position-pin rows (`announced_multi_position_pins_*`, Dec 5 Delving post, source absent at pinned commit; **rate transfer strictly hypothetical**) remain completely separated.
- **Required selection advantage for a 128-bit classical one-disclosure target (`A_req = 128 - log2(R * t)`, conditional budget arithmetic — NO achievability claim):**

| Locktime Rate Scenario | Budget `t` | `log2(R * t)` | Required Advantage `A_req` (128-bit) | Extra Bits Above Released Single-Pos L88 (`48.31 b`) | Extra Bits Above Announced Multi-Pos L88 (`51.27 b`, hypothetical transfer) |
|---|---:|---:|---:|---:|---:|
| **RTX 5080 L80 (`1.335 G/s`)** | `60 s` | `36.22 b` | **`91.78 bits`** | `+43.47 bits` | `+40.51 bits` |
| **RTX 5080 L80 (`1.335 G/s`)** | `7,200 s` | `43.13 b` | **`84.87 bits`** | `+36.57 bits` | `+33.60 bits` |
| **RTX 5080 L88 (`1.102 G/s`)** | `60 s` | `35.94 b` | **`92.06 bits`** | `+43.75 bits` | `+40.79 bits` |
| **RTX 5080 L88 (`1.102 G/s`)** | `7,200 s` | `42.85 b` | **`85.15 bits`** | `+36.84 bits` | `+33.88 bits` |
| Upstream RTX 5090 Ref (`4.050 G/s`) | `60 s` | `37.82 b` | `90.18 bits` | `+41.87 bits` | `+38.91 bits` |
| Upstream RTX 5090 Ref (`4.050 G/s`) | `7,200 s` | `44.73 b` | `83.27 bits` | `+34.97 bits` | `+32.00 bits` |

See [`PROTOCOL_RESEARCH_NOTE.md`](PROTOCOL_RESEARCH_NOTE.md) for the formal threat model, Bitcoin Script consensus/policy resource budgets (including SegWit v0's saturated `201`-opcode wall vs. Tapscript NUMS trade-offs), independent proof obligations, and one-use binding / custody-fence requirements.

---

## Reproducibility, Scrubbing, and Resource Audit

- **GPU wall time:** `Stage 1A = 6.2 s` + `Stage 1B = 1,056.1 s` + `Stage 2 = 927.3 s` = **`1,989.5 s` (`33.2 min` <= `120 min`)**.
- **Peak VRAM:** `Stage 1 = 391 MiB`, `Stage 2 = 5,398 MiB` (`<= 12,288 MiB`).
- **Tests:** All PQ-GPU-04 and PQ-GPU-05 unit, receipt-hash, parity-invariant, and secret/local-path scrubbing checks pass via `python3 -m unittest discover -s research/pq_gpu_05 -p 'test_*.py'`.
- **Scrubbed archive:** [`bundles/pq-gpu-05-bundle.tar.gz`](bundles/pq-gpu-05-bundle.tar.gz) + [`bundles/SHA256SUMS`](bundles/SHA256SUMS) + [`receipt.json`](receipt.json).
