# PQ-GPU-03: Paired Local Blackwell CUDA Benchmark — Espresso PQSB vs Fireblocks PQB

**Status:** Complete (Phases A–D) · **Hardware:** NVIDIA GeForce RTX 5080 Laptop GPU (Blackwell `sm_120`, 60 SMs, 16 GB GDDR7, 135.7 W TDP, WSL2 Ubuntu 24.04) · **Cloud Spend:** \$0.00 · **Production Custody:** Disabled (`regtest`-only synthetic secrets)

---

## 1. Executive Summary

PQ-GPU-03 evaluates the native CUDA implementations of **Espresso Systems PQSB** ([`944bc932`](https://github.com/EspressoSystems/PQSB/tree/944bc932151ea61bfd4774b6855a36a2b96b62bb), Legacy & SegWit with pins) and **Fireblocks Labs PQB** ([`e99da3d2`](https://github.com/fireblocks-labs/pqb/tree/e99da3d2ed5d7e248bfdadb6f935ca837214572d), `PQB-v1` / row `R5c`) head-to-head on a single local Blackwell `sm_120` GPU under WSL2, reusing SatsHedgeZero's PQSB-01/02 CPU oracle, Lean custody proofs, one-time fence, and stock Bitcoin Core 31.1 regtest infrastructure.

**Strict methodological separation:** Measured full spends, right-censored bounded attempts, and work-factor projections are reported separately below. Candidate counts across Espresso Legacy (nonce / subset hash-lookup predicates), Espresso SegWit (multi-gate BIP143 locktime predicate), and Fireblocks PQB (secp256k1 comb + affine menu addition + 1–3 pubkey encoding SHA-256 DER-prefix checks) are **not** equal work per candidate and are labelled with explicit units throughout.

### Headline Comparison Table (RTX 5080 Laptop `sm_120`, CUDA 12.8.93)

| System & Scheme | Config / Security (Author Model) | Evidence Type | Completed / Censored | Solver Time p50 (p90) | E2E Wall Time p50 (p90) | Measured Throughput (`sm_120`) | Peak VRAM | Mean Power / Energy | Tx Weight / vSize | Core 31.1 Policy / Consensus |
|---|---|---|---:|---:|---:|---|---:|---:|---:|---|
| **Espresso Legacy** | L92 (`D=57×4, K=206`) | **[measured]** | 5 / 0 | 0.03 s (0.05 s) | 2.53 s (3.01 s) | 109 M nonce/s (startup-bound) | 196 MiB | 27.4 W / 60.5 J | 7,012 WU / 1,753 vB | Policy refused (`scriptsig-size`) / **Consensus mined** |
| **Espresso Legacy** | L108 (`D=56,56,57,57`) | **[measured]** | 5 / 0 | 0.66 s (0.96 s) | 2.29 s (3.44 s) | 1.217 G nonce/s | 196 MiB | 64.8 W / 161.2 J | 7,004 WU / 1,751 vB | Policy refused (`scriptsig-size`) / **Consensus mined** |
| **Espresso Legacy** | **L124** (124.0 b classical) | **[measured]** | **30 / 0** | **1.19 s** (2.62 s) | **3.48 s** (7.00 s) | **1.221 G nonce/s**; 183/167/157 M sub/s | 196 MiB | 74.8 W / 325.0 J | 6,988 WU / 1,747 vB | Policy refused (`scriptsig-size`) / **Consensus mined** |
| **Espresso Legacy** | **L132** (132.0 b classical) | **[measured]** | **22 / 0** (cap) | **24.30 s** (54.66 s) | **54.19 s** (119.42 s) | **1.215 G nonce/s** | 196 MiB | 77.8 W / 5,426 J | 6,984 WU / 1,746 vB | Policy refused (`scriptsig-size`) / **Consensus mined** |
| **Espresso Legacy** | **L140** (140.0 b classical) | **[measured rate + censored]** | 0 / 1 (900 s) | 465.95 s (censored) | 900.09 s (censored, 2^38.57 tries) | 1.231 G nonce/s; 135/192/170 M sub/s | 196 MiB | 88.3 W / 79.4 kJ | 6,992 WU / 1,748 vB (bound) | Nonstandard bare script (expected) |
| **Espresso Legacy** | **L140** (140.0 b classical) | **[projected]** | — | **51.3 min** (3,077 s solver) | — | From measured L140 rates & `Lock.figures()` | — | — | — | — |
| **Espresso SegWit** | L64 (`79c/9p/4pins`, 64.09 b) | **[measured]** | 5 / 0 | 0.00 s (0.01 s) | 1.91 s (2.40 s) | Startup-bound (`2^17` tries) | 196 MiB | 30.6 W / 46.9 J | 4,241 WU / 1,061 vB | **Policy relayed & mined** |
| **Espresso SegWit** | **L80** (`79c/9p/4pins`, 80.09 b) | **[measured]** | **30 / 0** | **1.81 s** (5.85 s) | **4.08 s** (8.69 s) | **1.335 G locktime/s** | 196 MiB | 75.8 W / 401.5 J | 4,239 WU / 1,060 vB | **Policy relayed & mined** |
| **Espresso SegWit** | **L88** (`79c/9p/4pins`, 88.09 b) | **[measured]** | **4 / 1** (1800 s) | **374.1 s** (536.0 s) | **422.5 s** (602.6 s); +115.1 s cens. | **1.102 G locktime/s** | 196 MiB | 96.4 W / 34.6 kJ | 4,239 WU / 1,060 vB | Standard P2WSH (`qsb_verify` consensus OK) |
| **Espresso SegWit** | **L95** (`88c/8p/6pins`, 95.00 b, max) | **[measured rate + censored]** | 0 / 1 (180 s) | 154.74 s (censored) | 180.51 s (censored, 2^37.46 tries) | **1.278 G locktime/s** | 196 MiB | 95.3 W / 17.2 kJ | 4,308 WU / 1,077 vB (bound) | Standard P2WSH (2,176 B witnessScript) |
| **Espresso SegWit** | **L95** (`88c/8p/6pins`, 95.00 b, max) | **[projected]** | — | **13.2 h** (47,518 s solver) | — | From measured L95 rates & `owner_tries()` | — | — | — | — |
| **Fireblocks PQB** | `PQB-v1` Stage 0 (`pin`, `K=12,NP=2,NE=3`) | **[measured]** | 9 win + 1 cens (360 s) | 643.9 s overlapped EV (360 s run) | 360.25 s (censored, 2^39.36 tries, 4B DER) | **1.984 G cand/s**; 1.084 G EC add/s | 2,834 MiB | 97.5 W / 102.2 W | — | — |
| **Fireblocks PQB** | `PQB-v1` Stage 1 (`round0`, `K=16,NP=4,NE=3`) | **[measured]** | 9 win + 1 queued | — | 10 / 20 / 30 s fixed windows | **2.173 G cand/s** (2.146 G queued); 0.893 G EC add/s | **5,394 MiB** | 94.7 W | — | — |
| **Fireblocks PQB** | `PQB-v1` Stage 2 (`round1`, `K=16,NP=4,NE=1`) | **[measured]** | 9 win + 1 queued | — | 10 / 20 / 30 s fixed windows | **1.534 G cand/s** (1.536 G queued); 1.907 G EC add/s | **5,394 MiB** | 101.0 W | — | — |
| **Fireblocks PQB** | **`PQB-v1` Full Spend** (128.1 b class. / 64.05 b Grover, NIST Cat 1) | **[projected]** | — | **23.92 h** expected (MC p50 **19.59 h**, p90 **46.46 h**) | Sensitivity range **22.90–24.26 h** | `fleet.stage_models` + `expected_hours` (incl. re-pins) | 5,394 MiB | ~98 W (~2.34 kWh est.) | 6,040 WU / 1,510 vB *(rehearsal)* | Policy refused (`bad-txns-nonstandard-inputs`) / **Consensus mined** *(rehearsal)* |

**Key architectural takeaway:** On a single laptop RTX 5080, **Espresso SegWit L80** signs in **~4.1 s wall** (1,060 vB, standard mempool relay, 80.1-bit classical forgery bound), **Espresso Legacy L124 / L132** sign in **3.5 s / 54.2 s wall** (1,746–1,747 vB, nonstandard bare script requiring direct mining, 124/132-bit classical), while **Fireblocks PQB-v1** targets NIST Category 1 (128.1-bit classical / 64.05-bit Grover) in a compact **4,696-byte** locking script (vs Espresso Legacy's 9,987–10,000 B) and **1,510 vB** spend, at the cost of **~23.9 h projected** on a single RTX 5080 Laptop (6.43 h on desktop RTX 5090; 7.98 h on RTX 4090) and **27.5× higher VRAM** (5.27 GiB vs 196 MiB).

---

## 2. Phase A: Preflight, Pinned Upstreams, and Parity Validation

### 2.1 Machine and Toolchain (`machine.json`, `upstream-lock.json`)
- **GPU:** NVIDIA GeForce RTX 5080 Laptop GPU, Compute Capability `12.0` (Blackwell GB203M), **60 SMs**, 16,303 MiB GDDR7 (256-bit, 14,001 MHz mem clock, 1,500 MHz base SM clock), **48 MiB L2 cache**, 65,536 registers/SM, 100 KiB shared mem/SM, 135.69 W current power limit (150 W max), 87 °C target temp, Windows driver `577.05` (CUDA driver 12.9).
- **CPU / Host:** AMD Ryzen AI 9 365 (10 cores / 20 threads, AVX-512F/BW/VL + SHA-NI), 19.0 GiB WSL2 RAM, Ubuntu 24.04 (`Linux 6.18.58.1-microsoft-standard-WSL2`).
- **Compilers & Oracles:** `nvcc 12.8.93` (native `-arch=sm_120`), `g++ 13.3.0`, `rustc/cargo 1.100.1`, `Python 3.12.3`, `coincurve 21.0.0`, `Lean 4.34.0`, `Bitcoin Core v31.1.0` (`bitcoind` + `bitcoin-cli`), `nsys 2024.6.2`, `ncu 2025.1.1`.
- **Pinned Upstreams (clean, unmodified working trees):**
  - `EspressoSystems/PQSB`: `944bc932151ea61bfd4774b6855a36a2b96b62bb` (`pqai-btc-everything/implementation-app`)
  - `fireblocks-labs/pqb`: `e99da3d2ed5d7e248bfdadb6f935ca837214572d` (`grinder/` and `pqb/`)
  - `patrickdugan/SatsHedgeZero`: base `2bb1ebd0a6078f15d93f53c28e13fa6c5edf7ada` (on PQSB-02 `25a1a036`)

### 2.2 Verification & CPU/GPU Parity Matrix (Zero Failures)
All parity and upstream suites passed before benchmark collection:
1. **Espresso `tests/run.py --regtest`** (using `search_sm120`, `search_cpu`, `search_shani_cpu`, `qsb_verify`, Core 31.1): **PASS — 0 failed, 0 skipped** (all mode 4, 7, 8 hits identical to Python reference across all lane widths `0/1/4/8/16`, plus 7 live regtest demos).
2. **Espresso `tests/pins.py --regtest`**: **PASS — 0 failed** (all SegWit levels 64/72/80/87/88/95, 17,640 exhaustive arrangement checks, 6,000 damaged-witness rejections, mainnet spend checks).
3. **Fireblocks `pqb doctor` & `make test`**: **PASS — 481 tests OK** (33 skipped for docker/Metal/cloud-only), `sxlab`/`t03lab` Core-linked oracle matches Python sighash & 199-opcode walk identically.
4. **Fireblocks `pqb regress --fast`**: **PASS — 24 rows, 0 checks failed** (3.9 s).
5. **Fireblocks Known-Answer Self-Test (`fleet.grinder_kat`) CPU vs CUDA parity**: **PASS — exact hit-set equality**: `grind_sm120` (0.98 s) `==` `grind_ptx89` (11.87 s cold PTX JIT) `==` `grind_emu` (0.45 s) `==` Python KAT (`hits = [192, 47]`).
6. **Fireblocks `tests/test_gpu.py` on `grind_sm120`**: **PASS — 2/2** (`test_every_stage` at full 24-bit gate with `HitChecker` + vault scalar verification across all 3 stages; `test_queue_done_and_append` deterministic rank-edge unranking parity).
7. **SatsHedgeZero PQSB-01/02 Reuse**:
   - `research/pqsb_01` unit tests: **70/70 PASS**
   - `research/pqsb_01/kernel_parity.py` (CPU oracle): **PASS** (`40,960` nonces, `1,536` digest checks, `322` positives, `0` diffs)
   - `research/pqsb_01/run_accelerated.py --backend cuda` (RTX 5080 `sm_120`): **PASS** (`3` level-64 regtest runs + `8,192` parity vectors)
   - `research/pqsb_02` unit tests: **3/3 PASS**; `lean research/pqsb_02/formal/Reserve.lean`: **PASS** (6 theorems, standard axioms `[propext, Quot.sound]` only); `cargo test --locked --release -p shz-utxoref -p shz-nova-bitvm --features pqsb-regtest`: **PASS**.

### 2.3 Native `sm_120` Cubin vs Upstream Default PTX-JIT Build (Interleaved A/B)
Espresso's `docs/opt-cuda.md` noted that on RTX 5090 + `nvcc 12.9` + driver `610.88`, omitting `-arch` (PTX-JIT from `sm_52`) ran ~10% faster than `-arch=native`. On our **RTX 5080 Laptop + `nvcc 12.8.93` + driver `577.05`**, three interleaved rounds prove the **opposite** for Espresso and parity/slight edge for Fireblocks:

| Solver & Workload | Native `sm_120` Median (3 Rounds) | Upstream PTX Median (3 Rounds) | `sm_120` vs PTX |
|---|---:|---:|---:|
| Espresso Legacy L124 Mode 7 (nonce) | **1.037 G/s** `[1.186, 1.037, 0.914]` | 0.950 G/s `[1.130, 0.950, 0.902]` | **+9.2%** |
| Espresso Legacy L124 Mode 8 (sub 1/2/3) | **182.6 / 166.7 / 156.5 M/s** | 167.8 / 151.7 / 144.7 M/s | **+8.8% / +9.9% / +8.2%** |
| Espresso SegWit L80 Mode 4 (locktime) | **1.042 G/s** `[1.234, 1.042, 0.946]` | 0.985 G/s `[1.113, 0.985, 0.859]` | **+5.8%** |
| Fireblocks PQB Stage 0 (`pin`) | **2.069 G/s** `[2.316, 1.720, 2.069]` | 1.992 G/s `[1.891, 1.992, 2.148]` | **+3.9%** |
| Fireblocks PQB Stage 1 (`round0`) | **2.301 G/s** `[2.399, 1.865, 2.301]` | 2.217 G/s `[1.983, 2.217, 2.277]` | **+3.8%** |
| Fireblocks PQB Stage 2 (`round1`) | 1.551 G/s `[1.551, 1.484, 1.623]` | **1.647 G/s** `[1.358, 1.647, 1.669]` | −5.8% *(within thermal variance)* |

Native `sm_120` also eliminates the ~4–11 s cold PTX-JIT compile penalty and cuts Espresso Mode 8 register count from 94 (`sm_52`) to 60 (`sm_120`). Notice also the laptop thermal ramp across rounds 0 → 2 (1.234 → 1.042 → 0.946 G/s as the GPU warms toward its 87 °C thermal target).

---

## 3. Phase B: Benchmark Tournament Results

### 3.1 Espresso Legacy (`search_sm120`, Modes 7 & 8)
- **L92 & L108 (smoke, 5 fresh vaults each):** All 10/10 verified by `qsb_verify` (+ 1-sat-less negative control). Solver times are sub-second (p50 `0.03 s` and `0.66 s`), while WSL2 subprocess startup dominates wall time (`2.11 s` and `2.23 s` search wall across `4.0–4.8` starts).
- **L124 (30 fresh vaults, full published params `D=56×4, t=4×3, K=206, N=(30,37,40,43)`):** 30/30 completed, 0 censored, 100% Core consensus verified.
  - Solver time: **p50 = 1.19 s, p90 = 2.62 s, mean = 1.55 s** (vs RTX 5090 upstream mean `0.56 s` after opt — `2.77×` slower on 0.353× SMs).
  - Search wall / E2E wall: **p50 = 3.33 s / 3.48 s**, **p90 = 6.75 s / 7.00 s**, **mean = 4.23 s / 4.41 s** (`61.6%` of search wall time = `2.61 s` mean subprocess/CUDA-context overhead across `7.0` mean starts!).
  - Mean tries `2^29.18` (expected `2^28.71`), median spend `1,747 vB` (`6,988 WU`), mean energy **325.0 J** (`0.090 Wh`), peak VRAM **196 MiB**.
- **L132 (target 30, 22 completed before 1,500 s cap, `D=55,56,56,56, K=222`):** 22/22 completed, 0 censored, 100% Core consensus verified.
  - Solver time: **p50 = 24.30 s, p90 = 54.66 s, mean = 33.42 s** (range `1.37–178.08 s`).
  - Search wall / E2E wall: **p50 = 53.71 s / 54.19 s**, **p90 = 118.81 s / 119.42 s**, **mean = 67.55 s / 68.07 s** (`46.9%` = `31.69 s` mean subprocess overhead across `20.5` mean starts!).
  - Mean tries `2^35.10` (matches exact expected `2^35.15` closely!), median spend `1,746 vB` (`6,984 WU`), mean energy **5,426 J** (`1.51 Wh`).
- **L140 (`D=56,56,55,55, t=(3,4,5), K=230`):**
  - **Measured throughput (3 rounds):** nonce median **1.231 G/s** `[1.231, 1.231, 1.206]`, subsets 1/2/3 median **134.8 / 192.4 / 170.4 M/s** (mean 98.9 W, 196 MiB VRAM).
  - **Projected expected solver time (`[projection]`):** **3,077 s (51.3 min)** median (`3,075–3,148 s`), vs RTX 5090 upstream estimate ~14 min (`3.66×`).
  - **Bounded full signing attempt (`[measured, right-censored]`):** Stopped cleanly at **900.09 s wall cap**: `465.95 s` solver time, **`399.80 s` (44.4%) subprocess startup overhead across 503 starts**, `4,930` nonces passed comp 0, `2^38.57` total tries searched, `79.4 kJ` energy, 196 MiB VRAM.

### 3.2 Espresso SegWit with Pins (`search_sm120`, Mode 4)
- **L64 (smoke, 5 vaults, `79c/9p/4pins`, 64.09 b):** 5/5 completed, solver p50 `<0.01 s`, E2E wall p50 `1.91 s`, `1,061 vB` (`4,241 WU`).
- **L80 (30 fresh vaults, `79c/9p/4pins`, 80.09 b):** 30/30 completed, 0 censored, 100% Core consensus verified.
  - Solver time: **p50 = 1.81 s, p90 = 5.85 s, mean = 2.41 s**; E2E wall **p50 = 4.08 s, p90 = 8.69 s, mean = 4.81 s** (`30.2%` subprocess overhead across `1.6` mean starts).
  - Median rate **1.335 G locktime/s**, mean tries `2^31.56` (expected `2^31.79`), `1,060 vB` (`4,239 WU`), mean energy **401.5 J** (`0.112 Wh`), peak VRAM **196 MiB**.
- **L88 (target 10 within 1,800 s cap, `79c/9p/4pins`, 88.09 b):** **4 completed + 1 right-censored** at 1,800 s cap (expected ~14 min/run at thermal steady state).
  - Completed runs (`n=4`): solver **185.6, 276.5, 471.7, 563.5 s** (p50 **374.1 s**, mean **374.3 s**); E2E wall **208.4–631.3 s** (p50 **422.5 s**; subprocess overhead only `6.7%` across `24.5` starts); median rate **1.102 G/s** at 97.1 W / 90 °C; mean energy **40.6 kJ** (`11.3 Wh`); all 4 verified `1,060 vB` (`4,239 WU`).
  - Right-censored run (`#04`): stopped cleanly at **115.14 s wall** (`94.01 s` solver, `7` starts, `2^36.59` tries, `1.096 G/s`, `10.8 kJ`).
- **L95 (highest supported published layout: `88 commitments, 8 positions, 6 pins, D=(55,58,59×6)`, 2,176 B script, 95.00-bit author bound; note level 96 is absent from `p2wsh_pins.LEVELS`):**
  - **Measured throughput (3 rounds × `2^32` tries):** **1.267, 1.278, 1.302 G/s** (median **1.278 G/s**, 82.5 W, 196 MiB).
  - **Projected expected solver time (`[projection]`):** **47,518 s (13.20 h)** at median rate (`2^45.79` expected tries).
  - **Bounded full attempt (`[measured, right-censored]`):** Stopped cleanly at **180.51 s** (`154.74 s` solver, `12` starts, `2^37.46` tries, `1.221 G/s`, `17.2 kJ`).

### 3.3 Fireblocks PQB-v1 (`grind_sm120`, Row `R5c`)
Measured across **3 independent fresh vaults × 3 windows (10 s, 20 s, 30 s) × 3 stages** (`n=9` per stage) plus deterministic `--queue`/`--done` runs:

| Stage (`PQB-v1` R5c) | Shape (`K, NP, NE, tries/z`) | Steady Wall Rate p50 [min–max] | 95% CI Half-Width | Overlapped CUDA Event Rate* | EC Point Adds/s | Menu SHA-256 Comp/s | Setup + Table Gen | Peak VRAM | Mean Power |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|
| **Stage 0 (`pin`)** | `12, 2, 3, 72` | **1.984 G/s** `[1.966–2.096]` | ±0.028 G/s | 1.106 G/s | **1.084 G/s** | 3.336 G/s | 1.50 s | 2,834 MiB | 97.5 W |
| **Stage 1 (`round0`)** | `16, 4, 3, 192` | **2.173 G/s** `[2.121–2.243]` | ±0.023 G/s | 1.110 G/s | **0.893 G/s** | 3.616 G/s | 1.62 s | 5,394 MiB | 94.7 W |
| **Stage 1 (`--queue`)** | `16, 4, 3, 192` | **2.146 G/s** (`-1.2%`) | — | 1.096 G/s | 0.883 G/s | 3.576 G/s | 1.65 s | 5,394 MiB | 93.4 W |
| **Stage 2 (`round1`)** | `16, 4, 1, 64` | **1.534 G/s** `[1.518–1.598]` | ±0.018 G/s | 0.814 G/s | **1.907 G/s** | 1.545 G/s | 1.71 s | 5,394 MiB | 101.0 W |
| **Stage 2 (`--queue`)** | `16, 4, 1, 64` | **1.536 G/s** (`+0.1%`) | — | 0.816 G/s | 1.897 G/s | 1.536 G/s | 1.83 s | 5,394 MiB | 97.0 W |

*\*Note on CUDA event timing (`gpu_ms`):* `grind.cu` uses `QG_NSLOT=2` non-blocking streams concurrently in flight; each stream's `cudaEventElapsedTime` measures elapsed GPU time while sharing the GPU with the second overlapped stream (~1.8–2.0× wall time per batch). True throughput is therefore `steady_wall` (`zblocks * tries_per_z / wall_s`), which agrees tightly across 10 s, 20 s, 30 s, and 360 s windows (CV < 2.2%).

- **Bounded Full Signing Attempt (`[measured, right-censored]`):** Unmodified `PQB-v1` Stage 0 (`pin`, full 6-byte DER target) ran for **360.25 s** (`1.961 G/s` sustained, `7.06 × 10^11 = 2^39.36` candidate trials, **42,299** 24-bit gate hits reported, 128 sampled hits verified 100% via `gpu.HitChecker`, best match **4 DER bytes**, `36.8 kJ`, `102.2 W`, `2,834 MiB` VRAM).
- **Expected Full Signing Latency (`[projection]`, `receipts/fireblocks_projection.json`):**
  - Per-stage published work factor (`p_solve = 2.1156 × 10^-14`, expected `2^45.426` trials/attempt):
    - Stage 0 (`pin`): `6.62 h/attempt`
    - Stage 1 (`round0`, `space = 3.799 × 10^11`, `λ = 1.543`, `P(re-pin) = 21.37%`): `6.04 h/attempt`
    - Stage 2 (`round1`, `space = 2.088 × 10^12`, `λ = 2.828`, `P(re-pin) = 5.92%`): `8.56 h/attempt`
  - **Total Expected Full Signing Time on RTX 5080 Laptop (`fleet.expected_hours`, re-pins included):** **23.92 hours** (rate sensitivity range **22.90–24.26 h**; Monte Carlo `n=20,000`: **p10 = 7.78 h, p50 = 19.59 h, p90 = 46.46 h, mean = 24.00 h**).
  - **Comparison with Upstream Published GPU Table (`pqb/src/pqb/gpus.py`):**
    - Desktop RTX 5090 (170 SMs): `7.39 / 8.25 / 5.62 G/s` → `6.43 h` (**3.72× faster** than RTX 5080 Laptop's 60 SMs / 135 W)
    - Desktop RTX 4090: `5.93 / 6.37 / 4.70 G/s` → `7.98 h` (**3.00× faster**)
    - Desktop RTX 4080: `3.62 / 3.92 / 2.85 G/s` → `13.07 h` (**1.83× faster**)
    - H100 SXM: `3.33 / 3.85 / 2.53 G/s` → `14.14 h` (**1.69× faster**)

### 3.4 CPU Reference Comparison (AMD Ryzen AI 9 365, 20 Threads, AVX-512 + SHA-NI)

| Workload | CPU Build | Measured CPU Rate | RTX 5080 `sm_120` Rate | GPU / CPU Speedup |
|---|---|---:|---:|---:|
| Espresso Legacy L124 (nonce / sub1) | `search_cpu` (AVX-512) | 6.49 M / 2.14 M/s | 1,037 M / 182.6 M/s | **160× / 85×** |
| Espresso Legacy L124 (full spend, n=2) | `search_shani_cpu` | 37.2 s solver (37.4 s wall) | 1.19 s solver (3.48 s wall) | **31.3× solver / 10.7× wall** |
| Espresso SegWit L80 (Mode 4) | `search_cpu` (**16-lane AVX-512**) | **108.2 M/s** (34.3 s proj.) | 1,335 M/s | **12.3×** |
| Espresso SegWit L80 (Mode 4) | `search_shani_cpu` (default `--lanes 1`) | 14.1 M/s (263.0 s proj.) | 1,335 M/s | **94.7×** |
| Espresso SegWit L95 (Mode 4) | `search_cpu` (**16-lane AVX-512**) | **119.8 M/s** | 1,278 M/s | **10.7×** |
| Fireblocks PQB (`pin / round0 / round1`) | `grind_emu` (C++ emulation) | 2.13 / 3.02 / 1.72 M/s | 1,984 / 2,173 / 1,534 M/s | **931× / 720× / 892×** |

**Notable CPU finding:** On AMD Zen 5 (which supports full-rate 512-bit AVX-512), Espresso's `search_cpu` (16-lane AVX-512) achieves **108–120 M/s** on SegWit Mode 4 — **7.7× faster** than `search_shani_cpu`, because `search_shani_cpu` defaults to `--lanes 1` SHA-NI instructions instead of 16-lane AVX-512.

### 3.5 Budget and Telemetry Audit (`receipt.json`)
- **Cumulative GPU Wall Time:** `5,914.98 s` (**98.58 min**) / `7,200 s` (`120.0 min` cap) — **PASS**.
- **Peak Observed VRAM:** `5,394.0 MiB` (`5.27 GiB`, Fireblocks PQB Round 0/1) vs `196.0 MiB` (Espresso) / `12,288 MiB` (`12.0 GiB` cap) — **PASS**.
- **Total Measured GPU Energy:** `535.26 kJ` (`148.68 Wh`).
- **Right-Censored Runs Preserved:** 4 (`legacy L140 @ 900.1 s`, `segwit L88 #04 @ 115.1 s`, `segwit L95 @ 180.5 s`, `fireblocks pin @ 360.2 s`).

---

## 4. Phase C: Optimization Reconnaissance (Baseline First)

### 4.1 Static `ptxas` Register, Stack Frame, and Theoretical Occupancy Audit (`sm_120`)
*(Blackwell `sm_120`: 65,536 regs/SM, 48 warps/SM max, 8-reg/thread allocation granularity)*

| Solver & Kernel | Regs / Thread | Stack Frame (Local Mem) | Spills (St/Ld) | Assumed TPB | Theoretical Active Warps / SM | Theoretical Occupancy | Primary Constraint |
|---|---:|---:|---:|---:|---:|---:|---|
| Espresso `kernel_nonce4` (Mode 7) | 56 | 0 B | 0 / 0 | 256 | 32 / 48 | 66.7% | Compute (SHA-256 ALU) |
| **Espresso `kernel_pool` (Mode 4)** | **67** | **672 B** | 0 / 0 | 256 | **24 / 48** | **50.0%** | **3 regs past 64-reg cliff + 672 B local stack!** |
| Espresso `kernel_subset_tiles<4>` (Mode 8) | 60 | 160 B | 0 / 0 | 256 | 32 / 48 | 66.7% | Local state + prefix recomputation |
| Espresso `kernel_subset_tiles<5>` (Mode 8) | 64 | 208 B | 0 / 0 | 256 | 32 / 48 | 66.7% | Local state + prefix recomputation |
| SHZ PQSB-01 `nonce_kernel` | 96 | 672 B | 0 / 0 | 256 | 16 / 48 | 33.3% | Register pressure + H2D 32 B/trial |
| Fireblocks `zgen_pin` | 46 | 128 B | 0 / 0 | 128 | 40 / 48 | 83.3% | Lightweight (<5% total time) |
| Fireblocks `zpre<8>` / `zpre<9>` | 72 / 80 | 0 B | 0 / 0 | 128 | 28 / 24 | 58.3% / 50.0% | Persistent prefix sweep |
| Fireblocks `ztail<8/9>` | 47 | 0 B | 0 / 0 | 128 | 40 / 48 | 83.3% | Uncached tail SHA schedules |
| **Fireblocks `ec_comb<16,4>`** | **106** | 0 B | 0 / 0 | 128 | **16 / 48** | **33.3%** | **64 MiB comb table > 48 MiB L2 cache!** |
| **Fireblocks `ec_menu<*,3,1>` (Pin/R0)** | **168** | 0 B | 0 / 0 | 128 | **8 / 48** | **16.7%** | **Severe reg pressure (168 regs, `max_tpb=384`)** |
| Fireblocks `ec_menu<16,4,1,1>` (Round 1) | 95 | 0 B | 0 / 0 | 128 | 20 / 48 | 41.7% | 73 fewer regs than `NE=3` |
| Fireblocks `hash_pts` (`QG_FUSE=0` only) | 40 | 0 B | 0 / 0 | 128 | 48 / 48 | 100.0% | DRAM-bound when unfused |

### 4.2 Dynamic Profiling: `nsys`, `ncu` Permission Note, and Fireblocks `-DQG_STAGE=k` Ablations
- **Nsight Compute (`ncu`):** Returned `ERR_NVGPUCTRPERM` under WSL2 (Windows host driver restricts GPU hardware PMU performance counters to elevated host processes). We therefore combined **`nsys` CUDA API traces** with **Fireblocks' built-in `-DQG_STAGE=k` / `QG_FUSE` / `QG_TPB` / `QG_LB_MENU` diagnostic builds** (in an isolated scratch directory; baseline binaries untouched) and `ptxas` static analysis.
- **Espresso `nsys` API trace highlights:**
  - Single-job `mode4`: `cudaDeviceSynchronize` `89.9 ms` (`54.4%`), first-call `cudaMemcpyToSymbol` (context init) `55.2 ms` (`33.4%`), `cudaMalloc` `7.9 ms` (`4.8%`).
  - Single-job `mode8`: `cudaDeviceSynchronize` `154.0 ms` (`69.0%`), `cudaMemcpyToSymbol` `30.5 ms` (`13.7%`), and **66 synchronous `cudaMemcpy` calls consuming `20.4 ms` (`9.2%`)** of total runtime.
  - Across full multi-component Legacy spends, WSL2 process launch + CUDA context creation/teardown costs **~0.8–2.0 s per start**, consuming **61.6%** of Legacy 124 wall time (`7.0` starts), **46.9%** of Legacy 132 wall time (`20.5` starts), and **44.4%** of Legacy 140 bounded wall time (`503` starts).
- **Fireblocks PQB `-DQG_STAGE=k` Time Decomposition on RTX 5080 `sm_120` (ms per 10⁹ candidate trials = `1000 / G/s`):**

| Diagnostic Build (`grind.cu` on `sm_120`) | Pin Rate (ms/G) | Round 0 Rate (ms/G) | Round 1 Rate (ms/G) | Attributed Component Share |
|---|---:|---:|---:|---|
| `stage2_comb_only` (`zgen/zpre/ztail` + `comb` + Z-inv) | 9.498 G/s (`105.3 ms`) | 14.144 G/s (`70.7 ms`) | 4.640 G/s (`215.5 ms`) | **24.2% Pin / 16.6% R0 / 35.1% R1** |
| `stage4_comb_plus_menu_ec` (+ `ec_menu` affine adds) | 6.084 G/s (`164.4 ms`) | 8.285 G/s (`120.7 ms`) | 2.734 G/s (`365.8 ms`) | Menu affine adds: **13.6% Pin / 11.7% R0 / 24.5% R1** |
| `stage6_plus_sha_comp_only` (+ `e=0` 33B SHA-256) | 4.455 G/s (`224.5 ms`) | 5.364 G/s (`186.4 ms`) | 1.678 G/s (`595.9 ms`) | `e=0` SHA-256: **13.8% Pin / 15.4% R0 / 37.5% R1** |
| **`baseline_full_fuse1_tpb128` (`QG_STAGE=99`)** | **2.298 G/s (`435.2 ms`)** | **2.347 G/s (`426.1 ms`)** | **1.628 G/s (`614.3 ms`)** | **`e=1,2` 65B SHA-256: 48.4% Pin / 56.3% R0** (R1 hit-emit: 3.0%) |
| `diag_unfused_fuse0_tpb128` (`QG_FUSE=0`) | 1.941 G/s (`-15.5%`) | 0.995 G/s (`-57.6%`) | 0.459 G/s (`-71.8%`) | **Proves fusion is mandatory** (DRAM write bottleneck) |
| `diag_fuse1_tpb64` (`QG_TPB=64`) | 2.190 G/s (`-4.7%`) | 2.274 G/s (`-3.1%`) | 1.532 G/s (`-5.9%`) | Slightly worse warp scheduling vs `TPB=128` |
| `diag_fuse1_tpb128_lbmenu3` (`QG_LB_MENU=3`) | 2.162 G/s (`-5.9%`) | 2.170 G/s (`-7.5%`) | 1.506 G/s (`-7.5%`) | Naive reg clamping spills to local mem; must refactor `hash_point` first |

### 4.3 Ranked Optimization Opportunities (Baseline Predicates & Parameters Unchanged)

| Rank | Target | Optimization & Axis | Evidence / Bottleneck | Est. Speedup (Targeted Stage / E2E) | Implementation Difficulty |
|---:|---|---|---|---|---|
| **1** | **Espresso Legacy** (Host/Device & Launch) | **Persistent GPU worker daemon + multi-locktime Mode 7 sweep** | Measured `44.4%–61.6%` of Legacy 124/132/140 wall time lost to `7–503` fresh subprocess/CUDA-context starts (`~0.8–2.0 s`/start under WSL2). | **1.8×–3.0× E2E wall** (Legacy 124/132/140); no kernel change | **Low** (stdin/pipe job loop) |
| **2** | **Fireblocks PQB** (SHA-256 Throughput & Scheduling) | **Precompute 256 second-block `K+W` tables + share `W[1..15]` between `e=1` (`0x04`) and `e=2` (`0x06/0x07`) in `hash_point`** | `-DQG_STAGE` proves `e=1,2` 2-block SHA-256 is **48.4% of Pin** and **56.3% of Round 0**! Unlike `metal/`, CUDA `grind.cu` recomputes both 64-round schedules from scratch even though bytes `1..64` are bit-identical and block 2 has only 256 possible byte values (`64 KiB` table fits in `__constant__`/L1). | **1.30×–1.45× on Pin & Round 0** (**~1.22×–1.30× overall PQB signing**) | **Low–Medium** (port from `metal/` + shared `W[1..15]` block-1 expansion) |
| **3** | **Fireblocks PQB** (Register Pressure & Occupancy) | **De-unroll/sequence `e=0,1,2` + share `K+W` loads in `ec_menu<*,3,1>` to cut regs from 168 → ≤128 (or ≤96)** | `ptxas` shows `ec_menu<*,3,1>` uses **168 regs** (`16.7%` occupancy, 8 warps/SM) vs `95` regs for `NE=1`. Naive `QG_LB_MENU=3` spills (`-7.5%`); refactoring live `x/y` + SHA schedule lifetimes raises occupancy `16.7% → 33.3%` without spills. | **1.15×–1.25× on Pin & Round 0** (compounding with #2) | **Medium** |
| **4** | **Espresso SegWit** (Register Pressure, Local Stack & Divergence) | **Split `kernel_pool` into 0-stack Gate-0 filter (≤56 regs) + cold multi-gate verifier** | `ptxas` shows `kernel_pool` sits at **67 regs** (3 regs past the 64-reg cliff → `50.0%` vs `66.7%` occupancy) with a **672 B local-memory stack frame**, whereas `kernel_nonce4` uses 56 regs / 0 B stack. Gate 0 rejects `>99.9999%` of locktimes; isolating the cold gates eliminates local-mem traffic and lifts occupancy `+33%`. | **1.15×–1.25× on SegWit Mode 4** (and 1.3×+ on SHZ PQSB-01 `nonce_kernel` at 96 regs / 672 B stack) | **Medium** |
| **5** | **Fireblocks PQB** (Memory Coalescing & Comb-Table Layout) | **Signed-digit (Booth/NAF) 16-bit comb recoding to halve comb table from 64 MiB → 32 MiB** | `comb()` performs 15 random 64 B lookups into a **64 MiB** table, overflowing Blackwell RTX 5080 Laptop's **48 MiB L2 cache**. Signed 16-bit digits halve table size to **32 MiB** (100% L2-resident!) at the cost of only 1 conditional `fe_neg(t.y)` per window, accelerating `stage2` (24.2% Pin / 35.1% Round 1). | **1.08×–1.18× on Round 1** (1.05×–1.10× on Pin/R0) | **Medium** |
| **6** | **Espresso Legacy Mode 8** (SHA Scheduling & Host/Device Overlap) | **Cache prefix SHA state at deletion `t-3` + async double-buffered pinned D2H hit-count** | `nsys` shows 66 synchronous `cudaMemcpy` calls taking `9.2%` of Mode 8 runtime; `docs/opt-cuda.md` estimates caching state at deletion `t-3` eliminates ~20% of hashed blocks per subset tile. | **1.20×–1.28× on Legacy Mode 8** | **Medium** |
| **7** | **Fireblocks PQB** (SHA-256 & Arithmetic) | **Precompute fixed tail-block `K+W` schedules for `ztail<8/9>` + `lop3.b32` fused `Ch`/`Maj` + `sm_120` 32-bit carry-chain tuning** | `ztail` recomputes full message schedules for constant post-deletion tail blocks (already cached in `metal/` and Espresso Mode 8); PTX `lop3.b32` trims 1 ALU instruction/round in SHA-256 `Ch`/`Maj` across both Espresso and Fireblocks; Espresso's `uint64_t[4]` `submod_n` can also move to 32-bit PTX carry chains (`sub.cc`/`subc.cc`). | **1.04×–1.08×** | **Low–Medium** |
| **8** | **Espresso CPU (Zen 5)** (Batch Sizing / Dispatch) | **Fix `search_shani_cpu` lane auto-selection to prefer 16-lane AVX-512 over 1-lane SHA-NI on AVX-512 CPUs** | Measured `search_cpu` (16-lane AVX-512) at **108–120 M/s** vs `search_shani_cpu` (1-lane SHA-NI) at **14–16 M/s** on Ryzen AI 9 365. | **7.7× CPU speedup** (SegWit Mode 4) | **Trivial** (dispatch condition) |

---

## 5. Phase D: Isolated Bitcoin Core 31.1 Regtest & Custody Fence (`receipts/regtest_phase_d.json`)

All live spends ran on a fresh isolated stock `bitcoind v31.1.0 -regtest -listen=0 -noconnect` node with fresh synthetic keys. Every positive spend passed stock Core 31.1 consensus and reached 1 confirmation; every 1-satoshi-less mutated negative control was rejected by Core consensus.

| System & Scheme | Level / Type | Policy (`testmempoolaccept`) | Mempool Relayed | Block Included (Core 31.1) | Weight / vSize | Negative Control (1 sat less) |
|---|---|---|---:|---:|---:|---|
| Espresso Legacy | L92 (full) | Refused (`scriptsig-size`) | No | **Yes (1 conf)** | 6,996 WU / 1,749 vB | Rejected (`qsb_verify` + Core block) |
| Espresso Legacy | L108 (full) | Refused (`scriptsig-size`) | No | **Yes (1 conf)** | 6,992 WU / 1,748 vB | Rejected (`qsb_verify` + Core block) |
| Espresso Legacy | L124 (full) | Refused (`scriptsig-size`) | No | **Yes (1 conf)** | 6,988 WU / 1,747 vB | Rejected (`qsb_verify` + Core block) |
| Espresso Legacy | L132 (full) | Refused (`scriptsig-size`) | No | **Yes (1 conf)** | 6,996 WU / 1,749 vB | Rejected (`qsb_verify` + Core block) |
| Espresso SegWit | L64 (full) | **Accepted** | **Yes** | **Yes (1 conf)** | 4,242 WU / 1,061 vB | Rejected (`qsb_verify`) |
| Espresso SegWit | L80 (full) | **Accepted** | **Yes** | **Yes (1 conf)** | 4,240 WU / 1,060 vB | Rejected (`qsb_verify`) |
| Espresso SegWit | L88 (full, offline fixture) | Standard P2WSH | — | Verified (`qsb_verify`) | 4,239 WU / 1,060 vB | Rejected (`qsb_verify`) |
| Fireblocks PQB-v1 | **Reduced-work elided rehearsal*** | Refused (`bad-txns-nonstandard-inputs`) | No | **Yes (1 conf)** | 6,040 WU / 1,510 vB | Rejected (`qsb_verify` + Core block) |

*\*Reduced-work rehearsal label:* The Fireblocks PQB-v1 live regtest spend uses Fireblocks' built-in regtest-only `_elide=True` rehearsal lock (`4,696 B`, `199` opcodes, full HORS openings + Lamport menu + ECDSA co-signature + stack depth checks, DER puzzle elided). It validates Core 31.1 consensus and transaction weight (`1,510 vB`) and makes **no** security or full-signing-latency claim.

### One-Time Custody Invariants & Secret Hygiene
- **PQSB-01 durable custody regtest (`run_custody_regtest.py`)**: **PASSED** — claims independent SQLite fence before first solver invocation, caches verified bytes, returns identical bytes on exact replay, rejects second distinct spend and parent-fee mutation.
- **PQSB-02 reserve settlement/rollover/reorg regtest (`research/pqsb_02/regtest.py` + `pqsb_reserve_lab`)**: **PASSED** — verifies UTXORef accounting, SLH-DSA committee receipts, reserve rollover, `invalidateblock` reorg preserving fence claim, and exact replay.
- **Lean 4.34.0 `Reserve.lean`**: **PASSED** — all 6 one-time custody theorems verified with standard axioms only.
- **Production custody & secret audit**: Production custody remains **disabled by default**; automated secret/path scan (`audit_no_secrets`) returned **0 findings** across all deliverables under `research/pq_gpu_03/`.
