# LIGHTNINGER-PQ-02 — WHIR Proving Economics & Distributed Qualification

**Status:** Research Qualification Complete (`production_ready = false`, `custody_authorized = false`, `bitvm3_onchain_verified = false`)  
**Research Branch:** `research/lightninger-pq-02-proving-economics`  
**Pinned `LIGHTNINGER-PQ-01` Baseline:** [`72390d4004d141d9fa4d2bf202cbd76fea62317c`](https://github.com/patrickdugan/SatsHedgeZero/blob/72390d4004d141d9fa4d2bf202cbd76fea62317c/docs/LIGHTNINGER_PQ_01_QUALIFICATION.md)  
**Pinned Untouched `main` Baseline:** `9e96ed39a5e96ffdb0e067a49f6c3435b56753d0`  
**Pinned GPU Reference (`shz-whir-cuda` RTX 5080 Blackwell):** `c6e99c5a7e58848400b8e930a44ae4b9fc8ebf92`  
**Predicate Preservation Check:** `git diff 72390d40 -- research/lightninger_pq_01/ crates/ bins/ ui/ formal/ Cargo.toml Cargo.lock` is **100% empty** — zero changes to PQ-01's settlement predicate, authorization predicate, oracle predicate, Bitcoin settlement predicate, or R1CS constraints (`pq01_predicates_modified = false`).

---

## 1. Executive Summary & Core Empirical Discoveries

1. **Where Wall Time Actually Goes (Cold vs. Warm Attribution):**
   - On the warm steady-state `K = 1` path (`r1_f6_4_p16`, `JohnsonBound`, `L1_interactive = 100.62 b`, `262,231` R1CS constraints, pure CPU `0 MiB` VRAM), **WHIR proof computation accounts for `93.5%`** of end-to-end off-chain time (`2,359.4 ms` p50 in clean back-to-back `S1`; `2,625.1 ms` at the `10T` physical-core sweet spot; up to `4,882.1 ms` p50 under interleaved host thermal/cold-process load). Witness construction is `3.2%` (`79.9 ms` p50), serialization + IPC transfer is `0.4%–3.1%` (`10.6–78.7 ms`), and warm independent verification (`shz-pq02-verifier serve`, pre-authenticated VK) is only **`2.3%` (`59.1 ms` p50 total IPC: `38.2 ms` WHIR + `0.71 ms` 4-predicates + `~20.2 ms` read/JSON/hex/bincode)**.
   - On the **cold path**, **VK authentication (`vk.authenticate()`) dominates `88%–91%`** of independent cold verification (`1,338–2,248 ms` out of `1,476–2,529 ms`), making a persistent warm-VK verifier daemon (`shz-pq02-verifier serve`) **`25x–39x` faster** than cold one-shot CLI verification.
2. **Structural Circuit Cliff Discovery (`87` Constraints Causing `2x` Domain Padding Waste):**
   - Unmodified PQ-01's `K = 1` circuit emits **`262,231` constraints** — literally **`87` constraints (`0.033%`) above `2^18 = 262,144`**, forcing Spartan-WHIR to pad the domain **2× larger** to `2^19 = 524,288` (`49.98%` wasted padding!). The same cliff compounds linearly at `K = 4` (`1,048,924` vs. `2^20 = 1,048,576`, `348` overhang → padded to `2^21`) and `K = 8` (`2,097,848` vs. `2^21 = 2,097,152`, `696` overhang → padded to `2^22`). PQ-01's predicates were strictly preserved unchanged here, but trimming `>= 87` non-security auxiliary constraints in a future audited revision would immediately cut proving time, VK size, and RSS nearly in half with zero security loss.
3. **Bit-Exact CPU vs. GPU Crossover (`ESPQGCSTMTv1`, `967,365` Constraints, `VK_EXACT = true`, No New GPU Lease):**
   - Local RTX 5080 was actively occupied (`12,043 / 16,003 MiB`, `107 W` `sw_power_cap`, 2 queued leases in `vramorama`); per `No new lease`, **`0 MiB` GPU VRAM** was used and our pure-CPU prover was matched **bit-for-bit (`vk_sha256` identical)** against pinned RTX 5080 Blackwell GPU reference receipts (`SatsHedgeZero@c6e99c5a`) across all 3 assurance profiles:
     - **`r1_f6_4_p16` (`L1 = 100.38 b` JohnsonBound, `p16` PoW):** Pure CPU (`8,248 ms` at `16T`, `8,434 ms` at `10T`) is **`1.47x` FASTER than the RTX 5080 GPU reference (`12,098 ms`)** because `2^16` PoW is negligible on CPU while GPU suffers PCIe + un-offloaded CPU `spark_products` + WSL2 overhead!
     - **`r2_f6_4_p24` (`L1 = 92.96 b` JohnsonBound, `p24` PoW):** GPU (`13,645 ms`) is **`3.65x–4.39x` FASTER than CPU (`49,858–59,959 ms`)** because hardware CUDA crushes `2^24` Poseidon2 PoW grinding!
     - **`r2_f6_4_p24_unique` (`L1 = 92.26 b` UniqueDecoding [ACFY24], `p24` PoW):** GPU (`13,814 ms`) is **`4.76x` FASTER than CPU (`65,704 ms`)**!
4. **Serial vs. Parallel Independent vs. Fixed-Size Batch (`N = 8` Same Inputs, Identical `r1_f6_4_p16` Assurance):**
   - **Lowest per-channel latency:** `S1` (`K = 1`, `W = 1`, optimal `10T`) delivers **`2.52 s` p50** per-channel finality (`948 MiB` RSS, `0.390 c/s`), vs. `8.08 s` (`P4`), `9.79 s` (`B4_S1`), `15.82 s` (`B4_P2`), and `16.49 s` (`B8_S1`).
   - **Best single-host parallel `K = 1` throughput:** `P4` (`4 × 4T` OS workers) reaches **`0.477 c/s` (`1.22x` vs. `S1`)** at `3.74 GiB` aggregate RSS (`0.56%` coordinator overhead); pushing to `P8` (`8 × 2T`, `7.47 GiB` RSS) saturates L3/DRAM bandwidth and **regresses to `0.360 c/s` (`0.92x`)**!
   - **Best overall single-host throughput, bandwidth, and verifier efficiency (with ZERO security reduction!):**
     - `B4_K4_W2x8T_P16` (`2 × K = 4` parallel at `r1_f6_4_p16`, `L1 = 100.38 b`): peak **`0.503 c/s` (`1.29x` vs. `S1`)**, `298.1 KB/c` proof (`3.42x` smaller), `21.4 ms/c` warm verify, `0.20%` coordinator overhead.
     - `B8_K8_W1x16T_P16` (`1 × K = 8` batch at `r1_f6_4_p16`, `L1 = 100.36 b`): **`0.485 c/s` (`1.24x` vs. `S1`)**, **`174.3 KB/c` proof (`5.86x` smaller than `K=1` — even smaller than `K=4 p24` `180.8 KB/c` while `4.35x` faster on CPU and `+7.40 b` stronger interactively!)**, and **`12.5 ms/c` warm verify (`79.7 c/s` per single warm verifier daemon!)**.
5. **Bitcoin Custody Boundary Remains Explicitly Unqualified:** `custody_authorized = false`, `bitvm3_onchain_verified = false`, `stock_consensus_verifies_whir_proof = false`, `output_binding_under_ecc_compromise_solved = false`, `whir_poseidon2_meets_128bit_pq_collision_bound = false` (`81.25–81.33 b` BHT quantum `< 128 b`).

---

## 2. Experimental Setup, Hardware Envelope & Methodology

- **Host Machine:** Windows 11 x86_64, AMD Ryzen AI 9 365 (10 physical cores / 20 logical threads, Zen 5, AVX-512 + SHA-NI), 47.1 GiB RAM, Rust `1.99.0` (`stable-x86_64-pc-windows-msvc`, `--release`).
- **Bitcoin Node:** Isolated `Bitcoin Core daemon version v31.1.0 bitcoind` (`-regtest -acceptnonstdtxn=0 -connect=0 -listen=0`).
- **GPU Availability & Lease Discipline:** Live `vramorama` inspection (`ps`, `power`, `leases`) showed the local NVIDIA GeForce RTX 5080 Laptop GPU holding `12,043 / 16,003 MiB` VRAM (`107 W`, `sw_power_cap`) across 2 active leases (`nmc-100m-sft-eval`, `w02-eval-controls-c3`) with 2 additional queued leases (`3f89662d`, `04791425`). Respecting `No new lease`, **zero GPU compute was run (`0 MiB` VRAM)**; CPU-vs-GPU comparisons use bit-exact `vk_sha256`-matched workloads against pinned RTX 5080 Blackwell (`sm_120`, CUDA 12.8) receipts from `SatsHedgeZero@c6e99c5a` executed on this identical physical host.
- **Instrumentation Hygiene:** During initial testing, per-request Windows Peak RSS polling via PowerShell added `~500 ms`/call to hot worker and warm verifier IPC loops. This artifact was eliminated by moving OS `PeakWorkingSet64` reporting to a single out-of-band `STATS` IPC query per worker/verifier after all timed work completes (`0.000 ms` hot-path overhead), and using `shz-pq02-verifier cold`'s internal pre-RSS `wall_ms`.
- **Fixed Synthetic Corpus (`C1..C8`):** `C1..C5` are byte-for-byte identical to `LIGHTNINGER-PQ-01::fixed_synthetic_contracts()`; `C6..C8` add three deterministic inverse BTC/USD contracts (`C6_PERP_20X_LONG_SCALP`, `C7_PERP_3X_SHORT_SWING`, `C8_SATSHEDGE_2X_NEUTRAL`) for matched `N = 8` scaling across `8 × K=1`, `2 × K=4`, and `1 × K=8`.
- **Reproducible Receipts:** [`lightninger_pq_02_proving_economics_receipt.json`](../research/lightninger_pq_02/receipts/lightninger_pq_02_proving_economics_receipt.json), [`pq02_scaling_curves.csv`](../research/lightninger_pq_02/receipts/pq02_scaling_curves.csv), [`cold_verifier_profile_C1.json`](../research/lightninger_pq_02/receipts/cold_verifier_profile_C1.json), [`ARTIFACT_MANIFEST.json`](../research/lightninger_pq_02/receipts/ARTIFACT_MANIFEST.json).

---

## 3. Suite 1 — Fine-Grained Cold & Warm Stage Attribution (`K = 1`, `r1_f6_4_p16`)

### 3.1 Cold Path vs. Warm Path Attribution (`ACTUAL_LOCAL_EXECUTION`)

| Pipeline Stage | Warm Steady-State (`S1` Clean `n=8` p50 / p95) | Warm Share (`S1`) | Warm Under Interleaved Host Load (`Suite 1` `n=10` p50 / p95) | Cold Path (`n=5` p50 / p95) | Cold Notes / Dominant Cost |
|---|---:|---:|---:|---:|---|
| **0. Initial PQ Ack** (`ML-DSA-44` 2p + 3/5 oracle) | `4.61 / 27.68 ms` | `0.2%` | `4.61 / 27.68 ms` | `4.61 / 27.68 ms` | Application-layer ack (`12,100 B` PQ sigs) |
| **1. Prover Setup (1× per circuit template)** | `0 ms` (amortized) | `0.0%` | `0 ms` | **`2,176.5 – 3,218.5 ms`** | Generates `28.60 MB` VK (`vk_write = 41.4 ms`) |
| **2. Witness Construction** (`build_settlement_batch_r1cs`) | **`79.9 / 111.7 ms`** | **`3.2%`** | `136.5 / 339.7 ms` | `79.9 – 136.5 ms` | Exact `shz-margin` payoff + 470 B SHA-256 R1CS (`262,231` cons) |
| **3. WHIR Proof Computation** (`pk.prove`, CPU) | **`2,359.4 / 2,561.9 ms`** | **`93.5%`** | `4,882.1 / 8,584.2 ms` | `2,359.4 – 4,882.1 ms` | Dominant compute (`524,288` padded cons; `948 MiB` RSS) |
| **4. Serialization & Transfer** (`bincode` + `SHZW01` + JSON + disk) | **`10.6 / 21.0 ms`** (prover) + `~20.2 ms` (verifier decode) | **`1.2%`** | `78.7 / 156.6 ms` (full round-trip) | `~36.0 ms` (`bundle_read 7.2` + `parse 3.1` + `hex 22.5` + `bincode 3.3`) | `1,020.7 KB` `SHZW01` binary (`2,125 KB` hex JSON) |
| **5. Independent Verification (`shz-pq02-verifier`, `0` CUDA DLLs)** | **`59.1 / 91.9 ms`** IPC total (`38.2 ms` WHIR + `0.71 ms` 4-predicates + `~20.2 ms` decode) | **`2.3%`** | `124.4 / 224.4 ms` IPC (`65.6 ms` WHIR + `1.12 ms` 4-predicates) | **`1,475.9 – 2,521.9 ms`** (`vk_auth = 1,338–2,219 ms` = **`88%–91%`**; `vk_read = 18.1 ms`; `vk_deser = 54.4 ms`; `gate = 0.40 ms`; `whir = 44.8–59.6 ms`) | Cold path is **90% `vk.authenticate()`**; warm daemon (`280 MiB` RSS) pays `vk_auth` **1×** (`1.23–2.03 s` startup) |
| **Off-Chain End-to-End Finality (Stages 0–5)** | **`2,524.6 / 2,716.4 ms`** | `100%` | `~5,190 ms` (interleaved load) | **`~6.18 – 9.00 s`** (incl. 1× cold setup + cold VK auth) | Separate from Bitcoin L1 finality |
| **6. Bitcoin L1 Settlement (Isolated Core 31.1 Regtest)** | `516.0 / 580.2 ms` regtest (`217.0 ms` assertion + `299.1 ms` CSV(6) payout) | Separate L1 layer | Same | Same | **Regtest mining only** — mainnet `CSV(6)` adds `~60 min`; **custody unqualified (`custody_authorized = false`)** |

### 3.2 Circuit Padding Cliff Diagnosis (Preserved Unchanged)

| Relation | Batch `K` | Actual Constraints | Previous `2^m` | Overhang Above `2^m` | Padded Domain `2^(m+1)` | Padding Waste | VK Size | Prover RSS (`W=1`) |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| `shz/pq-proof-settlement-k1/v1` | `1` | `262,231` | `262,144` (`2^18`) | **`+87` (`0.033%`)** | `524,288` (`2^19`) | **`49.98%`** | `28.60 MB` | `948 MiB` |
| `shz/pq-proof-settlement-k4/v1` | `4` | `1,048,924` | `1,048,576` (`2^20`) | **`+348` (`0.033%`)** | `2,097,152` (`2^21`) | **`49.98%`** | `114.38 MB` | `3,718 MiB` |
| `shz/pq-proof-settlement-k8/v1` | `8` | `2,097,848` | `2,097,152` (`2^21`) | **`+696` (`0.033%`)** | `4,194,304` (`2^22`) | **`49.98%`** | `228.75 MB` | `7,269 MiB` |

*Engineering takeaway:* Keeping `LIGHTNINGER-PQ-01`'s predicate bit-exact reveals that eliminating just `>= 87` non-semantic helper constraints per contract in a future audited revision drops every single `K = 1, 4, 8` circuit across a power-of-two boundary (`2^19 -> 2^18`, `2^21 -> 2^20`, `2^22 -> 2^21`), projecting **`~1.8x–2.0x` lower CPU proving time, VK size, and RAM** with zero security compromise.

### 3.3 Prover Thread Strong-Scaling Curve (`K = 1`, `r1_f6_4_p16`, AMD Ryzen AI 9 365 10C/20T)

| `RAYON_NUM_THREADS` | Setup (ms) | Witness Mean (ms) | Prove Mean (ms) | Speedup vs. `1T` | Parallel Efficiency | Worker Peak RSS (MiB) |
|---:|---:|---:|---:|---:|---:|---:|
| `1` | `6,472.9` | `96.6` | `16,387.7` | `1.00x` | `100.0%` | `933.9` |
| `2` | `4,064.2` | `93.5` | `8,730.0` | `1.88x` | **`93.9%`** | `934.8` |
| `4` | `3,223.7` | `90.3` | `4,627.8` | `3.54x` | **`88.5%`** | `935.7` |
| `8` | `2,700.8` | `124.4` | `3,429.7` | `4.78x` | `59.7%` | `936.7` |
| **`10` (physical core peak)** | `2,611.2` | `149.4` | **`2,625.1`** | **`6.24x`** | **`62.4%`** | `937.9` |
| `16` (SMT oversubscribed) | `2,491.6` | `82.7` | `2,951.7` | `5.55x` | `34.7%` | `938.8` |

```mermaid
xychart-beta
    title "K=1 r1_f6_4_p16 CPU Prover Strong Scaling (Speedup vs 1T)"
    x-axis "Rayon Threads" [1, 2, 4, 8, 10, 16]
    y-axis "Measured Speedup (x)" 0 --> 7
    line [1.00, 1.88, 3.54, 4.78, 6.24, 5.55]
```

*Takeaway:* Peak single-proof latency occurs at **`10T`** (exact physical core count: `2,625 ms`, `6.24x`), while `16T` SMT slightly degrades single-proof latency (`2,952 ms`) due to L1/L2 cache contention. Meanwhile `4T` achieves **`88.5%` parallel efficiency**, explaining why multi-worker partitioning (`P4`: `4 × 4T`) beats single-worker `16T` on throughput.

### 3.4 Separate `K = 1` Assurance-Tradeoff Arms (`ACTUAL_LOCAL_EXECUTION`)

| Profile | Soundness Regime | Layer-1 Interactive (0 PoW) | Layer-2 ROM + PoW | Layer-3 Quantum BHT | Prove Mean (`16T` CPU) | Warm Verify IPC (`WHIR` only) | Cold Verify Wall (`vk_auth`) | Proof Bytes | Assurance Delta vs. Primary |
|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| **`r1_f6_4_p16` (Primary)** | `JohnsonBound` (Bordage et al. CCC'26) | **`100.62 b`** | `113.92 b` (`p16`) | `81.33 b` (`<128b PQ`) | **`2,359–2,952 ms`** | `59.1 ms` (`38.2 ms`) | `1,476–2,522 ms` | `1,020.4 KB` | Primary baseline (`>=100b` interactive) |
| **`r2_f6_4_p24` (Separate Arm)** | `JohnsonBound` | **`93.11 b`** (`-7.51 b`) | `114.08 b` (`p24`) | `81.33 b` (`<128b PQ`) | `42,573.8 ms` (`~14.4x` slower) | **`36.9 ms`** (`23.6 ms`) | `2,579.1 ms` (`2,451 ms`) | **`614.0 KB`** (`-39.8%`) | Trades `-7.51 b` Layer-1 interactive into `2^24` ROM PoW |
| **`r2_f6_4_p24_unique` (Separate Arm)** | **`UniqueDecoding`** (ACFY24) | **`92.47 b`** (`-8.15 b`) | **`116.47 b`** (`p24`) | `81.33 b` (`<128b PQ`) | `48,035.3 ms` (`~16.3x` slower) | `54.5 ms` (`36.3 ms`) | `1,992.2 ms` (`1,864 ms`) | `972.8 KB` | Stronger algebraic theorem (no Johnson hypothesis) |

---

## 4. Suite 2 — Bit-Exact CPU Prover vs. Pinned RTX 5080 GPU Reference (`No New Lease`)

Both backends executed the **exact same canonical 2,383-byte `ESPQGCSTMTv1` synthetic workload** (`canonical_shz_pqgc05.bin`, `sha256 = 8587073cf5f714d6a3353f23e152f4687df5bc644eb99551d8bda4563ad361a3`, `30` SHA-256 blocks, **`967,365` R1CS constraints**, `942,275` vars, `5,297,022` nonzeros, `105.94 MB` VK) with **verified bit-exact `vk_sha256` equality (`VK_EXACT = true`)** and equivalent assurance parameters on the same physical host class (AMD Ryzen AI 9 365 vs. pinned RTX 5080 Blackwell `sm_120` CUDA 12.8 at `SatsHedgeZero@c6e99c5a`).

| Profile & Assurance Regime | Bit-Exact `vk_sha256` Match | CPU Prove Median (`ACTUAL`, `0 MiB` VRAM) | GPU Ref Prove Median (`PINNED REF c6e99c5a`) | GPU Speedup Over CPU | CPU Setup / RSS | GPU Ref Setup / RSS / VRAM | Warm CPU Verify (CPU Run / GPU Ref) | Proof Bytes |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **`r1_f6_4_p16`** (`JohnsonBound`, `L1=100.38b`, `L2=113.66b`, `10T`) | **`true`** (`45a20fa9...`) | **`8,433.7 ms`** | `12,097.8 ms` | **`0.70x`** (**CPU `1.43x` faster!**) | `6,291 ms` / `3,611 MiB` | `21,599 ms` / `3,219 MiB` / `581 MiB` | `51.8 ms` / `40.8 ms` | `1,194.8 KB` |
| **`r1_f6_4_p16`** (`JohnsonBound`, `L1=100.38b`, `L2=113.66b`, `16T`) | **`true`** (`45a20fa9...`) | **`8,247.7 ms`** | `12,097.8 ms` | **`0.68x`** (**CPU `1.47x` faster!**) | `6,451 ms` / `3,614 MiB` | `21,599 ms` / `3,219 MiB` / `581 MiB` | `46.2 ms` / `40.8 ms` | `1,191.1 KB` |
| **`r2_f6_4_p24`** (`JohnsonBound`, `L1=92.96b`, `L2=113.74b`, `10T`) | **`true`** (`a9c2ca5c...`) | `49,857.7 ms` | **`13,644.6 ms`** | **`3.65x`** (GPU wins) | `7,431 ms` / `4,337 MiB` | `23,054 ms` / `3,951 MiB` / `1,159 MiB` | `36.9 ms` / `47.5 ms` | `724.5 KB` |
| **`r2_f6_4_p24`** (`JohnsonBound`, `L1=92.96b`, `L2=113.74b`, `16T`) | **`true`** (`a9c2ca5c...`) | `59,959.4 ms` | **`13,644.6 ms`** | **`4.39x`** (GPU wins) | `6,396 ms` / `4,350 MiB` | `23,054 ms` / `3,951 MiB` / `1,159 MiB` | `39.2 ms` / `47.5 ms` | `722.8 KB` |
| **`r2_f6_4_p24_unique`** (`UniqueDecoding`, `L1=92.26b`, `L2=116.26b`, `16T`) | **`true`** (`68703f51...`) | `65,703.8 ms` | **`13,813.7 ms`** | **`4.76x`** (GPU wins) | `7,369 ms` / `4,342 MiB` | `23,556 ms` / `3,932 MiB` / `1,159 MiB` | `50.3 ms` / `50.5 ms` | `1,243.2 KB` |

### Why CPU Beats GPU on `p16` While GPU Crushes CPU on `p24`
- **`p16` (`2^16 = 65,536` PoW trials/round):** Trivial on AVX-512 Zen 5 CPU (`< 20 ms`/round), so CPU proving stays purely compute-bound (`8.25 s`) with zero PCIe transfer overhead. In `shz-whir-cuda@c6e99c5a`, un-offloaded CPU `spark_products` (`~5.5 s`) + host-device marshaling + WSL2 driver overhead push total GPU latency to `12.10 s`.
- **`p24` (`2^24 = 16.78M` PoW trials/round across ~29 steps):** CPU PoW grinding explodes to `~41–57 s` of pure Poseidon2 hashing (and SMT `16T` even slightly worsens `p24` variance vs. `10T`!), whereas RTX 5080 Blackwell's CUDA PoW kernel finishes `2^24` grinding in milliseconds — keeping total GPU prove latency flat at **`13.64–13.81 s` (`3.65x–4.76x` GPU speedup)**!
- **Constraint-Tier Bracket Cross-Check (`PINNED REF c6e99c5a` vs. `ACTUAL` PQ-02 Settlement):** At `~1.05M` constraints (`PQ-02 K=4`), CPU `r1_f6_4_p16` (`8.17–9.68 s/batch`, `0 MiB` VRAM) matches/beats GPU `V5 M=256 r1_f6_4_p16` (`646k` cons, `13.92 s` GPU, `581 MiB` VRAM), whereas at `r2_f6_4_p24` GPU (`13.16 s` on `646k` cons; `32.87 s` on `1.25M` cons) beats CPU `K=4 p24` (`35.8 s/batch` mean, `71.7 s` for 2 batches) by `~2.5x–3.7x`.

---

## 5. Suite 3 — Serial vs. Parallel Independent vs. Fixed-Size Batch Scaling (`N = 8` Same Inputs)

### 5.1 Measured Single-Host Scaling Matrix (`ACTUAL_LOCAL_EXECUTION`, Exact Same `C1..C8` Inputs)

Full machine-readable table: [`pq02_scaling_curves.csv`](../research/lightninger_pq_02/receipts/pq02_scaling_curves.csv).

| Arm ID | Class / Assurance | `K` × Batches | Workers × Threads | `L1` / `L2` Bits | Cold Pool Setup (ms) | Warm Prove Wall (ms) | Warm Verify Wall (ms) | **E2E Warm Wall (ms)** | **Per-Channel p50 / p95 (ms)** | **E2E Throughput (c/s)** | **Measured Speedup vs. `S1`** | Coord + IO Overhead | Agg. Worker RSS (MiB) | Wire Proof / Contract |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **`S1_K1_W1x16T_P16`** | Primary (`r1_f6_4_p16`) | `1 × 8` | `1 × 16T` | `100.6 / 113.9` | `2,239` | `19,978` | `505.2` | `20,491` | **`2,525 / 2,716`** | `0.390` | `1.00x` | `145.5 ms` (`0.71%`) | **`948`** | `1,020.4 KB` |
| **`P2_K1_W2x8T_P16`** | Primary (`r1_f6_4_p16`) | `1 × 8` | `2 × 8T` | `100.6 / 113.9` | `2,798` | `17,080` | `483.1` | `17,571` | `4,297 / 4,565` | `0.455` | `1.17x` | `86.1 ms` (`0.49%`) | `1,875` | `1,020.4 KB` |
| **`P4_K1_W4x4T_P16`** | Primary (`r1_f6_4_p16`) | `1 × 8` | `4 × 4T` | `100.6 / 113.9` | `4,244` | `16,127` | `627.2` | `16,772` | `8,085 / 8,504` | `0.477` | `1.22x` | `93.1 ms` (`0.56%`) | `3,740` | `1,021.2 KB` |
| **`P8_K1_W8x2T_P16`** | Primary (`r1_f6_4_p16`) | `1 × 8` | `8 × 2T` | `100.6 / 113.9` | `8,936` | `21,581` | `644.7` | `22,235` | `21,235 / 21,656` | `0.360` | `0.92x` *(DRAM cap)* | `26.4 ms` (`0.12%`) | `7,471` | `1,020.8 KB` |
| **`B4_K4_W1x16T_P16`** | Primary (`r1_f6_4_p16`) | `4 × 2` | `1 × 16T` | `100.4 / 113.7` | `11,647` | `19,370` | `204.6` | `19,580` | `9,787 / 9,793` | `0.409` | `1.05x` | `58.8 ms` (`0.30%`) | `3,718` | `297.5 KB` (`-70.8%`) |
| **`B4_K4_W2x8T_P16`** | Primary (`r1_f6_4_p16`) | `4 × 2` | `2 × 8T` | `100.4 / 113.7` | `12,630` | **`15,740`** | `170.8` | **`15,916`** | `15,822 / 15,825` | **`0.503`** | **`1.29x`** | `31.8 ms` (`0.20%`) | `7,429` | `298.1 KB` (`-70.8%`) |
| **`B8_K8_W1x16T_P16`** | Primary (`r1_f6_4_p16`) | `8 × 1` | `1 × 16T` | `100.4 / 113.6` | `20,907` | `16,385` | **`100.4`** | `16,490` | `16,485 / 16,485` | `0.485` | `1.24x` | `37.9 ms` (`0.23%`) | `7,269` | **`174.3 KB`** (`-82.9%`) |
| *`B4_K4_W1x16T_P24`* | *Separate Arm (`p24`)* | `4 × 2` | `1 × 16T` | **`93.0`** / `113.7` | `11,474` | `71,674` | `109.5` | `71,788` | `35,892 / 41,596` | `0.111` | `0.29x` | `63.3 ms` (`0.09%`) | `4,451` | `180.8 KB` |
| *`B4_K4_W1x16T_P24_UNIQ`* | *Separate Arm (`Unique`)* | `4 × 2` | `1 × 16T` | **`92.3`** / `116.3` | `10,999` | `121,237` | `162.8` | `121,405` | `60,700 / 64,986` | `0.066` | `0.17x` | `73.0 ms` (`0.06%`) | `4,452` | `311.7 KB` |

*(Coordinator process RSS remained **`18.5 MiB`** across the entire run; warm verifier daemon RSS was `280 MiB` at `K=1`, `1,103 MiB` at `K=4`, and `2,127 MiB` at `K=8`.)*

```mermaid
xychart-beta
    title "Measured Single-Host Throughput (contracts/sec) at Identical r1_f6_4_p16 Assurance"
    x-axis "Arm" ["S1(1x16T)", "P2(2x8T)", "P4(4x4T)", "P8(8x2T)", "B4(1x16T)", "B4(2x8T)", "B8(1x16T)"]
    y-axis "E2E Throughput (contracts/s)" 0 --> 0.6
    bar [0.390, 0.455, 0.477, 0.360, 0.409, 0.503, 0.485]
```

```mermaid
xychart-beta
    title "Measured Wire Proof Bytes per Contract (KB) at Identical r1_f6_4_p16 Assurance"
    x-axis "Batch Size" ["K=1 (1,020 KB)", "K=4 (298 KB)", "K=8 (174 KB)"]
    y-axis "Envelope Bytes per Contract (KB)" 0 --> 1100
    bar [1020.4, 297.5, 174.3]
```

### 5.2 Multi-Machine Horizontal Scaling Model (`PROJECTION_MULTI_MACHINE` — Explicitly Projected, NOT Measured)

Parameterized strictly from measured single-host throughput (`P4_K1`: `0.496 c/s` prove, `1,033.7 KB/c` incl. PQ auth/oracle, `13.00 c/s` single warm verifier ceiling; `B4_K4`: `0.508 c/s` prove, `310.6 KB/c`, `46.89 c/s` single warm verifier ceiling) with an explicit `1 / (1 + 0.015 log2 M)` coordinator/straggler discount:

| Machines (`M`) | Modeled Coord Eff. | `K=1 P4` Projected (c/s) | `K=1` Egress (Mbps) | `K=1` 100 Mbps WAN Cap (c/s) | `K=1` Single Verifier Ceiling (c/s) | `K=4 B4` Projected (c/s) | `K=4` Egress (Mbps) | `K=4` 100 Mbps WAN Cap (c/s) | `K=4` Single Verifier Ceiling (c/s) |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `1` | `1.000` | `0.50` | `4.1` | `0.50` | `13.00` | `0.51` | `1.3` | `0.51` | `46.89` |
| `2` | `0.985` | `0.98` | `8.1` | `0.98` | `13.00` | `1.00` | `2.5` | `1.00` | `46.89` |
| `4` | `0.971` | `1.93` | `15.9` | `1.93` | `13.00` | `1.97` | `4.9` | `1.97` | `46.89` |
| `8` | `0.957` | `3.80` | `31.4` | `3.80` | `13.00` | `3.89` | `9.7` | `3.89` | `46.89` |
| `16` | `0.943` | `7.49` | `61.9` | `7.49` | `13.00` | `7.67` | `19.1` | `7.67` | `46.89` |
| `32` | `0.930` | `14.77` *(exceeds 1 verifier & 100 Mbps WAN!)* | `122.1` | **`12.09`** *(WAN-capped)* | **`13.00`** *(needs 2 verifiers)* | **`15.13`** *(unthrottled!)* | **`37.6`** | `15.13` | `46.89` |

*Key multi-machine bottleneck finding:* Because `K = 1` emits `~1.03 MB/contract`, a 32-machine cluster hits **both** a 100 Mbps WAN ceiling (`12.09 c/s`) and a single warm CPU verifier ceiling (`13.00 c/s`) at `M ≈ 26–28` machines. By contrast, `K = 4` (`311 KB/c`, `46.89 c/s` verifier ceiling) and `K = 8` (`187 KB/c`, `~79.7 c/s` verifier ceiling) stay completely unthrottled past `M = 32` machines on a single warm verifier and 100 Mbps WAN!

---

## 6. Suite 4 — Independent Verification & Batched Fail-Closed Negative Controls

- **Pure-CPU Verifier Binary (`shz-pq02-verifier`):** `#![forbid(unsafe_code)]`, PE DLL audit confirmed **`0` CUDA DLL imports** (only standard Windows CRT/Kernel32/ntdll/vcruntime).
- **100% Independent Verification Across All Arms:** Every single proof generated across Suites 1, 3, and all 9 scaling arms (`K = 1, 4, 8`) passed independent verification in both persistent warm `shz-pq02-verifier serve` and cold separate-process `shz-pq02-verifier cold`.
- **5/5 Batched Fail-Closed Negative Controls (`BN1..BN5`, on real `K = 4 r1_f6_4_p16` bundle):**
  - `BN1` (`+1/-1` sat tamper in slot #2 `C3`): **REJECTED** (`exit 4`, `44.5 ms`, Predicate 1 `state_validity` net fee allocation mismatch).
  - `BN2` (classical-only downgrade — stripped `ML-DSA-44` sig in slot #1 `C2`): **REJECTED** (`exit 3`, `47.2 ms`, Predicate 2 `participant_authorization` classical downgrade rejected).
  - `BN3` (corrupted byte inside batched `K = 4` `SHZW01` proof): **REJECTED** (`exit 2`, `318.1 ms`, proof deserialize failure).
  - `BN4` (wrong `K = 1` VK pin supplied for `K = 4` batch bundle): **REJECTED** (`exit 3`, `59.4 ms`, VK pin mismatch).
  - `BN5` (data-availability withholding — missing `SHZW01` envelope): **REJECTED** (`exit 4`, `63.0 ms`, `DATA_UNAVAILABLE`).

---

## 7. Bitcoin Custody-Enforcement Boundary (Explicitly Unqualified)

Preserved identically from `LIGHTNINGER-PQ-01` (`72390d40`) — proving economics improvements **do not** alter L1 trust boundaries:
- `custody_authorized = false` | `bitvm3_onchain_verified = false` | `production_ready = false`
- `stock_consensus_verifies_whir_proof = false` | `stock_consensus_verifies_pq_signatures = false`
- `output_binding_under_ecc_compromise_solved = false` (QproofVM PR #13 Probe L1 remains banked)
- `whir_poseidon2_meets_128bit_pq_collision_bound = false` (`81.25–81.33 b` BHT quantum collision resistance on 8-element KoalaBear Poseidon2 digest; requires widening to `>= 13` elements for `>= 128 b` PQ collision resistance)
- `relies_on_optimistic_challenger_liveness = true` | `relies_on_external_oracle_honest_threshold = true` | `relies_on_offchain_data_availability = true`

---

## 8. Practical Architecture Recommendation: Low-Latency Settlement vs. High-Throughput Batching

| Deployment Goal | Recommended Configuration | Expected Performance (Measured Single-Host) | Why This Wins (No Security Trade-Off) |
|---|---|---|---|
| **1. Low-Latency Interactive Single-Channel Settlement** (traders / fast mutual close) | **`K = 1` `r1_f6_4_p16` (`JohnsonBound`, `L1 = 100.62 b`) on CPU (`10T` physical cores per proof, `0 MiB` GPU VRAM)** + persistent **`shz-pq02-verifier serve`** daemon | **Initial ack `~4.6 ms`**, **off-chain verified finality `2.52–2.63 s` p50**, warm verify **`59 ms`** (`280 MiB` RSS), prover **`948 MiB` RSS**, `1.02 MB` proof | **Fastest possible per-channel finality** without sacrificing interactive soundness (`>100b`) and **no GPU needed** (CPU beats GPU `1.47x` on `p16`!). Avoid `r2_f6_4_p24` on CPU (`~14x` slower). |
| **2. High-Throughput CPU-Only Exchange / Settlement Batcher** (bandwidth & verifier constrained, zero GPU) | **`K = 8` `r1_f6_4_p16`** (`1 × 16T` per host, `7.27 GiB` RSS) OR **`K = 4` `r1_f6_4_p16`** (`2 × 8T` parallel per host, `7.43 GiB` RSS) + persistent **`shz-pq02-verifier serve`** | **`0.49–0.50 c/s` per 10C CPU host** (`1.24x–1.29x` vs. `S1`), **`174.3 KB/contract` (`5.86x` less bandwidth!)**, warm verify **`12.5 ms/contract`** (`~80 c/s` per single verifier!), `0.2%` coord overhead | **Strict Pareto win over `p24` on CPU:** `K=8 r1_f6_4_p16` beats `K=4 r2_f6_4_p24` on wire size (`174` vs `181 KB/c`), throughput (`4.35x` faster!), AND Layer-1 interactive soundness (`+7.40 b` stronger)! Scale horizontally across stateless worker hosts. |
| **3. GPU-Accelerated Compact-Proof / `UniqueDecoding` Fleet** (existing RTX 5080 / CUDA 12.8 hosts only) | **`shz-whir-cuda` on `r2_f6_4_p24` or `r2_f6_4_p24_unique` (`K = 4+` / `V5 M=256..512`)** + pure-CPU `shz-pq02-verifier serve` | **`3.65x–4.76x` GPU speedup over CPU on `p24`** (`13.6–13.8 s` on `967k` cons, `1.16 GiB` VRAM), `180 KB/c` compact proofs, `29–50 ms` warm CPU verify | Use GPU **specifically when `2^24` PoW grinding is required** (compact wire frames or `UniqueDecoding [ACFY24]` regime) or on `V5` Poseidon2-native clearing epochs (`19–25 fills/s` in `c6e99c5a`). |
| **4. Immediate Next Engineering Win (Future Audited PR)** | Trim `>= 87` non-semantic auxiliary R1CS constraints in PQ-01 (`262,231 -> <= 262,144`) AND widen Poseidon2 Merkle digest `8 -> >= 13` KoalaBear elements | Projects **`~1.8x–2.0x` speedup + 2× smaller VK & RSS** across every `K = 1, 4, 8` tier while closing the `81.3 b -> >= 128 b` PQ Merkle gap | Eliminates the `49.98%` power-of-two padding waste discovered by Suite 1 without weakening any predicate. |
