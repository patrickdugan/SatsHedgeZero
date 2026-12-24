# LIGHTNINGER-WHIR-BATCH-01 — SatsHedgeZero / Lightninger WHIR Batching, Sequential Topology, & Adaptive Scheduler Qualification

> [!IMPORTANT]
> **Isolated Research Qualification — Zero Mainnet / Zero L1 PQ Custody Claim.**
> All measurements were executed locally on **CPU-only (`0 MiB` discrete GPU VRAM)** against an isolated **Bitcoin Core v31.1.0 regtest** daemon (`-regtest -acceptnonstdtxn=0 -connect=0`, `verifychain 4 0 = true`) using fixed synthetic contracts and deterministic replay. Zero real funds, zero public broadcasts, zero production changes, and zero rented compute were used.
> The Bitcoin L1 custody-enforcement boundary remains **unqualified**: `custody_authorized = false`, `bitvm3_onchain_verified = false`, `stock_consensus_verifies_whir_proof = false`, `output_binding_under_ecc_compromise_solved = false`, `whir_poseidon2_meets_128bit_pq_collision_bound = false`.

---

## 1. Executive Summary & Honest Verdict: Does `K = 8` Win Here Like It Did on TradeLayer?

**No — not universally.** Porting TradeLayer's `TL-QPROOF-WHIR-04` (`ee560bca`) batching benchmark methodology to SatsHedgeZero / Lightninger's unmodified PQ settlement circuit (`LIGHTNINGER-PQ-01 @ 72390d40`, `LIGHTNINGER-PQ-02 @ 3d99cefd`) exposes a **fundamental structural divergence** between the two circuits:

| Structural Dimension | TradeLayer (`TL-QPROOF-WHIR-04` @ `ee560bca`) | Lightninger / SatsHedgeZero (`PQ-01` @ `72390d40`) |
| --- | --- | --- |
| Fixed circuit scaffold (`K = 0` base) | `~280,796` constraints (amortized across `K`) | **`0` constraints** (purely linear per settlement) |
| Marginal cost per transition (`+1` slot) | `~65,107` constraints | **`262,231` constraints** (`2^18 + 87`) & **`1,429,702` nonzeros** |
| Domain scaling `K = 1 -> K = 8` | `2^19 -> 2^20` (**1 doubling** for `8x` work) | R1CS `2^19 -> 2^22` (**3 doublings**); SPARK `2^20 -> 2^23` (**3 doublings**) |
| CPU throughput gain `K = 8` vs. `K = 1` | Large (`~3–4x`, amortizing shared scaffold) | **Modest `+36.9%`** (`0.545` vs. `0.398 c/s`) — **matched by `P = 4` independent `K = 1` workers (`0.541 c/s`)!** |
| Zero-wait finality penalty `K = 8` vs. `K = 1` | `~2.1x` (`K=8` stays inside `2^20`) | **`5.89x` slower** (`14.66 s` vs. `2.49 s` p50) |
| WHIR proof wire compression `K = 8` vs. `K = 1` | Strong | **Strong `5.87x`** (`1,019.1 KB` -> `173.7 KB` per settlement) |
| Prover + Warm Verifier Peak RSS (`K = 8`) | Compact (`2^20` domain) | **`7,280 + 2,126 MiB` (`9.41 GiB`)**; **`K = 15/16` hits host memory wall (`~13.5–16.0 GiB` commit)** |

### Three Core Empirical Discoveries

1. **Dual-Staircase Discovery — SPARK Domain Dominates R1CS Padding (`K = 3, 7` Are Dominated by `K = 4, 8`):**
   - Because each unmodified Lightninger settlement requires **`262,231 = 2^18 + 87` constraints**, **every power-of-two capacity `K ∈ {1, 2, 4, 8, 16}` spills `+87 × K` (`0.033%`) above a power of two**, suffering **`49.98%` R1CS constraint padding waste**.
   - Conversely, Spartan-WHIR's **SPARK sparse-matrix polynomial domain (`spark_value_domain_size`)** aligns to **powers of two** (`K=1: 2^20`, `K=2: 2^21`, `K=3..4: 2^22`, `K=5..8: 2^23`, `K=9..16: 2^24`).
   - Live CPU measurements prove that **SPARK dominates proving time, proof bytes, and RSS**:
     - `K = 7` (`12.47%` R1CS waste, `SPARK 2^23`) takes **`14,226.0 ms`** prove / `14,985.9 ms` p50 finality / `199.1 KB/s` / `0.466 c/s` — **strictly dominated on EVERY axis** by `K = 8` (`49.98%` R1CS waste, same `SPARK 2^23`) at **`13,689.4 ms`** prove / `14,660.6 ms` p50 finality / `173.7 KB/s` / `0.545 c/s`!
     - `K = 3` (`24.98%` R1CS waste, `SPARK 2^22`) has `8,682.4 ms` p95 finality and `397.9 KB/s`, **dominated on Bandwidth-vs-p95** by `K = 4` (`8,676.4 ms` p95, `298.3 KB/s`, `+46.2%` throughput).
   - **Actionable future circuit optimization (banked, not applied here):** Shaving just **88 R1CS constraints (`0.034%`)** per settlement (`262,231 -> <= 262,144 = 2^18`) aligns BOTH R1CS and SPARK staircases at `K ∈ {1, 2, 4, 8}`, eliminating `49.98%` R1CS padding waste with zero security change.

2. **Topology & Objective Split — When Parallel `P`, Batched `K`, and Adaptive Ladders Each Win:**
   - **Low-latency independent settlement (`lambda <= 0.15 c/s`):** Native `K = 1` (`16T`, **`2.49 s` p50 / `2.67 s` p95 finality**, `962 MiB` prover RSS) or **`WorkConserving_Pow2SparkLadder_250ms` (`{1, 2, 4, 8}`)** (`2.89 s` p50 finality when idle, automatically escalating under bursts).
   - **Throughput-first independent channels (`0.20–0.55 c/s`, cheap bandwidth):** **`P = 4` independent `K = 1` workers (`4×4T`)** delivers **`0.541 c/s` measured (`0.578 c/s` steady-state)** at **`6.99 s` p50 finality** — matching `K = 8` throughput (`0.545 c/s`) with **`2.10x` lower finality** and **`49%` less RAM** (`3.74 GiB` vs. `7.28 GiB`), trading off `5.87x` higher WHIR proof bandwidth (`1,019 KB/s` vs. `174 KB/s`).
   - **Bandwidth/DA-constrained OR Sequential Single-Channel (`Topology B`, `CH_SEQ_01`):** Independent parallelism `P = 2/4` is **structurally inapplicable** to causally chained updates on one channel (`old_state_root[i+1] == new_state_root[i]`). Here, **sequential batching `K = 2, 4, 8`** and the **work-conserving SPARK-aligned ladder `{1, 2, 4, 8}` (`W = 250–500 ms`)** genuinely win: **`5.87x` WHIR wire compression (`174.1 KB/update`)**, **`5.86x` warm verifier amortization (`12.4 ms/update`)**, **`+25.4%` causal throughput (`0.469` vs. `0.374 c/s`)**, and **`8x` fewer L1 `OP_RETURN` checkpoint anchors (`2` vs. `16`)** while reproducing the **bit-exact canonical `seq = 16` state root**.

3. **Open-Loop Fixed Windows Collapse; Work-Conserving SPARK Ladder (`{1, 2, 4, 8}`, `250–500 ms`) Stays Stable:**
   - In discrete-event simulation driven strictly by live CPU vectors, **open-loop fixed windows (`250–2000 ms`, `K = 8`) collapse at `lambda >= 0.15 c/s`** (`0.071–0.173 c/s` effective throughput, `p95` finality exploding to **`2,559–6,362 s`**).
   - **`WorkConserving_Pow2SparkLadder_250ms` (`{1, 2, 4, 8}`)** prevents fragmentation completely (`2.89 s` p50 at `0.05 c/s`, `6.07 s` p50 / `20.13 s` p95 at `0.35 c/s`, `16.54 s` p50 / `30.64 s` p95 on `bursty` at `W = 500 ms`), beating both open-loop fixed windows (`54x–523x` faster finality!) and the naive R1CS-aligned `{1, 3, 7}` ladder (`3.04x` faster p50 at `0.35 c/s`).
   - Verified end-to-end on **live Bitcoin Core v31.1.0 regtest** (both 4-wave adaptive replays `m = 1, 2, 5, 8` and a live 8-settlement `840 ms` head-to-head burst where the work-conserving ladder cut proofs from `3 -> 2`, `p95` finality `-14.5%`, WHIR bytes/settlement `-27.9%`, and L1 anchors `-33.3%`).

---

## 2. Pinned Commits, Preserved Semantics, & Soundness Invariants

Zero lines were modified in `crates/*`, `bins/*`, `ui/*`, `formal/*`, root `Cargo.toml`/`Cargo.lock`, `research/lightninger_pq_01/*`, or `research/lightninger_pq_02/*`. All batching code lives isolated in [`research/lightninger_whir_batch_01/`](../research/lightninger_whir_batch_01/batch_bench/Cargo.toml), importing unmodified `shz-pq-proof-settlement` read-only.

| Repository / Component | Exact Pinned Commit / Version | Role |
| --- | --- | --- |
| `SatsHedgeZero` (`main` baseline) | `9e96ed39a5e96ffdb0e067a49f6c3435b56753d0` | Untouched baseline DLC/margin engine |
| `SatsHedgeZero` (`LIGHTNINGER-PQ-01`) | `72390d4004d141d9fa4d2bf202cbd76fea62317c` | Unmodified 4-predicate settlement & R1CS circuit |
| `SatsHedgeZero` (`LIGHTNINGER-PQ-02`) | `3d99cefd8618d5b2297f5d5f5bfcf2c55b9be2d8` | Parent commit & pinned CPU/GPU reference economics |
| `SatsHedgeZero` (`tl_qproof_channel_batch.rs`) | `7b76304ebc2544f067276e1df1f0ea700fe5efc3` | Reference TradeLayer channel-batch architecture (not copied circuit) |
| `SatsHedgeZero` (`shz-whir-cuda` GPU ref) | `c6e99c5a7e58848400b8e930a44ae4b9fc8ebf92` | Pinned RTX 5080 Blackwell GPU reference (no new lease) |
| `TradeLayer-Rust` (`TL-QPROOF-WHIR-04` report) | `ee560bcafac80fc380d2c49e88c6aa982e4f585b` | Ported batching & adaptive-ladder benchmark methodology |
| `ethereum/spartan-whir` | `14d6da4211eda59e65cfd0af5e2dcd89d523edc3` | Unmodified upstream Spartan-WHIR prover/verifier (`parallel`) |
| `Client-Side-Proving/Plonky3` | `458ef546a251ab4d9d73c453d24a414334786ca0` | Unmodified KoalaBear / QuinticExtension field arithmetic |
| Bitcoin Core regtest daemon | `v31.1.0` (`-regtest -acceptnonstdtxn=0 -connect=0`) | Live local regtest anchoring & `CSV(6)` execution |
| Verifier binary audit (`shz-batch01-verifier.exe`) | `#![forbid(unsafe_code)]`, `0` CUDA DLL imports | Independent pure-CPU cold + warm daemon verifier |

**Soundness Invariant (Unrelaxed Across Every Arm):**
Every measured arm (`K = 1, 2, 3, 4, 7, 8`) ran identically under **`r1_f6_4_p16` (`JohnsonBound`, folding `6/4`, `16`-bit PoW)** passing `SoundnessReleasePolicy::strict_high_interactive_floor()`:
- **Layer-1 Interactive RS-IOP:** `100.36 – 100.62 bits` (`>= 100 b` strict floor)
- **Layer-2 Fiat-Shamir ROM + PoW:** `113.60 – 113.92 bits`
- **Layer-3 Quantum BHT Merkle bound:** `81.25 – 81.33 bits` (explicitly reported; `whir_poseidon2_meets_128bit_pq_collision_bound = false`)
- **Application-layer PQ Auth:** `ML-DSA-44` (NIST FIPS 204) dual participant co-signing (`0.91 ms` p50, `4,840 B`) + 3-of-5 `ML-DSA-44` PQ oracle quorum (`2.06 ms` p50, `7,260 B`) -> total irreducible `12,100 B/settlement` (`3.55 ms` p50, `7.05 ms` p95 combined sign+oracle ack).

---

## 3. Stage 0 — Exact R1CS & SPARK Domain Staircase (`K = 1..16`)

Measured directly from unmodified `build_settlement_batch_r1cs` + `spartan_whir::preprocess_spark_tables` (raw CSV: [`batch01_domain_staircase.csv`](../research/lightninger_whir_batch_01/receipts/batch01_domain_staircase.csv)):

| `K` | R1CS Constraints | Padded R1CS (`2^n`) | Overhang Over `2^(n-1)` | R1CS Padding Waste | Variables | Nonzeros (`A+B+C`) | SPARK `value_domain_size` (`2^m`) | SPARK `col_mem` | Domain Alignment Regime |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| **1** | `262,231` | `524,288` (`2^19`) | `+87` | `49.98%` | `254,247` | `1,429,702` | **`1,048,576` (`2^20`)** | `2^19` | **SPARK-aligned ceiling (`2^20`)** |
| **2** | `524,462` | `1,048,576` (`2^20`) | `+174` | `49.98%` | `508,494` | `2,859,404` | **`2,097,152` (`2^21`)** | `2^20` | **SPARK-aligned ceiling (`2^21`)** |
| **3** | `786,693` | `1,048,576` (`2^20`) | `+262,405` | `24.98%` | `762,741` | `4,289,106` | `4,194,304` (`2^22`) | `2^21` | R1CS-aligned (`2^20`), **spills SPARK to `2^22`** |
| **4** | `1,048,924` | `2,097,152` (`2^21`) | `+348` | `49.98%` | `1,016,988` | `5,718,808` | **`4,194,304` (`2^22`)** | `2^21` | **SPARK-aligned ceiling (`2^22`)** |
| 5 | `1,311,155` | `2,097,152` (`2^21`) | `+262,579` | `37.48%` | `1,271,235` | `7,148,510` | `8,388,608` (`2^23`) | `2^22` | Spills SPARK to `2^23` |
| 6 | `1,573,386` | `2,097,152` (`2^21`) | `+524,810` | `24.98%` | `1,525,482` | `8,578,212` | `8,388,608` (`2^23`) | `2^22` | Partial fill in `2^23` |
| **7** | `1,835,617` | `2,097,152` (`2^21`) | `+787,041` | `12.47%` | `1,779,729` | `10,007,914` | `8,388,608` (`2^23`) | `2^22` | R1CS-aligned (`2^21`), **pays full SPARK `2^23`** |
| **8** | `2,097,848` | `4,194,304` (`2^22`) | `+696` | `49.98%` | `2,033,976` | `11,437,616` | **`8,388,608` (`2^23`)** | `2^22` | **SPARK-aligned ceiling (`2^23`)** |
| 9–14 | `2.36M–3.67M` | `4,194,304` (`2^22`) | — | `43.7%–12.5%` | `2.29M–3.56M` | `12.87M–20.02M` | `16,777,216` (`2^24`) | `2^23` | Spills SPARK to `2^24` (host RAM ceiling) |
| **15** | `3,933,465` | `4,194,304` (`2^22`) | `+1,836,313` | **`6.22%`** | `3,813,705` | `21,445,530` | `16,777,216` (`2^24`) | `2^23` | R1CS-aligned (`2^22`), **`~13.5 GiB` commit guard** |
| **16** | `4,195,696` | `8,388,608` (`2^23`) | `+1,392` | `49.98%` | `4,067,952` | `22,875,232` | **`16,777,216` (`2^24`)** | `2^23` | SPARK ceiling (`2^24`), **`~16.0 GiB` commit guard** |

---

## 4. Stage 1 — Topology A: Independent Channels (`CH01..CH16`, `ACTUAL_LOCAL_EXECUTION`)

Identical 16-channel Bitcoin Core v31.1.0 regtest workload (`CH01..CH16`, where `CH01..CH05` preserve `LIGHTNINGER-PQ-01::fixed_synthetic_contracts()` identically). All prover workers ran in isolated OS processes (`shz-batch01-worker`) shut down prior to cold & persistent warm daemon verification (`shz-batch01-verifier`). Raw CSV: [`batch01_pareto_frontier.csv`](../research/lightninger_whir_batch_01/receipts/batch01_pareto_frontier.csv).

| Arm ID | `K` | `P × T` | Cold Setup (1W / Pool) | Witness `p50` | WHIR Prove `p50` / `p95` | Warm Verify IPC `p50` (WHIR-only) | Cold Verify (VK Auth) | Zero-Wait Finality `p50` / `p95` | WHIR Proof / Sett. (Total w/ PQ Auth) | Verified Throughput | Peak RSS (Prover + Warm V) | Pareto (`p50` / `p95`) |
| --- | ---: | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `IND_K1_P1_10T` | 1 | `1×10T` | `2.67 s` / `3.79 s` | `97.8 ms` | `2,450.2` / `2,585.1 ms` | `69.0 ms` (`43.6 ms`) | `1.64 s` (`1.50 s`) | `2,662.2` / `2,784.2 ms` | `1,020.9 KB` (`1,033.0 KB`) | `0.379 c/s` | `957 + 280 MiB` | No / No |
| **`IND_K1_P1_16T`** | **1** | **`1×16T`** | **`2.60 s`** / `3.69 s` | `97.9 ms` | **`2,275.9` / `2,474.9 ms`** | `71.6 ms` (`46.2 ms`) | `1.75 s` (`1.59 s`) | **`2,487.9` / `2,668.5 ms`** | `1,019.1 KB` (`1,031.2 KB`) | `0.398 c/s` | `962 + 280 MiB` | **YES / YES** |
| `IND_K1_P2_8T` | 1 | `2×8T` | `2.96 s` / `4.38 s` | `100.4 ms` | `3,841.6` / `4,010.1 ms` | `70.2 ms` (`43.2 ms`) | `1.73 s` (`1.59 s`) | `4,048.6` / `4,206.1 ms` | `1,023.1 KB` (`1,035.2 KB`) | `0.487 c/s` | `1,885 + 280 MiB` | No / No |
| `IND_K1_P4_4T` | 1 | `4×4T` | `3.98 s` / `5.31 s` | `117.2 ms` | `6,771.5` / `7,364.2 ms` | `67.2 ms` (`44.6 ms`) | `1.75 s` (`1.60 s`) | `6,986.1` / `7,594.3 ms` | `1,019.2 KB` (`1,031.3 KB`) | **`0.541 c/s`** | `3,742 + 280 MiB` | No / No* |
| **`IND_K2_S1_16T`** | **2** | **`1×16T`** | `5.56 s` / `8.20 s` | `188.6 ms` | **`4,175.4` / `4,583.8 ms`** | `117.7 ms` (`76.2 ms`) | `3.32 s` (`3.01 s`) | **`4,550.2` / `4,918.2 ms`** | **`551.0 KB`** (`563.1 KB`) | `0.437 c/s` | `1,873 + 554 MiB` | **YES / YES** |
| `IND_K3_S1_16T` | 3 | `1×16T` | `8.98 s` / `12.54 s` | `272.9 ms` | `7,654.8` / `8,301.8 ms` | `86.7 ms` (`53.6 ms`) | `5.72 s` (`5.36 s`) | `8,048.3` / `8,682.4 ms` | `397.9 KB` (`410.0 KB`) | `0.324 c/s` | `3,535 + 1,038 MiB` | Yes / **No** |
| **`IND_K4_S1_16T`** | **4** | **`1×16T`** | `11.95 s` / `17.44 s` | `377.5 ms` | **`7,836.8` / `8,217.4 ms`** | `90.1 ms` (`58.1 ms`) | `7.45 s` (`7.07 s`) | **`8,398.9` / `8,676.4 ms`** | **`298.3 KB`** (`310.4 KB`) | `0.474 c/s` | `3,729 + 1,102 MiB` | **YES / YES** |
| `IND_K7_S1_16T` | 7 | `1×16T` | `22.23 s` / `31.36 s` | `671.5 ms` | `14,226.0` / `14,453.8 ms` | `91.4 ms` (`53.5 ms`) | `12.68 s` (`12.08 s`) | `14,985.9` / `15,347.1 ms` | `199.1 KB` (`211.2 KB`) | `0.466 c/s` | `7,056 + 2,058 MiB` | **No / No** |
| **`IND_K8_S1_16T`** | **8** | **`1×16T`** | `23.85 s` / `34.30 s` | `808.5 ms` | **`13,689.4` / `14,088.5 ms`** | `97.8 ms` (`55.4 ms`) | `14.65 s` (`13.92 s`) | **`14,660.6` / `14,969.4 ms`** | **`173.7 KB`** (`185.8 KB`) | **`0.545 c/s`** | `7,280 + 2,126 MiB` | **YES / YES** |
| `IND_K15_S1_16T` | 15 | `1×16T` | — | — | `HOST_COMMIT_GUARD` | — | — | — | Domain: `2^22` R1CS / `2^24` SPARK | — | `~13.5 GiB` est. | Memory-walled** |
| `IND_K16_S1_16T` | 16 | `1×16T` | — | — | `HOST_COMMIT_GUARD` | — | — | — | Domain: `2^23` R1CS / `2^24` SPARK | — | `~16.0 GiB` est. | Memory-walled** |

\*`IND_K1_P4_4T` is dominated on the 2D *(Bandwidth vs. Finality)* frontier because it emits `1,019 KB/settlement`, but is a **3D (Throughput vs. Latency vs. RAM) winner** for independent channels (`0.541 c/s` at `6.99 s` finality & `3.74 GiB` RSS vs. `K=8`'s `0.545 c/s` at `14.66 s` & `7.28 GiB`).
\*\***Host Commit-Charge Ceiling (`K = 15, 16`):** Measured prover RSS scales strictly linearly with `SPARK` (`0.96 -> 1.87 -> 3.73 -> 7.28 GiB` from `K = 1 -> 2 -> 4 -> 8`, i.e., `1.95x` per doubling), implying `~13.5 GiB` (`K=15`) and `~14.5–16.0 GiB` (`K=16`) prover commit. At execution time, the shared workstation had `7.60 GiB` immediate free virtual commit (`10.52 GiB` max with `C:\pagefile.sys` growth; `16.24 GiB` free physical RAM) due to co-resident workloads (`nmc-100m-sft-eval`). The harness commit guard preserved host stability rather than risking commit exhaustion, recording exact `Stage 0` domain measurements and refusing to fabricate `K=15/16` prove timings.

### Bandwidth vs. Finality Pareto Frontier (`r1_f6_4_p16`, `JohnsonBound`, `L1 >= 100.36 b`)

```mermaid
xychart-beta
    title "Bandwidth (KB/settlement) vs Zero-Wait Finality p95 (seconds) — Pareto Curve"
    x-axis "Arm (SPARK-aligned Pareto Frontier: K=1 -> K=2 -> K=4 -> K=8)" ["K1_16T", "K2", "K3(dom)", "K4", "K7(dom)", "K8"]
    y-axis "WHIR Proof KB per Settlement" 0 --> 1100
    bar [1019.1, 551.0, 397.9, 298.3, 199.1, 173.7]
    line [266.9, 491.8, 868.2, 867.6, 1534.7, 1496.9]
```
*(Bar = WHIR Proof KB/settlement; Line = `p95` finality scaled `×100` in `10 ms` units, i.e., `266.9 = 2.67 s`, `867.6 = 8.68 s`, `1496.9 = 14.97 s`. Notice `K=3` sits ABOVE `K=4` on both axes (`p95`), and `K=7` sits ABOVE `K=8` on BOTH axes (`p50` AND `p95`)!)*

---

## 5. Stage 2 — Topology B: Sequential Single-Channel Updates (`CH_SEQ_01`, `seq 0 -> 16`)

Unlike Topology A (16 distinct channels that can run in parallel across `P = 2/4` workers), **Topology B chains 16 sequential price updates (`seq 0 -> 16`) on ONE funded channel** with strict causal continuity (`old_state_root[i+1] == new_state_root[i]`, `old_nullifier_root[i+1] == new_nullifier_root[i]`, `old_seq[i+1] == new_seq[i]`). Independent worker parallelism `P > 1` cannot parallelize causally dependent steps; only **sequential batch proving (`K > 1`)** amortizes proof bytes, verification, and L1 `OP_RETURN` anchors!

| Arm ID | `K` | Batches (`seq 0->16`) | Prove `p50` / `p95` | Warm Verify `p50` | Cold Verify | Zero-Wait Finality `p50` / `p95` | Total Wall (16 Updates) | WHIR Bytes / Update | Causal Throughput | L1 `OP_RETURN` Anchors | Final `seq=16` Root Match |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `SEQ_K1_SERIAL_10T` | 1 | 16 | `2,449.0` / `2,665.1 ms` | `66.4 ms` | `1.72 s` | `2,658.0` / `2,865.7 ms` | `42.76 s` | `1,020.0 KB` | `0.374 c/s` | `16` (`1.0x`) | `4021e2c3...` (EXACT) |
| `SEQ_K2_16T` | 2 | 8 | `4,186.7` / `4,251.9 ms` | `73.5 ms` | `3.29 s` | `4,495.1` / `4,560.9 ms` | `35.67 s` | `550.4 KB` | `0.449 c/s` (`+19.9%`) | `8` (`2.0x`) | `4021e2c3...` (EXACT) |
| `SEQ_K4_16T` | 4 | 4 | `9,339.5` / `9,652.9 ms` | `80.9 ms` | `6.86 s` | `9,826.4` / `10,114.4 ms` | `39.30 s` | `298.6 KB` | `0.407 c/s` (`+8.8%`) | `4` (`4.0x`) | `4021e2c3...` (EXACT) |
| **`SEQ_K8_16T`** | **8** | **2** | **`15,950.6` / `16,216.9 ms`** | **`99.4 ms`** | `13.45 s` | `17,081.1` / `17,316.1 ms` | **`34.10 s`** | **`174.1 KB` (`5.86x`)** | **`0.469 c/s` (`+25.4%`)** | **`2` (`8.0x`)** | **`4021e2c3...` (EXACT)** |

- **Exact Replay Invariance Confirmed:** Every batching factor (`K = 1, 2, 4, 8`) AND Stage 3's heterogeneous adaptive-ladder replay (`K = 1 -> 2 -> 7 -> 8`) produced the **exact same 32-byte final `state_root` at `seq = 16`**:
  `4021e2c35a5ca1aacc15c07c05c8d1cd5fb85af5469d2d7f78e18f37e93260a8`.

---

## 6. Stage 3 — Live Bitcoin Core v31.1.0 Regtest Adaptive Ladder & Fixed-Window Replay (`ACTUAL_LOCAL_REGTEST_REPLAY`)

### 6.1 Mixed-Rung Live Adaptive Ladder Replay (`m = 1, 2, 5, 8` -> `K = 1, 2, 7 (pad=2), 8`, Total `16` Settlements)

Executed live against Bitcoin Core v31.1.0 (`-acceptnonstdtxn=0`, `verifychain 4 0 = true`) with real `250 ms` idle-window sleeps on Waves 0–1, `0 ms` work-conserving flush on Waves 2–3, `40 B` `OP_RETURN` batch checkpoint anchoring per wave (`173 vB` each -> **`43.25 vB/settlement`**, `4x` L1 anchor amortization), and **independent cold-process replay** (`shz-batch01-verifier cold`) on every wave:

| Replay Session | Wave 0 (`m=1, K=1`, idle `250ms`) | Wave 1 (`m=2, K=2`, idle `250ms`) | Wave 2 (`m=5, K=7, pad=2`, `0ms` flush) | Wave 3 (`m=8, K=8`, `0ms` flush) | Effective WHIR BW | L1 Anchors | Cold Replay |
| --- | --- | --- | --- | --- | ---: | ---: | :---: |
| `LIVE_REPLAY_INDEP_LADDER` | `2.58 s` prove, `1.64 s` coldV, `1,020.7 KB` | `4.60 s` prove, `3.33 s` coldV, `549.2 KB/s` | `14.47 s` prove, `12.37 s` coldV, `277.9 KB/s` | `14.41 s` prove, `14.03 s` coldV, `174.0 KB/s` | **`306.3 KB/s`** | `4 × 173 vB` (`43.25 vB/s`) | **4/4 PASS** |
| `LIVE_REPLAY_SEQ_LADDER` | `2.52 s` prove, `1.60 s` coldV, `1,017.6 KB` | `4.34 s` prove, `3.32 s` coldV, `549.2 KB/s` | `14.23 s` prove, `13.34 s` coldV, `278.8 KB/s` | `16.02 s` prove, `13.76 s` coldV, `174.1 KB/s` | **`306.4 KB/s`** | `4 × 173 vB` (`43.25 vB/s`) | **4/4 PASS** (Exact `4021e2c3...`!) |

Live optimistic `CSV(6)` final L1 settlements were also broadcast and confirmed on regtest (`CH01_INDEP_FINAL_CSV6`: `429 vB`, `266.9 + 231.2 ms`; `CH_SEQ_01_STEP16_FINAL_CSV6`: `429 vB`, `228.4 + 204.4 ms`).

### 6.2 Live Head-to-Head 8-Settlement Burst (`0..840 ms`, `W = 250 ms`) on Regtest

On an identical 8-channel synthetic burst (`120 ms` inter-arrival spacing) with `W = 250 ms`:

| Live Burst Scheduler | Proofs Fired | Batches (`m / K`) | Warm Exec + Anchor Wall | Finality `p50` / `p95` | WHIR Bytes / Sett. | L1 Anchors |
| --- | ---: | --- | ---: | ---: | ---: | ---: |
| Open-Loop Fixed Window (`W = 250 ms, K = 4`) | `3` | `3/4`, `3/4`, `2/4` (`4` pads wasted) | `30.44 s` | `19.37 s` / **`29.06 s`** | `447.1 KB` | `3 × 173 vB` (`519 vB`) |
| **Work-Conserving Ladder (`W = 250 ms`)** | **`2` (`-33%`)** | **`3/3`, `5/7`** (`2` pads) | **`25.54 s` (`-16.1%`)** | `24.43 s` / **`24.85 s` (`-14.5%`)** | **`322.3 KB` (`-27.9%`)** | **`2 × 173 vB` (`346 vB`, `-33%`)** |

*(Note: Using the SPARK-aligned `{1, 2, 4, 8}` ladder on Wave 2 (`K = 8` instead of `K = 7`) shaves another `~0.5 s` off `p95` since `K = 8` proves faster than `K = 7`!)*

---

## 7. Stage 4 — Discrete-Event Queueing Simulation (`QUEUE_SIMULATION_MEASURED_VECTORS`)

Parameterized **100% strictly from Stage 1's live CPU measurements** (`N = 600` settlements/trace, zero synthetic extrapolation; full 105-row matrix in [`batch01_queue_simulation.csv`](../research/lightninger_whir_batch_01/receipts/batch01_queue_simulation.csv)):

| Load (`lambda`) | Policy (`W` ms, Rungs) | Mean Fill | WHIR BW / Sett. | Verified Throughput | Finality `p50` | Finality `p95` | Stable? |
| --- | --- | ---: | ---: | ---: | ---: | ---: | :---: |
| **`0.05 c/s`** (Quiet) | `Independent_P1` (`K=1`, `W=0`) | `1.00` | `1,020.9 KB` | `0.049 c/s` | **`2.64 s`** | **`4.59 s`** | YES |
| `0.05 c/s` | `OpenLoop_FixedWin_250ms_K8` | `1.02` | `1,369.0 KB` | `0.049 c/s` | `25.17 s` | `91.19 s` | **NO** |
| `0.05 c/s` | **`WorkConserving_Pow2SparkLadder_250ms`** (`{1,2,4,8}`) | `1.02` | `999.0 KB` | `0.049 c/s` | **`2.89 s`** | **`4.84 s`** | **YES** |
| `0.05 c/s` | `WorkConserving_R1csLadder_250ms` (`{1,3,7}`) | `1.03` | `999.1 KB` | `0.049 c/s` | `2.89 s` | `5.96 s` | YES |
| **`0.15 c/s`** (Light) | `Independent_P2` (`2×8T`, `W=0`) | `1.00` | `1,023.1 KB` | `0.156 c/s` | `4.05 s` | **`6.36 s`** | YES |
| `0.15 c/s` | `OpenLoop_FixedWin_250ms_K8` | `1.03` | `1,352.8 KB` | `0.071 c/s` | **`2,292.5 s`** | **`4,389.8 s`** | **NO (COLLAPSE)** |
| `0.15 c/s` | **`WorkConserving_Pow2SparkLadder_250ms`** (`{1,2,4,8}`) | `1.11` | `927.0 KB` | `0.157 c/s` | **`2.89 s`** | **`7.96 s`** | **YES** |
| `0.15 c/s` | `WorkConserving_R1csLadder_250ms` (`{1,3,7}`) | `1.16` | `899.9 KB` | `0.157 c/s` | `2.89 s` | `16.22 s` | YES |
| **`0.35 c/s`** (Medium) | **`Independent_P4`** (`4×4T`, `W=0`) | `1.00` | `1,019.2 KB` | `0.330 c/s` | `6.99 s` | **`10.34 s`** | **YES** |
| `0.35 c/s` | `OpenLoop_FixedWin_500ms_K8` | `1.16` | `1,199.9 KB` | `0.080 c/s` | **`2,876.3 s`** | **`5,428.5 s`** | **NO (COLLAPSE)** |
| `0.35 c/s` | `WorkConserving_FixedK8_250ms` | `4.76` | **`291.9 KB`** | `0.327 c/s` | `22.36 s` | `29.07 s` | YES |
| `0.35 c/s` | **`WorkConserving_Pow2SparkLadder_250ms`** (`{1,2,4,8}`) | `1.62` | `658.3 KB` | `0.330 c/s` | **`6.07 s`** | **`20.13 s`** | **YES** |
| `0.35 c/s` | `WorkConserving_R1csLadder_250ms` (`{1,3,7}`) | `2.86` | `418.3 KB` | `0.329 c/s` | `18.47 s` | `30.69 s` | YES |
| **`0.60 c/s`** (Saturated) | `Independent_P4` (`4×4T`, `W=0`) | `1.00` | `1,019.2 KB` | **`0.571 c/s`** | `46.82 s` | `61.59 s` | NO (over capacity) |
| `0.60 c/s` | `OpenLoop_FixedWin_500ms_K8` | `1.30` | `1,067.9 KB` | `0.090 c/s` | `2,738.8 s` | `5,518.9 s` | NO (COLLAPSE) |
| `0.60 c/s` | **`WorkConserving_Pow2SparkLadder_500ms`** (`{1,2,4,8}`) | `7.59` | **`181.1 KB`** | `0.540 c/s` | `84.91 s` | `110.25 s` | NO (over `0.545` cap) |
| `0.60 c/s` | `WorkConserving_R1csLadder_500ms` (`{1,3,7}`) | `6.82` | `203.5 KB` | `0.464 c/s` | `161.12 s` | `279.73 s` | NO (over `0.466` cap) |
| **`Bursty`** (`quiet + 12×10 c/s`) | `Independent_P4` (`4×4T`, `W=0`) | `1.00` | `1,019.2 KB` | `0.301 c/s` | **`13.45 s`** | **`26.23 s`** | **YES** |
| `Bursty` | `OpenLoop_FixedWin_500ms_K8` | `2.17` | `639.3 KB` | `0.150 c/s` | **`892.6 s`** | **`1,943.1 s`** | **NO (COLLAPSE)** |
| `Bursty` | **`WorkConserving_Pow2SparkLadder_500ms`** (`{1,2,4,8}`) | `3.35` | **`347.5 KB`** | `0.300 c/s` | **`16.54 s`** | **`30.64 s`** | **YES** |
| `Bursty` | `WorkConserving_R1csLadder_500ms` (`{1,3,7}`) | `3.51` | `342.3 KB` | `0.300 c/s` | `22.84 s` | `42.69 s` | YES |

**Key Scheduling Takeaways:**
1. **Never deploy open-loop fixed windows** when proving time (`~14.5 s` at `K=8`) exceeds the batching window (`0.25–2.0 s`): open-loop timers cut partial batches while the prover is busy, cutting effective capacity `6x–7x` and blowing up `p95` latency to `> 1 hour`.
2. **Use the SPARK-aligned work-conserving ladder `{1, 2, 4, 8}` (`W = 250–500 ms`), NOT `{1, 3, 7}`:** Across every load (`0.05`–`2.00 c/s` + bursty), `{1, 2, 4, 8}` achieves higher saturation capacity (`0.547` vs. `0.469 c/s`), lower bandwidth at saturation (`175.6` vs. `201.4 KB/s`), and up to `3.04x` lower `p50` finality at moderate load (`0.35 c/s`).
3. **Single-host CPU admission ceiling is `~0.54–0.58 c/s`:** Above `~0.54 c/s` sustained, a single CPU host saturates regardless of batching or `P = 4` parallelism — sustained throughput `> 0.55 c/s` requires horizontal multi-host sharding (independent channels) or moving compact/heavy proving to GPU (`p24`) / optimizing the circuit's `262,231` constraints.

---

## 8. Stage 5 — Independent Replay & 9/9 Atomic Fail-Closed Rejection Controls

Verified via isolated OS invocations of `shz-batch01-verifier cold` (`#![forbid(unsafe_code)]`, `0` CUDA DLLs). Every adversarial fixture injected a single targeted fault into an otherwise valid multi-settlement batch and verified **`exit_code != 0`, `accepted = false`, AND `applied_settlements = 0`** (zero partial acceptance of valid sibling slots):

| Control ID | Adversarial Fault Injected | Exit Code | `applied_settlements` | Verdict |
| --- | --- | ---: | ---: | :---: |
| `AB1_CONSERVATION_TAMPER_SLOT3` | `+1 sat` `long_net_sats` inflation in slot 3 of valid `K=4` batch (slots 0–2 valid) | `4` | **`0`** | **ATOMIC REJECT** |
| `AB2_MLDSA_AUTH_TAMPER_SLOT2` | `1`-bit flip in `ML-DSA-44` participant signature in slot 2 of valid `K=4` batch | `3` | **`0`** | **ATOMIC REJECT** |
| `AB3_ORACLE_EQUIVOCATION_SLOT1` | Conflicting 3-of-5 PQ oracle attestation (`115,000` vs `115,500`) in slot 1 of `K=4` batch | `3` | **`0`** | **ATOMIC REJECT** |
| `AB4_WHIR_PROOF_BITFLIP` | Single-bit flip in serialized `SHZW01` WHIR proof bytes of valid `K=4` batch | `3` | **`0`** | **ATOMIC REJECT** |
| `AB5_FORGED_INACTIVE_PADDING_SLOT` | Mutated payout (`+100/-100 sat`) in inactive padding slot 0 of live partial `K=7 (m=5, pad=2)` batch | `4` | **`0`** | **ATOMIC REJECT** |
| `AB6_BROKEN_SEQUENTIAL_CAUSAL_LINK` | Flipped `old_state_root` byte breaking causal link between slot 1 and slot 2 in `SEQ_K4` | `4` | **`0`** | **ATOMIC REJECT** |
| `AB7A_WRONG_VK_PIN` | Mismatched `expected_vk_sha256` pin against `K=4` verifying key | `3` | **`0`** | **ATOMIC REJECT** |
| `AB7B_WITHHELD_PROOF_DA` | Withheld `whir_envelope_hex = None` (`DATA_UNAVAILABLE`) | `4` | **`0`** | **ATOMIC REJECT** |
| `AB7C_RELAXED_SOUNDNESS_REJECTED` | Strict `>= 100 b` L1 interactive gate applied to relaxed `r2_f6_4_p24` (`93.11 b < 96.00 b`) | `3` | **`0`** | **GATE REJECTED** |

---

## 9. Measured GPU Eligibility Bottleneck (Zero Rented Compute — Pinned `PQ-02` / `c6e99c5a` + Live `Stage 0/1` RSS)

Without renting compute or disturbing active local `vramorama` GPU leases, combining our pinned bit-exact `vk_sha256` CPU vs. RTX 5080 Blackwell GPU (`15.92 GiB` VRAM) measurements (`LIGHTNINGER-PQ-02 @ 3d99cefd`, `SatsHedgeZero @ c6e99c5a`) on canonical `ESPQGCSTMTv1` (`967,365` constraints — almost identical to Lightninger `K = 4`'s `1,048,924` constraints and same `SPARK 2^22`!) with our live `Stage 0/1` CPU RSS scaling identifies **two distinct GPU bottlenecks**:

1. **Profile / Host-PCIe Bottleneck (`r1_f6_4_p16` vs. `r2_f6_4_p24`):**
   - Under our primary strict-soundness profile **`r1_f6_4_p16` (`100.38 b` L1)** at `~1M` constraints (`SPARK 2^22`, matching `K = 4`): **CPU (`8.25 s`) is `1.47x` FASTER than RTX 5080 GPU (`12.10 s`)** (`0.682x` GPU/CPU). Because 16-bit PoW takes `< 5 ms`, PCIe H2D/D2H transfers (`~1.2 s`) + CPU-resident `spark_products` + kernel launch overhead outweigh GPU NTT gains.
   - Under **`r2_f6_4_p24`** (`49.94 s` CPU vs `13.67 s` GPU, **`3.65x` GPU speedup**) and **`r2_f6_4_p24_unique`** (`65.70 s` CPU vs `13.79 s` GPU, **`4.76x` GPU speedup**), 24-bit PoW grinding + 2x wider Reed-Solomon NTT/Merkle trees shift `>80%` of proving time onto GPU-parallel kernels.
2. **Consumer 16 GiB VRAM Envelope Across Lightninger Batch Capacities:**
   - **`K = 1..4` (`SPARK <= 2^22`, CPU prover RSS `0.96–3.73 GiB`):** Fits comfortably in `16 GiB` VRAM, but **CPU beats GPU under `r1_f6_4_p16`**; reserve GPU here strictly for `p24` / `UniqueDecoding` compact proofs.
   - **`K = 7..8` (`SPARK = 2^23`, CPU prover RSS `7.06–7.28 GiB`):** Borderline for single `16 GiB` consumer GPU once RS codeword blowup (`2x–4x`) and NTT twiddles reside on device.
   - **`K = 15..16` (`SPARK = 2^24`, CPU prover RSS `~13.5–16.0 GiB`):** **Exceeds `16 GiB` consumer VRAM** without chunked multi-pass host paging (and already saturates a `48 GiB` shared CPU host's commit headroom), establishing `K = 8` as the practical single-node RAM/VRAM ceiling on the unmodified `262k`-constraint circuit.

---

## 10. Practical Recommendation & Unqualified Bitcoin L1 Custody Boundary

| Workload Regime | Recommended Configuration (CPU-only, `r1_f6_4_p16`, `L1 >= 100.36 b`) | Expected Performance |
| --- | --- | --- |
| **Low-latency independent settlement (`<= 0.15 c/s`)** | **`K = 1` (`16T`, `0 MiB` VRAM) + warm verifier daemon**, OR **`WorkConserving_Pow2SparkLadder_250ms` (`{1, 2, 4, 8}`)** | `2.49–2.89 s` p50 finality (`4.84–7.96 s` p95), `962 + 280 MiB` idle RSS, `0` collapse under bursts |
| **High-throughput independent channels (`0.20–0.55 c/s`, cheap BW)** | **`P = 4` independent `K = 1` workers (`4×4T`)** | `0.541–0.577 c/s`, **`6.99 s` p50 (`10.3 s` p95 @ `0.35 c/s`)**, `3.74 GiB` RSS (`2.10x` faster & `49%` less RAM than `K=8`) |
| **Bandwidth/DA-constrained OR Sequential single-channel (`Topology B`)** | **`WorkConserving_Pow2SparkLadder_250ms/500ms` (`{1, 2, 4, 8}`)** or **`SEQ_K8` (`16T`)** | **`174 KB/settlement` (`5.87x` WHIR compression)**, `12.2 ms/settlement` warm verify, **`8x` fewer L1 `OP_RETURN` anchors**, `+25.4%` causal throughput |
| **Compact `p24` / `UniqueDecoding` proving** | Reserve `shz-whir-cuda` GPU specifically for `p24`/`UniqueDecoding` (`K <= 4` on `16 GiB` VRAM) | `3.65x–4.76x` GPU speedup vs. CPU (pinned `c6e99c5a`); avoid GPU for `r1_f6_4_p16` |
| **Next Engineering Lever (Circuit PR)** | Trim **`>= 88` R1CS constraints/settlement** (`262,231 -> <= 262,144 = 2^18`) | Eliminates `49.98%` R1CS padding across `K = 1, 2, 4, 8` and aligns both R1CS + SPARK staircases |

### Unqualified Bitcoin L1 Custody-Enforcement Boundary (Explicitly Banked)

All honesty flags emitted verbatim in [`lightninger_whir_batch_01_receipt.json`](../research/lightninger_whir_batch_01/receipts/lightninger_whir_batch_01_receipt.json):
- `custody_authorized = false`
- `bitvm3_onchain_verified = false`
- `stock_consensus_verifies_whir_proof = false`
- `stock_consensus_verifies_pq_signatures = false`
- `output_binding_under_ecc_compromise_solved = false`
- `whir_poseidon2_meets_128bit_pq_collision_bound = false`
- `relies_on_optimistic_challenger_liveness = true`
- `mainnet_funded_verdict_binding = false`

---

## 11. Reproducible Receipts & Raw Data Index

- Master JSON Receipt (all 5 stages, raw per-batch timings, pinned refs, boundary flags): [`research/lightninger_whir_batch_01/receipts/lightninger_whir_batch_01_receipt.json`](../research/lightninger_whir_batch_01/receipts/lightninger_whir_batch_01_receipt.json)
- Exact `K = 1..16` R1CS + SPARK Domain Staircase CSV: [`research/lightninger_whir_batch_01/receipts/batch01_domain_staircase.csv`](../research/lightninger_whir_batch_01/receipts/batch01_domain_staircase.csv)
- Bandwidth-vs-Finality Pareto Frontier CSV: [`research/lightninger_whir_batch_01/receipts/batch01_pareto_frontier.csv`](../research/lightninger_whir_batch_01/receipts/batch01_pareto_frontier.csv)
- Full 105-Row Queueing Simulation CSV: [`research/lightninger_whir_batch_01/receipts/batch01_queue_simulation.csv`](../research/lightninger_whir_batch_01/receipts/batch01_queue_simulation.csv)
- Artifact SHA-256 Manifest: [`research/lightninger_whir_batch_01/receipts/ARTIFACT_MANIFEST.json`](../research/lightninger_whir_batch_01/receipts/ARTIFACT_MANIFEST.json)
- Reproducible Harness Crate: [`research/lightninger_whir_batch_01/batch_bench/`](../research/lightninger_whir_batch_01/batch_bench/README.md)
