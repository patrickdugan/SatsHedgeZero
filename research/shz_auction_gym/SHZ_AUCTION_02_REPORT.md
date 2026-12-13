# SHZ-AUCTION-02: Field-Native Authenticated Clearing Ledger & Complete-Epoch BitVM Settlement

> **Safety & Status Flags**: `production_ready: false` | `funded_verdict_binding: false` | `equivalent_to_shz_v2_600b_transcript: false` | `zoo03_macro_path_plan_binding_reconciled: true` | `paid_cloud_resources: 0` | `synthetic_public_fixtures_only: true`
>
> All measurements below were executed locally on a single **NVIDIA GeForce RTX 5080 Laptop GPU** (`sm_120`, WSL2 Ubuntu-24.04) scheduled through `vramorama` under enforced `<= 6 GiB` (`6,144 MiB`) aggregate host RSS and `<= 12 GiB` (`12,288 MiB`) GPU VRAM caps. Every Spartan-WHIR SPARK proof was independently cold-verified in a separate pure-CPU process whose binary was verified (`ldd`) to carry **zero CUDA linkage**.

---

## 1. Provenance, Pinned Digests & Reproducibility

| Repository | Branch | Exact Parent Commit (`research/shz-auction-01`) |
|---|---|---|
| `patrickdugan/SatsHedgeZero` | `research/shz-auction-02` | `464d06bf84389e4d51aaa83c810712781a48ebc4` |
| `patrickdugan/zk-rusto-no-bitcoino` | `research/shz-auction-02` | `ace9e63d26186cbebb5576fcb62c0855a8141f2f` |
| `patrickdugan/BitVMArena` | `research/shz-auction-02` | `3b17b3d7587765aa31526ca9137eb1bcdfc65df0` |

### Pinned Binary & Lockfile SHA-256 Digests

- Pure-CPU verifier (`whir_shard_prover_cpu`, `cpu_verifier_cuda_linkage_detected: false`): `cfa776f7f4ef0821d3ebf658b5c79af00e398a3f7f8dc6f8ffde014ffda154d9`
- CUDA RTX 5080 prover (`whir_shard_prover_gpu`): `d19edbc7e403d2ba2e948b73899c12a7f96066c05e61dcc2b298baf2f626b2d0`
- `SatsHedgeZero/research/whir_batch_settlement/Cargo.lock`: `44d52d5ee82fca88a1b3a7e7027f5bb2925865ff270f1d559110e7552507b1f3`
- `SatsHedgeZero/research/shz_auction_gym/Cargo.lock`: `f75969eb7195123226db5d8a9d2c6b5ff120d831fd1fa5f4dd6ba7b2a765b80c`
- `zk-rusto-no-bitcoino/integrations/bitvm3-nova/whir-bitvm/Cargo.lock`: `f7ca01d137ac6b46bf9e01b2dd91d66bed0828725be25e2b5c10d760f47e7ef4`
- Scrubbed public fixture manifest: `BitVMArena/verifier_zoo/evidence/shz_auction_02_fixture_manifest.json` (`513,869 B`)
- Scrubbed public proof replay bundle: `BitVMArena/verifier_zoo/evidence/shz_auction_02_repro_bundle/` (**`4.93 MiB`**, 6 representative fixtures including terminal 8,192-fill chained shard, UniqueDecoding, Rate-1 control, held-out volatility shock, and bounded recursive probe; zero proving keys, private keys, or witnesses).

---

## 2. Executive Summary

1. **Gate A — Repaired Authenticated Accounting (`10/10` semantic attacks rejected)**: Reproduced both historical SHZ-AUCTION-01 gaps as executable regressions (Relation 3 lacked fill-to-account-delta linkage; Relation 4 lacked committed-leaf-to-settlement-allocation linkage). Implemented complete in-circuit fill-to-account debit/credit aggregation including fee destination (`fee_account_id`), authenticated opening/closing account roots, unique sorted account IDs, explicit margin reservation checks (`opening >= reserved_margin` even when closing balance is non-negative), maturity isolation, and settlement root binding. All **10 adversarial attack vectors** fail closed on both `V1Sha256Repaired` and `V5P2SortedBtcSha`.
2. **Gate B — Field-Native Poseidon2 Clearing Ledger (`1,945.3` cons/fill at `M=512`, `3,057.5` cons/fill at `M=128`)**: Replacing SHA-256 transcript/state hashing with KoalaBear-native Poseidon2 (`t=16/24` with sparse linear-sum materialization), compact base-$2^{14}$ inverse BTC/USD DLC payoff (`541` cons/fill, bit-exact `round_half_even` across worst-case 53-bit universal quotient domain), and symmetric $\mathbb{F}_{p^5}$ (145-bit Schwartz-Zippel) sorted multiset aggregation cuts constraints from **`76,957.8` cons/fill** (`V1Sha256Repaired`, `M=8, A=16`) to **`1,945.3` cons/fill** (`V4P2SortedMultiset`, `M=512, A=256`, strictly `< 2,000` target) and **`2,006.8` cons/fill** with a Bitcoin-facing SHA-256 settlement commitment (`V5P2SortedBtcSha`, `M=512, A=256`, `38.3×` lower than `V1`). Preserved two failed efficiency controls: `V3` quadratic $O(M\cdot A)$ scan and `dense_poseidon` (`materialize_sums=false`, **`3.91×` `max_nnz` blowup** from `3.26M` to `12.75M`).
3. **Gate C — Batch Sweep & Empirical `<= 6 GiB` RSS Pareto Boundary**: Proved and pure-CPU cold-verified **13 GPU/CPU runs** spanning `M = 8, 16, 32, 64, 128` (`r2_f6_4_p24`, `r2_f6_4_p24_unique`, `r1_f6_4_p16`, 1w vs 2w, `V4` vs `V5`, and pure-CPU backend parity at `M=64` showing **`30.8×` GPU speedup** and identical `vk_sha256`). Peak 1-worker throughput reached **`13.752 fills/s`** at `M=32` (`1,068.0 MiB` RSS, `18,907 B/fill`), while **`M=128` (`V5P2SortedBtcSha`, `r2_f6_4_p24`)** emerged as the epoch Pareto optimum: **`12.193 fills/s`** uncontended (**`12.524 fills/s`** under `r2_f6_4_p24_unique`!), **`5,560.5 B/fill`** (`14.9×` smaller than SHZ-AUCTION-01 `Rel4` and `200×` smaller than `Rel1 r1p16`), `21.03 ms` cold verify, `3,851.6 MiB` RSS, and `1,158.9 MiB` peak GPU VRAM (`0` CPU DFT fallbacks). Five larger configs (`M=128 r1 2w`, `M=256 r1/r2`, `M=512 r1/r2`) empirically breached the `<= 6 GiB` RSS cap and are preserved as Pareto boundary receipts.
4. **Gate D — Complete `1,024`-Fill & `8,192`-Fill Chained Epochs vs Recursive Feasibility**: Completed full state-chained epochs for **`1,024` fills (`8×128`)** under both JohnsonBound and zero-conjecture UniqueDecoding, a **`512`-fill (`4×128`)** held-out volatility-shock split, and a full **`8,192`-fill (`64×128`)** epoch (**`63/63` bit-exact cross-shard account-root links**, `7,343,692,545` sats collateral = `7,340,025,637` payout + `3,666,908` fee, `8.934 fills/s` sustained over 64 shards, `3,863.5 MiB` RSS, `5,558.1 B/fill`). A bounded in-circuit WHIR verifier probe (`experimental/shz-whir-recursive-probe/v1`, `34,022` cons, `5.68s` GPU prove, `21.2 ms` cold verify) demonstrates that full single-child `r2_f6_4_p24` recursion requires **`7,863,642` constraints (`2^23`)** (`15,727,284` / `2^24` for 2-to-1), proving full recursion is infeasible under the `<= 6 GiB` RSS envelope.
5. **Gate E & F — Venue Economics, ZOO-03 Bound BitVM Garbling, and Stock Bitcoin Core Regtest**:
   - Reconciled ZOO-03 macro path/plan cryptographic binding (`WHIR-GPU-ZOO-03/fused-mem-path/v2`, fail-closed `CompiledMacroPlan::verify_bound_to`); all **7/7** Trace-VM V2 audits and **5/5** fresh streaming `W=64` garblings passed (`247.25 MB` measured leaf ciphertext, `H=true, T=false, Z3=true/true`).
   - Per-fill extrapolated Fused-64 garbling dropped **`121.6×`** vs SHZ-AUCTION-01 `Rel1` (`10,719.5 -> 88.165 GiB/fill`) and **`15.3×`** vs `Rel4` (`1,353.2 -> 88.165 GiB/fill`), yielding **`88.165 TiB`** per complete `1,024`-fill epoch (`8×128`, 1-copy) and **`705.316 TiB`** per complete `8,192`-fill epoch (`64×128`, 1-copy; `151.49 TiB` / `1,211.89 TiB` under UniqueDecoding).
   - 17-session venue replay achieves **`5.05×–7.77×`** speedup over SHZ-AUCTION-01 `Rel3`, sustaining `3/17–4/17` full 60s exchange sessions in real time at `128` extrapolated GPUs (`1,000` ops balanced & `10k` ops concentrated liquidity at `M=32`), while `100k` ops volatility shocks (`45,297 fills/s`) still require multi-thousand-GPU fleets or proving acceleration.
   - Separate UTXORef withdrawal benchmarking confirms **`99.87%` L1 weight reduction** (`1,675 vB` internal-only vs `1,261,568 vB` bilateral) and **`43.5 vB/withdrawal`** marginal cost, confirmed live on stock Bitcoin Core `/Satoshi:31.1.0/` regtest (`1,898 WU` vault-retained internal tx, `840`/`1,528 WU` 10%/50% withdrawals, `1,440 WU` honest / `2,314 WU` dispute / `649 WU` equivocation, `3/3` negative controls rejected).

---

## 3. Gate A: Repaired Authenticated Accounting & Semantic Scope

### Executable Historical Regressions (`clearing_ledger_v2::tests`)
- **Historical `Rel3` (`experimental/shz-auction-account-accum-validity/v1`)**: Reproduced missing fill-to-account-delta linkage — an adversary could satisfy the old circuit with valid trades while arbitrarily redirecting account balance deltas among unrelated accounts as long as deltas summed to zero.
- **Historical `Rel4` (`experimental/shz-auction-epoch-agg/v1`)**: Reproduced missing linkage between committed leaf roots and terminal settlement allocations.

### Repaired In-Circuit Semantic Scope (`V1..V5`)
Every repaired clearing-ledger variant enforces inside R1CS:
1. Canonical KoalaBear limb encodings (`u14` / `u16` / `u40` checked bounds), explicit Poseidon2 domain tags (`DOMAIN_ORACLE_HDR`, `DOMAIN_FILL_RECORD`, `DOMAIN_ACCT_STATE`, `DOMAIN_DELTA_EVENT`, `DOMAIN_SETTLE_ALLOC`), and authenticated schema version binding.
2. Exact uniform-price clearing invariants (`bid >= clearing_price >= ask`, `long_account_id != short_account_id` STP, nonzero quantity, maturity matching shared `oracle_hdr_digest`).
3. Bit-exact `round_half_even` inverse BTC/USD DLC payoff (`qty * 10^8 * (1/p0 - 1/pt)`), clamping to `[-long_margin, +short_margin]`, fee deduction (`<= short_margin`), and conservation (`long_payout + short_payout + fee == long_margin + short_margin`).
4. Complete fill-to-account aggregation via sorted debit/credit delta events (`2M` trader events + fee credit to `fee_account_id`), authenticated opening/closing Poseidon2 account roots (`pre_acct_root -> post_acct_root`), strictly increasing unique account IDs, explicit margin reservation checks (`opening_balance >= total_margin_reserved` even if net closing balance `>= 0`), dormant-account pass-through for cross-shard state continuity, and terminal settlement allocation commitment (`settlement_alloc_root` + 1-block Bitcoin-facing `SHA-256` commitment in `V5`).

### Adversarial Negative Controls (`10/10` Rejected on Both `V1Sha256Repaired` & `V5P2SortedBtcSha`)
`omitted_fill`, `duplicated_fill_id`, `unrelated_zero_sum_account_delta`, `diverted_fee_destination`, `substituted_settlement_root`, `inconsistent_epoch_boundary`, `margin_reservation_breach_with_nonnegative_closing`, `duplicate_account_id_in_state_table`, `cross_maturity_fill_mixing`, `tampered_closing_balance`.

**Explicitly Out-of-Scope (External Obligations):** Participant BIP-340/FROST order/withdrawal signatures and oracle price-attestation signatures remain outside R1CS (`oracle_hdr_digest` and account auth tags are bound as authenticated public commitments).

---

## 4. Gate B: Field-Native Variants, Component Breakdown & Failed Controls

### Variant Comparison at Matched `(M=8, A=16)` (`shz_auction_02_conc_8192`)

| Variant | Relation ID | Total Cons | Cons / Fill | `oracle_hdr` | `fill_hash` | `dlc_valid` | `multiset` | `acct_state` | `settle_btc` | `max_nnz` | Padded `2^k` |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `v1_sha256_repaired` | `experimental/shz-auction-ledger-sha256/v2` | 615,662 | 76,957.8 | 1,154 | 247,974 | 9,629 | 5,510 | 318,333 | 33,062 | 1,444,086 | `2^20` |
| `v2_p2fills_shastate` | `experimental/shz-auction-ledger-p2fills/v2` | 368,206 | 46,025.8 | 1,154 | 3,062 | 7,085 | 5,510 | 318,333 | 33,062 | 902,721 | `2^19` |
| `v3_p2state_direct` | `experimental/shz-auction-ledger-p2state-naive/v2` | 23,376 | 2,922.0 | 1,154 | 3,062 | 7,085 | 0 | 10,527 | 1,548 | 138,174 | `2^15` |
| `v4_p2_sorted` | `experimental/shz-auction-ledger-p2-sorted/v2` | 27,270 | 3,408.8 | 1,154 | 3,062 | 7,085 | 5,510 | 8,911 | 1,548 | 156,634 | `2^15` |
| `v5_p2_sorted_btc` | `experimental/shz-auction-ledger-p2-btc/v2` | 58,784 | 7,348.0 | 1,154 | 3,062 | 7,085 | 5,510 | 8,911 | 33,062 | 229,641 | `2^16` |

### Batch-Size Native Scaling Sweep (`M = 8..512`) & Research Targets (`10k`, `4k`, `2k`)

| Variant | Sparse P2 | `M` Fills | `A` Accts | Total Cons | Cons / Fill | `max_nnz` | Padded `2^k` | Target Status |
|---|---|---:|---:|---:|---:|---:|---:|---|
| `v5_p2_sorted_btc` | Yes | 8 | 8 | 54,351 | 6,793.9 | 204,477 | `2^16` | `< 10,000` |
| `v5_p2_sorted_btc` | Yes | 32 | 32 | 107,279 | 3,352.5 | 483,047 | `2^17` | `< 4,000` |
| `v5_p2_sorted_btc` | Yes | 64 | 32 | 160,299 | 2,504.7 | 781,058 | `2^18` | `< 4,000` |
| `v4_p2_sorted` | Yes | 128 | 256 | 359,849 | 2,811.3 | 1,997,678 | `2^19` | `< 4,000` (fits `<= 6 GiB` GPU) |
| **`v5_p2_sorted_btc`** | **Yes** | **128** | **256** | **391,363** | **3,057.5** | **2,045,538** | **`2^19`** | **`< 4,000` (`<= 6 GiB` GPU Pareto winner)** |
| `v5_p2_sorted_btc` | Yes | 256 | 256 | 603,452 | 2,357.2 | 3,261,803 | `2^20` | `< 4,000` (`> 6 GiB` RSS in SPARK) |
| **`v5_p2_sorted_btc`** | **No (FAILED CTRL)** | **256** | **256** | **565,244** | **2,208.0** | **12,749,051** | **`2^20`** | **FAILED: `3.91×` `max_nnz` blowup** |
| **`v4_p2_sorted`** | **Yes** | **512** | **256** | **995,972** | **1,945.3** | **5,645,257** | **`2^20`** | **`< 2,000` target achieved natively** |
| `v5_p2_sorted_btc` | Yes | 512 | 256 | 1,027,486 | 2,006.8 | 5,693,117 | `2^20` | `~2,000` (`> 6 GiB` RSS in SPARK) |

### Preserved Failed-Efficiency Controls
1. **`v3_direct_quadratic_scan`**: Direct $O(M\cdot A)$ matching scales quadratically in account table width (`2,334.5` cons/fill at `M=8,A=8` -> `2,922.0` at `M=8,A=16`, diverging at `A=256`), confirming the need for $O((M+A)\log)$ sorted $\mathbb{F}_{p^5}$ multiset aggregation (`V4/V5`).
2. **`dense_poseidon2_no_sum_materialization`**: Omitting linear-sum witness materialization in Poseidon2 MDS layers trims constraints by `6.3%` (`603,452 -> 565,244`) but inflates `max_nnz` by **`3.91×`** (`3.26M -> 12.75M`), which quadruples SPARK's `value_domain_size` and breaks host RSS.

---

## 5. Gate C & Gate D: RTX 5080 Proving Sweep, Complete Chained Epochs & Recursion Feasibility

All 13 completed runs below passed **100% isolated pure-CPU cold verification** (`whir_shard_prover_cpu`, zero CUDA linkage) within `<= 6 GiB` aggregate RSS and `<= 12 GiB` VRAM (`0` CPU DFT fallbacks on GPU runs).

| Run Name | Variant | Profile | Backend | `M` (`Shards`, `Par`) | Setup (s) | Warm Prove (s/sh) | Warm Rate (`fills/s`) | Proof (`B/fill`) | Cold Verify (`ms`) | Peak RSS (`MiB`) | Peak VRAM (`MiB`) | State Chain |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---|
| `c_v5_m8_r2p24_1w` | `v5` | `r2_f6_4_p24` | GPU | `8` (`2`, `1w`) | 4.28 | 2.10 | 3.806 | 69,640.5 | 18.75 | 596.2 | 145.5 | 1/1 |
| `c_v5_m16_r2p24_1w` | `v5` | `r2_f6_4_p24` | GPU | `16` (`2`, `1w`) | 7.27 | 2.27 | 7.055 | 37,742.8 | 16.08 | 1,038.3 | 290.5 | 1/1 |
| **`c_v5_m32_r2p24_1w`** | `v5` | `r2_f6_4_p24` | GPU | `32` (`2`, `1w`) | 6.68 | 2.33 | **13.752** | 18,907.4 | 23.97 | 1,068.0 | 290.5 | 1/1 |
| `c_v5_m64_r2p24_1w` | `v5` | `r2_f6_4_p24` | GPU | `64` (`2`, `1w`) | 13.37 | 6.99 | 9.155 | 11,139.7 | 19.26 | 3,762.6 | 1,158.9 | 1/1 |
| `c_v5_m64_r2p24_cpu_control` | `v5` | `r2_f6_4_p24` | **CPU** | `64` (`1`, `1w`) | 19.10 | 215.08 | **0.298** *(30.8× slower)* | 11,150.7 | 43.33 | 3,838.0 | 0.0 | parity VK match |
| **`c_v5_m128_r2p24_1w`** | `v5` | `r2_f6_4_p24` | GPU | `128` (`2`, `1w`) | 18.61 | 10.50 | **12.193** | **5,560.5** | 21.03 | 3,851.6 | 1,158.9 | 1/1 |
| `c_v5_m32_r2p24_2w` | `v5` | `r2_f6_4_p24` | GPU | `32` (`8`, `2w`) | 25.12 | 8.19 | 5.313 | 20,071.4 | 25.20 | 3,938.0 | 579.9 | 7/7 |
| `c_v5_m128_r1p16_1w` | `v5` | `r1_f6_4_p16` | GPU | `128` (`2`, `1w`) | 18.79 | 11.36 | 11.266 | 9,217.4 | 39.33 | 3,115.1 | 580.9 | 1/1 |
| `c_v4_m128_r2p24_1w` | `v4` | `r2_f6_4_p24` | GPU* | `128` (`2`, `1w`) | 64.28 | 18.25 | 7.014 | 5,560.5 | 27.75 | 3,785.6 | 1,158.9 | 1/1 |
| `d_epoch1024_v5_r2p24_1w` | `v5` | `r2_f6_4_p24` | GPU* | `128` (`8`, `1w`) | 121.09 | 16.71 | 7.660 | 5,562.3 | 23.79 | 3,864.7 | 1,158.9 | **7/7** |
| **`d_epoch1024_v5_r2p24_unique_1w`** | `v5` | **`r2_f6_4_p24_unique`** | GPU | `128` (`8`, `1w`) | 17.95 | 10.22 | **12.524** | 9,588.9 | 30.84 | 3,847.0 | 1,158.9 | **7/7** |
| `d_heldout_volshock512_v5_r2p24_1w` | `v5` | `r2_f6_4_p24` | GPU* | `128` (`4`, `1w`) | 22.81 | 16.23 | 7.888 | 5,557.2 | 49.78 | 3,854.6 | 1,158.9 | **3/3** |
| **`d_epoch8192_v5_r2p24_1w`** | `v5` | `r2_f6_4_p24` | GPU* | `128` (`64`, `1w`) | 29.71 | 14.33 | **8.934** *(64-sh sustained)* | **5,558.1** | 22.89 | 3,863.5 | 1,158.9 | **63/63 (`8,192` fills)** |

*\*Co-scheduled on the RTX 5080 under shared `vramorama` leases; `c_v5_m128_r2p24_1w` (`12.193 fills/s`) and `d_epoch1024_v5_r2p24_unique_1w` (`12.524 fills/s`) measure uncontended single-GPU steady-state throughput.*

### Preserved Empirical `> 6 GiB` Host RSS Envelope Boundaries (`5/5` Recorded)
- `c_v5_m128_r1p16_2w`: `2,836 MiB > 2,816 MiB` per-worker cap (2 workers exceed 6 GiB aggregate budget).
- `c_v5_m256_r1p16_1w`: `5,725 MiB > 5,632 MiB` cap (`value_domain_size = 2^22`).
- `c_v5_m256_r2p24_1w`: `5,683 MiB > 5,632 MiB` cap.
- `c_v5_m512_r1p16_1w`: `5,637 MiB > 5,632 MiB` cap.
- `c_v5_m512_r2p24_1w`: Hard WSL2 host-memory abort during `2^23` SPARK / `2^25` rate-2 WHIR codeword setup; confirms **`M=128`** (`2^19` R1CS, `2^21` SPARK value domain, `3,851.6 MiB` peak RSS) is the sharp Pareto frontier under `<= 6 GiB` host RSS.

### Gate D Bounded Recursive WHIR Verifier Feasibility Probe
- Relation: `experimental/shz-whir-recursive-probe/v1` (`K=4` Merkle queries, depth `18`, `8` sumcheck rounds, 2 child statements + VK identities bound).
- Measured bounded probe: **`34,022` constraints** (`2^16` padded), **`5.68s` GPU prove** (`145.5 MiB` VRAM, `617.2 MiB` RSS), **`556,424 B`** proof, **`21.2 ms`** pure-CPU cold verify.
- Measured per-primitive cost: `6,786` cons/Merkle opening (`497` cons/leaf hash), `29` cons/sumcheck+fold round, `3,127` cons for 2 child statements + VK checks.
- **Full `r2_f6_4_p24` recursion scaling**: Verifying a single child (`1,092` leaf hashes, `17,411` Merkle steps) requires **`7,863,642` constraints (`2^23`)**; 2-to-1 tree folding requires **`15,727,284` constraints (`2^24`)** — strictly exceeding the `<= 6 GiB` RSS envelope (`full_recursion_achieved: false`, `fits_6gib_rss_envelope_for_full_r2p24_recursion: false`). Complete `1,024`-fill (`8×128`) and `8,192`-fill (`64×128`) epochs therefore use non-recursive state-chained multiproof sets (`63/63` bit-exact account-root continuity links verified; `epoch_totals_sats = [7,343,692,545, 7,340,025,637, 3,666,908]`).

---

## 6. Gate E: Venue Economics, Complete-Epoch BitVM Audit & Regtest Controls

### 6.1 17-Session Continuous Replay (`1` Measured GPU vs `2, 8, 32, 128` Linear Extrapolations)

> **Extrapolation notice:** `1`-GPU rates are directly measured on the RTX 5080; `2, 8, 32, 128`-GPU tiers are linear parallel-shard extrapolations assuming independent per-GPU memory envelopes without multi-host network contention.

| Proving Profile | Measured `1`-GPU Rate (`fills/s`) | Speedup vs SHZ-01 `Rel3` (`1.77`) / `Rel4` (`3.39`) | RT Sessions (`1 / 2 / 8 / 32 / 128` GPUs) | `a01` (`620 f/s`) `128`-GPU p99 Lag / Net Coll. Lock | `a16` (`1,651 f/s`) `128`-GPU Drain | `a15` (`45,297 f/s`) `128`-GPU Drain / Net Coll. Lock |
|---|---:|---|---|---:|---:|---:|
| `v5_m128_r2p24` (uncontended, `1k` ep) | 12.193 | `6.89×` / `3.60×` | `0 / 0 / 0 / 0 / 3` of 17 | `10.52 s` / `13.72 BTC` | `14.03 s` | `1,686.5 s` / `5,434.8 BTC` |
| `v5_m128_r2p24` (64-sh sustained, `8k` ep) | 8.934 | `5.05×` / `2.64×` | `0 / 0 / 0 / 0 / 3` of 17 | `14.35 s` / `18.63 BTC` | `40.85 s` | `2,322.5 s` / `5,468.6 BTC` |
| `v5_m128_r2p24_unique` (`1k` ep) | 12.524 | `7.08×` / `3.69×` | `0 / 0 / 0 / 0 / 3` of 17 | `10.25 s` / `13.39 BTC` | `12.16 s` | `1,642.1 s` / `5,434.8 BTC` |
| `v5_m32_r2p24` (peak rate, `1k` ep) | **13.752** | **`7.77×` / `4.06×`** | `0 / 0 / 0 / 0 /` **`4`** of 17 | **`2.35 s`** / **`3.09 BTC`** | **`2.35 s` (RT!)** | `1,501.1 s` / `5,392.6 BTC` |

### 6.2 Vault-Retained Internal Balance Updates vs Separate Participant Withdrawals (`8,192` Fills)

- **Bilateral baseline**: `1,261,568 vB` (`5,046,272 WU`, `126.2%` of a 4 MWU block).
- **UTXORef internal balance update (0% withdrawal)**: **`1,675 vB` (`6,698 WU`, `0.17%` of a block, `99.87%` L1 weight reduction vs bilateral)** across 16 vaults.
- **Separate withdrawal cohorts (`bal_10k_100ms_2k_8192`, `1,983` active accounts)**:
  - `1%` (`20` accts): `984 vB` (`49.2 vB/wd`), combined `0.27%` of block.
  - `10%` (`198` accts): `8,638 vB` (`43.6 vB/wd`), combined `1.03%` of block.
  - `50%` (`992` accts): `43,152 vB` (`43.5 vB/wd`), combined `4.48%` of block.
  - `100%` (`1,983` accts): `86,261 vB` (`43.5 vB/wd`), combined `8.79%` of block.

### 6.3 Trace-VM V2 + ZOO-03 Bound Fused-64 Garbling Audit (Sampled vs Projected Separated)

Reconciled ZOO-03 macro path/plan cryptographic binding (`WHIR-GPU-ZOO-03/fused-mem-path/v2`, binding `program_id`, `code_root`, `start_step`, `path_len`, `path_descriptor_id`, and `plan_digest` fail-closed inside both `encode_fused_macro_witness_bits` and `step_circuit_v2_fused_macro`). All 5 freshly garbled `W=64` circuits passed honest acceptance (`H=true`), exit-tamper rejection (`T=false`), and live shifted-step mismatched-plan rejection (`Z3=true/true`).

| Audited Fixture | Trace-VM V2 Steps | `W=64` Leaves (`Auth MB/sh`) | **Measured** Sampled `W=64` Leaf Ciphertext | **Projected** `1`-Shard Fused-64 (`GiB`) | **Projected** Per-Fill (`GiB/fill`) | **Projected** Complete `1k`-Fill Epoch (`1-copy` / `3-copy`) | **Projected** Complete `8k`-Fill Epoch (`1-copy` / `3-copy`) |
|---|---:|---|---:|---:|---:|---|---|
| `v5_m128_r2p24_epoch8192_shard0` | 3,598,747 | 324,603 (`20.77 MB`) | **`247,254,960 B`** (`235.8 MiB`) | 11,285.06 GiB | **88.165 GiB** | **88.165 TiB** / 264.50 TiB | **705.316 TiB** / 2,115.95 TiB |
| `v5_m128_r2p24_unique_epoch1024_shard0` | 6,652,057 | 515,933 (`33.02 MB`) | **`247,254,800 B`** (`235.8 MiB`) | 19,390.26 GiB | 151.486 GiB | 151.486 TiB / 454.46 TiB | 1,211.891 TiB / 3,635.67 TiB |
| `v5_m128_r1p16_shard0` | 7,494,545 | 611,023 (`39.11 MB`) | **`247,254,880 B`** (`235.8 MiB`) | 21,975.28 GiB | 171.682 GiB | 171.682 TiB / 515.05 TiB | 1,373.455 TiB / 4,120.37 TiB |
| `v5_m128_r2p24_heldout_volshock_shard0` | 3,604,505 | 324,675 (`20.78 MB`) | **`247,254,944 B`** (`235.8 MiB`) | 11,295.52 GiB | 88.246 GiB | 88.246 TiB / 264.74 TiB | 705.970 TiB / 2,117.91 TiB |
| `v4_m128_r2p24_shard0` | 3,603,115 | 324,370 (`20.76 MB`) | *(trace-only)* | 11,290.76 GiB | 88.209 GiB | 88.209 TiB / 264.63 TiB | 705.672 TiB / 2,117.02 TiB |
| `v5_m32_r2p24_peak_throughput_shard0` | 3,187,934 | 286,501 (`18.34 MB`) | *(trace-only)* | 9,899.89 GiB | 309.371 GiB | 309.371 TiB / 928.11 TiB | 2,474.972 TiB / 7,424.92 TiB |
| `recursive_probe_k4_d18_r2p24` | 2,991,683 | 268,495 (`17.18 MB`) | **`370,618,848 B`** (`353.4 MiB`) | 9,243.17 GiB | *(outer probe)* | 9.027 TiB *(1 outer proof)* | 9.027 TiB *(1 outer proof)* |

### 6.4 Stock Bitcoin Core `/Satoshi:31.1.0/` Regtest Controls (Synthetic Funds Only)

Anchored live to `d_epoch8192_v5_r2p24_1w`'s terminal `btc_sha256_settlement_commit` (`1c6fb6d48f0b...`), `vk_sha256` (`7de7cf77c7e0...`), `trace_root` (`2b4ab3126622...`), and ZOO-03 `plan_digest` (`c1f2ca1d05bb...`) -> statement anchor `afc4ca62c92c...`:
- **Bilateral 16 CETs**: `9,856 WU` (`2,464 vB`, `616 WU/fill`).
- **UTXORef vault-retained internal balance update (1 tx + OP_RETURN)**: **`1,898 WU` (`475 vB`, `80.74%` reduction on 16 fills)**.
- **Separate participant withdrawals**: 10% cohort (2 outputs) = **`840 WU` (`210 vB`)**; 50% cohort (6 outputs) = **`1,528 WU` (`382 vB`, `63.7 vB/wd`)**.
- **BitVM3 optimistic dispute controls**: Honest settle **`1,440 WU`** (`892` assert + `548` payout); fraud dispute **`2,314 WU`** (`892` assert + `793` kickoff + `629` reject-label slash); input-wire equivocation slash **`649 WU`**.
- **Negative controls (`3/3` rejected by stock Core)**: `premature_csv_payout_rejected: true`, `settled_utxo_double_spend_rejected: true`, `wrong_preimage_disprove_rejected: true`.

---

## 7. Gate F: Exact Verification & Test Matrix

| Suite | Command / Scope | Result |
|---|---|---|
| `SatsHedgeZero` `shz_auction_gym` | `cargo test --release --locked` | **2 passed, 0 failed** |
| `SatsHedgeZero` `whir_batch_settlement` (CPU) | `cargo test --release --locked --lib` | **15 passed, 0 failed** (0 warnings) |
| `SatsHedgeZero` `whir_batch_settlement` (GPU) | `cargo test --release --locked --features gpu --lib` | **17 passed, 0 failed** |
| `zk-rusto-no-bitcoino` `whir-bitvm` (CPU) | `cargo test --release --locked --lib` | **8 passed, 0 failed** (13 ignored) |
| `zk-rusto-no-bitcoino` Gate E1 audit | `shz_auction_02_trace_and_garbling_audit` | **7/7 Trace-VM V2, 5/5 ZOO-03 garblings PASS** |
| `zk-rusto-no-bitcoino` Python sharder | `test_whir_proving_shards.py` | **7 passed, 0 failed** |
| `BitVMArena` `verifier_zoo` suite | `python3 -B -m unittest discover -s verifier_zoo/tests` | **43 passed, 1 skipped, 0 failed** (incl. 15 fail-closed mutations in `test_auction02_manifest.py`) |

---

## 8. Explicit Unresolved Blockers

1. **External signatures**: BIP-340/FROST participant order/withdrawal authorizations and DLC oracle attestations remain external to the R1CS clearing ledger.
2. **Recursion memory ceiling**: Full `r2_f6_4_p24` WHIR recursion (`7.86M` cons / `2^23` per child) exceeds the `<= 6 GiB` host RSS budget, keeping complete-epoch verification non-recursive (`8×128` / `64×128` chained shards).
3. **Complete-epoch BitVM3 setup & DA**: Even after the `121.6×` per-fill reduction vs `Rel1`, complete non-recursive epoch garbling still totals `88.17 TiB` (`1,024` fills) and `705.32 TiB` (`8,192` fills) per 1-copy operator setup, leaving offline storage, DA, and liveness open.
4. **Stock Bitcoin consensus gap**: Stock Bitcoin Core cannot natively verify WHIR proofs or execute garbled circuits; regtest dispute hashlocks use synthetic preimages (`production_ready: false`, `funded_verdict_binding: false`).
5. **Canonical relation separation**: All Gate B/C/D variants remain experimental (`equivalent_to_shz_v2_600b_transcript: false`) pending formal equivalence audit against `lnmarkets/sha256-transcript-accounting/v2`.
