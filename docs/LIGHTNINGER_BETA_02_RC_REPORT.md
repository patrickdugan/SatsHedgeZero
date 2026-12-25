# LIGHTNINGER-BETA-02 — Release-Candidate Qualification Report & Testnet4 Readiness Checklist

> [!CAUTION]
> **TEST-ONLY / NON-CUSTODIAL RELEASE CANDIDATE — TESTNET4 BROADCAST DISABLED PENDING SEPARATE HUMAN APPROVAL — MAINNET & REAL VALUE PERMANENTLY BLOCKED.**
> Off-chain post-quantum application authorization (`ML-DSA-44` + `3-of-5` PQ oracle quorum) and off-chain `Spartan-WHIR` proof verification (`r1_f6_4_p16`) are **strictly separate from Bitcoin L1 consensus enforcement**.
> Every status snapshot, Prometheus scrape, receipt, and CLI audit output emitted by `shz-beta-02-rc` hard-pins:
> `offchain_whir_is_not_bitcoin_consensus = true` · `stock_consensus_verifies_whir_proof = false` · `stock_consensus_verifies_pq_signatures = false` · `bitvm3_onchain_verified = false` · `custody_authorized = false` · `output_binding_under_ecc_compromise_solved = false` · `whir_poseidon2_meets_128bit_pq_collision_bound = false` · `relies_on_optimistic_challenger_liveness = true` · `mainnet_allowed = false` · `real_value_use_authorized = false` · `testnet4_broadcast_disabled_pending_approval = true`.

---

## 1. Executive Summary & Release-Candidate Verdict

`LIGHTNINGER-BETA-02` (`shz-beta-02-rc` `v0.2.0-rc.1`, branch `beta/lightninger-beta-02-rc`, branched from `LIGHTNINGER-BETA-01 @ beb17f46c56cefab8d509496a1dad2bb52f80f50`) integrates four independently engineered domains — **Zero-Swap Scheduler**, **Settlement Lifecycle & Payout Accounting**, **Operator UX & Rollback**, and **Cryptographic Assurance & Residual Classical Audit** — into one reproducible, CPU-only (`0 MiB` GPU VRAM), `#![forbid(unsafe_code)]` release-candidate service build.

| Qualification Gate | Measured Outcome (`ACTUAL_LIVE_RC_REGTEST`) | Status |
| --- | --- | :---: |
| **Unified Service Build & Unit Tests** | `shz-rc-service`, `shz-rc-cli`, `shz-rc-qual` compile cleanly (`0` errors, `0` warnings); `10/10` unit tests pass (`0.12 s`) | **PASS** |
| **Zero-Swap Mixed-Arrival Frontier** | `12/12` live Bitcoin Core v31.1.0 regtest runs (`Low`, `Moderate`, `Bursty`, `Mixed 8-Indep + 4-Seq`) across `fallback_single`, `latency_first (P=2/4)`, and `bandwidth_first (pre-warmed K=1/2/4)`: **`runtime_cold_rung_swaps == 0` on all 12/12 runs** (completely eliminating BETA-01's `60.4 s` mid-burst cold-swap trap) | **PASS** |
| **Complete Channel Lifecycle & Recovery** | `Funded -> ActiveSequential -> BatchAnchored -> Abrupt Crash -> Deterministic WAL Recovery (1 pending item) -> OptimisticDisputeWindow CSV(6) (429 vB, reorg_recovered=true) -> FinalSettled` + live adversarial `Disproved` slash (`49240043...`, slashed asserter rejected); `verifychain 4 0 = true` on both regtest nodes | **PASS** |
| **Reproducible Payout Accounting Ledger** | `8/8` sequential steps + all `12/12` frontier runs: `conservation_delta_sats == 0`, `protocol_fee_sats == 0`, `WAL digest == independent receipt-only recomputation` (`8612aa73b0b596db...`) | **PASS** |
| **Operator UX, Audit & Executable Rollback** | `GET /`, `/health`, `/status`, `/metrics`, `/channels`, `/ledger`, `/assurance`, `/receipt/<id>`, `POST /submit`, `/verify-replay`, `/shutdown` + all `shz-rc-cli` subcommands verified live; `rollback-plan` archived WAL+DA+receipts, wrote validated `K=1` `emergency_fallback.json`, and booted with identical payout digest | **PASS** |
| **Preserved Assurance & Negative Controls** | **`19/19` controls PASS** (`10/10` RC controls `RC1..RC10` + `9/9` preserved `WHIR-BATCH-01` negative controls `AB1..AB7C`); **`0` CUDA DLL imports** across `shz-batch01-verifier`, `shz-rc-service`, `shz-rc-cli`; `8/8` residual classical dependencies cataloged (`CLS-01..CLS-08`) | **PASS** |
| **Testnet4 Broadcast Gate** | `testnet4.latency_first.json` & `testnet4.bandwidth_first.json` pass `config-check` (`exit 0`), pin `testnet4_broadcast_enabled = false` & `testnet4_deployment_approved = false`, and **fail closed (`exit 4`)** on live `shz-rc-service` launch until separately approved | **LOCKED / READY FOR APPROVAL** |
| **Baseline & Prior Qualification Preservation** | `0` lines modified in `crates/*`, `bins/*`, `ui/*`, `formal/*`, root `Cargo.toml`/`Cargo.lock`, `research/lightninger_{pq_01,pq_02,whir_batch_01,beta_01}/*` | **VERIFIED** |

---

## 2. Pinned Lineage & Delegated Unified Service Architecture

### 2.1 Pinned Commits & Read-Only Dependencies

| Component | Repository / Path | Pinned Commit |
| --- | --- | --- |
| `SatsHedgeZero` `main` baseline | `crates/*`, `bins/*`, `ui/*`, `formal/*` | `9e96ed39a5e96ffdb0e067a49f6c3435b56753d0` |
| `LIGHTNINGER-PQ-01` proof-settlement crate | `research/lightninger_pq_01/proof_settlement` | `72390d4004d141d9fa4d2bf202cbd76fea62317c` |
| `LIGHTNINGER-PQ-02` proving economics | `research/lightninger_pq_02` | `3d99cefd8618d5b2297f5d5f5bfcf2c55b9be2d8` |
| `LIGHTNINGER-WHIR-BATCH-01` worker & verifier | `research/lightninger_whir_batch_01/batch_bench` | `c5671a89006cada8dfc0e0eb56a875d52d5598ec` |
| `LIGHTNINGER-BETA-01` beta baseline | `research/lightninger_beta_01` | `beb17f46c56cefab8d509496a1dad2bb52f80f50` |
| TradeLayer batch methodology reference | `TradeLayer-Rust` | `ee560bcafac80fc380d2c49e88c6aa982e4f585b` |
| SatsHedgeZero TL batch circuit reference | `crates/shz-whir/src/tl_qproof_channel_batch.rs` | `7b76304ebc2544f067276e1df1f0ea700fe5efc3` |
| Upstream `ethereum/spartan-whir` | `spartan-whir` | `14d6da4211eda59e65cfd0af5e2dcd89d523edc3` |
| Upstream `Client-Side-Proving/Plonky3` | `Plonky3` | `458ef546a251ab4d9d73c453d24a414334786ca0` |

### 2.2 Four-Track Integrated Service (`research/lightninger_beta_02/rc_service`)

```mermaid
flowchart LR
    CLI["shz-rc-cli (config-check / status / submit / receipt / ledger / assurance / replay-audit / rollback-plan)"]
    HTTP["RcHttpServer (GET /, /health, /status, /metrics, /channels, /ledger, /assurance, /receipt/:id; POST /submit, /verify-replay, /shutdown)"]
    CFG["config.rs + profiles.rs (Fail-Closed Startup & Zero-Swap RSS Gate)"]
    SCHED["scheduler.rs (LatencyFirst P=2/4 K=1 | BandwidthFirst Pre-Warmed K=1/2/4 | FallbackSingle K=1)"]
    WORK["Unmodified shz-batch01-worker (Spartan-WHIR r1_f6_4_p16, CPU-only)"]
    VER["Unmodified shz-batch01-verifier (0 CUDA DLLs, JohnsonBound >= 100.36 b)"]
    STORE["wal.rs + payout_ledger.rs (fsync WAL + DA SHA-256 + Conservation Ledger + Rollback Archive)"]
    ASSUR["assurance.rs (CLS-01..CLS-08 + Zero-CUDA Binary Audit)"]
    L1["Isolated Bitcoin Core v31.1.0 Regtest (OP_RETURN + CSV(6) + Disprove)"]

    CLI --> HTTP
    CLI --> CFG
    CLI --> STORE
    CLI --> ASSUR
    CFG --> SCHED
    HTTP --> SCHED
    SCHED --> WORK
    WORK --> VER
    VER --> STORE
    SCHED --> L1
    HTTP --> ASSUR
```

| Delegated Domain | Modules Delivered | Key RC Invariants Enforced |
| --- | --- | --- |
| **1. Scheduler** | [`profiles.rs`](../research/lightninger_beta_02/rc_service/src/profiles.rs), [`scheduler.rs`](../research/lightninger_beta_02/rc_service/src/scheduler.rs) | Selectable `latency_first`, `bandwidth_first`, and `fallback_single` profiles; hard `runtime_cold_rung_swaps == 0` invariant (all allowed rungs pre-warmed at startup, zero runtime spawn/eviction); separate independent & per-channel sequential lanes (`seq_channels_in_flight` causal lock); bounded queues (`HTTP 429`); serialized regtest `rpc_lock`; exact OS kernel CPU-hours accounting |
| **2. Settlement** | [`payout_ledger.rs`](../research/lightninger_beta_02/rc_service/src/payout_ledger.rs), [`wal.rs`](../research/lightninger_beta_02/rc_service/src/wal.rs) | Explicit `ChannelLifecyclePhase` (`Funded`, `ActiveSequential`, `BatchAnchored`, `OptimisticDisputeWindow`, `FinalSettled`, `Disproved`); fsync'd `wal.jsonl` + atomic `da_store/<sha256>.shzw01` + verified receipt JSON; independent exact-payoff verification (`conservation_delta_sats == 0`, `protocol_fee_sats == 0`); deterministic order-independent `ledger_digest_sha256` recomputable offline from receipts alone; self-verifying rollback archive |
| **3. Operator UX** | [`config.rs`](../research/lightninger_beta_02/rc_service/src/config.rs), [`http_api.rs`](../research/lightninger_beta_02/rc_service/src/http_api.rs), [`shz_rc_service.rs`](../research/lightninger_beta_02/rc_service/src/bin/shz_rc_service.rs), [`shz_rc_cli.rs`](../research/lightninger_beta_02/rc_service/src/bin/shz_rc_cli.rs), [`config/*.json`](../research/lightninger_beta_02/config/) | Fail-closed config & zero-swap RSS validation; Winsock2-safe live HTML dashboard with red non-custodial banner; Prometheus `0.0.4` `/metrics`; full `shz-rc-cli` operator workflow including `replay-audit` and executable `rollback-plan` generating verified `K=1` `emergency_fallback.json`; hard `exit 4` refusal on `testnet4` until separate approval |
| **4. Assurance** | [`assurance.rs`](../research/lightninger_beta_02/rc_service/src/assurance.rs), [`LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md`](./LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md) | Preserved `ML-DSA-44` + `3-of-5` PQ oracle auth; preserved `r1_f6_4_p16` (`L1 >= 100.36 b`, `JohnsonBound`) & pinned 64-hex VK SHA-256 digests; pure-Rust zero-false-positive binary CUDA DLL scanner (`0` matches across verifier, service, CLI); exhaustive `CLS-01..CLS-08` residual classical dependency audit & explicit real-value blockers |

---

## 3. Live Regtest Latency / Throughput / Memory / Bandwidth / CPU-Hours Frontier

### 3.1 Methodology & Measurement Classification

- **Classification:** Every row in Table 3.2 is **`ACTUAL_LIVE_RC_REGTEST`** — executed end-to-end against live isolated **Bitcoin Core v31.1.0** (`-regtest -acceptnonstdtxn=0 -connect=0`) with real `ML-DSA-44` co-signing, real `3-of-5` PQ oracle verification, real `Spartan-WHIR r1_f6_4_p16` proving via unmodified `shz-batch01-worker`, real independent verification via unmodified `shz-batch01-verifier`, real confirmed `40 B` `SHZRC02\0` `OP_RETURN` L1 anchors (`173 vB` each), fsync'd WAL/DA persistence, and post-run independent `shz-batch01-verifier cold` + receipt-only payout ledger recomputation.
- **No Simulations Mixed In:** Prior `WHIR-BATCH-01` synthetic queue simulations (`c5671a89`) are kept strictly separate and are **not** mixed into Table 3.2.
- **CPU-Only / Shared-Host Execution Context:** All 12 runs used **`0.0 MiB` discrete GPU VRAM** (`cpu_only_zero_gpu_vram = true`, no rented compute). The final qualification run (`lightninger_beta_02_rc_receipt.json`, `1,885.1 s` total wall time) ran concurrently with heavy external host workloads on the same workstation; absolute latencies therefore reflect **loaded shared-host CPU contention** (whereas quiet-host pre-runs on the same binary achieved `2.76–3.35 s` `K=1` p50 and `0.418–0.445 c/s` on `MIXED_BANDWIDTH_K124`, consistent with `BETA-01` quiet-host baselines). Relative profile rankings and exact wire/RSS/L1-anchor/conservation metrics are deterministic across both quiet and loaded host conditions.
- **Four Repeatable Arrival Patterns:**
  1. `low_sparse_8tx`: `8` independent channels spaced `3.5 s` apart (`0.286 c/s`).
  2. `moderate_steady_12tx`: `12` independent channels spaced `2.2 s` apart (`0.455 c/s`).
  3. `bursty_12tx_8x10cps`: `12` independent channels (`3` steady + `8`-tx `10 c/s` spike + `1` tail).
  4. `mixed_8ind_plus_4seq`: `12` settlements interleaving `4` independent burst + `4` causally chained sequential steps (`seq 0->4` on one channel) + `4` independent mini-burst.

### 3.2 Complete Live Frontier Table (`ACTUAL_LIVE_RC_REGTEST`, Source: [`rc02_live_frontier.csv`](../research/lightninger_beta_02/receipts/rc02_live_frontier.csv))

| Run ID | Workload | Profile (`P×T`, Rungs) | Swaps | Batches (Mean Fill) | Cold Boot (s) | Live Wall (s) | Verified Thruput (`c/s`) | Finality `p50` (ms) | Finality `p95` (ms) | WHIR BW (`KB/s`) | L1 Anchors (`vB/s`) | Peak RSS (`MiB`) | CPU (`h / 1k`) |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `LOW_FALLBACK_K1` | `low_sparse_8tx` | `fallback_single` (`1×16T`, `{1}`) | `0` | `8` (`1.00`) | `6.9` | `45.8` | `0.175` | `6,283.0` | `21,240.0` | `997.8` | `8` (`173.0`) | `1,257` | `5.244` |
| `LOW_LATENCY_P2` | `low_sparse_8tx` | `latency_first` (`2×8T`, `{1}`) | `0` | `8` (`1.00`) | `14.8` | `30.0` | **`0.267`** | **`5,646.0`** | **`6,486.0`** | `996.8` | `8` (`173.0`) | `2,464` | `5.488` |
| `LOW_BANDWIDTH_K124` | `low_sparse_8tx` | `bandwidth_first` (`1×16T`, `{1,2,4}`) | `0` | `7` (`1.14`) | `45.7` | `32.5` | `0.246` | `6,263.5` | `11,424.0` | **`881.9`** | **`7` (`151.4`)** | `6,131` | `7.477` |
| `MOD_FALLBACK_K1` | `moderate_steady_12tx` | `fallback_single` (`1×16T`, `{1}`) | `0` | `12` (`1.00`) | `7.1` | `49.5` | `0.243` | **`12,310.5`** | `25,224.0` | `996.8` | `12` (`173.0`) | `1,267` | **`4.872`** |
| `MOD_LATENCY_P2` | `moderate_steady_12tx` | `latency_first` (`2×8T`, `{1}`) | `0` | `12` (`1.00`) | `15.0` | `43.0` | **`0.279`** | `13,550.5` | **`18,720.0`** | `997.1` | `12` (`173.0`) | `2,475` | `5.104` |
| `MOD_BANDWIDTH_K124` | `moderate_steady_12tx` | `bandwidth_first` (`1×16T`, `{1,2,4}`) | `0` | **`5` (`2.40`)** | `53.1` | `48.2` | `0.249` | `20,261.5` | `27,973.0` | **`449.4`** | **`5` (`72.1`)** | `8,501` | `6.705` |
| `BURST_FALLBACK_K1` | `bursty_12tx_8x10cps` | `fallback_single` (`1×16T`, `{1}`) | `0` | `12` (`1.00`) | `7.0` | `56.7` | `0.212` | `24,134.5` | `42,633.0` | `997.1` | `12` (`173.0`) | `1,267` | **`5.159`** |
| `BURST_LATENCY_P2` | `bursty_12tx_8x10cps` | `latency_first` (`2×8T`, `{1}`) | `0` | `12` (`1.00`) | `15.4` | `45.2` | `0.265` | **`20,408.5`** | `32,150.0` | `996.6` | `12` (`173.0`) | `2,478` | `5.166` |
| `BURST_LATENCY_P4` | `bursty_12tx_8x10cps` | `latency_first` (`4×4T`, `{1}`) | `0` | `12` (`1.00`) | `31.5` | **`39.3`** | **`0.305`** | `21,200.5` | **`28,957.0`** | `997.4` | `12` (`173.0`) | `4,900` | `5.560` |
| `BURST_BANDWIDTH_K124` | `bursty_12tx_8x10cps` | `bandwidth_first` (`1×16T`, `{1,2,4}`) | `0` | **`5` (`2.40`)** | `54.7` | `42.5` | `0.282` | `21,897.5` | `31,487.0` | **`450.1`** | **`5` (`72.1`)** | `8,497` | `6.558` |
| `MIXED_LATENCY_P2` | `mixed_8ind_plus_4seq` | `latency_first` (`2×8T`, `{1}`) | `0` | `12` (`1.00`) | `15.7` | `49.7` | `0.241` | **`18,805.5`** | `46,837.0` | `997.1` | `12` (`173.0`) | `2,479` | **`5.334`** |
| `MIXED_BANDWIDTH_K124` | `mixed_8ind_plus_4seq` | `bandwidth_first` (`1×16T`, `{1,2,4}`) | `0` | **`4` (`3.00`)** | `59.6` | **`43.2`** | **`0.278`** | `23,180.5` | **`40,611.0`** | **`373.3`** | **`4` (`57.7`)** | `7,902` | `6.820` |

*All 12 runs verified `conservation_exact = true`, `cold_replay_all_passed = true`, `gpu_vram_mib = 0.0`, and `runtime_cold_rung_swaps = 0`. Total wire bytes per settlement equal `WHIR BW + 12.1 KB` (`ML-DSA-44` participant auth + `3-of-5` PQ oracle evidence).*

### 3.3 Pareto Frontier Findings & Profile Selection Guidance

1. **Zero-Swap Pre-Warming Eliminates BETA-01's Cold-Swap Tail:** In `BETA-01`, adaptive `K=1/2/4` incurred a `60.4 s` `p95` spike during `bursty_12tx` whenever the single worker evicted `K=1` and cold-reinitialized `K=4`. Pre-warming all three rungs `{1, 2, 4}` at startup (`7,902–8,501 MiB` peak combined RSS `<= 10,240 MiB` hard ceiling) completely eliminates runtime cold swaps (`runtime_cold_rung_swaps == 0` across all 12 runs) and brings `BURST_BANDWIDTH_K124` (`42.5 s` wall, `31.5 s` `p95`) **faster than `BURST_LATENCY_P2`** (`45.2 s` wall, `32.2 s` `p95`) while cutting WHIR wire bytes **`2.22x`** (`450.1` vs `996.6 KB/settle`) and L1 `OP_RETURN` anchors **`2.40x`** (`5` vs `12`).
2. **`bandwidth_first (K=1/2/4)` Dominates Mixed Independent + Sequential Traffic:** On `mixed_8ind_plus_4seq`, `latency_first (P=2)` must serialize the 4 causal sequential steps (`seq 0->4`) one at a time on a single `K=1` worker, inflating `p95` to `46.8 s`. Pre-warmed `bandwidth_first` collapses all 4 sequential updates into **one `K=4` batch** (plus `K=2/K=4` independent batches = `4` batches total, `mean_fill = 3.00`), beating `latency_first (P=2)` simultaneously on **wall time (`43.2 s` vs `49.7 s`, `-13.1%`), verified throughput (`0.278` vs `0.241 c/s`, `+15.1%`), `p95` tail (`40.6 s` vs `46.8 s`, `-13.3%`), WHIR bandwidth (`373.3` vs `997.1 KB/settle`, `2.67x` reduction), and L1 anchor footprint (`57.7` vs `173.0 vB/settle`, `3.00x` reduction)**.
3. **Clear Operator Profile Selection Matrix:**
   - **Use `latency_first` (`P=2×8T`, `2.48 GiB` RSS, `~15 s` boot; or `P=4×4T`, `4.90 GiB` RSS for heavy independent bursts)** when workloads are predominantly independent channels on constrained RAM (`<= 4–6 GiB`) and minimum `p50` finality / lowest CPU-hours per 1k (`5.10–5.56 h/1k`) is prioritized over wire/L1 bandwidth.
   - **Use `bandwidth_first` (`K=1/2/4` pre-warmed, `7.9–8.5 GiB` RSS, `~50 s` one-time boot, `0` runtime swaps)** on hosts with `>= 12 GiB` available RAM/commit when mixed sequential + independent traffic, `2.2x–2.7x` WHIR DA bandwidth compression, or `2.4x–3.0x` L1 `OP_RETURN` anchor fee reduction matters.
   - **Use `fallback_single` (`K=1×16T`, `1.26 GiB` RSS, `~7 s` boot)** for minimal-footprint emergency rollback (`emergency_fallback.json`) or degraded-host operation.
   - **Keep `K=8` excluded from `<= 10 GiB` zero-swap hosts:** `config.rs` deterministically rejects `allowed_rungs = [1, 2, 4, 8]` (`18,850 MiB > 10,240 MiB` -> `ZERO_SWAP_RSS_EXCEEDED`), preventing mid-burst swap regressions by construction.

---

## 4. Complete Channel Lifecycle, Recovery, Payout Ledger & Rollback Verification

Phase 2 of `shz-rc-qual` exercised the full end-to-end channel lifecycle on isolated Bitcoin Core v31.1.0 regtest (`CH_RC_HONEST_01`, funding outpoint `df485e66367d95a9accd58907ab667ee77682ceac0f83a6ff6d596fa3cf5f7cd:0`, `200,000 sats` funded per step):

1. **Funding & Batched Sequential Updates (`seq 0 -> 4`):** Recorded `ChannelLifecyclePhase::Funded` in fsync'd `wal.jsonl`, admitted 4 causally chained sequential settlements (`S01..S04`), proved & independently verified them as `batch_00001_seq_k4_m4` (`K=4`, `m=4`, L1 anchor `a72086c0...`).
2. **Abrupt Crash & Deterministic WAL Recovery (`seq 4 -> 5`):** Admitted `S05` into fsync'd `wal.jsonl` and dropped the engine immediately prior to proving. Restarting `RcServiceEngine` deterministically recovered `recovered_from_existing_wal = true`, `recovered_pending_count = 1`, proved & anchored `batch_00002_seq_k1_m1` (`8cd9488e...`), rejected cross-restart replay of `S01` (`HTTP 409 REPLAY_REJECTED`), rejected a tampered `old_state_root` (`HTTP 422 BROKEN_STATE_BINDING`), and completed `S06..S08` as `batch_00003_seq_k4_m3` (`K=4`, `m=3`, `1` canonical padding slot, anchor `89b64be4...`), reaching exact final `seq = 8` state root `232e1b6c47a38322425a9e3d6fc508df31af320aae006a284e38f882f002dd5d`.
3. **Live Honest `CSV(6)` Optimistic Settlement + Reorg Durability:** Transitioned to `OptimisticDisputeWindow`, executed live Bitcoin Core v31.1.0 optimistic assertion (`aacd838f530f5ea7...`) and post-`CSV(6)` final payout (`655d3b34a5e29b04...`, `429 vB` total), confirming `premature_csv_rejected = true`, `wrong_preimage_rejected = true`, and `invalidateblock` + `reconsiderblock` `reorg_recovered = true`, then recorded `ChannelLifecyclePhase::FinalSettled`.
4. **Live Adversarial Disprove Slash (`CH_RC_DISPROVE_02`):** Executed `execute_adversarial_disprove_regtest` on a tampered assertion; challenger revealed the valid `OP_SHA256` disprove preimage at depth `< CSV(6)` (`4924004391455c069a6614d8aeb1f08be9ece665fb774b6055da15d9c5216c8c`), slashing the asserter and confirming `slashed_asserter_claim_rejected = true`.
5. **Reproducible Payout Accounting Ledger (`0` sat conservation error):**
   - `8` entries summed: `total_funded_sats = 1,600,000`, `total_long_net_sats = 851,291`, `total_short_net_sats = 734,069`, `total_anchor_sats = 2,640`, `total_fee_sats = 12,000` (`851,291 + 734,069 + 2,640 + 12,000 == 1,600,000`; `max_abs_conservation_delta_sats = 0`, `protocol_fee_sats = 0`).
   - `shz-rc-cli replay-audit` independently cold-replayed all `3/3` batches (`batch_00001_seq_k4_m4`, `batch_00002_seq_k1_m1`, `batch_00003_seq_k4_m3`), verified `3/3` DA blobs, and reproduced the exact WAL ledger digest `8612aa73b0b596db047a6855a5fc3c7a680b9857792a390040293a2e8af43273`.
6. **Verified Executable Rollback (`shz-rc-cli rollback-plan`):** Audited the store, created a self-verified archive (`wal.jsonl`, `da_store/`, `receipts/`, `vks/`, `rollback_manifest.json`), generated validated `emergency_fallback.json` (`profile = fallback_single`, `allowed_rungs = [1]`), and **booted a fresh `RcServiceEngine` directly from the archive + `emergency_fallback.json`**, matching `8612aa73b0b596db047a6855a5fc3c7a680b9857792a390040293a2e8af43273` bit-for-bit.

---

## 5. Qualification Controls & Preserved Negative Controls (`19 / 19 PASS`)

Source: [`rc02_controls.csv`](../research/lightninger_beta_02/receipts/rc02_controls.csv) and [`lightninger_beta_02_rc_receipt.json`](../research/lightninger_beta_02/receipts/lightninger_beta_02_rc_receipt.json).

| Control ID | Category | Result | Verified Behavior |
| --- | --- | :---: | --- |
| `RC1_CONFIG_PRESETS_AND_ZERO_SWAP_GUARD` | Operator UX / Config | **PASS** | `4/4` pinned regtest & testnet4 configs pass `config-check`; `5/5` hostile configs (`mainnet`, `r2_f6_4_p24`, `K=8` zero-swap RSS exceed, `testnet4_broadcast_enabled=true`, missing VK pin) fail closed |
| `RC2_LIVE_DASHBOARD_METRICS_AND_CLI` | Operator UX / Dashboard | **PASS** | Live `GET /`, `/status`, `/metrics` (`shz_rc_runtime_cold_rung_swaps_total 0`), `/channels`, `/ledger`, `/assurance` + `shz-rc-cli status`/`ledger`/`assurance` all pass with `custody_authorized=false` |
| `RC3_BACKPRESSURE_QUEUE_BOUND` | Scheduler Backpressure | **PASS** | Exact HTTP sequence `[202, 202, 202, 429]` at `max_queue_depth = 3` |
| `RC4_CROSS_RESTART_REPLAY_PROTECTION` | Settlement Replay | **PASS** | Cross-restart resubmission of committed `seq 0->1` rejected with `HTTP 409 REPLAY_REJECTED` |
| `RC5_BROKEN_STATE_BINDING` | Settlement State Binding | **PASS** | Tampered `old_state_root` rejected pre-admission with `HTTP 422 BROKEN_STATE_BINDING` |
| `RC6_VALUE_AND_FEE_BUDGET_CEILINGS` | Settlement Budgets | **PASS** | Over-value (`20M > 5M sats`) rejected `422 BUDGET_EXCEEDED`; over-fee (`25k > 10k sats`) rejected `422 FEE_BUDGET_EXCEEDED` |
| `RC7_CORRUPTED_DA_FAIL_CLOSED` | Settlement DA Integrity | **PASS** | `1`-bit tamper on persisted `.shzw01` blob fails closed in both `shz-rc-cli replay-audit` (`rc=4`) and `RcServiceEngine::start` (`DA_INTEGRITY_VIOLATION`) |
| `RC8_EXECUTABLE_ROLLBACK_AND_EMERGENCY_FALLBACK` | Operator UX Rollback | **PASS** | `rollback-plan` created verified archive + `K=1` `emergency_fallback.json` and booted cleanly with bit-exact payout digest `8612aa73...` |
| `RC9_ADVERSARIAL_DISPROVE_REGTEST_PATH` | Settlement Disprove | **PASS** | Adversarial disprove slash `49240043...` confirmed at `< CSV(6)` (slashed asserter rejected); honest `CSV(6)` reorg recovery passed |
| `RC10_ZERO_CUDA_AND_CLASSICAL_AUDIT` | Assurance Audit | **PASS** | Pure-Rust binary scan: `0` CUDA DLL matches across `shz-batch01-verifier`, `shz-rc-service`, `shz-rc-cli`; `8/8` residual classical dependencies cataloged (`CLS-01..CLS-08`) |
| `AB1_CONSERVATION_TAMPER_SLOT3` | Preserved `WHIR-BATCH-01` | **PASS** | Cold verifier `rc=4`, `applied_settlements=0` (atomic rejection of `+1 sat` conservation tamper in slot 3) |
| `AB2_MLDSA_AUTH_TAMPER_SLOT2` | Preserved `WHIR-BATCH-01` | **PASS** | Cold verifier `rc=3`, `applied_settlements=0` (`ML-DSA-44` signature verification failed for `long`) |
| `AB3_ORACLE_EQUIVOCATION_SLOT1` | Preserved `WHIR-BATCH-01` | **PASS** | Cold verifier `rc=3`, `applied_settlements=0` (conflicting prices `102200` vs `102700` for oracle member 1) |
| `AB4_WHIR_PROOF_BITFLIP` | Preserved `WHIR-BATCH-01` | **PASS** | Cold verifier `rc=3`, `applied_settlements=0` (`WhirVerifyFailed` on 1-bit proof tamper) |
| `AB5_FORGED_INACTIVE_PADDING_SLOT` | Preserved `WHIR-BATCH-01` | **PASS** | Cold verifier `rc=4`, `applied_settlements=0` (inactive padding slot deviates from canonical zero-effect sentinel) |
| `AB6_BROKEN_SEQUENTIAL_CAUSAL_LINK` | Preserved `WHIR-BATCH-01` | **PASS** | Cold verifier `rc=4`, `applied_settlements=0` (sequential `state_root` discontinuity between slots 1 and 2) |
| `AB7A_WRONG_VK_PIN` | Preserved `WHIR-BATCH-01` | **PASS** | Cold verifier `rc=3`, `applied_settlements=0` (`VK pin mismatch`) |
| `AB7B_WITHHELD_PROOF_DA` | Preserved `WHIR-BATCH-01` | **PASS** | Cold verifier `rc=4`, `applied_settlements=0` (`DATA_UNAVAILABLE: missing WHIR SHZW01 proof envelope`) |
| `AB7C_RELAXED_SOUNDNESS_REJECTED` | Preserved `WHIR-BATCH-01` | **PASS** | Relaxed `r2_f6_4_p24` (`L1 = 93.11 b`) rejected under strict `>= 100 b` `JohnsonBound` policy |

---

## 6. Cryptographic Assurance & Residual Classical Dependencies Summary

Full repo-grounded analysis, Cargo provenance, and 4-layer WHIR soundness breakdown live in the companion document **[`docs/LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md`](./LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md)** (`schema = "lightninger-beta-02-rc/assurance-audit/v1"`):

- **Preserved Off-Chain PQ Assurance:** `ML-DSA-44` (`fips204 = "0.5.0"`) dual co-signing + `3-of-5` PQ oracle quorum with fail-closed equivocation halt + `Spartan-WHIR r1_f6_4_p16` (`JohnsonBound`, Layer-1 interactive `>= 100.36 b`, Layer-2 ROM+PoW `>= 113.60 b`) verified by unmodified zero-CUDA `shz-batch01-verifier`.
- **Banked Layer-3 Bound:** Upstream 8-element KoalaBear Poseidon2 Merkle digest yields **`81.25–81.33 b` composed BHT quantum collision resistance** (`whir_poseidon2_meets_128bit_pq_collision_bound = false`; widening to `>= 13` elements required upstream).
- **8/8 Residual Classical Dependencies Cataloged (`CLS-01..CLS-08`):** `CLS-01` L1 `k256` `secp256k1` P2WSH funding/escrow signing; `CLS-02` untouched classical DLC/FROST/Taproot/LDK baseline workspace; `CLS-03` unsolved `QproofVM` PR #13 L1 output-binding obstruction under full ECC compromise (`Probe L1`); `CLS-04` external `bitcoind` wallet/BIP-324/SHA-256d infrastructure; `CLS-05` SHA-256 `256`-bit collision surfaces; `CLS-06` WHIR KoalaBear Poseidon2 Layer-3 `< 128 b` BHT; `CLS-07` loopback plaintext HTTP/1.1 API requiring external hybrid PQ-TLS (`X25519MLKEM768`) mTLS proxy before any off-host exposure; `CLS-08` optimistic challenger liveness, mempool fee-market pinning, and single-host DA availability.

---

## 7. Testnet4-Only Deployment Readiness Checklist (Broadcast Disabled Pending Approval)

Both Testnet4 RC configuration files are committed, schema-validated, and **hard-locked against live broadcast** (`testnet4_broadcast_enabled = false`, `testnet4_deployment_approved = false`):

- [`research/lightninger_beta_02/config/testnet4.latency_first.json`](../research/lightninger_beta_02/config/testnet4.latency_first.json) (`latency_first`, `P=2×8T`, `allowed_rungs=[1]`, `max_rss_mib_ceiling=4096`)
- [`research/lightninger_beta_02/config/testnet4.bandwidth_first.json`](../research/lightninger_beta_02/config/testnet4.bandwidth_first.json) (`bandwidth_first`, `1×16T`, `allowed_rungs=[1,2,4]`, `max_rss_mib_ceiling=10240`, `idle_window_ms=250`)

Verified live fail-closed gate: running `shz-rc-service --config <testnet4.*.json> ...` exits immediately with **`exit code 4`** (`FAIL-CLOSED: network='testnet4' config passed schema validation, but Testnet4 live broadcast is disabled pending separate human deployment approval`).

### Pre-Broadcast Gate Checklist (Required Before Any Separate Testnet4 Approval)

| # | Gate Item | Status in BETA-02 RC | Required Operator Action Before Enabling Testnet4 |
| --- | --- | :---: | --- |
| 1 | **Regtest Full Qualification (`19/19` controls, `12/12` zero-swap frontier, `verifychain 4 0 = true`)** | **COMPLETE** | Archive signed copy of `lightninger_beta_02_rc_receipt.json` + `ARTIFACT_MANIFEST.json` |
| 2 | **Pinned Configs, VK SHA-256 Digests, & Zero-CUDA Binary Verification** | **COMPLETE** | Re-run `shz-rc-cli config-check` and `shz-rc-cli assurance --verifier-bin <path>` on target Testnet4 host |
| 3 | **Executable Rollback & `K=1` Emergency Fallback Drill** | **COMPLETE (regtest)** | Confirm backup volume for `rollback-plan --archive-dir` on Testnet4 host |
| 4 | **Host RAM / Commit Sizing** | **DOCUMENTED** | Provision `>= 6 GiB` free RAM for `latency_first` (`P=2`) or `>= 12 GiB` free RAM/commit for `bandwidth_first` (`K=1/2/4` zero-swap) |
| 5 | **Testnet4 Synced Core v31.1+ Node & Faucet-Only Wallet** | **PENDING APPROVAL** | Provision dedicated `bitcoind -testnet4 -txindex=1 -acceptnonstdtxn=0`; fund strictly with zero-value Testnet4 faucet coins (`<= 0.05 tBTC` per settlement cap) |
| 6 | **Dispute Window & Watchtower Liveness (`CLS-08`)** | **PENDING APPROVAL** | Increase `dispute_csv_blocks` from regtest `6` to `>= 36–72` blocks; deploy independent watchtower monitoring assertion txids + CPFP fee-bumping under Testnet4 mempool variance |
| 7 | **Non-Loopback API Protection (`CLS-07`)** | **PENDING APPROVAL** | Keep `listen_addr = 127.0.0.1:...` OR front with TLS 1.3 + hybrid PQ-KEM (`X25519MLKEM768`) mTLS reverse proxy |
| 8 | **Explicit Human Deployment Approval** | **BLOCKED (BY POLICY)** | Obtain separate written human approval before unlocking Testnet4 broadcast in a dedicated deployment PR — **never** enable mainnet (`mainnet_allowed = false` permanently) |

### Explicit Issues Still Blocking Real-Value / Mainnet Use

Even after any future Testnet4 pilot, **real-value custody and mainnet remain blocked** until all 7 blockers in [`LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md §6`](./LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md#6-explicit-real-value--mainnet-blockers) are closed: (1) stock Bitcoin Core L1 WHIR/PQ verification absent (`custody_authorized = false`), (2) unresolved `QproofVM` PR #13 output-binding obstruction under ECC compromise (`Probe L1`), (3) WHIR Layer-3 KoalaBear Poseidon2 BHT `< 128 b` (`81.25–81.33 b`), (4) residual L1 `secp256k1` ECDSA funding/escrow spends (`CLS-01`), (5) optimistic challenger liveness & mempool/pinning stress (`CLS-08`), (6) single-host DA + loopback HTTP + test key management (`CLS-07`), and (7) independent external cryptographic/systems security audit.

---

## 8. Reproducible Artifact Index

| Artifact | Path |
| --- | --- |
| Unified RC Service Crate & Qualification Harness | [`research/lightninger_beta_02/rc_service/`](../research/lightninger_beta_02/rc_service/) ([`README.md`](../research/lightninger_beta_02/rc_service/README.md)) |
| Pinned Regtest & Testnet4 Configurations (`4` files) | [`research/lightninger_beta_02/config/`](../research/lightninger_beta_02/config/) |
| Full 4-Phase Qualification Receipt (`19/19` PASS) | [`research/lightninger_beta_02/receipts/lightninger_beta_02_rc_receipt.json`](../research/lightninger_beta_02/receipts/lightninger_beta_02_rc_receipt.json) |
| Live Mixed-Arrival Frontier CSV (`12/12`, `swaps=0`) | [`research/lightninger_beta_02/receipts/rc02_live_frontier.csv`](../research/lightninger_beta_02/receipts/rc02_live_frontier.csv) |
| Controls & Negative Controls CSV (`19/19` PASS) | [`research/lightninger_beta_02/receipts/rc02_controls.csv`](../research/lightninger_beta_02/receipts/rc02_controls.csv) |
| SHA-256 Artifact Manifest | [`research/lightninger_beta_02/receipts/ARTIFACT_MANIFEST.json`](../research/lightninger_beta_02/receipts/ARTIFACT_MANIFEST.json) |
| Cryptographic Assurance & Residual Classical Audit | [`docs/LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md`](./LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md) |
