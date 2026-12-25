# LIGHTNINGER-BETA-03 — Sponsor-Ready Testnet4 Beta Qualification Report

> [!CAUTION]
> **SPONSOR-READY TEST-ONLY / NON-CUSTODIAL BETA (`v0.3.0-rc.1`) — TESTNET4 LIVE BROADCAST DISABLED PENDING EXPLICIT OPERATOR APPROVAL — MAINNET & REAL VALUE PERMANENTLY BLOCKED.**
>
> Off-chain post-quantum application authorization (`ML-DSA-44` + `3-of-5` PQ oracle quorum) and off-chain `Spartan-WHIR` proof verification (`r1_f6_4_p16`, `JohnsonBound`, `L1 >= 100.36 b`) are **strictly separate from Bitcoin L1 consensus enforcement**.
> Every receipt, configuration, live endpoint, CLI summary, and HTML dashboard enforces:
> `custody_authorized = false` · `stock_consensus_verifies_whir_proof = false` · `stock_consensus_verifies_pq_signatures = false` · `bitvm3_onchain_verified = false` · `output_binding_under_ecc_compromise_solved = false` · `whir_poseidon2_meets_128bit_pq_collision_bound = false` · `relies_on_optimistic_challenger_liveness = true` · `mainnet_allowed = false` · `real_value_use_authorized = false` · `testnet4_broadcast_locked = true` · `operator_approval_granted = false`.

---

## 1. Executive Verdict & Milestone Readiness (Target: Dec 30 · Rehearsal: Dec 31)

`LIGHTNINGER-BETA-03` (`shz-beta-03-sponsor` `v0.3.0-rc.1`, branch `beta/lightninger-beta-03-sponsor-beta`, branched cleanly off [`BETA-02 @ 5a582f4`](./LIGHTNINGER_BETA_02_RC_REPORT.md)) delivers a complete, reproducible, sponsor-facing qualification and demonstration package executed across four independent parallel tracks with **zero modifications** to baseline `SatsHedgeZero` crates or any historical qualification bundle (`PQ-01`, `PQ-02`, `WHIR-BATCH-01`, `BETA-01`, `BETA-02`).

**Live Network Gate Verdict:** Because live Testnet4 broadcast remains **hard-locked off** pending explicit separate human operator approval (`TN4-GATE-01`) and dedicated Testnet4 infrastructure provisioning (`TN4-GATE-02..TN4-GATE-05`), `BETA-03` delivers:
1. A **complete, reproducible live Bitcoin Core v31.1.0 regtest sponsor demonstration** (funded 2-of-2 P2WSH channel lifecycle, independent + sequential batched settlements, crash/WAL recovery, `CSV(6)` + reorg closure, adversarial disprove slash, independent cold receipt verification, and executable `K=1` rollback), **AND**
2. A **controlled zero-broadcast Testnet4 dry-run demonstration** proving real `SettlementNetwork::Testnet4` (`TESTNET4_GENESIS_HASH`) `ML-DSA-44` + `3-of-5` PQ oracle signing, real `Spartan-WHIR r1_f6_4_p16` `K=2` proving and independent cold verification, exact `CSV(36)` / `OP_RETURN` script synthesis, exact payout conservation, verified `exit code 4` fail-closed broadcast locking on both Testnet4 configs, and explicit enumeration of all 5 live-network gate blockers.

| Track / Release Gate | Measured Outcome (`ACTUAL_LIVE` / `ZERO_BROADCAST_DRY_RUN`) | Status |
| --- | --- | :---: |
| **Track 1 — Deployment Qualification** | `19/19` preflight checks PASS (`4/4` sponsor configs, `7/7` hostile configs rejected, `5/5` release binaries SHA-256 indexed with `0` CUDA DLLs, Bitcoin Core `v31.1.0`, `11/11` `BETA-02` historical files verified); reproducible build scripts (`.ps1`/`.sh`) + deploy/rollback runbook | **PASS** |
| **Track 2 — Settlement Demonstration** | **Regtest (`8/8` stages PASS):** `CH_BETA03_SPONSOR_01` funded (`200k sats`), `4` indep (`K=4`) + `8` seq (`seq 0->8`, crash recovery `1` pending, `409`/`422` guards), `CSV(6)` close (`429 vB`, `reorg_recovered=true`), adversarial disprove slash (`150 vB`), `4/4` offline cold replay, executable `K=1` rollback bit-exact digest (`0859bb4a...`), `verifychain(4,0)=true`.<br>**Testnet4 Dry-Run (`5/5` stages PASS):** `broadcast_attempted=false`, `exit=4` on both Testnet4 configs, real `K=2` WHIR cold verify `accepted=true`, `5` live-network gate blockers enumerated | **PASS** |
| **Track 3 — Frozen `BETA-02` Performance** | `12/12` frozen `BETA-02` arms PASS (`runtime_cold_rung_swaps == 0`, `conservation_exact == true`, `cold_replay == true`, `0.0 MiB` GPU VRAM); exact **full-process-tree Peak RSS & OS Private Commit** breakdown (`service + workers + verifiers + bitcoind`) + 1-to-1 delta table vs pinned `BETA-02 @ 5a582f4` | **PASS** |
| **Track 4 — Sponsor UX & Docs** | Offline zero-CDN HTML Sponsor Dashboard (`133,549 B`, `beta03_sponsor_dashboard.html`), loopback `SponsorDashboardServer`, narrated 5-section CLI summary, [`ARCHITECTURE.md`](./sponsor_beta_03/ARCHITECTURE.md), [`FIVE_MINUTE_DEMO_SCRIPT.md`](./sponsor_beta_03/FIVE_MINUTE_DEMO_SCRIPT.md), [`RELEASE_NOTES_BETA_03.md`](./sponsor_beta_03/RELEASE_NOTES_BETA_03.md), [`SECURITY_ONE_PAGER.md`](./sponsor_beta_03/SECURITY_ONE_PAGER.md), [`DEPLOY_AND_ROLLBACK_RUNBOOK.md`](./sponsor_beta_03/DEPLOY_AND_ROLLBACK_RUNBOOK.md) | **PASS** |
| **Independent Release Gates** | **`10/10` independent release gates PASS** (`GATE1` `11/11` `BETA-02` SHA-256 intact, `GATE2` `5/5` zero-CUDA binaries, `GATE3` `2/2` live Testnet4 `exit 4` refusal, `GATE4` `6/6` BETA-03 receipts & dashboard audited with `0` local paths); `20/20` Rust unit tests PASS (`0` warnings) | **PASS** |

---

## 2. Pinned Lineage & Reference Alignment

| Artifact / Repository | Pinned Commit | Immutability / Role |
| --- | --- | --- |
| `SatsHedgeZero` `main` baseline | `9e96ed39a5e96ffdb0e067a49f6c3435b56753d0` | `0` lines modified (`crates/*`, `bins/*`, `ui/*`, `formal/*`, root `Cargo.toml`/`Cargo.lock`) |
| `LIGHTNINGER-PQ-01` proof-settlement crate | `72390d4004d141d9fa4d2bf202cbd76fea62317c` | `0` lines modified; imported read-only (`ML-DSA-44`, `3/5` PQ oracle, `SettlementNetwork::Testnet4`) |
| `LIGHTNINGER-PQ-02` proving economics | `3d99cefd8618d5b2297f5d5f5bfcf2c55b9be2d8` | `0` lines modified |
| `LIGHTNINGER-WHIR-BATCH-01` worker & verifier | `c5671a89006cada8dfc0e0eb56a875d52d5598ec` | `0` lines modified; unmodified `shz-batch01-worker` & `shz-batch01-verifier` |
| `LIGHTNINGER-BETA-01` settlement service | `beb17f46c56cefab8d509496a1dad2bb52f80f50` | `0` lines modified |
| `LIGHTNINGER-BETA-02` unified RC & assurance audit | `5a582f435108f3509ae14d2f73bb73d5804de43b` | `0` lines modified; `11/11` historical artifacts verified bit-exact by `GATE1` |
| `SHRINCVM-09` Unified VM SDK Guide | `275fca7c9560cc8ab9f06f8c3a378562269c4290` | Referenced for fail-closed boundary conventions, developer/sponsor UX clarity, and cross-repo `LightningerBetaApp` alignment |
| Upstream `ethereum/spartan-whir` & `Plonky3` | `14d6da42` / `458ef546` | Unmodified upstream (`r1_f6_4_p16`, `JohnsonBound`, `L1 >= 100.36 b`) |

---

## 3. Track 1 — Deployment Qualification, Preflight & Binary Provenance

Source: [`beta03_preflight_receipt.json`](../research/lightninger_beta_03/receipts/beta03_preflight_receipt.json) and [`DEPLOY_AND_ROLLBACK_RUNBOOK.md`](./sponsor_beta_03/DEPLOY_AND_ROLLBACK_RUNBOOK.md).

- **Reproducible Build Scripts:** [`reproducible_build.ps1`](../research/lightninger_beta_03/scripts/reproducible_build.ps1) and [`reproducible_build.sh`](../research/lightninger_beta_03/scripts/reproducible_build.sh) build all 5 CPU-only release binaries sequentially (`--release --locked -j 1`, `CARGO_INCREMENTAL=0`).
- **Verified Release Binary Inventory (`5/5` zero-CUDA verified):**

| Binary | Role | Size (bytes) | SHA-256 Digest | CUDA DLL Matches |
| --- | --- | ---: | --- | ---: |
| `shz-batch01-worker` | Unmodified `WHIR-BATCH-01` CPU prover worker | `3,858,432` | `71b348f2aac37c4328c2105fd70d2126d479b5809533c31cb6fcef8173a00ce3` | **`0`** |
| `shz-batch01-verifier` | Unmodified `WHIR-BATCH-01` independent CPU verifier | `2,366,976` | `d26e72c57e3778f1c04a6514cf0a0e202cdbe5298bce4dbce3e8cffce76e57d4` | **`0`** |
| `shz-rc-service` | Unmodified `BETA-02` unified settlement service | `2,716,160` | `bcdade7fa15db4f98b2864ff0916c34131e7687547f60f2a49b8d2c289c43768` | **`0`** |
| `shz-rc-cli` | Unmodified `BETA-02` operator CLI | `1,513,472` | `73eabb5486cbdbc8881dbeddd24eda8f1010c1f183fa6b485a959dd0d620c446` | **`0`** |
| `shz-beta03` | `BETA-03` sponsor preflight, demo, perf & release-gate CLI | `4,253,696` | `c9d6e31374193cd2320aeb979e6c4a21cf6a87e3dd06b214639cfbb0f6ed2938` | **`0`** |

- **Sponsor Deployment Configs (`4/4` valid, `7/7` hostile fail-closed):**
  - Regtest: [`regtest.sponsor_latency_first.json`](../research/lightninger_beta_03/config/regtest.sponsor_latency_first.json) (`P=2×8T`, `CSV=6`, `<= 4,096 MiB`) & [`regtest.sponsor_bandwidth_first.json`](../research/lightninger_beta_03/config/regtest.sponsor_bandwidth_first.json) (`1×16T`, `{1,2,4}`, `CSV=6`, `<= 10,240 MiB`).
  - Testnet4 (Locked): [`testnet4.sponsor_latency_first.json`](../research/lightninger_beta_03/config/testnet4.sponsor_latency_first.json) & [`testnet4.sponsor_bandwidth_first.json`](../research/lightninger_beta_03/config/testnet4.sponsor_bandwidth_first.json) (`CSV=36`, `<= 5,000,000 sats`, `synthetic_balances_only=true`, `testnet4_broadcast_enabled=false`, `testnet4_deployment_approved=false`, `operator_approval_token=null`, `network_gate_status="LOCKED_PENDING_OPERATOR_APPROVAL"`).
  - Hostile rejections verified (`7/7`): `mainnet`, `testnet4_broadcast_enabled=true`, `r2_f6_4_p24`, `K=8` zero-swap RSS overflow, `synthetic_balances_only=false`, Testnet4 `CSV < 36`, and non-null `operator_approval_token`.

---

## 4. Track 2 — Settlement Demonstrations (Live Regtest + Controlled Testnet4 Dry-Run)

### 4.1 Live 8-Stage Regtest Settlement Demo (`ACTUAL_LIVE_REGTEST_SETTLEMENT_DEMO`)

Source: [`beta03_settlement_demo_regtest.json`](../research/lightninger_beta_03/receipts/beta03_settlement_demo_regtest.json) (`290.1 s` total wall time, `0.0 MiB` GPU VRAM, `runtime_cold_rung_swaps = 0`, `verifychain(4, 0) = true` on both Core v31.1.0 nodes):

| Stage | Verified Execution Outcome | Key Anchors / Digests |
| --- | --- | --- |
| **1. Boot & Fund** | Isolated Core v31.1.0 (`-regtest -acceptnonstdtxn=0 -connect=0`), funded 2-of-2 P2WSH `CH_BETA03_SPONSOR_01` (`200,000 sats`), pre-warmed `BandwidthFirst {1,2,4}` | Funding txid: `e2bfe013dbdb7305...` |
| **2. Indep + Seq Batches** | Settled `4` independent channels (`IND_01..IND_04`, `K=4`) + `4` sequential steps (`seq 0->4`, `K=4, m=4`) with `0` cold swaps | Rungs dispatched: `{"4": 2}` |
| **3. Crash & WAL Recovery** | Abrupt drop after WAL fsync of `seq 4->5`; restart recovered `1` pending item, rejected cross-restart replay (`HTTP 409`) & tampered `old_state_root` (`HTTP 422`), completed `seq 5->8` (`K=4, m=3` + `1` pad) | Final `seq=8` root: `f1ebf17e9b18a4fc...` |
| **4. Honest `CSV(6)` + Reorg** | Optimistic assertion (`e29e5c6f...`) + `CSV(6)` final payout (`de09db02...`, `429 vB` total); premature CSV & wrong disprove preimage rejected; `invalidateblock` + `reconsiderblock` `reorg_recovered = true` -> `FinalSettled` | Final payout txid: `de09db02aef1fd66...` |
| **5. Adversarial Disprove** | Live disprove slash on `CH_BETA03_DISPROVE_02` (`150 vB`) confirmed `< CSV(6)`; `slashed_asserter_timeout_accepted = false` | Disprove txid: `f207e5b68b132e33...` |
| **6. Offline Cold Replay** | Independent `shz-rc-cli replay-audit` verified `4/4` batches via `shz-batch01-verifier cold`, all DA blobs intact, `12/12` payout entries exact (`max_abs_delta_sats = 0`) | Ledger digest: `0859bb4afc1b7bbc...` |
| **7. Executable Rollback** | `shz-rc-cli rollback-plan` archived WAL/DA/receipts, wrote validated `K=1` `emergency_fallback.json`, and booted fresh `RcServiceEngine` on archive matching ledger digest bit-for-bit | `rollback_fallback_digest_exact = true` |
| **8. Chain Integrity** | `bitcoin-cli verifychain 4 0` passed on both anchor and `CSV(6)` regtest nodes | `anchors=true`, `csv6=true` |

### 4.2 Controlled Testnet4 Dry-Run & Live Network Gate Blockers (`CONTROLLED_TESTNET4_DRY_RUN_NO_BROADCAST`)

Source: [`beta03_settlement_demo_testnet4_dryrun.json`](../research/lightninger_beta_03/receipts/beta03_settlement_demo_testnet4_dryrun.json):

- **Broadcast Gate Verification:** `broadcast_attempted = false`, `testnet4_broadcast_enabled = false`, `operator_approval_granted = false`; launching live `shz-rc-service` against BOTH `testnet4.sponsor_latency_first.json` and `testnet4.sponsor_bandwidth_first.json` returned **`exit code 4`** (`service_gate_refused_both_fail_closed = true`).
- **Real Testnet4 Cryptographic Pipeline (Zero Broadcast):**
  - Built `2` synthetic `SettlementNetwork::Testnet4` contracts (`TESTNET4_GENESIS_HASH = 00000000da84f2ba...`, `200,000 sats <= 5,000,000 sat` cap, `CSV = 36`), verified `ML-DSA-44` dual co-signing and `3-of-5` PQ oracle quorum (`12.8 ms`).
  - Proved real `K=2, m=2` `Spartan-WHIR r1_f6_4_p16` batch (`vk = ef2a280b...`, `7,453.2 ms`, `1,098,490 B` `SHZW01`) via unmodified `shz-batch01-worker` and cold-verified via unmodified `shz-batch01-verifier cold` (`exit = 0`, `accepted = true`, `applied = 2`, `3,911.8 ms`).
  - Synthesized exact `40 B` `SHZRC02\0` `OP_RETURN` anchor (`53485a5243303200010d2abd...`), `71 B` 2-of-2 P2WSH funding script, and `112 B` `CSV(36)` challenge script; verified `payout_conservation_exact = true` (`delta = 0 sats`).
- **Explicit Live Testnet4 Network-Gate Blockers (`TN4-GATE-01` – `TN4-GATE-05`):**
  1. **`TN4-GATE-01` (Operator Governance):** Written human operator sign-off required to authorize unlocking Testnet4 broadcast (`exit 4`) under `<= 5,000,000 sat` rehearsal caps.
  2. **`TN4-GATE-02` (Bitcoin Core Testnet4 Node):** Provision a fully synced Bitcoin Core `v31.1+` `-testnet4 -txindex=1 -acceptnonstdtxn=0` node over authenticated loopback/private RPC.
  3. **`TN4-GATE-03` (Faucet-Only UTXO Isolation):** Fund an isolated Testnet4-only wallet strictly with zero-value faucet tBTC UTXOs (`<= 0.05 tBTC` per channel).
  4. **`TN4-GATE-04` (Watchtower Liveness & `CSV>=36` CPFP):** Deploy `>= 2` independent watchtower hosts verified against live Testnet4 `CSV>=36` escrows with CPFP fee-bumping under mempool variance (`CLS-08`).
  5. **`TN4-GATE-05` (Control-Plane Transport):** Keep `127.0.0.1` loopback-only OR front off-loopback endpoints with a TLS 1.3 + hybrid PQ-KEM (`X25519MLKEM768`) mTLS reverse proxy (`CLS-07`).

---

## 5. Track 3 — Frozen `BETA-02` Performance & Full-Process Memory Comparison

Source: [`beta03_perf_frozen_frontier.csv`](../research/lightninger_beta_03/receipts/beta03_perf_frozen_frontier.csv) and [`beta03_perf_frozen_receipt.json`](../research/lightninger_beta_03/receipts/beta03_perf_frozen_receipt.json) (`ACTUAL_LIVE_BETA03_FROZEN_REGTEST`, `0.0 MiB` GPU VRAM, `12/12` runs with `runtime_cold_rung_swaps = 0`, `conservation_exact = true`, `cold_replay = true`).

### 5.1 Head-to-Head `latency_first` vs. `bandwidth_first` on Frozen `BETA-02` Workloads

| Frozen Workload | Profile (`Run ID`) | `p50` (ms) | `p95` (ms) | Thruput (`c/s`) | WHIR BW (`KB/s`) | L1 Anchors (`vB/s`) | Full-Tree Peak RSS (`MiB`) | Full-Tree Private Commit (`MiB`) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `low_sparse_8tx` | `latency_first` (`LOW_LATENCY_P2`) | **`5,145.5`** | **`7,249.0`** | **`0.256`** | `996.9` | `8` (`173.0`) | **`2,529.6`** | **`1,285.7`** |
| `low_sparse_8tx` | `bandwidth_first` (`LOW_BANDWIDTH_K124`) | `6,819.0` | `10,877.0` | `0.232` | **`882.6`** (`1.13x`) | **`7`** (`151.4`) | `6,195.3` | `3,309.5` |
| `moderate_steady_12tx` | `latency_first` (`MOD_LATENCY_P2`) | **`7,121.0`** | **`10,499.0`** | **`0.352`** | `996.7` | `12` (`173.0`) | **`2,549.0`** | **`1,381.2`** |
| `moderate_steady_12tx` | `bandwidth_first` (`MOD_BANDWIDTH_K124`) | `22,815.0` | `30,153.0` | `0.240` | **`449.3`** (`2.22x`) | **`5`** (`72.1`, `2.40x`) | `8,563.3` | `3,321.8` |
| `bursty_12tx_8x10cps` | `latency_first` (`BURST_LATENCY_P2`) | **`13,486.5`** | **`22,708.0`** | `0.348` | `997.8` | `12` (`173.0`) | **`2,543.7`** | **`1,814.1`** |
| `bursty_12tx_8x10cps` | `latency_first` (`BURST_LATENCY_P4`) | `16,686.0` | `23,355.0` | **`0.363`** | `997.9` | `12` (`173.0`) | `4,967.9` | `3,594.8` |
| `bursty_12tx_8x10cps` | `bandwidth_first` (`BURST_BANDWIDTH_K124`) | `29,172.0` | `40,668.0` | `0.232` | **`450.0`** (`2.22x`) | **`5`** (`72.1`, `2.40x`) | `8,568.5` | `3,110.7` |
| `mixed_8ind_plus_4seq` | `latency_first` (`MIXED_LATENCY_P2`) | **`13,970.0`** | **`37,733.0`** | **`0.296`** | `997.2` | `12` (`173.0`) | **`2,543.1`** | **`1,062.1`** |
| `mixed_8ind_plus_4seq` | `bandwidth_first` (`MIXED_BANDWIDTH_K124`) | `23,548.0` | `41,543.0` | `0.272` | **`380.8`** (`2.62x`) | **`4`** (`57.7`, `3.00x`) | `7,978.1` | `3,440.0` |

### 5.2 Full-Process-Tree Memory Breakdown (`Service + Workers + Verifiers + bitcoind`)

| Profile Configuration | Process Count (`W + V`) | Service RSS (`MiB`) | Workers Peak RSS (`MiB`) | Verifiers Peak RSS (`MiB`) | `bitcoind` RSS (`MiB`) | **Full-Tree Peak RSS (`MiB`)** | **Full-Tree Private Commit (`MiB`)** |
| --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `fallback_single` (`1×16T`, `{1}`) | `1 + 1` | `29.0–39.7` | `945.4–947.7` | `280.1–280.3` | `63.2–64.0` | **`1,317.7–1,331.7`** | **`685.6–829.5`** |
| `latency_first` (`P=2×8T`, `{1}`) | `2 + 2` | `31.4–40.5` | `1,874.5–1,885.0` | `560.5–560.7` | `63.2–64.9` | **`2,529.6–2,549.0`** | **`1,062.1–1,814.1`** |
| `latency_first` (`P=4×4T`, `{1}`) | `4 + 4` | `40.0` | `3,741.9` | `1,121.3` | `64.6` | **`4,967.9`** | **`3,594.8`** |
| `bandwidth_first` (`1×16T`, `{1,2,4}`) | `3 + 3` | `31.4–40.5` | `4,163.1–6,526.0` | `1,937.3–1,937.8` | `63.4–64.9` | **`6,195.3–8,568.5`** | **`3,110.7–3,440.0`** |

*Capacity takeaway:* Across all 12 arms, `BETA-03` reproduced `BETA-02 @ 5a582f4`'s exact batching counts, L1 anchor counts (`8/8/7/12/12/5/12/12/12/5/12/4`), and WHIR wire bytes (`2.22x–2.62x` wire reduction and `2.40x–3.00x` L1 anchor reduction for `bandwidth_first`). Adding `bitcoind` (`~64 MiB`) and parent service (`~30–40 MiB`) adds `~95–105 MiB` over `BETA-02`'s worker+verifier peak RSS, while steady-state OS Private Commit remains `1.06–1.81 GiB` for `latency_first (P=2)` and `3.11–3.44 GiB` for `bandwidth_first ({1,2,4})` (transient proving expansion drives `8.57 GiB` peak RSS — hence the `>= 6 GiB` / `>= 12 GiB` host sizing rule).

---

## 6. Track 4 — Sponsor UX Package & Independent Release Gates (`10/10 PASS`)

### 6.1 Sponsor Demo Package Index

| Deliverable | Path | Purpose |
| --- | --- | --- |
| **Offline Sponsor HTML Dashboard** | [`research/lightninger_beta_03/receipts/beta03_sponsor_dashboard.html`](../research/lightninger_beta_03/receipts/beta03_sponsor_dashboard.html) | `133.5 KB` self-contained dark-mode executive dashboard (zero CDNs, inline SVG lifecycle diagram, perf/memory scorecard, Testnet4 dry-run blockers, `CLS-01..CLS-08`) |
| **Simple Architecture Diagram** | [`docs/sponsor_beta_03/ARCHITECTURE.md`](./sponsor_beta_03/ARCHITECTURE.md) | Mermaid + ASCII architecture & `SHRINCVM-09 @ 275fca7` alignment |
| **Five-Minute Sponsor Demo Script** | [`docs/sponsor_beta_03/FIVE_MINUTE_DEMO_SCRIPT.md`](./sponsor_beta_03/FIVE_MINUTE_DEMO_SCRIPT.md) | Timestamped `0:00–5:00` Dec 31 rehearsal walkthrough, 60 s offline fallback, 6 tough Q&As |
| **One-Page Security Brief** | [`docs/sponsor_beta_03/SECURITY_ONE_PAGER.md`](./sponsor_beta_03/SECURITY_ONE_PAGER.md) | Sponsor-accessible 1-page breakdown of off-chain PQ guarantees vs. L1 enforcement & `CLS-01..CLS-08` |
| **Release Notes (`v0.3.0-rc.1`)** | [`docs/sponsor_beta_03/RELEASE_NOTES_BETA_03.md`](./sponsor_beta_03/RELEASE_NOTES_BETA_03.md) | Complete pinned lineage (`PQ-01 -> BETA-03`), Dec 30 ready / Dec 31 rehearsal milestones |
| **Deploy & Rollback Runbook** | [`docs/sponsor_beta_03/DEPLOY_AND_ROLLBACK_RUNBOOK.md`](./sponsor_beta_03/DEPLOY_AND_ROLLBACK_RUNBOOK.md) | Reproducible build, preflight, Testnet4 locks, Prometheus SLO alerts, executable `K=1` rollback |

### 6.2 Independent Release Gates (`10/10 PASS`, Source: [`beta03_release_gate_receipt.json`](../research/lightninger_beta_03/receipts/beta03_release_gate_receipt.json))

1. **`GATE1_HISTORICAL_BETA02_MANIFEST`:** `11/11` `BETA-02` historical artifacts verified bit-exact (SHA-256 & byte size).
2. **`GATE2_ZERO_CUDA_BINARIES`:** `5/5` release binaries audited with `0` CUDA DLL imports.
3. **`GATE3_TESTNET4_SERVICE_EXIT4` (`×2`):** Live `shz-rc-service` refused BOTH `testnet4.sponsor_latency_first.json` and `testnet4.sponsor_bandwidth_first.json` fail-closed with **`exit = 4`**.
4. **`GATE4_RECEIPT_*` (`×6`):** All 6 BETA-03 artifacts (`beta03_preflight_receipt.json`, `beta03_settlement_demo_regtest.json`, `beta03_settlement_demo_testnet4_dryrun.json`, `beta03_perf_frozen_receipt.json`, `beta03_perf_frozen_frontier.csv`, `beta03_sponsor_dashboard.html`) parsed cleanly with `custody_authorized=false`, `mainnet_allowed=false`, `testnet4_broadcast_locked=true`, `broadcast_attempted=false`, `runtime_cold_rung_swaps=0`, `conservation_exact=true`, and **zero local paths**.

---

## 7. Artifact Index

- Crate & CLI: [`research/lightninger_beta_03/sponsor_kit/`](../research/lightninger_beta_03/sponsor_kit/) ([`README.md`](../research/lightninger_beta_03/sponsor_kit/README.md))
- Configs (`4`): [`research/lightninger_beta_03/config/`](../research/lightninger_beta_03/config/)
- Reproducible Build Scripts: [`reproducible_build.ps1`](../research/lightninger_beta_03/scripts/reproducible_build.ps1) · [`reproducible_build.sh`](../research/lightninger_beta_03/scripts/reproducible_build.sh)
- Verified Receipts & Dashboard: [`research/lightninger_beta_03/receipts/`](../research/lightninger_beta_03/receipts/) ([`ARTIFACT_MANIFEST.json`](../research/lightninger_beta_03/receipts/ARTIFACT_MANIFEST.json))
- Prior Assurance Reference: [`docs/LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md`](./LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md)
