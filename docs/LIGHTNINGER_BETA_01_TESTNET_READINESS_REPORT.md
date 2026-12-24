# LIGHTNINGER-BETA-01 — Testnet-Only Settlement Service Qualification & Testnet4 Readiness Report

> [!CAUTION]
> **TEST-ONLY QUALIFICATION — NOT AUTHORIZED FOR REAL VALUE OR MAINNET.**
> All live service executions ran exclusively on isolated **Bitcoin Core v31.1.0 regtest** (`-regtest -acceptnonstdtxn=0 -connect=0`, `verifychain 4 0 = true`) on **CPU-only (`0 MiB` GPU VRAM)** with test-only synthetic funds.
> **Actual Testnet4 live broadcast requires a separate explicit deployment approval** (`testnet4_deployment_approved = false` is hard-enforced in `shz-beta01-service` and `config/testnet4.pinned.json`).
> **Off-chain WHIR verification is NOT Bitcoin L1 consensus enforcement:** `custody_authorized = false`, `stock_consensus_verifies_whir_proof = false`, `bitvm3_onchain_verified = false`, `output_binding_under_ecc_compromise_solved = false`, `whir_poseidon2_meets_128bit_pq_collision_bound = false`, `mainnet_allowed = false`.

---

## 1. Executive Summary & Architectural Integration

Built directly on **`WHIR-BATCH-01 @ c5671a89006cada8dfc0e0eb56a875d52d5598ec`** (preserving zero-diff immutability across `crates/*`, `bins/*`, `ui/*`, `formal/*`, root `Cargo.toml`/`Cargo.lock`, `research/lightninger_pq_01/*`, `research/lightninger_pq_02/*`, and `research/lightninger_whir_batch_01/*`), `LIGHTNINGER-BETA-01` delivers a reviewable, CPU-first, fail-closed settlement service (`shz-beta01-service`) and operator CLI (`shz-beta01-cli`) that:

1. **Preserves the exact unmodified verifier, authorization rules, and proof parameters:**
   - Spawns unmodified **`shz-batch01-worker`** (prover) and unmodified **`shz-batch01-verifier`** (`#![forbid(unsafe_code)]`, `0` CUDA DLL imports across `shz-beta01-service.exe`, `shz-beta01-cli.exe`, and `shz-batch01-verifier.exe`).
   - Pins `whir_profile_id = "r1_f6_4_p16"` (`JohnsonBound`, `L1 >= 100.36 b`, `L2 >= 113.60 b`), pins all four VK SHA-256 digests (`K = 1, 2, 4, 8`), and mandates `ML-DSA-44` dual co-signing + 3-of-5 PQ oracle quorum + anti-equivocation.
2. **Separates Independent Channels from Sequential Single-Channel Lanes:**
   - **Independent lane:** executes in `k1_single` fallback (`K=1`, `1×16T`), `independent_workers` (`P=2×8T` or `P=4×4T`), or work-conserving `adaptive_ladder` (`W = 250 ms`).
   - **Sequential per-channel lane:** strictly serializes updates per `funding_outpoint` (`seq_channels_in_flight` lock), validating causal continuity (`old_seq`, `old_state_root`, `old_nullifier_root`) pre-admission AND inside the independent verifier.
3. **Enforces Bounded Queues, Resource Ceilings, Durable WAL, DA Integrity, & Explicit Backpressure:**
   - Bounded admission queues (`HTTP 429 BACKPRESSURE_QUEUE_FULL` with `retry_after_ms`), test-only value & fee ceilings (`HTTP 422 BUDGET_EXCEEDED`), cross-restart replay protection (`HTTP 409 REPLAY_REJECTED`), atomic fsync'd `wal.jsonl` + `da_store/<sha256>.shzw01` (verified byte-for-byte on every restart), and `K = 1` single-settlement fallback.
4. **Live Qualification Verdict (`17/17` Controls Passed, `11/11` Live Regtest Workloads Cold-Replayed):**
   - **Critical Operational Finding Invisible in Simulation:** Live regtest burst testing exposed a **`45-second` mid-burst cold-rung-swap latency trap** when `K = 8` (`9.4 GiB` RSS alone) was included in a `10 GiB` RSS-capped adaptive ladder (`60.4 s` p50 finality, `0.164 c/s`). Capping `10 GiB` beta hosts to **100% pre-warmed `allowed_rungs = [1, 2, 4]`** eliminated cold swaps completely, cutting live burst `p50` finality **`-74.4%` (`60.4 s -> 15.4 s`)**, lifting throughput **`2.45x` (`0.164 -> 0.402 c/s`)**, cutting RSS **`-22.4%` (`9.4 -> 7.3 GiB`)**, and still delivering **`2.18x` WHIR proof compression** and **`2.4x` L1 anchor amortization**.

---

## 2. Pinned Commits & Preserved Invariants

| Component | Exact Pinned Commit / Check | Immutability / Audit |
| --- | --- | --- |
| `SatsHedgeZero` `main` baseline | `9e96ed39a5e96ffdb0e067a49f6c3435b56753d0` | `0` lines modified |
| `LIGHTNINGER-PQ-01` | `72390d4004d141d9fa4d2bf202cbd76fea62317c` | `0` lines modified |
| `LIGHTNINGER-PQ-02` | `3d99cefd8618d5b2297f5d5f5bfcf2c55b9be2d8` | `0` lines modified |
| `LIGHTNINGER-WHIR-BATCH-01` | `c5671a89006cada8dfc0e0eb56a875d52d5598ec` | `0` lines modified (parent commit) |
| `ethereum/spartan-whir` | `14d6da4211eda59e65cfd0af5e2dcd89d523edc3` | Upstream pinned |
| `Client-Side-Proving/Plonky3` | `458ef546a251ab4d9d73c453d24a414334786ca0` | Upstream pinned |
| Verifying Key Pins (`r1_f6_4_p16`) | `K=1: 630df71ad528...`, `K=2: ef2a280bdc82...`, `K=4: 4e3554bee164...`, `K=8: 92eab159acb7...` | Verified fail-closed on worker spawn |
| PE DLL Audit (`service`, `cli`, `verifier`) | `0` CUDA DLL imports, `#![forbid(unsafe_code)]` | Verified on release `.exe` binaries |

---

## 3. Phase 1 — Actual Live Regtest Service Benchmarks (`ACTUAL_LIVE_SERVICE_REGTEST`)

Every row below is **actual live end-to-end execution** against a running `BetaHttpServer` + `BetaServiceEngine` + isolated Bitcoin Core v31.1.0 regtest (`-acceptnonstdtxn=0`, real mined `OP_RETURN` anchors per batch, real unmodified `shz-batch01-verifier` warm verification + cold `POST /verify-replay`, and **actual Windows kernel `GetProcessTimes` CPU-hours** across all workers, verifiers, and service processes). Raw CSV: [`beta01_live_workloads.csv`](../research/lightninger_beta_01/receipts/beta01_live_workloads.csv).

| Run ID | Workload (`ACTUAL_LIVE_SERVICE_REGTEST`) | Mode (`P × T`, Rungs) | Batches (Fill) | Cold Boot | Live Wall | Verified CPS | Finality `p50` / `p95` | WHIR BW / Sett. (Total w/ PQ Auth) | L1 Anchor vB / Sett. | Peak RSS | Measured CPU-s (Short-Run CPU-h / 1k)* | Cold Replay |
| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | :---: |
| `LOW_K1_SINGLE` | `low_sparse_8tx` (`0.29 c/s`) | `k1_single` (`1×16T`) | `8` (`1.00`) | `5.4 s` | `27.7 s` | `0.288 c/s` | `3,198` / `3,330 ms` | `997.3 KB` (`1,009.1 KB`) | `173.0 vB` | `1,249 MiB` | `144.0 s` (`5.002 h/1k`) | **PASS** |
| `LOW_INDEP_P2` | `low_sparse_8tx` (`0.29 c/s`) | `indep_workers` (`2×8T`) | `8` (`1.00`) | `10.4 s` | `28.5 s` | `0.281 c/s` | `3,864` / `4,129 ms` | `997.9 KB` (`1,009.7 KB`) | `173.0 vB` | `2,456 MiB` | `152.7 s` (`5.301 h/1k`) | **PASS** |
| **`LOW_ADAPTIVE_LADDER`** | `low_sparse_8tx` (`0.29 c/s`) | `adaptive` (`{1}`, idle `250ms`) | `8` (`1.00`) | `35.1 s` | `27.5 s` | **`0.291 c/s`** | **`3,089` / `3,301 ms`** | `997.3 KB` (`1,009.1 KB`) | `173.0 vB` | `4,945 MiB` | `206.5 s` (`7.171 h/1k`) | **PASS** |
| `MOD_K1_SINGLE` | `moderate_steady_12tx` (`0.45 c/s`) | `k1_single` (`1×16T`) | `12` (`1.00`) | `4.6 s` | `32.6 s` | `0.369 c/s` | `5,611` / `8,299 ms` | `997.1 KB` (`1,008.9 KB`) | `173.0 vB` | `1,247 MiB` | `204.3 s` (`4.730 h/1k`) | **PASS** |
| **`MOD_INDEP_P2`** | `moderate_steady_12tx` (`0.45 c/s`) | **`indep_workers` (`2×8T`)** | `12` (`1.00`) | `8.9 s` | **`27.9 s`** | **`0.431 c/s`** | **`3,968` / `4,262 ms`** | `997.5 KB` (`1,009.3 KB`) | `173.0 vB` | `2,457 MiB` | **`204.1 s` (`4.724 h/1k`)** | **PASS** |
| `MOD_ADAPTIVE_LADDER` | `moderate_steady_12tx` (`0.45 c/s`) | `adaptive` (`{1:3, 2:3, 4:1}`) | **`7` (`1.71`)** | `35.2 s` | `34.0 s` | `0.353 c/s` | `8,328` / `13,805 ms` | **`614.8 KB`** (`626.6 KB`) | **`100.9 vB`** | `8,489 MiB` | `285.7 s` (`6.613 h/1k`) | **PASS** |
| `BURST_K1_SINGLE` | `bursty_12tx_8x10cps` | `k1_single` (`1×16T`) | `12` (`1.00`) | `4.9 s` | `33.3 s` | `0.360 c/s` | `11,742` / `21,120 ms` | `996.6 KB` (`1,008.4 KB`) | `173.0 vB` | `1,252 MiB` | **`198.4 s` (`4.593 h/1k`)** | **PASS** |
| `BURST_INDEP_P2` | `bursty_12tx_8x10cps` | `indep_workers` (`2×8T`) | `12` (`1.00`) | `9.9 s` | `25.5 s` | `0.470 c/s` | **`9,390`** / `15,146 ms` | `997.0 KB` (`1,008.8 KB`) | `173.0 vB` | `2,469 MiB` | `203.9 s` (`4.721 h/1k`) | **PASS** |
| **`BURST_INDEP_P4`** | `bursty_12tx_8x10cps` | **`indep_workers` (`4×4T`)** | `12` (`1.00`) | `20.0 s` | **`24.4 s`** | **`0.491 c/s`** | `9,550` / **`14,566 ms`** | `997.6 KB` (`1,009.4 KB`) | `173.0 vB` | `4,890 MiB` | `222.0 s` (`5.139 h/1k`) | **PASS** |
| `BURST_ADAPTIVE_LADDER` | `bursty_12tx_8x10cps` | `adaptive` (`{1,2,4,8}` **w/ K=8 swap!**) | `4` (`3.00`) | `30.6 s` | `73.0 s` | `0.164 c/s` | `60,421` / `66,629 ms` | **`376.5 KB`** (`388.3 KB`) | **`57.7 vB`** | `9,427 MiB` | `364.7 s` (`8.442 h/1k`) | **PASS** |
| **`BURST_ADAPTIVE_K124`** | `bursty_12tx_8x10cps` | **`adaptive` (`{1,2,4}` zero-swap!)** | **`5` (`2.40`)** | `31.4 s` | **`29.8 s`** | **`0.402 c/s`** | **`15,440` / `23,074 ms`** | **`456.9 KB`** (`468.7 KB`) | **`72.1 vB`** | **`7,311 MiB`** | `283.0 s` (`6.552 h/1k`) | **PASS** |

\* **CPU-Hours Accounting Note (Short-Run vs. Steady-State):** `measured_cpu_seconds` is exact OS kernel CPU-time (`User + Kernel` across ALL Rayon threads of all prover workers + verifiers + service process), which **includes one-time cold setup CPU** (especially noticeable on 8–12 tx runs where pre-warming `{1, 2, 4}` spends `~85–100` CPU-s once at boot!). Subtracting cold boot CPU gives **steady-state marginal proving CPU**: `~15.5–16.5 CPU-s/settlement` (`~4.3–4.6 CPU-h / 1,000 settlements`) on `K = 1` and `~14–16 CPU-s/settlement` (`~3.9–4.4 CPU-h / 1,000 settlements`) on pre-warmed `K = 2, 4`!

### Actual Live Execution vs. `WHIR-BATCH-01` Queue Simulation (Explicit Distinction)

| Dimension | `WHIR-BATCH-01` Queue Simulation (`QUEUE_SIMULATION_MEASURED_VECTORS`) | `LIGHTNINGER-BETA-01` Actual Live Service (`ACTUAL_LIVE_SERVICE_REGTEST`) |
| --- | --- | --- |
| Scope & Fidelity | 600-event discrete-event steady-state simulator (assumes all rungs `{1, 2, 4, 8}` pre-warmed permanently; `0 ms` rung-swap cost; excludes L1 mining & HTTP/WAL fsync) | Real HTTP `POST /submit`, real fsync WAL + DA writes, real OS worker/verifier IPC, real mined Bitcoin Core v31.1.0 `OP_RETURN` anchors (`~170–260 ms` per batch), real memory ceiling enforcement |
| **Live Reality Caught Only by Actual Execution** | Predicted `WorkConserving_Pow2SparkLadder_250ms` `{1,2,4,8}` achieves `18.1 s` p50 / `32.9 s` p95 on bursts | Under a **`10 GiB` RSS ceiling**, escalating to an unwarmed `K = 8` triggered mid-burst eviction + `~48 s` cold `K = 8` setup/VK-auth (`60.4 s` p50, `0.164 c/s`). Capping `10 GiB` beta hosts to **pre-warmed `{1, 2, 4}`** (`BURST_ADAPTIVE_K124`) restored **`15.4 s` p50 / `23.1 s` p95** (`0.402 c/s`, `456.9 KB/s`) with zero runtime cold swaps! |
| Throughput Confirmation | Predicted `P = 4` beats single-prover latency on bursts while `K = 1` / `P = 2` lead at low/moderate load | **Confirmed live:** `MOD_INDEP_P2` (`3.97 s` p50, `0.431 c/s`) and `BURST_INDEP_P4` (`9.55 s` p50, `0.491 c/s`) lead on latency/throughput when bandwidth (`~1 MB/s`) is cheap; `BURST_ADAPTIVE_K124` leads when wire BW (`457 KB/s`) & L1 anchor vBytes (`72 vB/s`) matter or for sequential channels! |

---

## 4. Phase 2 — Sequential Channel Lifecycle (`seq 0 -> 8`) & Deterministic Crash/Restart Recovery

Executed live on `CH_BETA_SEQ_01` (funded 2-of-2 P2WSH UTXO on Core v31.1.0 regtest):
1. **Live Causal Batching (`seq 0 -> 4`):** 4 sequential updates submitted over HTTP batched into `batch_00001_seq_k4_m4` (`K = 4`, single `OP_RETURN` anchor) -> committed tip `seq = 4`, `state_root = 4761b6cada7433f8...`.
2. **Abrupt Crash After WAL Fsync (`seq 4 -> 5`):** Admitted `seq 4 -> 5` to fsync'd `wal.jsonl` and terminated engine prior to dispatch.
3. **Deterministic Restart Recovery:** Fresh `BetaServiceEngine` replayed `wal.jsonl`, verified SHA-256 of every DA `.shzw01` blob on disk (`recovered_from_existing_wal = true`, `recovered_pending_count = 1`), automatically drained & committed `batch_00002_seq_k1_m1` (`seq 4 -> 5`) without resubmission or duplicate execution!
4. **Cross-Restart Replay & Broken State Binding Rejected:** Resubmitting `seq 0 -> 1` returned **`HTTP 409 REPLAY_REJECTED`**; submitting a tampered `old_state_root` for `seq 5 -> 6` returned **`HTTP 422 BROKEN_STATE_BINDING`**.
5. **Completion (`seq 5 -> 8`), Live `CSV(6)` Close, & Offline Cold Audit:** Remaining 3 updates batched cleanly into `batch_00003_seq_k4_m3` (`K = 4`, `3` active + `1` canonical sentinel pad) -> final committed tip `seq = 8`, exact canonical `state_root = 6ca8cf073714e3918861884a7ba7c27b63b7cc7060b6c34f419d66b213d99b23`. Final optimistic `CSV(6)` payout confirmed on regtest (`429 vB`, assertion `4462e54b...`, final payout `fe25d2d9...`). Offline `shz-beta01-cli replay-audit` independently cold-replayed **`3/3` batches (`100%` PASS)** and verified all `3` DA blobs!

---

## 5. Phases 3 & 4 — Complete 17/17 Operational & Preserved Cryptographic Controls

Raw CSV: [`beta01_service_controls.csv`](../research/lightninger_beta_01/receipts/beta01_service_controls.csv). All 17 controls passed fail-closed:

| Control ID | Category | Result | Verified Behavior |
| --- | --- | :---: | --- |
| `SVC1_BACKPRESSURE_QUEUE_BOUND` | Service Backpressure | **PASS** | `max_queue_depth = 3`: HTTP sequence `[202, 202, 202, 429]` (`BACKPRESSURE_QUEUE_FULL`, counter incremented) |
| `SVC2_CROSS_RESTART_REPLAY_PROTECTION` | Replay Protection | **PASS** | Committed `seq 0->1` resubmitted after restart rejected with `HTTP 409 REPLAY_REJECTED` |
| `SVC3_BROKEN_SEQUENTIAL_STATE_BINDING` | State Binding | **PASS** | Tampered `old_state_root` rejected pre-admission with `HTTP 422 BROKEN_STATE_BINDING` |
| `SVC4_VALUE_AND_FEE_BUDGET_CEILINGS` | Budget Ceilings | **PASS** | `20M > 10M sat` value cap (`422 BUDGET_EXCEEDED`) and `25k > 10k sat` fee cap (`422 FEE_BUDGET_EXCEEDED`) |
| `SVC5_PINNED_AND_HOSTILE_CONFIG_AUDIT` | Pinned Config | **PASS** | `regtest.pinned.json` & `testnet4.pinned.json` PASS; `mainnet`, `r2_f6_4_p24`, `K=16`, and `testnet4_deployment_approved=true` ALL rejected (`rc=3`) |
| `SVC6_CORRUPTED_DA_BLOB_FAIL_CLOSED` | DA Integrity | **PASS** | 1-bit flip in `da_store/<sha>.shzw01` fails closed on BOTH `shz-beta01-cli replay-audit` (`rc=4`) AND service startup (`DA_INTEGRITY_VIOLATION`) |
| `SVC7_DETERMINISTIC_RESTART_RECOVERY` | Crash Recovery | **PASS** | Pending WAL item recovered across abrupt stop with zero loss/duplication; exact `seq=8` root `6ca8cf07...` |
| `SVC8_STATUS_UI_CLI_AND_CUSTODY_BOUNDARY` | UI / CLI / Custody | **PASS** | `GET /` (HTML), `GET /status` (JSON), and `shz-beta01-cli status` all assert `custody_authorized=false` & `stock_consensus_verifies_whir_proof=false` |
| `AB1_CONSERVATION_TAMPER_SLOT3` | Preserved Negative | **PASS** | `+1 sat` inflation in slot 3 atomically rejected (`rc=4`, `applied_settlements=0`) |
| `AB2_MLDSA_AUTH_TAMPER_SLOT2` | Preserved Negative | **PASS** | `ML-DSA-44` sig bit-flip in slot 2 atomically rejected (`rc=3`, `applied_settlements=0`) |
| `AB3_ORACLE_EQUIVOCATION_SLOT1` | Preserved Negative | **PASS** | Conflicting 3/5 PQ oracle price in slot 1 atomically rejected (`rc=3`, `applied_settlements=0`) |
| `AB4_WHIR_PROOF_BITFLIP` | Preserved Negative | **PASS** | 1-bit flip in `SHZW01` proof bytes atomically rejected (`rc=3`, `applied_settlements=0`) |
| `AB5_FORGED_INACTIVE_PADDING_SLOT` | Preserved Negative | **PASS** | Mutated padding slot in partial `K=4 (m=3, pad=1)` batch atomically rejected (`rc=4`, `applied_settlements=0`) |
| `AB6_BROKEN_SEQUENTIAL_CAUSAL_LINK` | Preserved Negative | **PASS** | Broken `old_state_root` link in `SEQ_K4` atomically rejected (`rc=4`, `applied_settlements=0`) |
| `AB7A_WRONG_VK_PIN` | Preserved Negative | **PASS** | Wrong `expected_vk_sha256` pin atomically rejected (`rc=3`, `applied_settlements=0`) |
| `AB7B_WITHHELD_PROOF_DA` | Preserved Negative | **PASS** | Missing `whir_envelope_hex` (`DATA_UNAVAILABLE`) atomically rejected (`rc=4`, `applied_settlements=0`) |
| `AB7C_RELAXED_SOUNDNESS_REJECTED` | Preserved Negative | **PASS** | Strict `>= 100 b` L1 interactive gate rejects `r2_f6_4_p24` (`93.11 b < 96.00 b`) |

---

## 6. Testnet4-Only Deployment Readiness Checklist (Approval-Gated)

Actual Testnet4 live deployment is **NOT executed in BETA-01** and requires a **separate human deployment approval**. Every prerequisite is audited below:

| Domain | Requirement | Regtest Status | Required Before Testnet4 Go-Live Approval |
| --- | --- | :---: | --- |
| **1. Channel Lifecycle** | 2-of-2 P2WSH funding, sequential updates, cooperative & optimistic `CSV(6)` close | **VERIFIED** (`429 vB` CSV6 live) | Increase `dispute_csv_blocks` from regtest `6` to Testnet4 `>= 36–72` blocks (`6–12 h`) to survive Testnet4 block-time variance & fee spikes; fund strictly from Testnet4 faucet (`<= 0.05 tBTC` cap per channel). |
| **2. Signing** | `ML-DSA-44` dual co-signing + 3-of-5 PQ oracle quorum + ECDSA funding witness | **VERIFIED** (`0.91 + 2.06 ms` p50) | Replace deterministic test seeds with isolated per-participant & per-oracle Testnet4 keys stored outside the repo; maintain strict separation between off-chain PQ auth and L1 ECDSA funding keys. |
| **3. Proof Production** | CPU-first `shz-batch01-worker`, pinned VK SHA-256, `K=1` fallback, zero cold-swap | **VERIFIED** (`K={1,2,4}` zero-swap) | Provision dedicated CPU host with `>= 12 GiB` free RAM for `allowed_rungs = [1, 2, 4]` (`max_rss_mib_ceiling = 10,240 MiB`), OR `>= 24 GiB` RAM if opting into pre-warmed `K = 8`. Never enable unwarmed `K = 8` swapping. |
| **4. WHIR Verification** | Unmodified separate `shz-batch01-verifier`, `0` CUDA DLLs, `r1_f6_4_p16` (`L1 >= 100 b`) | **VERIFIED** (`17/17` pass) | Run an independent second-host watchtower running `shz-beta01-cli replay-audit` periodically. **Do NOT count off-chain WHIR verification as Bitcoin consensus verification.** |
| **5. Data Availability** | Atomic fsync `da_store/<sha256>.shzw01` + startup SHA-256 check | **VERIFIED** (`SVC6` fail-closed) | Mirror `da_store/` and `receipts/` to at least one independent read-only peer/object bucket before acknowledging external Testnet4 counterparties. |
| **6. Synchronization** | Core v31.1.0 `-txindex=1 -acceptnonstdtxn=0`, `OP_RETURN` anchor confirmation, WAL recovery | **VERIFIED** (`verifychain 4 0 = true`) | Connect dedicated Testnet4 Core v31.1.0 node (`-testnet4 -txindex=1`); add reorg-depth watcher (`>= 6` confirmations before marking L1 anchor immutable on Testnet4). |
| **7. Settlement Receipts** | `lightninger-beta-01/settlement-receipt/v1` JSON + VK pin + DA SHA-256 + custody flags | **VERIFIED** (`GET /receipt/<id>`) | Expose read-only `/status` & `/receipt/<id>` over TLS reverse proxy (`127.0.0.1` bind only by default); keep non-custodial warning banner visible in all UI/CLI responses. |

---

## 7. Explicit Issues Blocking Real-Value / Mainnet Use

Even after Testnet4 beta approval, **real-value or mainnet deployment remains strictly blocked** by the following unresolved engineering and cryptographic boundaries:

1. **No Bitcoin L1 Consensus Verification of WHIR Proofs or PQ Signatures (`stock_consensus_verifies_whir_proof = false`, `bitvm3_onchain_verified = false`, `custody_authorized = false`):** Stock Bitcoin Core enforces only UTXO exclusion, CSV timelocks, `OP_SHA256` hashlocks, `OP_RETURN` anchoring, and classical ECDSA/Schnorr. Off-chain WHIR verification provides auditability and honest-challenger disprove evidence, NOT trustless L1 custody enforcement.
2. **Unresolved Output-Binding Obstruction Under Complete ECC Compromise (`output_binding_under_ecc_compromise_solved = false`):** Per `QproofVM` PR #13 and `LIGHTNINGER-PQ-01`, if ECDSA/Schnorr (`OP_CHECKSIG`) is broken by a cryptographically relevant quantum adversary, stock Bitcoin Script cannot bind hash-only witnesses to specific payout outputs without a Bitcoin covenant/PQ-opcode soft fork.
3. **Optimistic Challenger Liveness & Adversarial Mempool / Fee-Pinning Risk (`relies_on_optimistic_challenger_liveness = true`):** Regtest qualification has zero adversarial mempool congestion, zero transaction pinning, and zero eclipse attacks. Real-value optimistic settlement requires hardened CPFP/TRUC (v3) fee bumping, multi-watchtower liveness, and stress testing under full-mempool congestion.
4. **Poseidon2 / WHIR Layer-3 Quantum Collision Bound (`81.25–81.33 bits < 128 bits`, `whir_poseidon2_meets_128bit_pq_collision_bound = false`):** While Layer-1 interactive (`>= 100.36 b`) and Layer-2 ROM+PoW (`>= 113.60 b`) are strong, the upstream KoalaBear Poseidon2 Merkle commitment width provides `~81.3 b` quantum BHT collision resistance rather than a full `128 b` PQ bound.
5. **Single-Node Local DA Store & Key Management:** Local fsync'd `da_store/` and test-only keys are suitable for bounded Testnet4 beta, NOT real funds; production requires multi-party DA availability proofs, HSM-backed oracle quorums, and independent security audit of the HTTP/WAL boundary.
6. **Single-Host CPU Throughput & Memory Envelope:** Single-host verified throughput plateaus at `~0.49 c/s` (`P = 4` independent) / `~0.40 c/s` (`K = {1, 2, 4}` pre-warmed). Higher real-value volume requires either horizontal sharding across hosts (independent channels) or shaving `>= 88` constraints/settlement (or refactoring the `262k`-constraint circuit) to reduce per-proof cost.

---

## 8. Reproducible Beta Package Index

- Runbook & Rollback Plan: [`docs/LIGHTNINGER_BETA_01_RUNBOOK_AND_ROLLBACK.md`](./LIGHTNINGER_BETA_01_RUNBOOK_AND_ROLLBACK.md)
- Service, CLI, & Qualification Crate: [`research/lightninger_beta_01/settlement_service/README.md`](../research/lightninger_beta_01/settlement_service/README.md)
- Pinned Configurations: [`regtest.pinned.json`](../research/lightninger_beta_01/config/regtest.pinned.json) · [`testnet4.pinned.json`](../research/lightninger_beta_01/config/testnet4.pinned.json)
- Master Qualification Receipt JSON: [`lightninger_beta_01_receipt.json`](../research/lightninger_beta_01/receipts/lightninger_beta_01_receipt.json)
- Raw Live Workloads CSV: [`beta01_live_workloads.csv`](../research/lightninger_beta_01/receipts/beta01_live_workloads.csv)
- 17/17 Service & Cryptographic Controls CSV: [`beta01_service_controls.csv`](../research/lightninger_beta_01/receipts/beta01_service_controls.csv)
- Artifact SHA-256 Manifest: [`ARTIFACT_MANIFEST.json`](../research/lightninger_beta_01/receipts/ARTIFACT_MANIFEST.json)
