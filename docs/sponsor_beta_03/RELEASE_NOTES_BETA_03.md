# Release Notes — `LIGHTNINGER-BETA-03` (`v0.3.0-rc.1`)

> [!CAUTION]
> **SPONSOR-READY TESTNET4 BETA QUALIFICATION KIT — TEST-ONLY / NON-CUSTODIAL — TESTNET4 BROADCAST LOCKED — MAINNET BLOCKED.**
> `custody_authorized = false` · `stock_consensus_verifies_whir_proof = false` · `stock_consensus_verifies_pq_signatures = false` · `bitvm3_onchain_verified = false` · `output_binding_under_ecc_compromise_solved = false` · `whir_poseidon2_meets_128bit_pq_collision_bound = false` · `mainnet_allowed = false` · `real_value_use_authorized = false` · `testnet4_broadcast_locked = true` · `operator_approval_granted = false` · `testnet4_broadcast_disabled_pending_approval = true`.

---

## 1. Release Summary & Milestone Schedule

- **Release Tag / Crate:** `v0.3.0-rc.1` — `shz-beta-03-sponsor` (`research/lightninger_beta_03/sponsor_kit`)
- **Working Branch:** `beta/lightninger-beta-03-sponsor-beta`
- **Target Sponsor-Beta Readiness Date:** **December 30, 2026** (`target_ready_date = "2026-12-30"`)
- **Sponsor Rehearsal Milestone:** **December 31, 2026** (`rehearsal_date = "2026-12-31"`, 5-minute walkthrough via [`FIVE_MINUTE_DEMO_SCRIPT.md`](./FIVE_MINUTE_DEMO_SCRIPT.md))
- **Execution Profile:** Pure-CPU (`0.0 MiB` discrete GPU VRAM, `0` CUDA DLL imports), `#![forbid(unsafe_code)]`, Rust 2024 edition, `runtime_cold_rung_swaps == 0`.

`LIGHTNINGER-BETA-03` delivers the sponsor-facing deployment qualification, preflight & release-gate auditing, live regtest & controlled zero-broadcast Testnet4 dry-run rehearsal harness, frozen `BETA-02` full-process-tree memory comparator, offline executive HTML dashboard, and 5-minute CLI/documentation kit cleanly atop `LIGHTNINGER-BETA-02 @ 5a582f4`.

---

## 2. Pinned Commit Lineage & Zero-Diff Preservation

Every baseline crate and every prior qualification bundle is preserved with **strict zero-diff immutability** (`0` lines modified in `crates/*`, `bins/*`, `ui/*`, `formal/*`, root `Cargo.toml`/`Cargo.lock`, `research/lightninger_{pq_01,pq_02,whir_batch_01,beta_01,beta_02}/*`, and prior `docs/LIGHTNINGER_*` reports).

| Milestone / Component | Repository / Path | Pinned Commit | Immutability Status |
| --- | --- | --- | --- |
| `SatsHedgeZero` `main` baseline | `crates/*`, `bins/*`, `ui/*`, `formal/*` | `9e96ed39a5e96ffdb0e067a49f6c3435b56753d0` | `0` lines modified (read-only) |
| `LIGHTNINGER-PQ-01` proof-settlement crate | `research/lightninger_pq_01/proof_settlement` | `72390d4004d141d9fa4d2bf202cbd76fea62317c` | `0` lines modified (read-only) |
| `LIGHTNINGER-PQ-02` proving economics | `research/lightninger_pq_02` | `3d99cefd8618d5b2297f5d5f5bfcf2c55b9be2d8` | `0` lines modified (read-only) |
| `LIGHTNINGER-WHIR-BATCH-01` worker & verifier | `research/lightninger_whir_batch_01/batch_bench` | `c5671a89006cada8dfc0e0eb56a875d52d5598ec` | `0` lines modified; unmodified binaries spawned |
| `LIGHTNINGER-BETA-01` beta baseline | `research/lightninger_beta_01` | `beb17f46c56cefab8d509496a1dad2bb52f80f50` | `0` lines modified |
| `LIGHTNINGER-BETA-02` unified RC service | `research/lightninger_beta_02` | `5a582f435108f3509ae14d2f73bb73d5804de43b` | `0` lines modified; SHA-256 manifest re-verified by release gate |
| `LIGHTNINGER-BETA-03` sponsor beta kit | `research/lightninger_beta_03`, `docs/sponsor_beta_03` | `beta/lightninger-beta-03-sponsor-beta` (`v0.3.0-rc.1`) | New additive sponsor kit |
| `SHRINCVM-09` cross-repo conformance SDK | `SHRINCVM/sdk/DEVELOPER_GUIDE.md` | `275fca7c9560cc8ab9f06f8c3a378562269c4290` | External architectural alignment reference |
| Upstream `ethereum/spartan-whir` | `spartan-whir` | `14d6da4211eda59e65cfd0af5e2dcd89d523edc3` | Unmodified upstream |
| Upstream `Client-Side-Proving/Plonky3` | `Plonky3` | `458ef546a251ab4d9d73c453d24a414334786ca0` | Unmodified upstream |

---

## 3. What's New in `v0.3.0-rc.1` (`LIGHTNINGER-BETA-03`)

1. **Deployment Qualification, Preflight & Independent Release Gate (`deployment.rs`, `config/*.json`, `scripts/reproducible_build.{ps1,sh}`):**
   - Four pinned fail-closed sponsor deployment configs (`regtest.sponsor_{latency,bandwidth}_first.json` with `CSV=6`, and `testnet4.sponsor_{latency,bandwidth}_first.json` with `CSV=36`, `synthetic_balances_only=true`, `operator_approval_required=true`, `operator_approval_token=null`, `network_gate_status="LOCKED_PENDING_OPERATOR_APPROVAL"`, loopback-only binding).
   - Reproducible CPU-only `--release --locked -j 1` build scripts emitting SHA-256 digests for all 5 binaries (`shz-batch01-worker`, `shz-batch01-verifier`, `shz-rc-service`, `shz-rc-cli`, `shz-beta03`).
   - Independent release gate auditing `0` CUDA DLL imports across release binaries, exact pinned `WHIR-BATCH-01` VK SHA-256 digests, live `exit code 4` Testnet4 refusal, and SHA-256 verification of historical `BETA-02` receipts (`ARTIFACT_MANIFEST.json`).
2. **8-Stage Regtest Settlement Demo & Controlled Zero-Broadcast Testnet4 Dry-Run (`settlement_demo.rs`):**
   - End-to-end live Bitcoin Core v31.1.0 regtest sponsor demonstration covering `Funded -> ActiveSequential -> BatchAnchored -> Abrupt Crash & WAL Recovery -> CSV(6) + Reorg -> FinalSettled`, adversarial `Disproved` slash, offline `replay-audit`, executable `Rollback K=1` boot, and `verifychain 4 0 = true`.
   - Controlled Testnet4 dry-run (`broadcast_attempted = false`) exercising real `ML-DSA-44` + `3-of-5` PQ oracle signing over `TESTNET4_GENESIS_HASH`, real `K=2` `r1_f6_4_p16` WHIR proving and independent cold verification (`whir_cold_verify_accepted = true`), `CSV(36)` challenge scripts, live fail-closed `exit 4` refusal on both profiles (`service_gate_refused_both_fail_closed = true`), and explicit live-network gate blockers.
3. **Frozen `BETA-02` Performance Comparator & Full-Process-Tree Memory Profiling (`perf_bench.rs`):**
   - Re-executes the exact frozen 12-arm `BETA-02` arrival frontier (`low_sparse_8tx`, `moderate_steady_12tx`, `bursty_12tx_8x10cps`, `mixed_8ind_plus_4seq`) head-to-head across `latency_first` vs `bandwidth_first` with `runtime_cold_rung_swaps == 0`.
   - Adds full OS process-tree memory accounting (`ProcessTreeMemoryProfile`) capturing both resident Working Set (**Tree Peak RSS MiB**) and virtual **OS Private Commit MiB** across service + all pre-warmed workers + verifiers + isolated `bitcoind`, plus automated delta comparison against pinned `rc02_live_frontier.csv`.
4. **Sponsor Offline Dashboard, 5-Minute CLI Summary & Executive Docs (`sponsor_ux.rs`, `docs/sponsor_beta_03/*`):**
   - 100% self-contained offline dark-mode HTML sponsor dashboard (zero CDNs/external fonts/scripts, full HTML escaping, inline SVG channel lifecycle state machine, performance scorecard, Testnet4 dry-run blockers, and `CLS-01..CLS-08` matrix populated directly from `shz_beta_02_rc::assurance::residual_classical_dependency_catalog()`).
   - Winsock2-safe loopback HTTP/1.1 dashboard server (`GET /`, `GET /api/bundle`, `GET /health`, `POST /shutdown`) and crisp 5-section CLI summary.
   - Complete sponsor documentation set: [`ARCHITECTURE.md`](./ARCHITECTURE.md), [`FIVE_MINUTE_DEMO_SCRIPT.md`](./FIVE_MINUTE_DEMO_SCRIPT.md), [`RELEASE_NOTES_BETA_03.md`](./RELEASE_NOTES_BETA_03.md), and [`SECURITY_ONE_PAGER.md`](./SECURITY_ONE_PAGER.md).

---

## 4. Explicit Scope Boundaries & Non-Claims

- **Not Authorized for Custody or Real Value:** `custody_authorized = false`, `real_value_use_authorized = false`, `mainnet_allowed = false`. All balances are unfunded regtest or synthetic Testnet4 dry-run fixtures.
- **Off-Chain Verification Only:** `stock_consensus_verifies_whir_proof = false`, `stock_consensus_verifies_pq_signatures = false`, `bitvm3_onchain_verified = false`.
- **Banked Cryptographic & L1 Constraints Preserved Transparently:** `output_binding_under_ecc_compromise_solved = false` (`CLS-03` / `Probe L1`), `whir_poseidon2_meets_128bit_pq_collision_bound = false` (`81.25–81.33 b` BHT, `CLS-06`), and `relies_on_optimistic_challenger_liveness = true` (`CLS-08`).
- **Testnet4 Broadcast Lock Intact:** Unlocking even zero-value faucet Testnet4 broadcast requires a separate deployment review and explicit written human operator approval after meeting all items in the Testnet4 pre-broadcast checklist.
