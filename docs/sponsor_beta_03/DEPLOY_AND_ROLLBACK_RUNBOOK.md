# LIGHTNINGER-BETA-03 — Operator Deployment, Monitoring & Rollback Runbook

> [!CAUTION]
> **TEST-ONLY / NON-CUSTODIAL SPONSOR BETA — TESTNET4 LIVE BROADCAST DISABLED PENDING EXPLICIT HUMAN OPERATOR APPROVAL — MAINNET & REAL-VALUE USE PERMANENTLY BLOCKED.**
>
> Off-chain post-quantum application authorization (`ML-DSA-44` + `3-of-5` PQ oracle quorum) and off-chain `Spartan-WHIR` proof verification (`r1_f6_4_p16`, `JohnsonBound`, `L1 >= 100.36 b`) are **strictly separate from Bitcoin L1 consensus enforcement**.
> Every configuration, preflight report, live endpoint, Prometheus scrape, and release gate enforces:
> `custody_authorized = false` · `stock_consensus_verifies_whir_proof = false` · `stock_consensus_verifies_pq_signatures = false` · `bitvm3_onchain_verified = false` · `output_binding_under_ecc_compromise_solved = false` · `whir_poseidon2_meets_128bit_pq_collision_bound = false` · `mainnet_allowed = false` · `real_value_use_authorized = false` · `testnet4_broadcast_disabled_pending_approval = true` · `runtime_cold_rung_swaps == 0`.

---

## 1. Scope & Preserved Cryptographic Invariants

`LIGHTNINGER-BETA-03` layers sponsor deployment qualification, preflight & release gates, isolated regtest and Testnet4 dry-run settlement demos, and full-process-memory performance verification cleanly atop `LIGHTNINGER-BETA-02 @ 5a582f435108f3509ae14d2f73bb73d5804de43b` without modifying any baseline crate or prior qualification bundle (`PQ-01`, `PQ-02`, `WHIR-BATCH-01`, `BETA-01`, `BETA-02`).

| Invariant | Pinned Value | Enforcement Point |
| --- | --- | --- |
| WHIR Soundness Profile | `r1_f6_4_p16` (`JohnsonBound`, `L1 >= 100.36 b`, `L2 >= 113.60 b`) | `RcServiceConfig`, `SponsorDeploymentConfig`, `shz-batch01-verifier` |
| PQ Application Auth | `ML-DSA-44` (NIST FIPS 204) + `3-of-5` PQ Oracle Quorum | `shz-pq-proof-settlement`, `shz-rc-service`, `shz-batch01-verifier` |
| Pinned VK SHA-256 (`K=1/2/4/8`) | Exact `WHIR-BATCH-01 @ c5671a8` 64-hex digests | `SponsorDeploymentConfig::validate_fail_closed`, worker startup |
| Zero-Swap Runtime Invariant | `runtime_cold_rung_swaps == 0` (all allowed rungs pre-warmed) | `config.rs`, `scheduler.rs`, Prometheus alert, `HealthSloTargets` |
| Pure-CPU Execution | `0 MiB` discrete GPU VRAM, `0` CUDA DLL imports, `#![forbid(unsafe_code)]` | `audit_binary_zero_cuda` across all 5 release binaries |
| Test-Only Balances | `synthetic_balances_only = true`; no real funds | `SponsorDeploymentConfig::validate_fail_closed` |
| Testnet4 Broadcast Lock | `testnet4_broadcast_enabled = false`, `testnet4_deployment_approved = false`, `operator_approval_token = null` | Double-locked in `SponsorDeploymentConfig` + `shz-rc-service` (`exit 4`) |

---

## 2. Host Sizing & Prerequisites

| Profile | Pre-Warmed Rungs | Startup Prewarm RSS | Hard RSS Ceiling | Recommended Host Free Commit | Typical Cold Boot |
| --- | --- | ---: | ---: | ---: | ---: |
| `fallback_single` (Rollback) | `[1]` (`1×16T`, `0 ms`) | `1,350 MiB` | `2,048 MiB` | `>= 3 GiB` | `~7 s` |
| `latency_first` | `[1]` (`P=2×8T`, `0 ms`) | `2,700 MiB` | `4,096 MiB` | `>= 6 GiB` | `~15 s` |
| `bandwidth_first` | `[1, 2, 4]` (`1×16T`, `250 ms`) | `9,050 MiB` | `10,240 MiB` | `>= 12 GiB` | `~50 s` |

Required host software:
- Rust stable toolchain (`edition = "2024"`, `rustc` + `cargo`)
- Stock **Bitcoin Core `v31.1+`** (`bitcoind` and `bitcoin-cli`, verified via `bitcoind --version` containing `31.1`)
- No GPU drivers or CUDA libraries (`0` CUDA DLL imports audited on every executable)

---

## 3. Reproducible CPU-Only Build

Build all five release binaries sequentially (`--release --locked -j 1`, `CARGO_INCREMENTAL=0`) from the repository root.

### Windows (PowerShell)

```powershell
./research/lightninger_beta_03/scripts/reproducible_build.ps1 `
  -TargetDir ./target/beta03-reproducible `
  -DigestOut ./beta03_build_digests.json
```

### Linux / macOS (POSIX Bash)

```bash
./research/lightninger_beta_03/scripts/reproducible_build.sh \
  --target-dir ./target/beta03-reproducible \
  --digest-out ./beta03_build_digests.json
```

Artifacts produced under `<TARGET_DIR>/release/`:
1. `shz-batch01-worker` (unmodified `WHIR-BATCH-01` prover worker)
2. `shz-batch01-verifier` (unmodified `WHIR-BATCH-01` pure-CPU verifier)
3. `shz-rc-service` (unmodified `BETA-02` unified RC settlement service)
4. `shz-rc-cli` (unmodified `BETA-02` operator CLI)
5. `shz-beta03` (`BETA-03` sponsor preflight, demo, benchmark, and release-gate CLI)

Record the printed SHA-256 digests and verify every binary reports `cuda_dll_matches = 0` during preflight.

---

## 4. Deployment Preflight Checks

Before launching any service or sponsor rehearsal, run the fail-closed deployment preflight suite:

```bash
shz-beta03 preflight \
  --repo-root . \
  --config-dir research/lightninger_beta_03/config \
  --target-dir ./target/beta03-reproducible/release \
  --bitcoind <PATH_TO_BITCOIND_V31_1> \
  --out ./beta03_preflight_receipt.json
```

`run_deployment_preflight` verifies ALL of the following fail-closed gates (`all_passed == true` required):
1. **Sponsor Config Validation (4/4):** Parses and validates all 4 pinned configs in `research/lightninger_beta_03/config/`, checking exact `BETA-02` `RcServiceConfig` fields, exact 64-hex `WHIR-BATCH-01` VK SHA-256 pins, loopback-only `listen_addr`, `synthetic_balances_only = true`, `operator_approval_required = true`, `operator_approval_token = null`, and `HealthSloTargets`.
2. **Hostile Config Fail-Closed Controls (7/7):** Verifies deterministic rejection of `mainnet`, `testnet4_broadcast_enabled = true`, relaxed `r2_f6_4_p24` WHIR soundness, `K=8` zero-swap RSS overflow (`18,850 > 10,240 MiB`), `synthetic_balances_only = false`, Testnet4 `dispute_csv_blocks < 36`, and non-null `operator_approval_token`.
3. **Binary Integrity & Zero-CUDA Scan (5/5):** Computes byte sizes, SHA-256 digests, and `audit_binary_zero_cuda` (`cuda_dll_matches == 0`) across `shz-batch01-worker`, `shz-batch01-verifier`, `shz-rc-service`, `shz-rc-cli`, and `shz-beta03`.
4. **Bitcoin Core Version Check:** Verifies `bitcoind --version` reports `31.1`.
5. **Host Memory Headroom:** Samples free physical RAM and free virtual commit headroom via `query_host_memory_headroom_mib()`, confirming eligibility for `latency_first` (`>= 2,700 MiB` free commit) and `bandwidth_first` (`>= 9,050 MiB` free commit).
6. **Historical `BETA-02` Manifest Integrity:** Recomputes byte sizes and SHA-256 digests for all `11/11` artifacts listed in `research/lightninger_beta_02/receipts/ARTIFACT_MANIFEST.json`, failing closed on any drift.

---

## 5. Isolated Regtest vs. Testnet4 Configuration Differences

All four pinned sponsor deployment configurations live in `research/lightninger_beta_03/config/` (`schema = "lightninger-beta-03/deployment-config/v1"` wrapping `RcServiceConfig` `schema = "lightninger-beta-02-rc/service-config/v1"`):

| Parameter | `regtest.sponsor_latency_first.json` | `regtest.sponsor_bandwidth_first.json` | `testnet4.sponsor_latency_first.json` | `testnet4.sponsor_bandwidth_first.json` |
| --- | --- | --- | --- | --- |
| `service_config.network` | `regtest` | `regtest` | `testnet4` | `testnet4` |
| `network_gate_status` | `REGTEST_LOCAL_ISOLATED` | `REGTEST_LOCAL_ISOLATED` | **`LOCKED_PENDING_OPERATOR_APPROVAL`** | **`LOCKED_PENDING_OPERATOR_APPROVAL`** |
| `service_config.listen_addr` | `127.0.0.1:18449` | `127.0.0.1:18450` | `127.0.0.1:18451` | `127.0.0.1:18452` |
| `service_config.profile` | `latency_first` (`P=2×8T`) | `bandwidth_first` (`1×16T`) | `latency_first` (`P=2×8T`) | `bandwidth_first` (`1×16T`) |
| `allowed_rungs` / `idle_window_ms` | `[1]` / `0 ms` | `[1, 2, 4]` / `250 ms` | `[1]` / `0 ms` | `[1, 2, 4]` / `250 ms` |
| `max_rss_mib_ceiling` | `4,096 MiB` | `10,240 MiB` | `4,096 MiB` | `10,240 MiB` |
| `dispute_csv_blocks` | `6` | `6` | **`36`** (`>= 36` enforced) | **`36`** (`>= 36` enforced) |
| `max_settlement_value_sats` | `10,000,000` (`0.10 BTC`) | `10,000,000` (`0.10 BTC`) | **`5,000,000`** (`0.05 tBTC`) | **`5,000,000`** (`0.05 tBTC`) |
| `max_fee_sats` | `10,000` | `10,000` | `10,000` | `10,000` |
| `synthetic_balances_only` | `true` | `true` | `true` | `true` |
| `max_demo_channels` | `16` | `16` | `16` | `16` |
| `testnet4_broadcast_enabled` | `false` | `false` | **`false`** (hard-locked) | **`false`** (hard-locked) |
| `testnet4_deployment_approved` | `false` | `false` | **`false`** (hard-locked) | **`false`** (hard-locked) |
| `operator_approval_required` / `token` | `true` / `null` | `true` / `null` | `true` / `null` | `true` / `null` |
| `health_slo.max_queue_saturation_pct` | `80.0%` | `80.0%` | `80.0%` | `80.0%` |
| Live `shz-rc-service` behavior | Boots on local `-regtest -connect=0` | Boots on local `-regtest -connect=0` | **Refuses live start (`exit 4`)** | **Refuses live start (`exit 4`)** |

> [!IMPORTANT]
> **Control-Plane Transport (`CLS-07`):** All four configurations pin `listen_addr` to loopback (`127.0.0.1`). Never expose plaintext HTTP/1.1 off-host; any future remote operator access MUST terminate behind a TLS 1.3 + hybrid PQ-KEM (`X25519MLKEM768`) mTLS reverse proxy.

---

## 6. Explicit Operator-Approval Network Gate (Testnet4 Broadcast Lock)

`LIGHTNINGER-BETA-03` enforces a **two-layer fail-closed lock** preventing unintended public Testnet4 broadcasts:

1. **Configuration Layer (`SponsorDeploymentConfig` + `RcServiceConfig`):** Rejects startup or preflight if `testnet4_broadcast_enabled == true`, `testnet4_deployment_approved == true`, `operator_approval_required == false`, `operator_approval_token != null`, `network_gate_status != "LOCKED_PENDING_OPERATOR_APPROVAL"`, or `dispute_csv_blocks < 36`.
2. **Daemon Execution Layer (`shz-rc-service`):** Even when the inner `RcServiceConfig` passes schema validation cleanly, launching `shz-rc-service` with `network = "testnet4"` unconditionally exits with **`exit code 4`** before opening any wallet, spawning any worker, or contacting any Bitcoin RPC endpoint.

### What Runs Today (Zero Broadcast)
- **Isolated Regtest Demo:** Full end-to-end live Bitcoin Core `v31.1` `-regtest -connect=0 -acceptnonstdtxn=0` execution (channel funding, sequential & independent WHIR proving/verification, `OP_RETURN` anchors, `CSV(6)` optimistic close, adversarial disprove slash, and conservation ledger audit).
- **Testnet4 Dry-Run Demo:** Full cryptographic signing (`ML-DSA-44` + `3-of-5` PQ oracle quorum), `Spartan-WHIR r1_f6_4_p16` proving & independent cold verification, Testnet4 transaction serialization (`CSV >= 36`), and exact payout conservation checks with **`broadcast_attempted = false`**.

### Required Process Before Any Future Testnet4 Live Broadcast Pilot
Unlocking Testnet4 live broadcast is **out of scope for `BETA-03`** and requires a dedicated human-approved deployment PR satisfying all items below:
1. All `BETA-03` independent release gates (`shz-beta03 release-gates`) pass with zero warnings and zero local-path leaks.
2. Dedicated synced Bitcoin Core `v31.1+` `-testnet4 -txindex=1 -acceptnonstdtxn=0` node funded **strictly** with zero-value Testnet4 faucet coins (`<= 0.05 tBTC` per settlement cap).
3. Independent multi-host watchtower fleet deployed monitoring assertion txids with `dispute_csv_blocks >= 36–72` and CPFP fee-bumping under Testnet4 mempool congestion (`CLS-08`).
4. Control plane confined to `127.0.0.1` or fronted by TLS 1.3 + hybrid PQ-KEM (`X25519MLKEM768`) mTLS reverse proxy (`CLS-07`).
5. Explicit written human operator approval recorded in a separate unlock PR — **mainnet (`mainnet_allowed = false`) and real-value custody (`custody_authorized = false`) remain permanently prohibited**.

---

## 7. Health Monitoring & Prometheus SLO Alerts

### Live Endpoints & CLI Probes

Every running regtest instance exposes:
- `GET /` — Operator HTML dashboard with red non-custodial trust-boundary banner
- `GET /health` — Fast liveness & trust-boundary JSON
- `GET /status?resources=1` — Queue saturation, `runtime_cold_rung_swaps`, finality `p50`/`p95`, WHIR bandwidth, peak RSS, and OS CPU-hours
- `GET /ledger` — Exact satoshi conservation snapshot & deterministic `ledger_digest_sha256`
- `GET /metrics` — Prometheus text exposition (`0.0.4`)
- `GET /channels` & `GET /assurance` — Per-channel lifecycle tips and `CLS-01..CLS-08` assurance audit

Programmatic SLO check via `deployment::evaluate_service_health(addr, &cfg.health_slo)` or CLI:
```bash
shz-rc-cli status --addr 127.0.0.1:18450 --resources
shz-rc-cli ledger --addr 127.0.0.1:18450
```

### Prometheus Alerting Rules (`beta03_alerts.yml`)

```yaml
groups:
  - name: lightninger_beta03_slo
    interval: 15s
    rules:
      - alert: ShzZeroSwapInvariantBreached
        expr: shz_rc_runtime_cold_rung_swaps_total > 0
        for: 0m
        labels:
          severity: critical
        annotations:
          summary: "Hard zero-swap invariant violated (runtime_cold_rung_swaps > 0)"
          action: "Halt admissions and execute Section 8 rollback to K=1 emergency_fallback.json."

      - alert: ShzPayoutConservationDrift
        expr: shz_rc_payout_ledger_conservation_exact == 0 or shz_rc_payout_ledger_max_abs_conservation_delta_sats > 0
        for: 0m
        labels:
          severity: critical
        annotations:
          summary: "Payout ledger satoshi conservation drift detected"
          action: "Stop service immediately via POST /shutdown and run shz-rc-cli replay-audit."

      - alert: ShzRssCeilingExceeded
        expr: shz_rc_peak_combined_rss_mib > shz_rc_max_rss_mib_ceiling
        for: 1m
        labels:
          severity: critical
        annotations:
          summary: "Combined prover+verifier RSS exceeded configured hard ceiling"
          action: "Drain queue and roll back from bandwidth_first to K=1 fallback_single."

      - alert: ShzQueueSaturationHigh
        expr: (shz_rc_queue_depth{lane="total"} / clamp_min(shz_rc_queue_max_depth, 1)) * 100 > 80
        for: 2m
        labels:
          severity: warning
        annotations:
          summary: "Admission queue saturation above 80% SLO threshold"
          action: "Inspect backpressure 429 rate (shz_rc_backpressure_429_total) and host CPU contention."

      - alert: ShzRejectedBatchesDetected
        expr: increase(shz_rc_rejected_batches_total[5m]) > 0
        for: 0m
        labels:
          severity: warning
        annotations:
          summary: "One or more batches failed closed in prover/verifier pipeline"
          action: "Run POST /verify-replay and inspect worker/verifier receipts."

      - alert: ShzTrustBoundaryViolation
        expr: shz_rc_custody_authorized != 0 or shz_rc_stock_consensus_verifies_whir_proof != 0 or shz_rc_gpu_vram_used_mib > 0
        for: 0m
        labels:
          severity: critical
        annotations:
          summary: "Non-custodial or CPU-only trust-boundary gauge drifted"
          action: "Terminate process immediately and re-verify binary SHA-256 digests."
```

---

## 8. Executable Rollback to `K=1` `emergency_fallback.json`

Trigger this rollback immediately on any `ShzZeroSwapInvariantBreached`, `ShzRssCeilingExceeded`, sustained host memory pressure, or degraded `bandwidth_first` (`K=1/2/4`) operation. The procedure preserves 100% of committed WAL/DA/receipt state and proves bit-exact payout ledger continuity before restarting on minimal-footprint `fallback_single` (`K=1`, `~1,350 MiB` prewarm, `2,048 MiB` ceiling, `~7 s` boot).

### Step 1 — Graceful Drain & Stop
```bash
# Trigger graceful drain and clean shutdown (no new admissions; in-flight batches finish)
curl -fsS -X POST http://127.0.0.1:18450/shutdown
```
Wait for `shz-rc-service` to exit with status `0`. Confirm no orphaned `shz-batch01-worker` or `shz-batch01-verifier` processes remain.

### Step 2 — Extract Unwrapped `RcServiceConfig` (if starting from Sponsor Wrapper)
If deploying from a `research/lightninger_beta_03/config/*.json` wrapper, extract `.service_config` into `./active_rc_service.json` (or point `--config` at the corresponding unwrapped `RcServiceConfig` JSON used to start `shz-rc-service`).

### Step 3 — Run Offline Independent Cold Replay & Ledger Audit
```bash
shz-rc-cli replay-audit \
  --data-dir ./rc_data \
  --verifier-bin ./target/beta03-reproducible/release/shz-batch01-verifier
```
Verify exit code `0` and confirm:
- `audit_passed == true`
- `batches_passed == batches_cold_replayed`
- `ledger_digest_matches == true`
- `conservation_exact == true`

Record `wal_ledger_digest_sha256` before proceeding.

### Step 4 — Generate Verified Rollback Archive & `K=1` `emergency_fallback.json`
```bash
shz-rc-cli rollback-plan \
  --data-dir ./rc_data \
  --config ./active_rc_service.json \
  --verifier-bin ./target/beta03-reproducible/release/shz-batch01-verifier \
  --archive-dir ./rc_rollback_archive
```
`rollback-plan` executes fail-closed (`exit 4` on any verification fault) and writes:
- `./rc_rollback_archive/wal.jsonl` (fsync'd write-ahead log)
- `./rc_rollback_archive/da_store/` (SHA-256 verified `.shzw01` proof envelopes)
- `./rc_rollback_archive/receipts/` (committed batch receipts)
- `./rc_rollback_archive/vks/` (pinned verifying keys)
- `./rc_rollback_archive/rollback_manifest.json` (per-file SHA-256 archive manifest)
- `./rc_rollback_archive/emergency_fallback.json` (validated `fallback_single`, `allowed_rungs = [1]`, `independent_workers_p = 1`, `threads_per_worker = 16`, `idle_window_ms = 0`, `max_rss_mib_ceiling = 2048`, exact pinned VK digests, `testnet4_broadcast_enabled = false`)

Inspect `channels_to_close` in stdout to identify any open channels requiring cooperative or optimistic `CSV` settlement close if decommissioning.

### Step 5 — Validate & Boot `K=1` Emergency Fallback Service
```bash
# Verify emergency_fallback.json passes fail-closed schema & RSS validation
shz-rc-cli config-check --config ./rc_rollback_archive/emergency_fallback.json

# Boot fresh service directly against the verified rollback archive
shz-rc-service \
  --config ./rc_rollback_archive/emergency_fallback.json \
  --data-dir ./rc_rollback_archive \
  --worker-bin ./target/beta03-reproducible/release/shz-batch01-worker \
  --verifier-bin ./target/beta03-reproducible/release/shz-batch01-verifier
```

### Step 6 — Post-Rollback Verification
```bash
shz-rc-cli status --addr 127.0.0.1:18450 --resources
shz-rc-cli ledger --addr 127.0.0.1:18450
```
Confirm:
- `profile == "fallback_single"` and `allowed_rungs == [1]`
- `runtime_cold_rung_swaps == 0`
- `peak_combined_rss_mib <= 2048`
- `conservation_exact == true`
- `ledger_digest_sha256` equals the pre-rollback `wal_ledger_digest_sha256` **bit-for-bit**
- `custody_authorized == false` and `mainnet_allowed == false`

---

## 9. Release Readiness & Rehearsal Schedule (`2026-12-30` / `2026-12-31`)

### Milestone A — Release-Ready Freeze (`2026-12-30`)

| Window (UTC) | Action | Verification Artifact / Exit Criterion |
| --- | --- | --- |
| `T-0 (Build)` | Run `reproducible_build.ps1` / `reproducible_build.sh` (`--locked -j 1`) | All 5 binaries built cleanly; SHA-256 digests recorded; `0` compiler warnings |
| `T+15m (Unit & Preflight)` | Run `cargo test --release` + `shz-beta03 preflight` | `all_passed = true` in `beta03_preflight_receipt.json`; `11/11` `BETA-02` manifest files verified; `0` CUDA DLLs |
| `T+30m (Live Demos)` | Run isolated regtest settlement demo + Testnet4 dry-run demo | `beta03_settlement_demo_regtest.json` (`conservation_exact = true`) & `beta03_settlement_demo_testnet4_dryrun.json` (`broadcast_attempted = false`) |
| `T+60m (Perf & Dashboard)` | Run frozen `BETA-02` full-process-memory comparator + render sponsor dashboard | `beta03_perf_frozen_receipt.json`, `beta03_perf_frozen_frontier.csv` (`runtime_cold_rung_swaps = 0`), `beta03_sponsor_dashboard.html` |
| `T+90m (Independent Gates)` | Run `shz-beta03 release-gates` | `all_gates_passed = true`: historical `BETA-02` intact, `0` CUDA DLLs, both Testnet4 configs fail closed (`exit 4`) on live `shz-rc-service`, all 6 receipts clean with zero local paths |
| `T+105m (Freeze)` | Tag/push branch & lock artifacts for Dec 31 rehearsal | Zero uncommitted diffs; clean path/secret scrub |

### Milestone B — Sponsor Rehearsal Execution (`2026-12-31`)

| Stage | Duration | Live Operator Steps | Go / No-Go Check |
| --- | ---: | --- | --- |
| **1. Pre-Rehearsal Preflight** | `5 min` | Re-run `shz-beta03 preflight` on rehearsal host; confirm host commit headroom (`>= 12 GiB` for `bandwidth_first` or `>= 6 GiB` for `latency_first`) and `bitcoind v31.1+` | `all_passed == true`, `0` CUDA DLLs |
| **2. Non-Custodial & Network-Gate Demo** | `5 min` | Show `testnet4.sponsor_bandwidth_first.json` failing closed with `exit 4` on live `shz-rc-service`; present red non-custodial boundary banner (`custody_authorized=false`, `mainnet_allowed=false`, `testnet4_broadcast_locked=true`) | Deterministic `exit 4` observed live |
| **3. Isolated Regtest Settlement Walkthrough** | `15 min` | Boot `regtest.sponsor_bandwidth_first.json` (or `latency_first`); run live channel funding, sequential & independent WHIR-proved settlements, `OP_RETURN` anchors, optimistic `CSV(6)` close, and adversarial disprove slash; inspect live HTML dashboard & `/metrics` | `runtime_cold_rung_swaps == 0`, `conservation_exact == true`, `0.0 MiB` GPU VRAM |
| **4. Testnet4 Dry-Run Walkthrough** | `5 min` | Execute Testnet4 dry-run (`CSV >= 36`, `<= 5M sats`, real `ML-DSA-44` + `3/5` PQ oracle + `Spartan-WHIR r1_f6_4_p16` cold verify) confirming zero network broadcast | `broadcast_attempted == false`, cold verify PASS |
| **5. Live Rollback Drill** | `10 min` | Execute Section 8 (`POST /shutdown` -> `replay-audit` -> `rollback-plan` -> boot `K=1` `emergency_fallback.json`) | Bit-exact `ledger_digest_sha256` match, RSS `<= 2,048 MiB` |
| **6. Post-Rehearsal Archive** | `5 min` | Re-run `shz-beta03 release-gates` and archive signed rehearsal receipts | `all_gates_passed == true`, zero local paths |
