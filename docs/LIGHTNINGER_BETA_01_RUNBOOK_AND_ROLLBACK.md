# LIGHTNINGER-BETA-01 — Bounded Testnet Runbook, Operator CLI/UI Guide, & Rollback Plan

> [!WARNING]
> **Bounded Test-Only Operations.** This runbook governs isolated **regtest** qualification and (only after separate human sign-off) **Testnet4-only** beta operation. Mainnet and real-value funds are hard-blocked by config validation and runtime assertions (`mainnet_allowed = false`, `custody_authorized = false`).

---

## 1. Host & Resource Sizing (CPU-First, `0 MiB` GPU VRAM)

| Deployment Profile | Pinned `scheduler_mode` & `allowed_rungs` | Minimum Dedicated Free RAM | RSS Ceiling (`max_rss_mib_ceiling`) | Expected Burst `p50` / `p95` | WHIR Wire BW |
| --- | --- | ---: | ---: | ---: | ---: |
| **Low-Latency / Minimal RAM Fallback** | `k1_single`, `[1]` (`1×16T`) | `4 GiB` | `2,048 MiB` | `3.2 s` (low) / `11.7 s` (burst) | `997 KB/s` |
| **Throughput-First Independent Channels** | `independent_workers`, `[1]` (`P=2×8T` or `P=4×4T`) | `4–8 GiB` | `6,144 MiB` | `3.9–9.6 s` (`0.43–0.49 c/s`) | `997 KB/s` |
| **Default Bounded Beta (`regtest` / `testnet4`)** | `adaptive_ladder`, **`[1, 2, 4]`** (`W = 250 ms`) | **`12 GiB`** | **`10,240 MiB`** | `3.1 s` (low) / `15.4 s` (burst) | **`457–615 KB/s`** |
| **High-Compression Large-Host Optional** | `adaptive_ladder`, `[1, 2, 4, 8]` (`W = 250 ms`) | **`>= 24 GiB`** | `16,384 MiB` (keep `K=8` pre-warmed!) | `14.7 s` (`K=8` warm) | **`174 KB/s`** |

> [!IMPORTANT]
> **Never enable `K = 8` inside `allowed_rungs` on a `<= 12 GiB` host.** Live regtest testing (`BURST_ADAPTIVE_LADDER` vs. `BURST_ADAPTIVE_K124`) proved that mid-burst eviction + cold `K = 8` setup adds `~48 s` latency (`60.4 s` p50). Keep `allowed_rungs = [1, 2, 4]` on `10 GiB` ceilings so every allowed rung stays 100% pre-warmed.

---

## 2. Preflight & Startup Checklist

1. **Validate pinned configuration fail-closed (must exit `0`):**
   ```powershell
   ./shz-beta01-cli config-check --config research/lightninger_beta_01/config/regtest.pinned.json
   ./shz-beta01-cli config-check --config research/lightninger_beta_01/config/testnet4.pinned.json
   ```
   Confirm output reports `"valid": true`, `"whir_profile_id": "r1_f6_4_p16"`, `"custody_authorized": false`, and `"testnet4_deployment_approved": false` (until separate deployment approval).
2. **Verify zero CUDA DLL dependencies on release binaries:**
   Confirm `shz-beta01-service`, `shz-beta01-cli`, and `shz-batch01-verifier` carry `0` CUDA imports and run with `0 MiB` GPU VRAM.
3. **Start isolated Bitcoin Core v31.1.0 daemon** (`-regtest -txindex=1 -acceptnonstdtxn=0 -connect=0` for regtest; `-testnet4 -txindex=1 -acceptnonstdtxn=0` only after Testnet4 approval).
4. **Launch `shz-beta01-service`:**
   ```powershell
   ./shz-beta01-service `
     --config research/lightninger_beta_01/config/regtest.pinned.json `
     --data-dir ./beta_data `
     --worker-bin ./shz-batch01-worker `
     --verifier-bin ./shz-batch01-verifier `
     --regtest-rpc-json ./regtest_rpc.json
   ```
   Startup fails closed immediately if:
   - Any config invariant fails (`rc = 3`),
   - `network == "testnet4"` without separate approval build (`rc = 4`),
   - Any persisted `da_store/<sha256>.shzw01` blob fails SHA-256 verification (`DA_INTEGRITY_VIOLATION`, `rc = 5`),
   - Any spawned worker produces a `vk_sha256` diverging from `pinned_vk_sha256_by_k` (`VK_PIN_MISMATCH`, `rc = 5`).

---

## 3. User-Facing Status UI & Operator CLI Operations

- **Live HTML Status UI:** Open `http://127.0.0.1:18449/` in a local browser (binds `127.0.0.1` only). Displays explicit non-custodial boundary banner, queue depth/backpressure counts, committed settlements, `p50`/`p95` finality, WHIR wire bandwidth, and raw `/status` JSON.
- **Operator CLI Status:**
  ```powershell
  ./shz-beta01-cli status --addr 127.0.0.1:18449 --resources
  ```
- **Submit Settlement Fixture:**
  ```powershell
  ./shz-beta01-cli submit --addr 127.0.0.1:18449 --request ./settlement_req.json
  ```
  Expected HTTP codes:
  - `202 ADMITTED` — fsync'd to `wal.jsonl`, queued in Independent or Sequential lane.
  - `429 BACKPRESSURE_QUEUE_FULL` / `BACKPRESSURE_CHANNEL_QUEUE_FULL` — bounded queue full; honor `retry_after_ms`.
  - `409 REPLAY_REJECTED` — duplicate `contract_id` or `nullifier_root`.
  - `422 BUDGET_EXCEEDED` / `BROKEN_STATE_BINDING` / `PQ_AUTH_FAILED` / `ORACLE_EVIDENCE_FAILED` — fail-closed rejection before proving.
- **Inspect Settlement Receipt:**
  ```powershell
  ./shz-beta01-cli receipt --addr 127.0.0.1:18449 --batch-id batch_00001_seq_k4_m4
  ```
- **Independent Cold Replay & DA Audit (Offline or Online):**
  ```powershell
  # Online (via service HTTP):
  Invoke-RestMethod -Method Post -Uri http://127.0.0.1:18449/verify-replay -Body '{}' -ContentType 'application/json'

  # Offline (independent of running service):
  ./shz-beta01-cli replay-audit --data-dir ./beta_data --verifier-bin ./shz-batch01-verifier
  ```

---

## 4. Incident Triggers, Degraded Mode (`K = 1` Fallback), & Rollback Plan

### Trigger Thresholds

| Trigger | Threshold / Symptom | Immediate Action |
| --- | --- | --- |
| **Queue Saturation** | `backpressure_429_total` rising for `> 60 s` | Verify whether load exceeds `~0.40–0.49 c/s` CPU ceiling; do NOT raise `max_queue_depth` past `64` (preserves bounded tail latency). |
| **Memory Pressure** | `peak_combined_rss_mib > 0.90 × max_rss_mib_ceiling` | Execute **Step A (Emergency `K = 1` Fallback)** below (`1,250 MiB` RSS footprint). |
| **Verifier / VK / DA Alert** | Any `ATOMIC_VERIFY_REJECT`, `VK_PIN_MISMATCH`, or `DA_INTEGRITY_VIOLATION` | **HALT IMMEDIATELY.** Do NOT delete or truncate `wal.jsonl` or `da_store/`. Preserve full `data_dir` for forensic `replay-audit`. |
| **L1 Anchor Stall / Reorg** | `L1_REGTEST_ANCHOR_FAILED` or Core node sync lag | Pause new submissions (allow queue drain), verify Bitcoin Core `verifychain 4 0`, confirm fee rate & wallet UTXO availability. |

### Step-by-Step Rollback & Recovery Procedure

#### Plan A — Non-Destructive Emergency Downgrade to Single-Settlement Fallback (`K = 1`)
Use when host memory is constrained or a higher-capacity rung (`K = 4` / `K = 8`) experiences latency spikes:
1. Trigger clean shutdown (`POST /shutdown`) so in-flight batches finish committing cleanly to `wal.jsonl` and `da_store/`.
2. Verify zero corruption before restart:
   ```powershell
   ./shz-beta01-cli replay-audit --data-dir ./beta_data --verifier-bin ./shz-batch01-verifier
   ```
3. Switch config to `"scheduler_mode": "k1_single"`, `"allowed_rungs": [1]`, `"idle_window_ms": 0`, `"max_rss_mib_ceiling": 2048` (reuses the exact same `data_dir`, `wal.jsonl`, `da_store/`, `channel_tips`, and `spent_contract_ids` with zero state loss!).
4. Restart `shz-beta01-service` and confirm `recovered_from_existing_wal == true` and all pending WAL items drain on `K = 1` (`~1.25 GiB` RSS).

#### Plan B — Full Service Rollback to Prior Pinned Release (`WHIR-BATCH-01 @ c5671a8`)
Use if any defect is found in `shz-beta01-service`:
1. Stop `shz-beta01-service` cleanly (`POST /shutdown`) and snapshot/archive `./beta_data` (`wal.jsonl`, `da_store/`, `receipts/`, `vks/`).
2. Run offline `shz-beta01-cli replay-audit` against the archived snapshot to confirm exact final `channel_tips` (`last_seq`, `state_root_hex`, `last_l1_anchor_txid`).
3. Close any open test channels on regtest/Testnet4 using the persisted latest verified receipts (`CSV` optimistic settlement or cooperative close) before rotating or retiring the service.
4. Roll back git checkout to pinned `WHIR-BATCH-01 @ c5671a89006cada8dfc0e0eb56a875d52d5598ec` (`crates/*` and `PQ-01` remain 100% untouched across all branches).
