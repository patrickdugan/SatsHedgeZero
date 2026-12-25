# `shz-beta-02-rc` — Unified Lightninger Release-Candidate Service

> **NON-CUSTODIAL / TEST-ONLY:** `custody_authorized = false`, `stock_consensus_verifies_whir_proof = false`, `mainnet_allowed = false`, `testnet4_broadcast_disabled_pending_approval = true`.

Unified CPU-only (`0 MiB` GPU VRAM, `#![forbid(unsafe_code)]`) release-candidate settlement service for **`LIGHTNINGER-BETA-02`**, integrating:

- **Zero-Swap Scheduler (`profiles.rs`, `scheduler.rs`):** Selectable `latency_first` (`P=2/4 × K=1`), `bandwidth_first` (pre-warmed `{1, 2, 4}` zero-swap ladder, `runtime_cold_rung_swaps == 0`), and `fallback_single` (`K=1`).
- **Settlement Lifecycle, WAL & Payout Ledger (`wal.rs`, `payout_ledger.rs`):** fsync'd `wal.jsonl`, atomic SHA-256 `da_store/`, per-channel lifecycle phases (`Funded -> ActiveSequential -> BatchAnchored -> OptimisticDisputeWindow -> FinalSettled` / `Disproved`), zero-satoshi-delta payout accounting ledger, and self-verifying rollback archives.
- **Operator UX (`config.rs`, `http_api.rs`, `shz-rc-service`, `shz-rc-cli`):** Fail-closed startup validation, live HTML operator dashboard (`GET /`), Prometheus `/metrics`, `/status`, `/channels`, `/ledger`, `/assurance`, `/receipt/<id>`, `POST /submit`, `/verify-replay`, `/shutdown`, plus complete CLI including `replay-audit` and executable `rollback-plan`.
- **Assurance & Classical Dependency Audit (`assurance.rs`):** Preserved `ML-DSA-44` + `3-of-5` PQ oracle auth, preserved `r1_f6_4_p16` (`L1 >= 100.36 b`, `JohnsonBound`), unmodified zero-CUDA `shz-batch01-verifier`, and `CLS-01..CLS-08` audit catalog.

## 1. Build & Unit Tests

Build the unmodified `WHIR-BATCH-01` worker/verifier binaries first (from `research/lightninger_whir_batch_01/batch_bench/Cargo.toml`), then build and test `shz-beta-02-rc`:

```bash
# Run library unit tests (10/10)
cargo test --manifest-path research/lightninger_beta_02/rc_service/Cargo.toml --release --lib

# Build unmodified WHIR-BATCH-01 prover worker & pure-CPU verifier
cargo build --manifest-path research/lightninger_whir_batch_01/batch_bench/Cargo.toml --release --bin shz-batch01-worker
cargo build --manifest-path research/lightninger_whir_batch_01/batch_bench/Cargo.toml --release --bin shz-batch01-verifier

# Build unified RC binaries (sequentially on memory-constrained hosts: -j 1)
cargo build --manifest-path research/lightninger_beta_02/rc_service/Cargo.toml --release -j 1 --bin shz-rc-service
cargo build --manifest-path research/lightninger_beta_02/rc_service/Cargo.toml --release -j 1 --bin shz-rc-cli
cargo build --manifest-path research/lightninger_beta_02/rc_service/Cargo.toml --release -j 1 --bin shz-rc-qual
```

## 2. Pinned Configurations

| Config File | Network | Profile | Pre-Warmed Rungs | RSS Ceiling | Broadcast Gate |
| --- | --- | --- | --- | ---: | --- |
| `../config/regtest.latency_first.json` | `regtest` | `latency_first` (`P=2×8T`) | `[1]` | `4,096 MiB` | Regtest-only |
| `../config/regtest.bandwidth_first.json` | `regtest` | `bandwidth_first` (`1×16T`, `250 ms`) | `[1, 2, 4]` | `10,240 MiB` | Regtest-only |
| `../config/testnet4.latency_first.json` | `testnet4` | `latency_first` (`P=2×8T`) | `[1]` | `4,096 MiB` | **DISABLED (`exit 4`)** |
| `../config/testnet4.bandwidth_first.json` | `testnet4` | `bandwidth_first` (`1×16T`, `250 ms`) | `[1, 2, 4]` | `10,240 MiB` | **DISABLED (`exit 4`)** |

## 3. Operator CLI & Live Service Usage

```bash
# 1. Fail-closed config & zero-swap RSS validation
shz-rc-cli config-check --config research/lightninger_beta_02/config/regtest.bandwidth_first.json
shz-rc-cli config-check --config research/lightninger_beta_02/config/testnet4.bandwidth_first.json

# 2. Cryptographic assurance, zero-CUDA binary scan & CLS-01..CLS-08 audit
shz-rc-cli assurance \
  --config research/lightninger_beta_02/config/testnet4.bandwidth_first.json \
  --verifier-bin <TARGET_DIR>/release/shz-batch01-verifier

# 3. Start live regtest RC service (refuses testnet4 with exit 4 until separately approved)
shz-rc-service \
  --config research/lightninger_beta_02/config/regtest.bandwidth_first.json \
  --data-dir ./rc_data \
  --worker-bin <TARGET_DIR>/release/shz-batch01-worker \
  --verifier-bin <TARGET_DIR>/release/shz-batch01-verifier

# 4. Inspect live dashboard, metrics, status & payout ledger
shz-rc-cli status --addr 127.0.0.1:18450 --resources
shz-rc-cli ledger --addr 127.0.0.1:18450
shz-rc-cli receipt --addr 127.0.0.1:18450 --batch-id batch_00001_seq_k4_m4

# 5. Offline independent cold replay & payout ledger digest audit
shz-rc-cli replay-audit \
  --data-dir ./rc_data \
  --verifier-bin <TARGET_DIR>/release/shz-batch01-verifier

# 6. Executable rollback: verify store, archive WAL/DA/receipts, write K=1 emergency_fallback.json
shz-rc-cli rollback-plan \
  --data-dir ./rc_data \
  --config research/lightninger_beta_02/config/regtest.bandwidth_first.json \
  --verifier-bin <TARGET_DIR>/release/shz-batch01-verifier \
  --archive-dir ./rc_rollback_archive
```

## 4. Reproduce the Complete 4-Phase Live Qualification Suite

```bash
shz-rc-qual \
  --bitcoind <BITCOIND_V31_1_BIN> \
  --worker-bin <TARGET_DIR>/release/shz-batch01-worker \
  --verifier-bin <TARGET_DIR>/release/shz-batch01-verifier \
  --service-bin <TARGET_DIR>/release/shz-rc-service \
  --cli-bin <TARGET_DIR>/release/shz-rc-cli \
  --config-dir research/lightninger_beta_02/config \
  --out-dir research/lightninger_beta_02/receipts \
  --work-dir ./rc02-work
```

See [`docs/LIGHTNINGER_BETA_02_RC_REPORT.md`](../../../docs/LIGHTNINGER_BETA_02_RC_REPORT.md) and [`docs/LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md`](../../../docs/LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md) for the complete pinned frontier, lifecycle receipts, controls table, and Testnet4 readiness checklist.
