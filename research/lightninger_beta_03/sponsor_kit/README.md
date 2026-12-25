# `shz-beta-03-sponsor` — `LIGHTNINGER-BETA-03` Sponsor-Ready Testnet4 Beta Kit

> **TEST-ONLY / NON-CUSTODIAL:** `custody_authorized = false`, `stock_consensus_verifies_whir_proof = false`, `mainnet_allowed = false`, `testnet4_broadcast_locked = true`, `operator_approval_granted = false`.

Standalone CPU-only (`0 MiB` GPU VRAM, `#![forbid(unsafe_code)]`) Rust crate layering four sponsor-ready qualification tracks cleanly atop `LIGHTNINGER-BETA-02 @ 5a582f4` while keeping all baseline crates and prior qualification bundles (`PQ-01`, `PQ-02`, `WHIR-BATCH-01`, `BETA-01`, `BETA-02`) 100% untouched:

1. **`deployment.rs` (Track 1 — Deployment Qualification):** Fail-closed `SponsorDeploymentConfig`, hostile-config gates, reproducible build & zero-CUDA binary SHA-256 auditor, Bitcoin Core `v31.1+` check, historical `BETA-02` `ARTIFACT_MANIFEST.json` SHA-256 verifier, live `/health`+`/status`+`/ledger` SLO evaluator, and 4-gate independent release-gate runner.
2. **`settlement_demo.rs` (Track 2 — Settlement Demonstration):** Live 8-stage Bitcoin Core `v31.1` regtest funded-channel lifecycle (`Funded -> ActiveSequential -> BatchAnchored -> Crash/WAL Recovery -> CSV(6) + Reorg -> FinalSettled` + `Disproved` slash + `Rollback K=1`) AND controlled Testnet4 dry-run (`SettlementNetwork::Testnet4`, real `ML-DSA-44` + `3-of-5` PQ oracle + `Spartan-WHIR r1_f6_4_p16` `K=2` proof + independent cold verification + live `exit 4` broadcast-lock check, `broadcast_attempted = false`) with explicit live network-gate blockers.
3. **`perf_bench.rs` (Track 3 — Performance Qualification):** Exact frozen `BETA-02` 12-arm workload comparator (`latency_first` vs `bandwidth_first` + `fallback_single`) with **full-process-tree Working Set RSS & OS Private Commit MiB** accounting (`service + workers + verifiers + bitcoind`) and automatic delta comparison against pinned `rc02_live_frontier.csv`.
4. **`sponsor_ux.rs` (Track 4 — Sponsor UX):** 100% offline, zero-CDN executive HTML dashboard (`beta03_sponsor_dashboard.html`), loopback `SponsorDashboardServer`, and narrated 5-section CLI sponsor scorecard.

## Reproducible Build & Unit Tests

```bash
# Run library unit tests (20 tests across deployment, settlement_demo, perf_bench, sponsor_ux)
cargo test --manifest-path research/lightninger_beta_03/sponsor_kit/Cargo.toml --release -j 1 --lib

# Reproducible build of all 5 release binaries + SHA-256 digests
./research/lightninger_beta_03/scripts/reproducible_build.ps1   # Windows
./research/lightninger_beta_03/scripts/reproducible_build.sh    # Linux / macOS
```

## Unified CLI (`shz-beta03`)

```bash
# 1. Fail-closed deployment preflight
shz-beta03 preflight --repo-root . --bin-dir <TARGET_DIR>/release --bitcoind <BITCOIND_V31_1>

# 2. Controlled Testnet4 dry-run (ZERO broadcast; proves exit-4 broadcast lock)
shz-beta03 testnet4-dryrun --repo-root . --bin-dir <TARGET_DIR>/release

# 3. Live 8-stage regtest settlement demonstration
shz-beta03 regtest-demo --repo-root . --bin-dir <TARGET_DIR>/release --bitcoind <BITCOIND_V31_1>

# 4. Frozen BETA-02 performance comparison with full-process-tree memory
shz-beta03 perf-frozen --repo-root . --bin-dir <TARGET_DIR>/release --bitcoind <BITCOIND_V31_1>

# 5. Serve 100% offline sponsor dashboard & print 5-section CLI scorecard
shz-beta03 summary --receipts-dir research/lightninger_beta_03/receipts
shz-beta03 dashboard --receipts-dir research/lightninger_beta_03/receipts --listen 127.0.0.1:18453

# 6. Independent 4-gate release verification (or run everything end-to-end with run-all)
shz-beta03 release-gate --repo-root . --bin-dir <TARGET_DIR>/release
shz-beta03 run-all --repo-root . --bin-dir <TARGET_DIR>/release --bitcoind <BITCOIND_V31_1>
```

See [`docs/LIGHTNINGER_BETA_03_SPONSOR_BETA_REPORT.md`](../../../docs/LIGHTNINGER_BETA_03_SPONSOR_BETA_REPORT.md) and [`docs/sponsor_beta_03/`](../../../docs/sponsor_beta_03/) for the full sponsor package, 5-minute demo script, security one-pager, architecture diagram, release notes, and deploy/rollback runbook.
