# `shz-pq-proving-economics` — LIGHTNINGER-PQ-02 Profiling & Distributed Scaling Crate

Standalone Cargo workspace extending [`LIGHTNINGER-PQ-01`](../../../docs/LIGHTNINGER_PQ_01_QUALIFICATION.md) (`72390d4004d141d9fa4d2bf202cbd76fea62317c`) **without modifying any PQ-01 settlement predicate, authorization predicate, oracle predicate, R1CS constraint, or baseline crate**.

Full pinned profiling report, scaling curves, and architecture recommendation: [`docs/LIGHTNINGER_PQ_02_PROVING_ECONOMICS.md`](../../../docs/LIGHTNINGER_PQ_02_PROVING_ECONOMICS.md).

## Binaries (`#![forbid(unsafe_code)]`, Pure CPU, Zero CUDA)
- `shz-pq02-verifier`: Separate-process authoritative verifier (`0` CUDA DLL imports) with `cold` single-shot stage-attributed replay and persistent warm-VK JSONL daemon `serve` supporting `K = 1, 4, 8` batch bundles.
- `shz-pq02-worker`: Separate-process CPU prover worker honoring explicit `RAYON_NUM_THREADS`, reporting exact per-stage timings (`input_read`, `input_parse`, `witness_build`, `whir_prove`, `proof_bincode_serialize`, `envelope_encode`, `bundle_json_serialize`, `bundle_write`) and out-of-band OS `PeakWorkingSet64` (`STATS`), plus `--mode espresso-ref` for bit-exact `ESPQGCSTMTv1` (`967,365`-constraint) GPU-reference matching.
- `shz-pq02-bench`: Full 4-suite coordinator harness (Suite 1 cold/warm stage attribution + `1T..16T` thread scaling + Core 31.1 regtest; Suite 2 bit-exact `ESPQGCSTMTv1` CPU vs. pinned RTX 5080 GPU reference; Suite 3 `N = 8` serial vs. parallel independent vs. fixed-size batch scaling + multi-machine projections; Suite 4 `5/5` batched fail-closed negative controls).

## Reproduce
```bash
# 1. Verify PQ-02 unit tests (C1..C5 parity + 967,365-constraint ESPQGCSTMTv1 R1CS)
cargo test --manifest-path research/lightninger_pq_02/proving_economics/Cargo.toml --release --lib -- --nocapture

# 2. Build release binaries sequentially (low commit-charge footprint)
cargo build --manifest-path research/lightninger_pq_02/proving_economics/Cargo.toml --release -j 1 --bin shz-pq02-verifier
cargo build --manifest-path research/lightninger_pq_02/proving_economics/Cargo.toml --release -j 1 --bin shz-pq02-worker
cargo build --manifest-path research/lightninger_pq_02/proving_economics/Cargo.toml --release -j 1 --bin shz-pq02-bench

# 3. Execute full PQ-02 qualification benchmark (isolated Core 31.1 regtest, pure CPU, 0 MiB GPU VRAM)
./target/release/shz-pq02-bench \
  --bitcoind /path/to/bitcoind \
  --worker-bin ./target/release/shz-pq02-worker \
  --verifier-bin ./target/release/shz-pq02-verifier \
  --espresso-fixture research/lightninger_pq_02/proving_economics/fixtures/canonical_shz_pqgc05.bin \
  --out-dir /tmp/shz-pq02-out
```

> **Custody Boundary:** `custody_authorized = false`, `bitvm3_onchain_verified = false`, `stock_consensus_verifies_whir_proof = false`, `stock_consensus_verifies_pq_signatures = false`, `output_binding_under_ecc_compromise_solved = false`, and `whir_poseidon2_meets_128bit_pq_collision_bound = false`. Bitcoin custody enforcement remains unqualified.
