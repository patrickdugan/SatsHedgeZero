# `shz-pq-proof-settlement` — LIGHTNINGER-PQ-01 Standalone Qualification Crate

Isolated standalone Cargo package (outside the root workspace so baseline `Cargo.toml`, `Cargo.lock`, `crates/*`, `bins/*`, `ui/*`, and `formal/*` remain byte-for-byte untouched) evaluating replacement of SatsHedgeZero's DLC/adaptor-signature settlement dependency with four-predicate post-quantum proof settlement over Spartan-WHIR + NIST FIPS 204/205 + standard Bitcoin Core 31.1 regtest (`-acceptnonstdtxn=0`).

See the full commit-pinned architecture and qualification report in [`docs/LIGHTNINGER_PQ_01_QUALIFICATION.md`](../../../docs/LIGHTNINGER_PQ_01_QUALIFICATION.md).

## Modules
- `src/statement.rs`: Canonical 470-byte `SettlementStatementV1`, acyclic `SettlementIntentV1`, SHA-384/SHA-256 bindings, 40 B `SHZPQ01\0` `OP_RETURN` anchor codec.
- `src/state_validity.rs`: **Predicate 1** (`StateValidityPredicate`) — exact parity with untouched `shz-margin::InverseContractSpec::payout_at_price`, zero quantization error, exact conservation, dust/fee checks.
- `src/pq_auth.rs`: **Predicate 2** (`ParticipantAuthorizationPredicate`) — NIST FIPS 204 (`ML-DSA-44`, `ML-DSA-65`) and FIPS 205 (`SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-128f`), optional hybrid BIP-340, rejects classical-only downgrade.
- `src/oracle_evidence.rs`: **Predicate 3** (`OracleEvidencePredicate`) — `t-of-n` (3-of-5) PQ oracle quorum, strictly ascending member IDs, clock-skew bounds, fail-closed equivocation halt.
- `src/bitcoin_settlement.rs`: **Predicate 4** (`BitcoinSettlementPredicate`) + standard BIP-141 P2WSH builder + isolated Core 31.1 regtest runner (`-acceptnonstdtxn=0`) + honest optimistic CSV(6) finality/reorg + adversarial disprove slash + live banked consensus probes (`L1` QproofVM output-binding obstruction, `L2` bare non-standard script rejection).
- `src/r1cs_gadgets.rs`, `src/soundness_gate.rs`, `src/whir_envelope.rs`, `src/whir_circuit.rs`: Real KoalaBear R1CS settlement circuit (`K=1` & `K=4`) over unmodified `spartan-whir@14d6da42` + `Plonky3@458ef546`, 4-layer theorem-backed soundness release gate (`JohnsonBound` / `UniqueDecoding`, rejects `CapacityBound`), strict `SHZW01` wire codec (16 parser controls).
- `src/bin/shz_pq_verifier.rs`: Separate pure-CPU `#![forbid(unsafe_code)]` zero-CUDA independent replay binary (`exit 0/2/3/4`).
- `src/bin/shz_pq_bench.rs`: Full matched baseline vs. proof-settlement isolated Core 31.1 regtest benchmark & negative-control harness.

## Reproduce
```bash
# 1. Unit, PQ, R1CS, WHIR, soundness-gate, and 16 SHZW01 parser tests
cargo test --manifest-path research/lightninger_pq_01/proof_settlement/Cargo.toml --release --lib -- --nocapture

# 2. Build release binaries (pure CPU, zero CUDA)
cargo build --manifest-path research/lightninger_pq_01/proof_settlement/Cargo.toml --release --bins

# 3. Run matched isolated Bitcoin Core 31.1 regtest qualification benchmark
./target/release/shz-pq-bench \
  --bitcoind /path/to/bitcoind \
  --verifier-bin ./target/release/shz-pq-verifier \
  --out-dir /tmp/shz-pq01-out \
  --iters 15

# 4. Run independent separate-process replay on any generated bundle
./target/release/shz-pq-verifier \
  --bundle /tmp/shz-pq01-out/bundle_C1_PERP_10X_LONG_WIN.json \
  --vk /tmp/shz-pq01-out/k1_r1_f6_4_p16.vk.bin \
  --out-receipt /tmp/shz-pq01-out/replay_receipt.json
```

> **Boundary Notice:** `bitvm3_onchain_verified = false`, `custody_authorized = false`, `production_ready = false`, `stock_consensus_verifies_whir_proof = false`, `stock_consensus_verifies_pq_signatures = false`, `output_binding_under_ecc_compromise_solved = false`, and `whir_poseidon2_meets_128bit_pq_collision_bound = false` (8-element KoalaBear Poseidon2 digest yields 81.33 bits BHT quantum collision resistance until widened to `>= 13` elements).
