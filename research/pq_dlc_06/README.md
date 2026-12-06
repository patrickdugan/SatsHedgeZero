# PQ-DLC-06: Compressed 3-of-4 Threshold SHA-256 Oracle Authorization & Full-Security Review

Self-contained dealer-free threshold SHA-256 MPC implementation, compressed single-SHA256 Bitcoin Script compilers (Direct & Immediate Collateral Recovery Design 6A), exact `80/88/96/128`-bit Espresso resource frontier & security audit, Lean `4.19.0` proofs, live Bitcoin Core `v31.1.0` regtest & OpenSSL `3.6.3` `SLH-DSA-SHA2-128s` receipts, offline tests, and scrubbed reproducible bundle for **PQ-DLC-06** (`research/pq_dlc_06/`).

> **Scope notice:** All prior `PQ-DLC-01/02/03/04/05` experiments (including PQ-DLC-05's direct-gate and Design 3C implementations) remain untouched. Live regtest spends use reduced-work smoke DER limits (`D=(59,)*h`) on full 201-opcode scripts with ordinary `SIGHASH_ALL` — **NOT production PQSB security levels**. Trusted-dealer Shamir baseline is separately labeled `TRUSTED_DEALER_ONLY_NOT_QUORUM_SECURE`. Production custody remains disabled.

## Artifact Map

- [threshold_oracle.py](threshold_oracle.py) — dealer-free 3-of-4 `GF(2^8)^32` Shamir VSS + 4-party authenticated SPDZ `GF(2^{64})` MAC Boolean-circuit evaluation of FIPS 180-4 SHA-256 + per-share `C_j` cheater localization (plus separately labeled `TrustedDealerShamirOracle`).
- [compressed_oracle_script.py](compressed_oracle_script.py) — compressed 1-hash (`2`-op, `35`-B) oracle-gated dual-pool scripts (`compressed_direct`, Design 6A nested immediate recovery `+7` ops / `+73` B, optional maturity CLTV, Design 6C comparison) and strict pre-funding adversarial-pool gate.
- [compressed_frontier_and_audit.py](compressed_frontier_and_audit.py) — global monotone DER frontier screening at `80, 88, 96, 128` classical bits (recording all infeasible configurations) + full 4-part quantitative security audit (cross-branch disclosure, adversarial commitment generation, sighash binding / Audit Finding #5, exhaustive Lemma 1 exceptional probability audit).
- [run_regtest_compressed_oracle.py](run_regtest_compressed_oracle.py) — 4-scenario live isolated stock Bitcoin Core `v31.1.0` regtest + `libbitcoinconsensus` + OpenSSL `3.6.3` `SLH-DSA-SHA2-128s` validation suite.
- [formal/CompressedOracle.lean](formal/CompressedOracle.lean), [formal/lean-toolchain](formal/lean-toolchain) — Lean `4.19.0` proofs (15 theorems, zero `sorryAx`).
- [test_pq_dlc_06.py](test_pq_dlc_06.py) — offline unit, MPC abort/cheater, script-resource, receipt-integrity, Lean-axiom, SHA-256 manifest, and path/secret hygiene tests.
- [report.md](report.md) — complete research report, 80/88/96/128-bit frontier table, security audit, live regtest results, and Lean summary.
- [receipt.json](receipt.json) — top-level summary receipt and SHA-256 manifest.
- `receipts/` — raw machine-readable outputs (`compressed_frontier_and_audit.json`, `regtest_compressed_oracle.json`, `lean_proof_check.txt`).
- `bundles/` — scrubbed reproducible archive (`pq-dlc-06-bundle.tar.gz`), `SHA256SUMS`, and `manifest.json`.

## Exact Rerun Commands

Run from the repository root (`SatsHedgeZero/`):

```bash
# 1. Offline unit, threshold-MPC, compressed-script, audit, receipt & hygiene tests
python3 -m unittest discover -s research/pq_dlc_06 -p 'test_*.py' -v
python3 research/pq_dlc_06/threshold_oracle.py

# 2. Verify scrubbed bundle & receipt checksums
sha256sum -c research/pq_dlc_06/bundles/SHA256SUMS

# 3. Verify Lean 4.19.0 formal proofs & axioms (honors formal/lean-toolchain via elan)
(cd research/pq_dlc_06/formal && lean --version && lean CompressedOracle.lean)

# 4. Re-run exact 80/88/96/128-bit compressed frontier & full security audit (~18 s CPU)
python3 research/pq_dlc_06/compressed_frontier_and_audit.py

# 5. Re-run live isolated Bitcoin Core v31.1.0 regtest + SLH-DSA-SHA2-128s suite (~28 s CPU)
python3 research/pq_dlc_06/run_regtest_compressed_oracle.py \
  --pqsb-app <path-to-pqsb-app-944bc932> \
  --bitcoin-bin <path-to-bitcoin-31.1/bin> \
  --verifier <path-to-qsb_verify> \
  --openssl <path-to-openssl-3.5+>
```
