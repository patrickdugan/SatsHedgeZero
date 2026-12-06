# PQ-DLC-03: Split Collateral, Atomic Two-Input `SIGHASH_ALL`, and `0x81` ACP Study

Self-contained implementation, Lean 4.19.0 proofs, live Bitcoin Core `v31.1.0` regtest & `libbitcoinconsensus` receipts, offline tests, and scrubbed reproducible bundle for **PQ-DLC-03** (`research/pq_dlc_03/`).

> **Scope notice:** All regtest runs use reduced-work smoke limits (`D=(59,)*8` on full 201-opcode `altstack 74/8/6` scripts and `D=(59,)*9` on full 201-opcode `front_cosig 67/9/4` scripts) on isolated regtest with fresh synthetic keys — **NOT production security parameters**. Production custody remains disabled, and `SIGHASH_ALL|ANYONECANPAY` (`0x81`) is strictly confined to synthetic research fixtures and **never** enabled in custody.

## Artifact Map

- [EXECUTION_BUNDLE.md](EXECUTION_BUNDLE.md) — original preflight specification (unchanged).
- [split_model.py](split_model.py), [test_split_model.py](test_split_model.py) — original abstract state-machine & BIP143 dependency preflight (unchanged; `8/8` tests, `39` states, `63` edges).
- [split_collateral.py](split_collateral.py) — multi-input dual-pool vaults reusing PQ-DLC-02 shared-verifier scripts, pre-funding verification gate, full-CompactSize BIP143 reference + parity checker, two-stage atomic `SIGHASH_ALL` search, and 3-fence SQLite custody (`SplitCollateralCustody`).
- [run_regtest_split.py](run_regtest_split.py) — 6-scenario isolated Bitcoin Core `v31.1.0` regtest & `libbitcoinconsensus` harness (atomic CET, negative controls, offline signer `A → B` refund, crashed signer `B → A` refund, both post-expiry races, chain reorg + byte-identical replay, and `front_cosig 67/9/4` measurements).
- [acp_investigation.py](acp_investigation.py) — separate synthetic `0x81` (`SIGHASH_ALL|ANYONECANPAY`) audit: pinned upstream `944bc932` blockers, `0x01`/`0x81` BIP143 parity, `v1`/`v2` input-local sequence search, live Core `v31.1.0` input-substitution negative security criterion, and required proof changes.
- [formal/SplitCollateral.lean](formal/SplitCollateral.lean), [formal/lean-toolchain](formal/lean-toolchain) — Lean `4.19.0` conditional state invariants (16 theorems, zero `sorryAx`).
- [test_pq_dlc_03.py](test_pq_dlc_03.py) — offline unit, custody-fence, receipt-integrity, Lean-axiom, SHA-256 manifest, and path/secret hygiene tests.
- [report.md](report.md) — complete results report with measured sizes, signing costs, negative controls, ACP analysis, and Lean theorem summary.
- [receipt.json](receipt.json) — top-level summary receipt and SHA-256 manifest.
- `receipts/` — raw machine-readable outputs (`regtest_split_collateral.json`, `acp_investigation.json`, `lean_proof_check.txt`).
- `bundles/` — scrubbed reproducible archive (`pq-dlc-03-bundle.tar.gz`), `SHA256SUMS`, and `manifest.json`.

## Exact Rerun Commands

Run from the repository root (`SatsHedgeZero/`):

```bash
# 1. Offline preflight + full PQ-DLC-03 unit, receipt, Lean-axiom, and hygiene tests
python3 -m unittest discover -s research/pq_dlc_03 -p 'test_*.py' -v
python3 research/pq_dlc_03/split_model.py

# 2. Verify archive integrity
sha256sum -c research/pq_dlc_03/bundles/SHA256SUMS

# 3. Verify Lean 4.19.0 formal proofs (uses formal/lean-toolchain via elan)
(cd research/pq_dlc_03/formal && lean --version && lean SplitCollateral.lean)

# 4. Re-run live isolated Bitcoin Core v31.1.0 regtest split-collateral suite (~3 min CPU)
#    Requires pinned EspressoSystems/PQSB @ 944bc932, Bitcoin Core 31.1, and qsb_verify.
python3 research/pq_dlc_03/run_regtest_split.py \
  --pqsb-app <path-to-pqsb-app-944bc932> \
  --bitcoin-bin <path-to-bitcoin-31.1/bin> \
  --verifier <path-to-qsb_verify>

# 5. Re-run separate synthetic 0x81 (SIGHASH_ALL|ANYONECANPAY) investigation (~11 s CPU)
python3 research/pq_dlc_03/acp_investigation.py \
  --pqsb-app <path-to-pqsb-app-944bc932> \
  --bitcoin-bin <path-to-bitcoin-31.1/bin> \
  --verifier <path-to-qsb_verify>
```
