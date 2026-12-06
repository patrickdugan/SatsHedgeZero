# PQ-DLC-05: Beneficiary-Controlled Oracle-Gated Tranches & Phase 3 Immediate Collateral Recovery

Self-contained implementation, Lean `4.19.0` formal proofs, exact 80/88-bit DER frontier study, live isolated Bitcoin Core `v31.1.0` regtest & `libbitcoinconsensus` receipts, offline tests, and scrubbed reproducible bundle for **PQ-DLC-05** (`research/pq_dlc_05/`).

> **Scope notice:** All live regtest spends use reduced-work smoke limits (`D=(59,)*h`) on full 201-opcode scripts with ordinary `SIGHASH_ALL` and fresh synthetic keys — **NOT production PQSB security levels**. Zero trusted settlement service is used; security remains conditional on exclusive pool ownership, honest oracle anti-equivocation (`<= 1` equivocator), and underlying PQSB/SHA-256 assumptions. Production custody remains disabled.

## Artifact Map

- [EXECUTION_BUNDLE.md](EXECUTION_BUNDLE.md), [oracle_tranche.py](oracle_tranche.py), [test_oracle_tranche.py](test_oracle_tranche.py) — original specification, tranche decomposition (`81,796` cases), standalone gate model, and resource screen (unchanged).
- [oracle_tranche_script.py](oracle_tranche_script.py) — strict Bitcoin Script opcode parser (skipping pushdata `0xab` bytes), Phase 1 `66/8/4` direct oracle-gated script (with optional maturity CLTV `+2` ops), Phase 3 immediate-recovery scripts (Design 3C shared 20-op oracle gate + shared owner pool vs Design 3A nested gates), independent hash oracles with anti-equivocation, and per-trader local SQLite one-disclosure fences.
- [frontier_study.py](frontier_study.py) — exact compiled-script verification + global monotone DER length screening at `>= 80` and `>= 88` classical bits with Monte Carlo empirical retention `f` comparing Phase 1, Phase 1 + maturity CLTV, and Phase 3 Designs 3C/3A/3B.
- [run_regtest_oracle_tranche.py](run_regtest_oracle_tranche.py) — 9-stage isolated stock Bitcoin Core `v31.1.0` regtest & `libbitcoinconsensus` harness: Stage A standalone 16-mask gate + `0xab` poison, Stage B Phase 1 `66/8/4` (Outcomes A/B, all 5 accepting quorum subsets on fresh pools, oracle outage, faulty 2-equivocator negative case, post-expiry races, reorg + byte-identical replay, maturity CLTV `71/7/6`), and Stage C Phase 3 Design 3C (`71/7/4` & `49/7/6`) across all 3 authorization paths.
- [formal/OracleTranche.lean](formal/OracleTranche.lean), [formal/lean-toolchain](formal/lean-toolchain) — Lean `4.19.0` formal proofs (16 theorems, zero `sorryAx`).
- [test_pq_dlc_05.py](test_pq_dlc_05.py) — offline unit, opcode-parser `0xab` poison, Phase 3 resource/fence, receipt-integrity, Lean-axiom, SHA-256 manifest, and path/secret hygiene tests.
- [report.md](report.md) — complete results report comparing Phase 1, Phase 3 immediate-recovery designs, and PQ-DLC-03/04.
- [receipt.json](receipt.json) — top-level summary receipt and SHA-256 manifest.
- `receipts/` — raw machine-readable outputs (`preflight_tests.txt`, `preflight_model.json`, `frontier_study.json`, `regtest_oracle_tranche.json`, `lean_proof_check.txt`).
- `bundles/` — scrubbed reproducible archive (`pq-dlc-05-bundle.tar.gz`), `SHA256SUMS`, and `manifest.json`.

## Exact Rerun Commands

Run from the repository root (`SatsHedgeZero/`):

```bash
# 1. Offline preflight (7 original tests) + PQ-DLC-05 unit, parser, fence, receipt & hygiene tests
python3 -m unittest discover -s research/pq_dlc_05 -p 'test_*.py' -v
python3 research/pq_dlc_05/oracle_tranche.py

# 2. Verify scrubbed bundle & receipt checksums
sha256sum -c research/pq_dlc_05/bundles/SHA256SUMS

# 3. Verify Lean 4.19.0 formal proofs & axioms (honors formal/lean-toolchain via elan)
(cd research/pq_dlc_05/formal && lean --version && lean OracleTranche.lean)

# 4. Re-run exact 80/88-bit Phase 1 & Phase 3 resource frontier study (~5 s CPU)
python3 research/pq_dlc_05/frontier_study.py

# 5. Re-run live isolated Bitcoin Core v31.1.0 regtest suite covering Phases 1-3 (~23 s CPU)
#    Requires pinned EspressoSystems/PQSB @ 944bc932, Bitcoin Core 31.1, and qsb_verify.
python3 research/pq_dlc_05/run_regtest_oracle_tranche.py \
  --pqsb-app <path-to-pqsb-app-944bc932> \
  --bitcoin-bin <path-to-bitcoin-31.1/bin> \
  --verifier <path-to-qsb_verify>
```
