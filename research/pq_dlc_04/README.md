# PQ-DLC-04: Single-Input Net-Transfer Settlement with Ordinary `SIGHASH_ALL`

Self-contained implementation, Lean `4.19.0` formal proofs, live isolated Bitcoin Core `v31.1.0` regtest & `libbitcoinconsensus` receipts (with 3-of-4 `SLH-DSA-SHA2-128s` OpenSSL `3.6.3` oracle signatures), offline unit tests, and scrubbed reproducible bundle for **PQ-DLC-04** (`research/pq_dlc_04/`).

> **Scope notice:** All live regtest runs use reduced-work smoke limits (`D=(59,)*8` on full 201-opcode `altstack 74/8/6` scripts and `D=(59,)*9` on full 201-opcode `front_cosig 67/9/4` scripts) on isolated private regtest with fresh synthetic keys — **NOT production PQSB security levels**. Trusted custody settlement service (not a trustless DLC). Production custody remains disabled; no `0x81` ACP path used.

## Artifact Map

- [EXECUTION_BUNDLE.md](EXECUTION_BUNDLE.md), [net_transfer.py](net_transfer.py), [test_net_transfer.py](test_net_transfer.py) — original specification, exhaustive payout decomposition (`91,091` cases), and 46-state lifecycle preflight (unchanged).
- [net_transfer_settlement.py](net_transfer_settlement.py) — thin net-transfer policy & custody adapter binding both vaults, 3-of-4 `SLH-DSA-SHA2-128s` oracle approvals, per-output dust/fee conservation, frozen `SIGHASH_ALL` single-input templates (omitting zero-valued outputs), one contract-wide monotone decision fence across both settlement pools, and two independent owner refund fences.
- [run_regtest_net_transfer.py](run_regtest_net_transfer.py) — 10-scenario live isolated Bitcoin Core `v31.1.0` regtest & `libbitcoinconsensus` harness covering Outcome A (`d > 0`), Outcome B (`d < 0`), Neutral (`d = 0`), endpoint zero-output omission, Core `329`/`330` sat P2WSH dust boundary, cross-pool conflicting oracle blocking, signer crash isolation, winner-before-transfer and loser-before-transfer races, post-expiry CET race, chain reorg + byte-identical replay, and `front_cosig 67/9/4` comparison vs PQ-DLC-03.
- [formal/NetTransfer.lean](formal/NetTransfer.lean), [formal/lean-toolchain](formal/lean-toolchain) — Lean `4.19.0` formal proofs (19 theorems, zero `sorryAx`).
- [test_pq_dlc_04.py](test_pq_dlc_04.py) — offline unit, synthetic contract-wide fence cross-pool blocking, receipt-integrity, Lean-axiom, SHA-256 manifest, and path/secret hygiene tests.
- [report.md](report.md) — full report with measured sizes, fees, signing costs, PQ-DLC-03 comparison, regtest receipts, and Lean theorem summary.
- [receipt.json](receipt.json) — top-level summary receipt and SHA-256 manifest.
- `receipts/` — raw machine-readable outputs (`preflight_tests.txt`, `preflight_model.json`, `regtest_net_transfer.json`, `lean_proof_check.txt`).
- `bundles/` — scrubbed reproducible archive (`pq-dlc-04-bundle.tar.gz`), `SHA256SUMS`, and `manifest.json`.

## Exact Rerun Commands

Run from the repository root (`SatsHedgeZero/`):

```bash
# 1. Offline preflight (10 original tests) + PQ-DLC-04 unit, contract-wide fence, receipt & hygiene tests
python3 -m unittest discover -s research/pq_dlc_04 -p 'test_*.py' -v
python3 research/pq_dlc_04/net_transfer.py

# 2. Verify scrubbed bundle & receipt checksums
sha256sum -c research/pq_dlc_04/bundles/SHA256SUMS

# 3. Verify Lean 4.19.0 formal proofs & axioms (honors formal/lean-toolchain via elan)
(cd research/pq_dlc_04/formal && lean --version && lean NetTransfer.lean)

# 4. Re-run live isolated Bitcoin Core v31.1.0 regtest net-transfer suite (~3 min CPU)
#    Requires pinned EspressoSystems/PQSB @ 944bc932, Bitcoin Core 31.1, qsb_verify, and OpenSSL >= 3.5.
python3 research/pq_dlc_04/run_regtest_net_transfer.py \
  --pqsb-app <path-to-pqsb-app-944bc932> \
  --bitcoin-bin <path-to-bitcoin-31.1/bin> \
  --verifier <path-to-qsb_verify> \
  --openssl <path-to-openssl-3.5+>
```
