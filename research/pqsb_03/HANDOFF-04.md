# HANDOFF-04: Next-Stage Integration Gates

## What Is Verified in PQSB-03 / JB-PQVM-05

1. **Native Core 31.1 replay (WP1):** Isolated regtest (`-connect=0 -networkactive=0 -acceptnonstdtxn=0`) produces raw blocks and all 4 checkpoints (`safe_holding` `285,000` sats + `240`-sat P2A anchor, `terminal_holding` `250,000` sats reduced fixture, `terminal_spent`, `reorg_to_reserve` `300,000` sats) verified byte-for-byte in Rust (`hybrid_audit::raw_evidence` + `hybrid_settlement`).
2. **UTXORef economic integration (WP2):** `AuthenticatedHybridCoordinator` connects real `InverseContractSpec` -> `PnlBatchSnapshotV1` -> `solve_and_verify_pnl_batch` -> `DurablePnlBatchBook` one-time custody fence -> `EconomicPolicyPin` -> exact 2-stage conservation & reorg-safe phase reconciliation.
3. **Versioned proof statement & gap audit (WP3):** `HybridSettlementStatementV1` (`580` B) binds all authenticated accounting roots, economic policy, graph manifest, and observed txids; archived `304`-B `v0` statements are codec-verified and their exact 15-field gap is machine-checked; synthetic receipts fail closed if mislabeled.
4. **Formal model (WP4):** `HybridReserve.lean` (12/12 theorems) + `Reserve.lean` (6/6 theorems) kernel-checked under Lean 4.19.0 with zero `sorryAx` and zero `Classical.choice`, separating proof validity, transaction binding, chain liveness, and setup-secret deletion.
5. **Operational & resource audit (WP5):** Reuses measured `PQ-GPU-03` (`e2ea27fc`) RTX 5080 `sm_120` & CPU SHA-NI results with strict separation between reduced fixtures, measured real-length runs, and projections, plus full two-stage fee & capital drag tables.

---

## Remaining Unverified Assumptions & Trust Boundaries

1. **No V1 Nova/BitVM SNARK proof yet (`v1_nova_snark_verified: false`):** `HybridSettlementStatementV1` is application-bound and canonically encoded, not yet proven inside a Nova/Spartan or Groth16 BitVM circuit. Archived `v0` proofs attest legacy clearing relations only.
2. **Bitcoin consensus does not verify the application proof:** Stock Bitcoin Core enforces only the pre-committed scripts/signatures on-chain; off-chain custody/signers enforce the correspondence between verified economic settlement and the dispute graph.
3. **Stage 1 security bound (`63`-bit classical):** While Stage 2 uses the `124`-bit classical / `62`-bit Grover Legacy profile, Stage 1 standard-relay recovery remains upper-bounded by the `63`-bit research profile during its exposure window.
4. **Setup-secret deletion & distributed PQSB ceremonies:** Combinatorial contributor coverage is only a necessary condition; physical/protocol setup deletion and multi-party PQSB security remain unestablished operational assumptions.
5. **Trusted active-chain observer:** Raw block commitments (header hash, Merkle root, BIP-141 witness commitment, txids, outputs, anchors) are checked locally in Rust, while active-chain tip selection and UTXO unspentness still trust the operator's fully validating local Bitcoin Core node.
6. **Reduced-work live CPU fixture:** CI exercises stock Core 31.1 consensus with reduced difficulty `D=(59,59,59,59)` (`profile=reduced_cpu_fixture`), whereas full-strength Level-124 solving (`1.185s` GPU solver p50 / `3.476s` e2e p50) comes from the pinned `PQ-GPU-03` GPU benchmark.
7. **Keyless dynamic authorization theory:** The Binohash public-pool symmetry result is construction-specific; general keyless impossibility under stock Bitcoin consensus remains an open research question kept outside this harness.

---

## Concrete Next-Stage Handoff Gates (`PQSB-04`)

1. **Gate 1 — V1 Nova/BitVM Circuit:** Implement a dedicated Nova/Spartan circuit (or Groth16 wrapper) attesting `HybridSettlementStatementV1`'s two big-endian 128-bit public inputs (`prior_accounting_state_root`, `pnl_snapshot_hash`, `next_accounting_state_root`, `economic_policy_hash`, `graph_manifest_hash`, and Stage 1/Stage 2 outpoints) so `v1_nova_snark_verified` can move from `false` to `true` on real archived proofs.
2. **Gate 2 — Independent Multi-Edge Custody Fence:** Extend `DurablePnlBatchBook` persistence across crash/restart boundaries (disk-backed WAL + fsync) covering every pre-signed edge (`AssertTx`, `DisproveTx_A`, `SweepToVaultTx`, `VaultSpendTx`) and multi-epoch rollover (`epoch -> epoch + 1`).
3. **Gate 3 — Asynchronous Miner-Direct Sweep Relay & Fee-Bumping:** Specify and test out-of-band miner submission SLAs, sweep-fee renegotiation under mempool spikes (`10–50 sat/vB`), and automatic watchtower re-observation if a Stage 2 sweep is reorged back to `ConfirmedSafeHolding`.
4. **Gate 4 — Stage 1 Exposure-Window Hardening:** Measure real Stage 1 exposure durations vs full-strength Stage 1 / Stage 2 signing parameters and evaluate whether a stronger standard-relay Stage 1 construction can narrow the `63`-bit vs `124`-bit gap without violating `-acceptnonstdtxn=0`.
5. **Gate 5 — Keep Production Custody Disabled:** Do not remove feature gates (`pqsb-regtest`) or enable mainnet/production custody until Gates 1–4 pass independent cryptographic and operational review.
