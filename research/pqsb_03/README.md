# LIGHTNINGER-PQSB-03 / JB-PQVM-05: Native Hybrid Custody Integration

Isolated private-regtest integration connecting the native two-stage hybrid custody graph (`JB-PQVM-04` / `JB-PQVM-05`) to authenticated `UTXORef` PnL settlement, durable one-time custody fencing, versioned Nova/BitVM proof binding, Lean 4.19.0 formal verification, and operational resource auditing under stock Bitcoin consensus only.

> **Production custody remains disabled** (`production_enabled = false`, `production_ready = false`). All experiments run on isolated regtest with synthetic coins and `-connect=0 -networkactive=0 -acceptnonstdtxn=0`.

## Pinned Sources

- **Jurassic Bitcoin native evidence capture (`research/jb-pqvm-05`):** [`3079c5c3c113b68a6e5ad223b2caf374e7c2d763`](https://github.com/patrickdugan/jurassic-bitcoin/tree/3079c5c3c113b68a6e5ad223b2caf374e7c2d763/research/jb-pqvm-05)
- **JB-PQVM-04 native hybrid baseline:** [`a63ec2836182142522e5ea1b12ff392534a9e69a`](https://github.com/patrickdugan/jurassic-bitcoin/tree/a63ec2836182142522e5ea1b12ff392534a9e69a/research/jb-pqvm-04)
- **PQ-GPU-03 measured benchmarks:** [`e2ea27fc348501a88d41254bd9007082a9b61a62c`](https://github.com/patrickdugan/SatsHedgeZero/tree/e2ea27fc348501a88d41254bd9007082a9b61a62c/research/pq_gpu_03)
- **Espresso PQSB upstream:** `944bc932151ea61bfd4774b6855a36a2b96b62bb`
- **Stock Bitcoin Core 31.1 tarball SHA-256:** `b80d9c3e04da78fb6f0569685673418cf686fadba9042d926d13fb87ff503f9e`

---

## Work Package Summary

### WP1: Complete Native Evidence Replay
- Raw public capture bundle archived in [`receipts/native-capture/`](receipts/native-capture/) (`SHA256SUMS` 9/9 verified; `41/41` Core 31.1 checks passed).
- Captures all 3 consensus blocks (`495 B` reserve funding block `14e2b9c9...`, `5,225 B` safe-holding block `10a62ac4...`, `13,761 B` reduced-profile terminal block `47f2e916...`) and all 4 active-chain checkpoints:
  1. `safe_holding`: `285,000` sats (+ `240`-sat P2A anchor at `vout 1` verified from raw block bytes),
  2. `terminal_holding`: `250,000` sats (`TerminalReducedFixture`, `D=(59,59,59,59)`),
  3. `terminal_spent`: terminal spent (`Unresolved` in raw two-output classifier; `TerminalSpent` in stateful coordinator),
  4. `reorg_to_reserve`: chain reorg restoring `300,000`-sat original reserve (`reserve_present=1`, verified against raw reserve block `14e2b9c9...`).
- Verified in `crates/shz-utxoref/src/pqsb_reserve/hybrid_audit/raw_evidence.rs` (`hybrid_audit_native_capture`) and `hybrid_settlement.rs` (`hybrid_settlement_archived_native_capture_end_to_end` + ignored `hybrid_settlement_live_native_capture_end_to_end`).

### WP2: UTXORef Economic Integration
- Implemented in [`crates/shz-utxoref/src/pqsb_reserve/hybrid_settlement.rs`](../../crates/shz-utxoref/src/pqsb_reserve/hybrid_settlement.rs) (gated under `pqsb-regtest`; default builds unaffected).
- Replaces synthetic envelopes with authenticated `InverseContractSpec` -> `PnlBatchSnapshotV1` -> `solve_and_verify_pnl_batch` -> `DurablePnlBatchBook` (`reserve_before_signing` -> `record_signed_artifact` -> exact-replay idempotence -> conflicting-artifact / ambiguous-signer freeze -> `confirm_active_chain` -> `freeze_on_reorg`).
- Enforces independently pinned `EconomicPolicyPin` and exact multi-stage `HybridConservation`:
  - Stage 0: `direct_payout + settlement_fee + residual == input_reserve`
  - Stage 1: `safe_holding + assert_fee + disprove_fee + anchor == residual` (`285,000 + 5,000 + 9,760 + 240 = 300,000`)
  - Stage 2: `terminal_custody + sweep_fee == safe_holding` (`250,000 + 35,000 = 285,000`)
- Verifies P2A anchor output (`vout 1`, `240` sats) inside raw `safe_block` and restored reserve output (`300,000` sats) inside raw `reserve_block`.
- Distinguishes all custody phases (`ReservedCapital`, `PendingSettlement`, `ConfirmedSafeHolding`, `PendingTerminalSweep`, `ConfirmedTerminalCustody`, `TerminalSpent`, `ReorgFrozen`) and rejects stale active-custody evidence after reorg freeze or insufficient confirmations.

### WP3: Nova/BitVM Proof Interface (`HybridSettlementStatementV1`)
- Implemented in [`crates/shz-nova-bitvm/src/hybrid_statement.rs`](../../crates/shz-nova-bitvm/src/hybrid_statement.rs) (`#![forbid(unsafe_code)]`, `pqsb-regtest` feature; `bitvm3.rs` and `pqsb_binding.rs` unchanged).
- Audits real archived `304`-byte `UtxoRefL2SettlementStatementV0` payloads (`lightninger_dlc_batcher/artifacts/regtest/joint_statement.json`, `lightninger_bitvm3_clearing/artifacts/cet_joint_statement.json`), confirming exact SHA-256 digests and big-endian `[u128; 2]` public limbs while proving explicitly that `v0` omits 15 required hybrid fields (`prior_accounting_state_root`, `pnl_snapshot_hash`, `next_accounting_state_root`, `oracle_event_id`, `outcome_e8`, `economic_policy_hash`, `graph_manifest_hash`, `utxoref_statement_digest`, `safe`/`terminal` outpoint & script pins, `anchor_sats`, `recovery_debit_sats`, `sweep_fee_sats`, `terminal_profile`).
- Defines canonical `580`-byte `HybridSettlementStatementV1` (`SHZ_PQSB03_HYBRID_SETTLEMENT_V1\0`) and binds `AuthenticatedHybridCoordinator` + reviewed `GraphPins` + observed native txids.
- Archived synthetic receipt [`receipts/hybrid-statement-v1-receipt.json`](receipts/hybrid-statement-v1-receipt.json) is explicitly labeled `SYNTHETIC_APPLICATION_BOUND_RECEIPT_NO_V1_SNARK` with `v1_nova_snark_verified: false`, `synthetic_proof_receipt: true`, `bitcoin_consensus_enforces_proof: false`, and `production_ready: false`.

### WP4: Formal Verification (Lean 4.19.0)
- [`formal/HybridReserve.lean`](formal/HybridReserve.lean) (pinned toolchain [`formal/lean-toolchain`](formal/lean-toolchain): `leanprover/lean4:v4.19.0`), receipt archived in [`receipts/lean-4.19-hybrid.txt`](receipts/lean-4.19-hybrid.txt).
- **12/12 theorems kernel-checked with ZERO `sorryAx` and ZERO `Classical.choice`:**
  - `two_stage_conservation` (`[propext]`)
  - `hybrid_monotonic_value_bounds` (no axioms)
  - `reduced_fixture_never_reports_level124` (`[propext]`)
  - `insufficient_confirmations_never_terminal` (`[propext]`)
  - `reorg_frozen_never_reports_terminal` (`[propext]`)
  - `at_most_one_distinct_hybrid_artifact` (`[propext]`)
  - `accounting_graph_consistency` (`[propext, Quot.sound]`)
  - `reorg_preserves_fence_and_demotes` (`[propext]`)
  - `separation_proof_without_binding_allows_redirect` (no axioms)
  - `separation_binding_without_liveness_allows_timeout` (no axioms)
  - `separation_retained_setup_breaks_safety` (no axioms)
  - `terminal_profile_does_not_elevate_stage1_bound` (no axioms)
- Baseline `research/pqsb_02/formal/Reserve.lean` (6/6 theorems) also remains kernel-verified under Lean 4.19.0 with zero `sorryAx` / `Classical.choice`.

### WP5: Operational & Resource Audit
- See [`OPERATIONAL_AUDIT.md`](OPERATIONAL_AUDIT.md), [`operational_audit.py`](operational_audit.py), [`test_operational_audit.py`](test_operational_audit.py), and [`receipts/operational-audit.json`](receipts/operational-audit.json).
- Next-stage handoff: [`HANDOFF-04.md`](HANDOFF-04.md).

---

## Reproducible Verification Commands

```sh
# 1. Rust default-feature + pqsb-regtest unit & integration tests (incl. archived WP1/WP2/WP3 replay)
cargo +1.96.1 test --locked -p shz-utxoref -p shz-nova-bitvm
cargo +1.96.1 test --locked -p shz-utxoref -p shz-nova-bitvm --features pqsb-regtest
cargo +1.96.1 clippy --locked --no-deps -p shz-utxoref -p shz-nova-bitvm --all-targets --features pqsb-regtest -- -D warnings -A clippy::too_many_arguments

# 2. Native Core 31.1 replay against live or archived capture directory
(cd research/pqsb_03/receipts/native-capture && sha256sum -c SHA256SUMS)
PQVM_NATIVE_CAPTURE="$(pwd)/research/pqsb_03/receipts/native-capture" \
  cargo +1.96.1 test --locked -p shz-utxoref --features pqsb-regtest -- --ignored --nocapture

# 3. Lean 4.19.0 formal verification
lean research/pqsb_02/formal/Reserve.lean
lean research/pqsb_03/formal/HybridReserve.lean

# 4. WP5 operational audit
python3 -m unittest discover -s research/pqsb_03 -p 'test_*.py' -v
```
