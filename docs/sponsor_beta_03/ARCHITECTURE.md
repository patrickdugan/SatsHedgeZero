# LIGHTNINGER-BETA-03 — System Architecture & Cross-Repo Alignment

> [!CAUTION]
> **NON-CUSTODIAL TEST-ONLY BETA — TESTNET4 LIVE BROADCAST HARD-LOCKED — MAINNET PERMANENTLY BLOCKED.**
> Off-chain post-quantum application authorization (`ML-DSA-44` + `3-of-5` PQ oracle quorum) and off-chain `Spartan-WHIR` proof verification (`r1_f6_4_p16`) are **strictly separate from stock Bitcoin Core L1 consensus enforcement**.
> Every `LIGHTNINGER-BETA-03` receipt, dashboard view, CLI output, and health endpoint enforces:
> `custody_authorized = false` · `stock_consensus_verifies_whir_proof = false` · `stock_consensus_verifies_pq_signatures = false` · `bitvm3_onchain_verified = false` · `output_binding_under_ecc_compromise_solved = false` · `whir_poseidon2_meets_128bit_pq_collision_bound = false` · `mainnet_allowed = false` · `real_value_use_authorized = false` · `testnet4_broadcast_disabled_pending_approval = true`.

---

## 1. Executive Architecture Overview

`LIGHTNINGER-BETA-03` (`shz-beta-03-sponsor`, `v0.3.0-rc.1`) packages the `LIGHTNINGER-BETA-02` unified post-quantum proof-settlement release candidate (`5a582f4`) into a sponsor-ready, independently auditable qualification and rehearsal kit without modifying a single line of baseline `SatsHedgeZero` crates (`crates/*`, `bins/*`, `ui/*`, `formal/*`) or any prior qualification bundle (`PQ-01`, `PQ-02`, `WHIR-BATCH-01`, `BETA-01`, `BETA-02`).

The system separates **off-chain post-quantum mathematical validity** from **stock Bitcoin Core v31.1.0 Layer-1 settlement mechanics** across strictly isolated OS process boundaries.

### 1.1 High-Level ASCII Architecture (Process & Trust Boundaries)

```text
+---------------------------------------------------------------------------------+
|  Sponsor & Operator Surface (research/lightninger_beta_03/sponsor_kit/)         |
|  shz-beta03 CLI  |  Offline HTML Dashboard  |  Loopback HTTP/1.1 Server         |
|  Preflight & Release-Gate Verifier  |  Full-Process-Tree RSS & Private Commit   |
+---------------------------------------+-----------------------------------------+
                                        | Verified JSON Receipts & RC Service Control
+---------------------------------------v-----------------------------------------+
|  LIGHTNINGER-BETA-02 Unified RC Service (research/lightninger_beta_02/rc_service)|
|  - Fail-Closed Config & Zero-Swap RSS Guard (rejects mainnet, p24, K=8>10 GiB)  |
|  - Two-Lane Zero-Swap Scheduler:                                                |
|      * latency_first   (P=2x8T, pre-warmed K={1},   ~2.5 GiB RSS, 0 swaps)      |
|      * bandwidth_first (1x16T,  pre-warmed K={1,2,4}, ~8.5 GiB RSS, 0 swaps)    |
|      * fallback_single (1x16T,  pre-warmed K={1},   ~1.3 GiB RSS, rollback)     |
|  - Durable Storage: fsync wal.jsonl + da_store/<sha256>.shzw01 + Payout Ledger  |
+---------------------+---------------------------------------+-------------------+
                      | Isolated OS Subprocess                | Isolated OS Subprocess
                      v                                       v
+----------------------------------------+  +-------------------------------------+
| Unmodified shz-batch01-worker (Prover) |  | Unmodified shz-batch01-verifier     |
| - CPU-only (0.0 MiB discrete GPU VRAM) |  | - 0 CUDA DLLs (binary-scanned)      |
| - Spartan-WHIR r1_f6_4_p16 (KoalaBear) |  | - #![forbid(unsafe_code)]           |
| - Pre-warmed rungs (0 runtime swaps)   |  | - Pinned 64-hex VK SHA-256 per K    |
| - 262,231 R1CS constraints / slot      |  | - Atomic 4-Predicate Batch Verify   |
+---------------------+------------------+  +-----------------+-------------------+
                      \                                       /
                       +--> SHZW01 Proof Envelope (<=4 MiB) --+
                                        |
========================================|==========================================
  TRUST & CONSENSUS BOUNDARY            |  Off-chain WHIR/PQ != Bitcoin L1 Consensus
========================================|==========================================
                                        v
+---------------------------------------------------------------------------------+
|  Stock Bitcoin Core v31.1.0 (-regtest -acceptnonstdtxn=0 -connect=0)            |
|  ENFORCED ON L1:  2-of-2 P2WSH UTXO single-spend | BIP-68 CSV(6) timelock |     |
|                   OP_SHA256 disprove slash | 40 B SHZRC02 OP_RETURN relay       |
|  NOT ENFORCED:    WHIR proof verification | ML-DSA-44 verification | BitVM3     |
|  TESTNET4 GATE:   Dry-run offline verify ONLY; live broadcast exits fail-closed |
+---------------------------------------------------------------------------------+
```

### 1.2 End-to-End Flow Diagram (Mermaid)

```mermaid
flowchart TD
    REQ["Settlement Intent (Long + Short Margin Channel)"] --> P1["Predicate 1: StateValidityPredicate (Inverse Payoff, 0-sat Conservation, R1CS)"]
    REQ --> P2["Predicate 2: ParticipantAuthorizationPredicate (ML-DSA-44 Dual Co-Sign, FIPS 204)"]
    REQ --> P3["Predicate 3: OracleEvidencePredicate (3-of-5 PQ Oracle Quorum + Equivocation Halt)"]
    REQ --> P4["Predicate 4: BitcoinSettlementPredicate (Outpoint, CSV, OP_SHA256, OP_RETURN)"]

    P1 --> SCHED["Zero-Swap RC Scheduler (runtime_cold_rung_swaps == 0)"]
    P2 --> SCHED
    P3 --> SCHED
    P4 --> SCHED

    SCHED --> WORK["Isolated shz-batch01-worker (CPU-only, r1_f6_4_p16, Pre-Warmed K)"]
    WORK --> DA["Content-Addressed DA Store (da_store/sha256.shzw01 <= 4 MiB)"]
    DA --> VER["Isolated shz-batch01-verifier (0 CUDA DLLs, Pinned VK SHA-256, L1 >= 100.36 b)"]

    VER -->|"Accept (Atomic Batch)"| WAL["fsync WAL + Conservation Payout Ledger (delta == 0 sats)"]
    VER -->|"Tamper / Equivocation / Bad VK / Missing DA"| REJ["Fail-Closed Reject (applied_settlements == 0)"]

    WAL --> L1["Stock Bitcoin Core v31.1.0 Regtest (OP_RETURN + CSV(6) + OP_SHA256 Disprove)"]
    WAL --> UX["Sponsor UX Kit (Offline HTML Dashboard + 5-Min CLI + Release Gate)"]
    L1 -.->|"Testnet4 Broadcast Locked (exit 4)"| T4["Controlled Testnet4 Dry-Run (broadcast_attempted == false)"]
```

---

## 2. The Four Settlement Predicates

Every off-chain settlement transition admitted by the service and checked by the independent verifier must satisfy all four predicates atomically (`shz-pq-proof-settlement`):

| Predicate | Module Citation | What It Enforces | Fail-Closed Negative Controls Verified |
| --- | --- | --- | --- |
| **1. `StateValidityPredicate`** | `research/lightninger_pq_01/proof_settlement/src/state_validity.rs` & `whir_circuit.rs` | Exact inverse BTC/USD payoff (`0` sat quantization drift), collateral conservation (`long_net + short_net + anchor + fee == funded`, `protocol_fee_sats == 0`), fee/value ceilings, non-dust bounds, monotonic `(seq, state_root, nullifier_root)` chaining, and `262,231`-constraint/slot `Spartan-WHIR` R1CS encoding. | `AB1` (`+1 sat` conservation tamper), `AB5` (forged inactive padding slot), `AB6` (broken sequential causal link), `RC5` (`422 BROKEN_STATE_BINDING`), `RC6` (`422 BUDGET/FEE_EXCEEDED`) |
| **2. `ParticipantAuthorizationPredicate`** | `research/lightninger_pq_01/proof_settlement/src/pq_auth.rs` | Dual participant co-authorization using **NIST FIPS 204 `ML-DSA-44`** (`pk = 1,312 B`, `sig = 2,420 B`, domain `SHZ/PQ-SETTLE/AUTH/V1`, local intent digest). Classical-only downgrade is rejected fail-closed (`require_pq_mldsa44_auth = true`). | `AB2` (`ML-DSA-44` signature bitflip rejected atomically with `applied_settlements = 0`) |
| **3. `OracleEvidencePredicate`** | `research/lightninger_pq_01/proof_settlement/src/oracle_evidence.rs` | **`3-of-5` PQ oracle quorum** (`ML-DSA-44`), strictly ascending distinct member IDs, bounded clock skew, and fail-closed **equivocation halt** if any member signs conflicting prices for the same epoch. *(Does not prevent `>= 3` colluding oracles.)* | `AB3` (conflicting oracle prices `102,200` vs `102,700` for member 1 triggers immediate batch rejection) |
| **4. `BitcoinSettlementPredicate`** | `research/lightninger_pq_01/proof_settlement/src/bitcoin_settlement.rs` | Deterministic binding to the channel's Bitcoin L1 funding outpoint, `40 B` `SHZRC02\0` `OP_RETURN` batch commitment, BIP-68 relative timelock (`CSV(6)` on regtest), and `OP_SHA256` disprove slash script path. | `RC9` (early `CSV` spend rejected, wrong disprove preimage rejected, valid disprove slashes asserter `< CSV(6)`, `invalidateblock` reorg recovery) |

---

## 3. Zero-Swap Worker / Verifier Process Isolation

### 3.1 Eliminating the Mid-Burst Cold-Swap Regression
In `LIGHTNINGER-BETA-01`, dynamically evicting a `K=1` proving context to cold-initialize `K=4` mid-burst produced a **`60.4 s` `p95` latency spike**. `BETA-02` and `BETA-03` eliminate this structurally:

- **Startup Pre-Warming Only:** All rungs in `allowed_rungs` are spawned and pre-warmed once during engine boot as isolated `shz-batch01-worker` processes. Runtime worker spawning and rung eviction are forbidden (`runtime_cold_rung_swaps == 0` invariant).
- **Fail-Closed Startup RSS Gate:** Before booting, `RcServiceConfig::validate_fail_closed` checks pre-warmed RSS requirements against `max_rss_mib_ceiling`. For example, adding `K=8` (`9,800 MiB`) to `bandwidth_first` `{1, 2, 4}` (`9,050 MiB`) yields `18,850 MiB > 10,240 MiB` and fails closed with `ZERO_SWAP_RSS_EXCEEDED`.
- **Full-Process-Tree Memory Transparency (`BETA-03`):** Rather than reporting only the parent harness RSS, `BETA-03` queries OS Working Set (**Tree Peak RSS MiB**) and virtual **OS Private Commit MiB** across the entire process tree (service + all pre-warmed workers + verifier subprocesses) so capacity planners see true memory commitment on `<= 16–32 GiB` hosts.

### 3.2 Independent Zero-CUDA Verifier Boundary
- **Process Separation:** Verification never trusts in-process prover memory. Every batch envelope (`SHZW01`, bounded `<= 4 MiB`) is written atomically to `da_store/<sha256>.shzw01` and verified by the unmodified, separate `shz-batch01-verifier` binary.
- **Zero-CUDA & Memory-Safety Enforcement:** Built with `#![forbid(unsafe_code)]`, `0.0 MiB` discrete GPU VRAM, and scanned at the PE binary byte level (`audit_binary_zero_cuda`) for `nvcuda`, `cudart`, `cublas`, `cusparse`, and `nvrtc` DLL imports — returning **`0` matches** across `shz-batch01-verifier`, `shz-rc-service`, `shz-rc-cli`, and `shz-beta03`.
- **Strict Soundness & VK Pinning:** Enforces `Spartan-WHIR r1_f6_4_p16` (`JohnsonBound`, Layer-1 interactive `>= 100.36 b`, Layer-2 ROM+PoW `>= 113.60 b`) and exact 64-hex pinned VK SHA-256 digests per rung `K ∈ {1, 2, 4, 8}`. Relaxed profiles (`r2_f6_4_p24`) and conjectured `CapacityBound` are unconditionally rejected.

---

## 4. Stock Bitcoin Core v31.1.0 Boundary & Testnet4 Gate

`LIGHTNINGER-BETA-03` runs live settlement demonstrations strictly against isolated **Bitcoin Core v31.1.0** (`-regtest -acceptnonstdtxn=0 -connect=0`, verified with `verifychain 4 0 = true`).

- **What Stock Bitcoin Core Enforces:** Single-spend UTXO exclusion on `2-of-2` P2WSH funding vaults, BIP-68 relative `CSV` timelocks, `OP_SHA256` disprove hashlocks, and standard `40 B` `OP_RETURN` anchor relay.
- **What Stock Bitcoin Core Does NOT Enforce:** Stock consensus does **not** verify `Spartan-WHIR` proofs (`stock_consensus_verifies_whir_proof = false`), does **not** verify `ML-DSA-44` signatures (`stock_consensus_verifies_pq_signatures = false`), does **not** run on-chain BitVM3 verification (`bitvm3_onchain_verified = false`), and cannot bind payout outputs under full ECC compromise (`output_binding_under_ecc_compromise_solved = false`, reproduced via `Probe L1` / `QproofVM` PR #13).
- **Fail-Closed Testnet4 Broadcast Lock:** Both pinned Testnet4 configurations (`testnet4.latency_first.json` and `testnet4.bandwidth_first.json`) carry `testnet4_broadcast_enabled = false` and `testnet4_deployment_approved = false`. In `BETA-03`, Testnet4 validation performs an offline dry-run proof generation + independent cold `shz-batch01-verifier` check (`broadcast_attempted = false`, `whir_cold_verify_accepted = true`) and actively verifies that live service startup refuses both configs fail-closed (`exit code 4`, `service_gate_refused_both_fail_closed = true`).

---

## 5. Cross-Repo Alignment with `SHRINCVM-09 @ 275fca7`

`LIGHTNINGER-BETA-03` aligns structurally with the companion **`SHRINCVM-09` Unified VM Application SDK** (`SHRINCVM @ 275fca7c9560cc8ab9f06f8c3a378562269c4290`, `sdk/DEVELOPER_GUIDE.md`), which hosts `LightningerBetaApp` and `ProofAdmissionGate` as a cross-repo conformance target:

| Architectural Concern | `LIGHTNINGER-BETA-03` (`SatsHedgeZero`, Rust) | `SHRINCVM-09 @ 275fca7` (`LightningerBetaApp`, Python SDK) | Shared Invariant / Convergence |
| --- | --- | --- | --- |
| **Application & State Machine** | 4-Predicate channel settlement (`Funded -> ActiveSequential -> BatchAnchored -> CSV(6) -> FinalSettled` + `Disproved` + `Rollback K=1`) | `ShrincsAppVm` + `TypedStateSchema` + `AssetFlow` enforcing `INV-1..INV-9` (`CH_BETA_SEQ_01` `seq 0 -> 8`) | Exact `0`-sat conservation, parent `state_root` continuity, canonical zero-effect padding for partial `K=4 (m=3, pad=1)` batches |
| **PQ Authorization Layer** | `ML-DSA-44` (NIST FIPS 204, `2,420 B` sig) + `3-of-5` PQ oracle quorum with anti-equivocation | `< 600 B` stateful SHRINCS FXMSS (`564 B` primary -> `596 B` reserve leaf escalation) + `3-of-5` PQ oracle | Compact `< 600 B` stateful PQ signatures in `SHRINCVM-09` chart the footprint-reduction path beyond `ML-DSA-44` |
| **Proof Admission & Soundness** | Unmodified `shz-batch01-worker` + `shz-batch01-verifier` (`r1_f6_4_p16`, `JohnsonBound`, `L1 >= 100.36 b`, `K={1,2,4}`) | Unified `ProofAdmissionGate` (`WHIR_BATCH_LADDER`, `WHIR_CONTROL_SPARTAN`, `BITVM2_DISPUTE_DAG`, `BITVM3_GARBLED_CIRCUIT`) | Identical `spartan-whir@14d6da42` + `Plonky3@458ef546` pins, `>= 100 b` `JohnsonBound` floor, and offline cold replay receipts |
| **Durability & Crash Recovery** | fsync'd `wal.jsonl` + atomic `da_store/<sha256>.shzw01` + cross-restart `409` replay & `422` binding gates | `AppWal` + `DurableDaStore` (`O_BINARY` + `fsync`) + `UnifiedAuthority` Store-then-Sign quorum | Fail-closed on 1-bit DA corruption; deterministic pending-item recovery without loss or replay |
| **Bitcoin L1 & Custody Honesty** | Isolated Bitcoin Core v31.1.0 (`custody_authorized = false`, `stock_consensus_verifies_whir_proof = false`, `mainnet_allowed = false`) | Isolated Bitcoin Core v31.1.0 (`SdkBoundaryFlags` enforcing identical `False` flags + Tapscript `BITVM2_DISPUTE_DAG` research path) | Zero custody overclaiming; BitVM2/BitVM3 on-chain verification tracked explicitly as open research milestones |
