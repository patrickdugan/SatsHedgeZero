# LIGHTNINGER-BETA-03 — Five-Minute Sponsor Rehearsal Script (December 31, 2026)

> [!CAUTION]
> **SPEAKER RULE — NEVER OVERCLAIM L1 PQ CUSTODY OR TESTNET4 LIVE BROADCAST APPROVAL.**
> Open the demo by pointing directly to the red non-custodial banner. Repeat aloud:
> *"Off-chain `ML-DSA-44`, our `3-of-5` PQ oracle quorum, and `Spartan-WHIR` proof verification are cryptographically verified today by an independent zero-CUDA CPU binary, while stock Bitcoin Core v31.1.0 enforces UTXO single-spend, BIP-68 CSV, `OP_SHA256` disprove, and `OP_RETURN` relay. Real value, mainnet, and live Testnet4 broadcast remain hard-locked off."*

---

## 0. Pre-Meeting Setup (`T - 10 min`)

Verify all 5 CPU-only binaries (`0 MiB` GPU VRAM, `0` CUDA DLLs) and committed qualification receipts before sponsors join:

```powershell
# Reproducible CPU-only build (if not already built)
./research/lightninger_beta_03/scripts/reproducible_build.ps1

# Verify preflight & release gate before the call starts
./target/beta03-reproducible/release/shz-beta03 preflight --repo-root . --bin-dir ./target/beta03-reproducible/release
./target/beta03-reproducible/release/shz-beta03 release-gate --repo-root . --bin-dir ./target/beta03-reproducible/release

# Serve the 100% offline executive HTML dashboard on loopback (zero external CDNs/fonts)
./target/beta03-reproducible/release/shz-beta03 dashboard --receipts-dir ./research/lightninger_beta_03/receipts --listen 127.0.0.1:18453
```

Open `http://127.0.0.1:18453/` in a browser tab alongside one clean terminal window.

---

## 1. Timestamped 5-Minute Walkthrough (`0:00` – `5:00`)

### `0:00 – 0:45` | Opening, Non-Custodial Trust Boundary & Release Gate
- **Run in terminal:**
  ```sh
  shz-beta03 preflight --repo-root . --bin-dir ./target/beta03-reproducible/release
  shz-beta03 release-gate --repo-root . --bin-dir ./target/beta03-reproducible/release
  ```
- **Expected terminal output highlights:**
  - `all_passed = true` / `all_gates_passed = true`
  - `historical_beta02_files_verified = 11` (zero-diff preservation of `SatsHedgeZero` baseline + `PQ-01`..`BETA-02`)
  - `0 CUDA DLLs` across `shz-batch01-verifier`, `shz-rc-service`, `shz-rc-cli`, and `shz-beta03`; `0.0 MiB GPU VRAM`
  - `custody_authorized=false`, `stock_consensus_verifies_whir_proof=false`, `mainnet_allowed=false`, `testnet4_broadcast_locked=true`, `operator_approval_granted=false`
- **Highlight on dashboard (`http://127.0.0.1:18453/`):**
  - Top **Red Non-Custodial & Testnet4 Broadcast-Locked Banner** and **Section 1 (Release-Gate & Preflight Strip)** with the `Ready Target: 2026-12-30 · Rehearsal: 2026-12-31` badge.
- **Talk track:** *"Everything you are about to see runs 100% offline, CPU-only, with zero unsafe Rust and zero CUDA libraries. We never conflate off-chain WHIR verification with Bitcoin L1 consensus."*

### `0:45 – 2:00` | End-to-End Regtest Channel Lifecycle, Crash Recovery & Rollback
- **Run in terminal (or display verified receipt via `summary`):**
  ```sh
  shz-beta03 regtest-demo --repo-root . --bin-dir ./target/beta03-reproducible/release --out ./research/lightninger_beta_03/receipts/beta03_settlement_demo_regtest.json
  ```
- **Expected terminal output highlights:**
  - 8-stage live Bitcoin Core v31.1.0 regtest progression (`-acceptnonstdtxn=0 -connect=0`, `verifychain 4 0 = true` on both nodes):
    - `Funded` -> `ActiveSequential (seq 0 -> 8)` -> `BatchAnchored` (`K=4`, `40 B` `SHZRC02\0` `OP_RETURN`)
    - Abrupt crash mid-channel -> deterministic WAL recovery (`recovered_pending_wal_items = 1`), cross-restart replay rejected (`HTTP 409`), tampered state binding rejected (`HTTP 422`)
    - Honest `CSV(6)` close (`429 vB` total, premature CSV rejected, wrong disprove preimage rejected, `invalidateblock` + `reconsiderblock` `reorg_recovered = true`) -> `FinalSettled`
    - Adversarial `Disproved` slash confirmed at depth `< CSV(6)` (`slashed_asserter_claim_rejected = true`)
    - Executable `Rollback K=1` archive + `fallback_single` boot matching `payout_ledger_digest_sha256` bit-for-bit (`conservation_delta_sats = 0`, `protocol_fee_sats = 0`)
- **Highlight on dashboard:**
  - **Section 2 (Channel Lifecycle State Machine SVG)**: hover over `4. CRASH & WAL RECOVERY`, `5. CSV(6) + REORG`, `6. FINAL SETTLED`, `BRANCH A: EXECUTABLE ROLLBACK K=1`, and `BRANCH B: ADVERSARIAL DISPROVED SLASH` to show exact txids, vbytes, `seq=8` state root, and payout ledger digest.

### `2:00 – 3:00` | Head-to-Head Performance Scorecard & Full-Process-Tree Memory
- **Run in terminal:**
  ```sh
  shz-beta03 summary --receipts-dir ./research/lightninger_beta_03/receipts
  ```
- **Expected terminal output highlights (`[3/5] HEAD-TO-HEAD PERFORMANCE`):**
  - Frozen `BETA-02` 12-arm workloads (`low_sparse_8tx`, `moderate_steady_12tx`, `bursty_12tx_8x10cps`, `mixed_8ind_plus_4seq`) compared apples-to-apples between `latency_first` (`2x8T {1}`) and `bandwidth_first` (`1x16T {1,2,4}`).
  - **`runtime_cold_rung_swaps == 0`** across every run (eliminating BETA-01's `60.4 s` cold-swap tail spike).
  - On `mixed_8ind_plus_4seq`, `bandwidth_first` cuts WHIR wire bytes **`~2.67x`** and L1 `OP_RETURN` anchors **`3.0x`** (`4` vs `12`), while improving `p95` tail latency by collapsing sequential updates into one `K=4` batch.
  - Transparent **Full-Process-Tree Peak RSS & OS Private Commit MiB** across service + all pre-warmed workers + verifiers + `bitcoind`.
- **Highlight on dashboard:**
  - **Section 3 (Performance Scorecard)**: point directly to the `Tree RSS (MiB)` and `Private Commit (MiB)` columns and inline compression bars — showing sponsors exact RAM sizing for `latency_first` (`<= 4–6 GiB` hosts) vs `bandwidth_first` (`>= 12 GiB` hosts).

### `3:00 – 3:50` | Controlled Testnet4 Dry-Run & Fail-Closed Broadcast Gate
- **Run in terminal:**
  ```sh
  shz-beta03 testnet4-dryrun --repo-root . --bin-dir ./target/beta03-reproducible/release --out ./research/lightninger_beta_03/receipts/beta03_settlement_demo_testnet4_dryrun.json
  ```
- **Expected terminal output highlights:**
  - `broadcast_attempted = false` (zero Testnet4 network broadcast)
  - Real `ML-DSA-44` + `3-of-5` PQ oracle signing over `TESTNET4_GENESIS_HASH`, real `K=2` `r1_f6_4_p16` WHIR proof, independent cold verification `whir_cold_verify_accepted = true`, `dispute_csv_blocks = 36`
  - Active live-launch test proving both `testnet4.sponsor_latency_first.json` and `testnet4.sponsor_bandwidth_first.json` refuse to start live broadcast with **`exit code 4`** (`service_gate_refused_both_fail_closed = true`)
- **Highlight on dashboard:**
  - **Section 4 (Controlled Testnet4 Dry-Run & Live Network Gate Blockers Table)** showing all remaining prerequisites (`synced Core v31.1+ -testnet4 faucet-only node`, `CSV >= 36–72` + watchtower/CPFP, `hybrid PQ-TLS mTLS proxy`, and `written human operator approval`).

### `3:50 – 4:40` | Security Guarantees vs. Residual Classical Dependencies (`CLS-01..CLS-08`)
- **Highlight on dashboard:**
  - **Section 5 (Security Guarantees vs. `CLS-01..CLS-08` Matrix)** and distribute [`SECURITY_ONE_PAGER.md`](./SECURITY_ONE_PAGER.md).
- **Talk track:** Walk cleanly down the two-column split:
  1. **Guaranteed off-chain today:** `ML-DSA-44`, `3-of-5` PQ oracle anti-equivocation, `Spartan-WHIR r1_f6_4_p16` (`L1 >= 100.36 b` `JohnsonBound`), `0` CUDA DLLs, `0`-sat conservation.
  2. **Explicit open dependencies:** L1 `secp256k1` P2WSH signing (`CLS-01`), `Probe L1` output-binding obstruction under full ECC compromise (`CLS-03`), WHIR Layer-3 Poseidon2 BHT `81.25–81.33 b < 128 b` (`CLS-06`), and watchtower liveness / mempool pinning (`CLS-08`).
  3. **Cross-repo roadmap:** Mention alignment with `SHRINCVM-09 @ 275fca7` (`< 600 B` stateful SHRINCS signatures, `ProofAdmissionGate`, BitVM2/BitVM3 research tracks).

### `4:40 – 5:00` | Decision Gate & Next Steps
- **Close crisply:**
  - **Today's milestone:** `LIGHTNINGER-BETA-03` (`v0.3.0-rc.1`) is qualified, reproducible, offline-verifiable, and rehearsal-complete.
  - **Immediate next gate (optional, zero real value):** Separate written human approval to unlock a strictly faucet-only Testnet4 pilot (`<= 0.05 tBTC` cap, `CSV >= 36`, independent watchtower, hybrid PQ-TLS proxy).
  - **Real value & mainnet:** Permanently blocked until upstream Bitcoin L1 consensus/covenant progress, WHIR Layer-3 widening (`>= 13` KoalaBear elements), multi-party DA/watchtowers, and an independent external security audit clear.

---

## 2. 60-Second Offline Fallback Plan (Receipt-Only Mode)

If live regtest proving cannot run during the meeting (e.g., constrained laptop battery or screen-share CPU load), switch seamlessly to **verified receipt replay mode** — zero external network required:

```sh
# 0:00-0:20 — Print the complete 5-section terminal scorecard from committed verified receipts
shz-beta03 summary --receipts-dir ./research/lightninger_beta_03/receipts

# 0:20-0:40 — Independently re-verify zero-CUDA binaries & historical BETA-02 SHA-256 manifest live
shz-beta03 release-gate --repo-root . --bin-dir ./target/beta03-reproducible/release

# 0:40-1:00 — Serve the self-contained offline dashboard (or open the static exported HTML file directly)
shz-beta03 dashboard --receipts-dir ./research/lightninger_beta_03/receipts --listen 127.0.0.1:18453
```

Every claim on screen remains backed by SHA-256-indexed qualification receipts and independently cold-verified `shz-batch01-verifier` artifacts.

---

## 3. Concise Answers to the 6 Toughest Sponsor Questions

1. **Q: Does Bitcoin Layer-1 actually verify the WHIR proof or ML-DSA-44 signatures today?**
   **A: No.** Stock Bitcoin Core v31.1.0 does not verify `Spartan-WHIR` proofs or `ML-DSA-44` signatures (`stock_consensus_verifies_whir_proof = false`, `stock_consensus_verifies_pq_signatures = false`, `bitvm3_onchain_verified = false`). Today, Bitcoin L1 enforces `2-of-2` P2WSH UTXO single-spend exclusion, BIP-68 `CSV` timelocks, `OP_SHA256` disprove hashlocks, and `40 B` `OP_RETURN` anchoring, while our independent pure-CPU `shz-batch01-verifier` enforces all four PQ/WHIR predicates off-chain.

2. **Q: What happens if a cryptographically relevant quantum computer breaks `secp256k1` before a Bitcoin soft fork?**
   **A: L1 custody is NOT protected against full ECC failure today.** As documented in `CLS-01` and `CLS-03`, funding/escrow spends still use `k256` ECDSA, and we empirically reproduced the `QproofVM` PR #13 obstruction (`Probe L1`) showing a hash-only P2WSH witness can be front-run to divert outputs if `OP_CHECKSIG` fails. That is precisely why `custody_authorized = false` and `output_binding_under_ecc_compromise_solved = false` remain hard-pinned until Bitcoin activates a covenant or native PQ-signature soft fork (paired with on-chain BitVM3 verification).

3. **Q: Why is WHIR's Poseidon2 Merkle commitment rated `81.25–81.33 bits` quantum collision-resistant instead of `128 bits`?**
   **A: Transparent upstream parameter accounting (`CLS-06`).** While WHIR Layer-1 interactive soundness (`>= 100.36 b` `JohnsonBound`) and Layer-2 ROM+PoW (`>= 113.60 b`) pass our strict gate, unmodified upstream `spartan-whir@14d6da42` + `Plonky3@458ef546` uses an `8`-element KoalaBear Poseidon2 digest (`247.91` raw bits), giving `81.25–81.33 b` composed BHT quantum collision security (`whir_poseidon2_meets_128bit_pq_collision_bound = false`). Reaching `>= 128 b` BHT requires widening upstream digests to `>= 13` KoalaBear elements (`~403` raw bits).

4. **Q: What happens if the service crashes mid-settlement or a counterparty posts a fraudulent close?**
   **A: Deterministic WAL recovery off-chain and `OP_SHA256` disprove slashing on-chain — subject to watchtower liveness.** Every admitted update fsyncs to `wal.jsonl` and `da_store/<sha256>.shzw01`; restarts recover pending items, reject replays (`409`) and broken roots (`422`), and fail closed on 1-bit DA tampering. On-chain, an honest challenger slashes fraudulent assertions before `CSV` expires. However, as audited in `CLS-08`, this relies on `1-of-N` online watchtower liveness and timely mempool inclusion under fee-market congestion (`relies_on_optimistic_challenger_liveness = true`).

5. **Q: Why does `bandwidth_first` need `~8–9 GiB` RAM while `latency_first` uses `~2.5 GiB`, and why use `0 MiB` GPU VRAM?**
   **A: Zero runtime cold swaps + pure-CPU verifier auditability.** Pre-warming `{1, 2, 4}` rungs once at startup eliminates BETA-01's `60.4 s` mid-burst swap stall (`runtime_cold_rung_swaps == 0`) and cuts WHIR bandwidth `2.2x–2.7x` and L1 anchors `2.4x–3.0x`. `BETA-03` reports **full-process-tree RSS AND OS Private Commit MiB** so operators can pick `latency_first` on `<= 6 GiB` hosts or `bandwidth_first` on `>= 12 GiB` hosts. Running pure CPU with `0` CUDA DLLs keeps the verifier deterministic, portable, and free of closed GPU driver stacks.

6. **Q: When can we broadcast live transactions on Testnet4 — or put real BTC on mainnet?**
   **A: Two completely separate gates.** A faucet-only Testnet4 pilot (`<= 0.05 tBTC`, zero real value) requires provisioning a synced Core v31.1+ `-testnet4` node, `CSV >= 36–72` with an independent watchtower/CPFP, hybrid PQ-TLS mTLS termination if off-loopback, and **separate written human operator approval** to unlock `exit code 4`. **Real-value custody and mainnet remain permanently blocked** (`mainnet_allowed = false`, `real_value_use_authorized = false`) until all seven upstream cryptographic, L1 consensus, multi-party DA/watchtower, and external security audit blockers are closed.
