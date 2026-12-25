# LIGHTNINGER-BETA-03 — One-Page Security & Trust-Boundary Brief

> [!CAUTION]
> **NON-CUSTODIAL RESEARCH & TEST-ONLY BETA — NO REAL VALUE — NO MAINNET — TESTNET4 BROADCAST LOCKED.**
> `custody_authorized = false` · `stock_consensus_verifies_whir_proof = false` · `stock_consensus_verifies_pq_signatures = false` · `bitvm3_onchain_verified = false` · `output_binding_under_ecc_compromise_solved = false` · `whir_poseidon2_meets_128bit_pq_collision_bound = false` · `mainnet_allowed = false` · `real_value_use_authorized = false` · `testnet4_broadcast_disabled_pending_approval = true`.

---

## 1. What Is Cryptographically Guaranteed Today vs. What Stock Bitcoin L1 Enforces

| Layer | Enforced Today? | Exact Mechanisms & Verified Evidence |
| --- | :---: | --- |
| **Off-Chain PQ Application & Proof Lane** (`shz-batch01-verifier`, `#![forbid(unsafe_code)]`, `0` CUDA DLLs, `0 MiB` GPU VRAM) | **YES** | **Participant Auth:** `ML-DSA-44` (NIST FIPS 204, `pk=1,312 B`, `sig=2,420 B`); classical downgrade rejected fail-closed.<br>**Oracle Quorum:** `3-of-5` `ML-DSA-44` oracle quorum with ascending distinct member IDs and fail-closed **equivocation halt** *(does not stop `>= 3` colluding oracles)*.<br>**Proof Soundness:** `Spartan-WHIR r1_f6_4_p16` (`JohnsonBound`, Layer-1 interactive **`>= 100.36 b`**, Layer-2 ROM+PoW **`>= 113.60 b`**) with exact 64-hex pinned VK SHA-256 digests (`K ∈ {1,2,4,8}`), `SHZW01 <= 4 MiB` framing, and atomic batch rejection (`19/19` controls PASS).<br>**Accounting & Durability:** Zero-satoshi conservation (`conservation_delta_sats == 0`, `protocol_fee_sats == 0`), fsync'd `wal.jsonl`, SHA-256 content-addressed DA (`1`-bit tamper fails closed), `runtime_cold_rung_swaps == 0`. |
| **Stock Bitcoin Core v31.1.0 L1** (`-acceptnonstdtxn=0`) | **PARTIAL (Standard Script Only)** | **Enforced on L1:** `2-of-2` P2WSH UTXO single-spend exclusion, BIP-68 `CSV` relative timelock (`CSV(6)` regtest / `CSV(36)` Testnet4 dry-run), `OP_SHA256` disprove slash hashlock, and `40 B` `SHZRC02\0` `OP_RETURN` anchor relay.<br>**NOT Enforced on L1:** Stock Bitcoin Core does **not** verify `Spartan-WHIR` proofs or `ML-DSA-44` signatures, does **not** run BitVM3 on-chain verification, and cannot bind payout outputs if `secp256k1` fails (`Probe L1`). |

---

## 2. Exact Remaining Classical & Operational Dependencies (`CLS-01`–`CLS-08`)

Grounded verbatim in [`docs/LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md`](../LIGHTNINGER_BETA_02_ASSURANCE_AND_CLASSICAL_AUDIT.md) and `shz_beta_02_rc::assurance::residual_classical_dependency_catalog()`:

| ID | Surface | Classical / Residual Primitive | Quantum / Security Impact | Required Upstream Prerequisite to Retire |
| --- | --- | --- | --- | --- |
| **`CLS-01`** | L1 P2WSH Funding, Assertion, CSV & Slash Signing | `k256` `secp256k1` ECDSA (`OP_CHECKMULTISIG` / `OP_CHECKSIG`) | **CRITICAL** under CRQC (Shor breaks ECDLP on exposed L1 pubkeys) | Bitcoin L1 consensus soft fork for native PQ signature opcodes and/or covenants |
| **`CLS-02`** | Untouched Baseline `SatsHedgeZero` Workspace | BIP-340 Schnorr, Taproot DLC adaptors, FROST, Ed25519, LDK (`crates/*`) | **CRITICAL** on classical baseline lanes; insulated on BETA-03 PQ verification lane | Migrate venue, LDK/LN transport, and L1 settlement once PQ Bitcoin & PQ-LN exist |
| **`CLS-03`** | Stock Bitcoin Output Binding (`QproofVM` PR #13) | BIP-143 `OP_CHECKSIG` vs non-covenant `OP_SHA256` P2WSH (`Probe L1`) | **CRITICAL** under full ECC failure: hash-only witness can be front-run to divert payouts | Bitcoin covenant soft fork (`OP_CTV`/`OP_TXHASH`/`OP_CAT+CSFS`) or native PQ sigs + BitVM3 WHIR verifier |
| **`CLS-04`** | External `bitcoind` Wallet, P2P & PoW | Core descriptor `secp256k1` wallet, BIP-324 P2P, `SHA-256d` PoW | **HIGH** on public nets under CRQC; **LOW** on isolated regtest (`-connect=0`) | Upstream Bitcoin Core PQ wallet/script & PQ P2P/RPC support |
| **`CLS-05`** | Statement, Disprove, DA & VK Commitments | `SHA-256` (`256 b`) & `SHA-384` (`384 b`) (`sha2 0.10`) | **LOW–MOD**: Shor-immune; `128 b` Grover preimage / `~85.3 b` BHT collision on SHA-256 | Keep strict domain separation; widen off-chain collision surfaces to `SHA-384` where Script permits |
| **`CLS-06`** | Spartan-WHIR Layer-3 Merkle & Fiat–Shamir | Poseidon2-16 over KoalaBear, `8`-elem digest (`247.91` raw bits) | **MODERATE**: **`81.25–81.33 b`** composed BHT quantum collision (`< 128 b` PQ target) | Upstream `spartan-whir`/`Plonky3` widening from `8` to `>= 13` KoalaBear elements (`~403` raw bits) + QROM proof |
| **`CLS-07`** | Loopback Control-Plane HTTP/1.1 API | Plaintext `127.0.0.1` HTTP/1.1 (`std::net::TcpListener`, zero TLS) | **MODERATE** if exposed off-host (MITM / harvest-now-decrypt-later) | Keep loopback-only OR front with TLS 1.3 + hybrid PQ-KEM (`X25519MLKEM768`) mTLS reverse proxy |
| **`CLS-08`** | Optimistic CSV Challenger & Off-Chain DA | `1-of-N` honest watchtower, local fsync `da_store/`, mempool inclusion | **LIVENESS (Non-Quantum)**: congestion, RBF/CPFP pinning, or outage can finalize fraud | Multi-host watchtowers, `CSV >= 36–72`, TRUC (v3) / package-relay CPFP stress testing, multi-party DA mirrors |

---

## 3. Why Real Value & Mainnet Remain Blocked (Two Distinct Gates)

1. **Testnet4 Zero-Value Pilot Gate (Currently Locked, `exit code 4`):** Before any live faucet-only Testnet4 broadcast (`<= 0.05 tBTC` cap), operators must provision a dedicated synced Core v31.1+ `-testnet4` node, keep `CSV >= 36–72` with an independent watchtower & CPFP fee-bumping, terminate any off-loopback API with hybrid PQ-TLS mTLS, and obtain **separate written human operator approval**.
2. **Real-Value Custody & Bitcoin Mainnet Gate (Permanently Blocked):** Authorized **only** after all seven blockers clear: (1) L1 consensus verification of WHIR proofs & PQ signatures (`CLS-01`/`CLS-03`), (2) resolution of `Probe L1` output binding under ECC compromise (`CLS-03`), (3) upstream WHIR Layer-3 Poseidon2 widening to `>= 128 b` BHT (`>= 13` KoalaBear elements, `CLS-06`), (4) retirement of L1 `secp256k1` ECDSA escrow signing (`CLS-01`), (5) full-mempool watchtower/pinning hardening (`CLS-08`), (6) multi-party DA, hybrid PQ-TLS mTLS, and HSM key custody (`CLS-07`/`CLS-08`), and (7) a completed independent external cryptographic and systems security audit.
