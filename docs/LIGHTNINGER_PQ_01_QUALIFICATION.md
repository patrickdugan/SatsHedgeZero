# LIGHTNINGER-PQ-01 — SatsHedgeZero Proof-Settlement Qualification

**Status:** Research Qualification Complete (`production_ready = false`, `custody_authorized = false`, `bitvm3_onchain_verified = false`)  
**Research Branch:** `research/lightninger-pq-01-proof-settlement` (branched cleanly off untouched `main` `9e96ed39a5e96ffdb0e067a49f6c3435b56753d0`)  
**Baseline Preservation:** `git diff origin/main -- crates/ bins/ ui/ formal/ Cargo.toml Cargo.lock` is **empty**; baseline `research/lightninger_pq_01/{README.md,BACKEND_TOURNAMENT.md,statement.py,test_statement.py}` are untouched.

---

## 1. Executive Verdict

Replacing SatsHedgeZero's classical DLC/adaptor-signature settlement dependency (`shz-margin` dyadic CETs + `shz-dlc` BIP-340 adaptors + `shz-oracle` 3-of-5 FROST + `shz-utxoref::mnr02` Taproot) with four-predicate post-quantum proof settlement (`NIST FIPS 204/205` application-layer authorization + `spartan-whir@14d6da42` R1CS payoff/transition proofs + standard BIP-141 P2WSH optimistic CSV escrow) is **architecturally and computationally viable off-chain**, while **five concrete limitations remain explicitly banked on stock Bitcoin consensus and current WHIR/BitVM3 parameters**:

1. **Application-layer PQ authorization & exact payoff elimination succeed cleanly:** Standardized NIST `ML-DSA-44` delivers **`2.14 ms` p50 (`4.58 ms` p95)** initial acknowledgment (2-party co-sign + 3-of-5 PQ oracle quorum, `4,840 B` + `7,260 B` signatures), eliminating `564–7,934` pre-signed CETs (`644–8,547 ms` origination) and eliminating DLC CET quantization error (`0 sats` exact parity vs. `0–143 sats` baseline error).
2. **Off-chain Spartan-WHIR proof verification is fast and zero-CUDA:** Over the exact `262,231`-constraint inverse-payoff + 470-byte SHA-256 transition circuit (`K=1`, `r1_f6_4_p16`, `JohnsonBound`, `100.62 b` pure interactive soundness), pure-CPU proving takes **`2.79 s` p50 (`3.02 s` p95)**, warm verification takes **`41.6 ms` p50 (`53.8 ms` p95)**, and separate-process cold verification (`shz-pq-verifier`, `#![forbid(unsafe_code)]`, `0` CUDA DLL imports) takes **`2.44 s` p50 (`288 MiB` peak RSS)**. Batching `K=4` contracts (`r2_f6_4_p24`) amortizes proof size to **`180.7 KB/contract`** (`28.6 ms` warm verify).
3. **Stock Bitcoin consensus does NOT enforce WHIR proofs or PQ signatures (Banked Limitation #1):** On unmodified Bitcoin Core `v31.1.0` (`-acceptnonstdtxn=0`), L1 enforces only UTXO single-spend exclusion, BIP-68 CSV dispute delay, standard P2WSH ECDSA/SHA-256 gates, and `OP_RETURN` commitment anchoring (`386–429 vB` across two standard transactions). Validity of the WHIR proof, PQ participant signatures, and PQ oracle quorum relies on **off-chain verifiers, challenger liveness within the CSV window, and off-chain data availability**.
4. **Output-binding obstruction under complete ECC compromise (Banked Limitation #2 — Live Probe L1):** Reproducing `QproofVM` PR #13 (`12699ed7`) on live Core `v31.1.0`, a hash-only P2WSH script (`OP_SHA256 <H> OP_EQUAL`) accepts **both** the honest payout transaction and an attacker's redirected transaction reusing the **identical witness** (`99,000 sats` diverted). Without surviving ECC `OP_CHECKSIG` or a covenant opcode (`CTV`/`TXHASH`/etc.), hash-only L1 witnesses cannot bind transaction outputs under full Shor ECC failure.
5. **Bare Espresso Legacy non-standardness (Banked Limitation #3 — Live Probe L2):** Full-strength 124-bit Espresso Legacy PQSB scripts (`TradeLayer-Rust@3f9a522f`: `11.8–23.5 KB`) are rejected by Core `v31.1.0` default relay (`-acceptnonstdtxn=0`, reason `scriptpubkey`), while all `6/6` standard P2WSH reduced wrappers in `EspressoVM` remain `UNVERIFIED` (`<= 43`-bit idealized QROM).
6. **WHIR Poseidon2 Merkle digest width `< 128b` PQ collision target (Banked Limitation #4):** Upstream `spartan-whir@14d6da42` uses an 8-element KoalaBear Poseidon2 digest (`247.91` raw bits), yielding **`120.05 b` classical** but **`81.33 b` composed BHT quantum collision resistance** (`81.25 b` at `K=4`), below a 128-bit post-quantum collision target until widened to `>= 13` KoalaBear elements (`~403` raw bits).
7. **BitVM3 on-chain garbled verifier remains open (Banked Limitation #5):** `EspressoVM` / `whir-bitvm` malicious-garbler soundness and full garbled WHIR verifier compilation (`PQGC-06-C`) are open research items (`bitvm3_onchain_verified = false`, `custody_authorized = false`).

---

## 2. Commit-Pinned Repository Inventory & Completed vs. Stub Audit

| Repository | Branch / Ref | Pinned Commit | Completed Work (Verified) | Research Stubs / Open Gaps |
|---|---|---|---|---|
| `patrickdugan/SatsHedgeZero` | `main` (untouched baseline) | `9e96ed39a5e96ffdb0e067a49f6c3435b56753d0` | `shz-margin` exact inverse payoff & dyadic CET compressor; `shz-dlc` BIP-340 adaptors & `LnDlcSubchannel`; `shz-oracle` 3-of-5 FROST; `shz-utxoref::mnr02` NUMS P2TR + CPFP; `shz-ldk`; `shz-venue`; `research/lightninger_pq_01/statement.py` codec (`5/5` tests). | 100% secp256k1/BIP-340 settlement; `statement.py` on `main` is a byte-ABI scaffold only (no prover/verifier); `shz-nova-bitvm` uses classical Curve25519/Ristretto255 + Pedersen (not PQ). |
| `patrickdugan/SatsHedgeZero` | `feat/whir-production-prover` | `c6e99c5a7e58848400b8e930a44ae4b9fc8ebf92` | `shz-whir`, `shz-whir-cuda` (RTX 5080 Blackwell CUDA 12.8), `shz-whir-verifier` (pure-CPU `#![forbid(unsafe_code)]`), `shz-whir-receipt` (`SHZW01` + 16 controls), 4-layer `soundness_gate.rs` (`UniqueDecoding`/`JohnsonBound`, rejects `CapacityBound`), `evidence/whir_production_vs_flock_benchmark.json`. | `bitvm3_onchain_verified = false`, `custody_authorized = false`, 8-element KoalaBear Poseidon2 digest (`81.3b` BHT quantum `< 128b` PQ). |
| `patrickdugan/SatsHedgeZero` | `research/shz-espresso-01` | `fd47914261b9b4bd0f674228755fad60a876eb7c` | `crates/shz-espresso-vault`, `integrations/espresso-vaults/`, `STANDARD_BITCOIN_COMPATIBILITY.md`, canonical `ESPQGCSTMTv1` fixture (`C5`). | Reduced P2WSH wrappers `UNVERIFIED`; relies on off-chain prover/verifier + BitVM3 roadmap. |
| `patrickdugan/SatsHedgeZero` | `review/shz-pq-migration-20261206` | `bd160b661d5b9a2995f172c45c25add3a6932dad` | Security audit of prior PQ branches (`PQ-C01..C09`, `PQ-H01..H13`: classical downgrade, digest spoofing, duplicate oracle IDs, trailing bytes, non-zero protocol fees). | Audit artifact; all findings directly gated as negative controls in this qualification crate. |
| `patrickdugan/QproofVM` | `main` / PR #13 (`research/qpvm-15`) | `1a8600e51e7f414fa20a417c5f658006dc74ecd9` / **`12699ed7d9b041bba755c2316f036eca8681aad0`** (merge preview `894c3876`) | One-hop delegated RFC 8554 LMS successor adoption (`1,388 B` choice / `1,525 vB` + `1,360 B` registration / `1,497 vB` = `3,022 vB` positive subtotal) rooted in FIPS 205 `SLH-DSA-SHA2-128f` (`17,088 B`), 190 tests incl. Core 31.3 regtest fraud spend (`994 vB`), revocation/reorg handling. | Explicitly banks the **output-binding obstruction**: hash-only fraud witnesses do not bind outputs under full ECC compromise (both payout scripts accepted by Core pre-mining). |
| `patrickdugan/QproofVM` | `research/qproof-11-whir-slh` | `8ab0729e6e3c18afdcacd3554430de28864987e8` | Real WHIR component proofs for SLH-DSA (`H_msg` `601k` rows, 1 FORS tree `236k` rows). | Full SLH-DSA-in-WHIR projected at **`~189–192M` R1CS rows** (not end-to-end proved) — confirms verifying PQ auth at the application layer + hash binding instead of monolithic SLH-DSA-in-SNARK. |
| `patrickdugan/EspressoVM` | `main` / `shz-espresso-01` / `shz-espresso-02-pqgc06c` / `qproof-01-standing` | `099052b7` / `6826c8fe` / `baf280e3` / `ec95dc3a` | 140 Lean 4.19 theorems (0 sorry), 19/19 Core 31.1 P2WSH reduced-wrapper controls, Flock `FM06` 167 KiB proof (`1.16 s` prove / `888 ms` verify on 4T CPU), Signet staging causal BitVM dispute (`shz_eq64`, 63 ANDs). | All `6/6` standard P2WSH reduced wrappers **`UNVERIFIED`** (`<= 43`-bit QROM); single-garbling only (malicious-garbler soundness open); full garbled verifier compiler (`PQGC-06-C`) open. |
| `patrickdugan/TradeLayer-Rust` | `3f9a522f` (`PQSB_LEGACY_2OF2_CHANNEL_LATENCY_BENCHMARK.md`) | `3f9a522f36463ff096168b3e1124b4deec8cbb5d` | 37 `libbitcoinconsensus`-verified 2-of-2 bare Espresso PQSB-Legacy spends (`11.8–23.5 KB`; `1.16 s` L100 A2 to `80.94 s` L124 A2 / `10.8 min` L124 B2 on 20T CPU). | **Non-standard** (`-acceptnonstdtxn=0` rejects; requires direct-to-miner relay); too heavy for interactive hot-path trading. |
| `ethereum/spartan-whir` & `Plonky3` | upstream pins | `14d6da4211eda59e65cfd0af5e2dcd89d523edc3` / `458ef546a251ab4d9d73c453d24a414334786ca0` | Production-grade KoalaBear (`p = 2^31 - 2^24 + 1`, `KoalaBear^5` ext) SPARK/WHIR SNARK prover & CPU verifier (`JohnsonBound` [Bordage et al. CCC'26], `UniqueDecoding` [ACFY24]). | 8-element Poseidon2 Merkle digest (`81.3b` BHT quantum); no Bitcoin Script verifier. |
| `patrickdugan/zk-rusto-no-bitcoino` | `whir-bitvm` | `c2060240` | Recursive WHIR-in-BitVM tree sizing study (`69M–85M` AND gates, 120b ceiling). | `in_circuit_recursive_whir_verifier_arithmetized_inside_fold_nodes = false` (stubbed fold recursion). |

---

## 3. Baseline Interface Map vs. Four-Predicate Proof-Settlement Architecture

### 3.1 Untouched SatsHedgeZero Baseline (`9e96ed39`)

- **Payoff & CET Compression (`crates/shz-margin/src/lib.rs`):** `InverseContractSpec::payout_at_price` (exact round-half-even inverse BTC/USD margin math), `compress_cet_ranges`, `lookup_cet_for_price`.
- **DLC Adaptor & Channel State (`crates/shz-dlc/src/lib.rs`):** `OracleAnnouncement::anticipation_point_from_table`, BIP-340 Schnorr adaptor signatures (`adaptor_sign`/`adaptor_verify`/`adaptor_complete`), `LnDlcSubchannel` cooperative close (`128 B` dual Schnorr).
- **Oracle Confederation (`crates/shz-oracle/src/frost.rs`):** `FrostConfederation` (3-of-5 classical secp256k1 FROST threshold Schnorr, `1,300 B` 20-bit digit attestation).
- **Bitcoin L1 Taproot Settlement (`crates/shz-utxoref/src/mnr02.rs`):** `Mnr02TaprootTree` (NUMS internal key, `cet_leaf` + `guard_cltv_leaf` + `refund_cltv_leaf`), `build_origination_package`, `finalize_unilateral_fallback_tx`, mandatory `330`-sat CPFP anchor.
- **Classical Prototype Proof Crate (`crates/shz-nova-bitvm`):** Curve25519/Ristretto255 + Pedersen proof sketches (not PQ).

### 3.2 Proof-Settlement Variant (`research/lightninger_pq_01/proof_settlement/`)

Every settlement transition is represented by a canonical, fixed-width **470-byte** `SettlementStatementV1` (`src/statement.rs`) derived from an acyclic, nonce-independent `SettlementIntentV1`, bound via SHA-256 and SHA-384, and anchored on Bitcoin L1 via a 40-byte `OP_RETURN` payload (`SHZPQ01\0 || statement_sha256`). Verification is explicitly factored into **four separate, fail-closed predicates** plus the **Spartan-WHIR R1CS proof**:

1. **Predicate 1 — `StateValidityPredicate` (`src/state_validity.rs` + `src/whir_circuit.rs`):**
   - Cross-checks exact `shz_margin::InverseContractSpec::payout_at_price` (`0` sat quantization error), exact net conservation (`long_net + short_net + anchor_sats + fee_sats == funded_sats`), `protocol_fee_sats == 0`, non-dust outputs (`0` or `>= 546 sats`), `fee_sats <= max_fee_sats`, strictly monotonic `new_seq = old_seq + 1`, and canonical `state_root` / `nullifier_root` advancement.
   - Arithmetized in KoalaBear R1CS (`262,231` constraints for `K=1`; `1,048,924` for `K=4`) enforcing `Builder::assert_inverse_dlc_payoff` (exact quotient/remainder round-half-even witness), net conservation, fee/dust bounds, and an in-circuit 8-block SHA-256 digest binding the full 470-byte `SettlementStatementV1`.
2. **Predicate 2 — `ParticipantAuthorizationPredicate` (`src/pq_auth.rs`):**
   - Evaluates **standardized NIST PQ signatures** on the application layer (zero custom primitives): `FIPS 204` (`ML-DSA-44`, `ML-DSA-65`) and `FIPS 205` (`SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-128f`), with optional hybrid BIP-340 co-signatures during migration.
   - Re-derives the acyclic `intent_digest` locally (preventing `PQ-C03` digest spoofing) and rejects classical-only downgrade (`PQ-C02`).
3. **Predicate 3 — `OracleEvidencePredicate` (`src/oracle_evidence.rs`):**
   - Replaces classical FROST with an explicit `t-of-n` (`3-of-5`) standardized PQ oracle quorum signing `(network, event_id, maturity_unix, observed_unix, price_usd, source_commitment)`.
   - Enforces strictly ascending distinct member IDs (`PQ-H05`), clock-skew tolerance, policy ID binding, and **fail-closed equivocation detection** (`detect_oracle_equivocation` halts settlement on conflicting signed prices from any overlapping member). Explicitly flags `external_oracle_trust_assumed = true` and `protects_against_threshold_collusion = false`.
4. **Predicate 4 — `BitcoinSettlementPredicate` (`src/bitcoin_settlement.rs`):**
   - Verifies that the L1 assertion transaction carries the exact 40-byte `OP_RETURN` anchor (`SHZPQ01\0 || statement_sha256`), that the funding outpoint and `tx_template_digest` match the signed intent, that final payout outputs pay exact `(long_net, short_net, anchor_sats)` to the intent-committed `scriptPubKey`s, and that the BIP-68 CSV challenge window (`>= 6` blocks) is satisfied on-chain.
   - Executes on **standard BIP-141 P2WSH** (`-acceptnonstdtxn=0`): `2-of-2 P2WSH` funding (`71 B` witnessScript) → `Proof-Anchored Assertion Tx` (`OP_RETURN` + `111 B` optimistic CSV/SHA-256 disprove escrow P2WSH) → either `Honest Final Payout Tx` after `CSV(6)` or immediate `Adversarial Disprove Slash Tx` (`150 vB`).

---

## 4. Stock Bitcoin Consensus vs. External Trust & Optimistic Assumptions

| Property / Check | Enforced by Stock Bitcoin Core v31.1.0 (`-acceptnonstdtxn=0`)? | Mechanism / Remaining Trust Assumption |
|---|---|---|
| Funding UTXO single-spend exclusion & double-spend prevention | **YES (L1 Consensus)** | Standard UTXO set consensus. |
| Dispute window delay (`CSV >= 6` blocks) & premature claim rejection | **YES (L1 Consensus)** | BIP-68 `OP_CHECKSEQUENCEVERIFY` (`non-BIP68-final` verified live on regtest). |
| Disprove hash-lock preimage check (`OP_SHA256 <H> OP_EQUALVERIFY`) | **YES (L1 Consensus)** | Standard P2WSH script (`OP_EQUALVERIFY` rejection verified live; disprove slash confirmed at depth 1). |
| `OP_RETURN` 40-byte `statement_sha256` data commitment relay | **YES (Standard Policy)** | Standard 42-byte `OP_RETURN` scriptPubKey accepted under `-acceptnonstdtxn=0`. |
| **Spartan-WHIR proof validity (`262k`-constraint R1CS)** | **NO (Banked Limitation #1)** | Verified **off-chain** by `shz-pq-verifier` (pure CPU, zero CUDA). L1 enforcement relies on **optimistic challenger liveness** (1-of-N honest watcher slashing dishonest assertion within CSV window); BitVM3 garbled WHIR verifier remains open (`bitvm3_onchain_verified = false`). |
| **Participant PQ signature validity (`ML-DSA` / `SLH-DSA`)** | **NO (Banked Limitation #1)** | Verified **off-chain** at application layer; bound into canonical `statement_sha256`. Stock Bitcoin Script has no native ML-DSA/SLH-DSA opcodes. |
| **Oracle price truthfulness & `3-of-5` PQ quorum** | **NO (External Oracle Trust)** | PQ signatures prevent quantum forgery of oracle attestations, but **do not prevent `t-of-n` oracle collusion or liveness failure** (`external_oracle_trust_assumed = true`). |
| **Data availability of WHIR proof, PQ auth, & oracle evidence** | **NO (Off-Chain DA Required)** | L1 anchors only a 32-byte `statement_sha256` hash (`OP_RETURN`). Counterparties and watchtowers require off-chain DA; missing proof halts `shz-pq-verifier` fail-closed (`DATA_UNAVAILABLE`, exit 4). |
| **Output binding under complete secp256k1/ECC compromise** | **NO (Banked Limitation #2 — Probe L1)** | Under full Shor ECC failure, `OP_CHECKSIG` breaks; hash-only P2WSH scripts fail to bind outputs (`99,000 sats` redirected with identical witness on live Core 31.1). Requires either surviving ECC, a Bitcoin covenant soft fork (`CTV`/`TXHASH`/etc.), or non-standard bare PQSB-Legacy relay (`Probe L2`). |
| **128-bit PQ collision security of WHIR Merkle commitments** | **NO (Banked Limitation #4)** | Current `spartan-whir@14d6da42` 8-element KoalaBear Poseidon2 digest yields **`81.33 b` BHT quantum collision resistance** (`120.05 b` classical); requires widening to `>= 13` elements for `>= 128 b` PQ collision resistance. |

---

## 5. Matched Isolated Regtest Benchmark Results (Actual Executions vs. Pinned References)

**Local Measurement Environment (`ACTUAL_LOCAL_EXECUTION`):**
- **Host:** Windows 11 x86_64, AMD Ryzen AI 9 365 (10 physical cores / 20 threads, Zen 5, AVX-512 + SHA-NI), 47.1 GiB RAM, Rust `1.99.0` (`stable-x86_64-pc-windows-msvc`, `--release`).
- **Bitcoin Node:** Isolated local `Bitcoin Core daemon version v31.1.0 bitcoind` (`-regtest -acceptnonstdtxn=0 -connect=0 -listen=0`).
- **GPU Usage:** **`0 MiB` VRAM** (discrete RTX 5080 was actively leased by another local session in `vramorama`; pure-CPU execution kept zero GPU contention and zero CUDA dependency in `shz-pq-verifier`).
- **Fixed Synthetic Contracts (`C1`–`C5`):** `C1_PERP_10X_LONG_WIN` (`$1,000`, `100k -> 104k`), `C2_SATSHEDGE_1X_COVERED` (`$2,000`, `100k -> 115k`), `C3_PERP_5X_SHORT_WIN` (`$500`, `100k -> 92k`), `C4_PERP_10X_LIQ_CLAMP` (`$1,000`, `100k -> 85k`), `C5_SHZ_ESPRESSO_CANONICAL` (`$100`, `100k -> 110k`).

### 5.1 Standardized Application-Layer PQ Authorization (`ACTUAL_LOCAL_EXECUTION`, `n=15` trials; `n=5` for `SLH-DSA-128s`)

| Suite | Standard & Family | PK / Sig (B) | 2-Party Sig (B) | 3/5 Oracle Sig (B) | 2-Party Co-Sign p50 / p95 (ms) | 2-Party Verify p50 / p95 (ms) | 3/5 Oracle Sign p50 / p95 (ms) | 3/5 Oracle Verify p50 / p95 (ms) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| `bip340` (control, **NOT PQ**) | BIP-340 secp256k1 (ECDLP) | 32 / 64 | 128 | 192 | 0.34 / 0.35 | 0.34 / 0.37 | — (FROST: 21.25 / 24.16) | — (FROST: 3.34 / 3.79) |
| **`ml-dsa-44` (active E2E)** | NIST FIPS 204 (MLWE/MSIS) | 1,312 / 2,420 | **4,840** | **7,260** | **1.16 / 2.02** | **0.31 / 0.40** | **1.77 / 4.08** | **0.46 / 0.69** |
| `ml-dsa-65` | NIST FIPS 204 (MLWE/MSIS) | 1,952 / 3,309 | 6,618 | 9,927 | 1.61 / 2.77 | 0.49 / 0.65 | 2.59 / 4.69 | 0.74 / 0.83 |
| `slh-dsa-sha2-128s` | NIST FIPS 205 (SHA-256) | 32 / 7,856 | 15,712 | 23,568 | 766.88 / 921.67 | 0.78 / 0.90 | 1,149.33 / 1,231.76 | 1.07 / 1.11 |
| `slh-dsa-sha2-128f` | NIST FIPS 205 (SHA-256) | 32 / 17,088 | 34,176 | 51,264 | 33.75 / 41.67 | 1.99 / 2.86 | 50.46 / 99.46 | 3.00 / 24.28 |

*Assessment:* `ML-DSA-44` and `ML-DSA-65` fit interactive trading latencies (`< 5 ms` p95 combined co-sign + 3/5 oracle). For pure hash-based redundancy without lattice assumptions, `SLH-DSA-SHA2-128f` provides `33.8 ms` p50 co-sign (`34.2 KB`), whereas `SLH-DSA-SHA2-128s` (`767 ms` co-sign, `15.7 KB`) is better reserved for infrequent root grants (matching `QproofVM` PR #13's `SLH-DSA-128f` root + `RFC 8554 LMS` hot-path delegation model).

### 5.2 Matched Comparison Table: Baseline DLC vs. Proof-Settlement vs. Cross-Repo References

> **Classification Discipline:** Rows marked **`ACTUAL`** were executed fresh in this session on isolated Core `v31.1.0` regtest (`lightninger_pq_01_qualification_receipt.json`). Rows marked **`PINNED REF`** cite exact measured artifacts from pinned sibling commits on the same hardware class. Rows marked **`PROJECTION`** are explicitly labeled extrapolations.

| Architecture / Profile | Class | Origin / Setup | Initial Ack p50 / p95 | Proof Gen p50 / p95 | Proof Verify (Warm / Cold Subproc) | Off-Chain Finality p50 / p95 | L1 Confirmed Finality (Regtest Wall / Mainnet Delay) | Proof / Off-Chain Auth Bytes | L1 Tx vBytes (L1 Witness B) | Payoff Quant. Error | CPU RAM / GPU VRAM | Stock Core `-acceptnonstdtxn=0` |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| **Baseline SatsHedgeZero DLC** (`MNR-02` P2TR + FROST 3/5 + Adaptors, `C1..C5`) | **ACTUAL** | `698.7 / 8,547.1 ms` (`564–7,934` CETs) | `0.65 / 0.80 ms` (coop close) | N/A (CET complete `0.32 / 0.41 ms`) | FROST verify `3.34 / 3.79 ms` | `24.9 / 28.2 ms` (FROST + CET complete) | `243.4 / 258.3 ms` regtest (`+1` blk unilateral; refund `257 vB` + CPFP `169 vB`) | `110–1,547 KB` presigned CETs + `1,300 B` FROST | **`256–257 vB`** (`304–305 B`) | **`0–143 sats`** (`p50=14`) | `< 150 MiB` / `0 MiB` | **YES** (classical secp256k1 only) |
| **Proof-Settlement `K=1`** (`ML-DSA-44` + `WHIR r1_f6_4_p16`, `JohnsonBound`, `L1=100.62b`) | **ACTUAL** | `2,455.1 ms` (`VK 28.6 MB`, 1-time/template) | **`2.14 / 4.58 ms`** (2p + 3/5 PQ) | **`2,788.6 / 3,021.2 ms`** (CPU) | **`41.6 / 53.8 ms`** warm; **`2,439.7 / 2,462.2 ms`** cold OS subproc | **`2,985.6 / 3,171.0 ms`** (warm verifier) | `3,451.9 / 3,652.4 ms` regtest (**`+CSV(6)` ≈ 60 min** mainnet; disprove `150 vB`) | **`1,019.9 KB`** proof + `12.1 KB` PQ auth/oracle | **`386–429 vB`** (`200–201` + `185–228`; `409–411 B` wit) | **`0 sats`** (exact) | Verifier **`288 MiB`** (Bench `4,849 MiB`) / **`0 MiB`** | **YES** (standard P2WSH + `OP_RETURN`; **optimistic off-chain proof**) |
| **Proof-Settlement `K=1`** (`WHIR r2_f6_4_p24`, `JohnsonBound`, `L1=93.11b / L2=114.08b`) | **ACTUAL** | `3,097.5 ms` (`VK 28.6 MB`) | `2.14 / 4.58 ms` | `38,637.9 / 54,536.8 ms` (CPU `p24` PoW) | **`25.0 / 27.5 ms`** warm | `~38.8 s` CPU | Same L1 (`386–429 vB`) | **`613.0 KB`** proof | `386–429 vB` | `0 sats` | CPU / `0 MiB` | Same (optimistic off-chain proof) |
| **Proof-Settlement `K=1`** (`WHIR r2_f6_4_p24_unique`, `UniqueDecoding [ACFY24]`) | **ACTUAL** | `2,988.2 ms` (`VK 28.6 MB`) | `2.14 / 4.58 ms` | `38,238.0 / 47,504.9 ms` (CPU `p24` PoW) | `45.1 / 48.4 ms` warm | `~38.4 s` CPU | Same L1 (`386–429 vB`) | `975.5 KB` proof | `386–429 vB` | `0 sats` | CPU / `0 MiB` | Same (optimistic off-chain proof) |
| **Proof-Settlement `K=4` Batch** (`WHIR r2_f6_4_p24`, `1,048,924` cons, 4 contracts) | **ACTUAL** | `11,060.3 ms` (`VK 114.4 MB`) | `2.14 / 4.58 ms` / contract | `48,934.2 / 62,126.3 ms` (**`12.23 s/c`** CPU) | **`28.6 / 28.9 ms`** (**`7.15 ms/c`** warm) | `~49.1 s` batch (`12.3 s/c`) | Shared anchor + batched payouts | **`722.9 KB`** (**`180.7 KB/c`**) | Amortized per contract | `0 sats` | Bench `4,849 MiB` / `0 MiB` | Same (optimistic off-chain proof) |
| `shz-whir-cuda` RTX 5080 (`c6e99c5a`, `967k` cons `ESPQGCSTMTv1`, `r2_f6_4_p24`) | **PINNED REF** | `23.05 s` cold (`14.35 s` VK hydrate) | — | **`13.64 s`** median GPU (`~3.6x` vs CPU `p24`) | `47.5 ms` warm / `15.6 s` cold CPU (`1,407 MiB`) | `~13.7 s` | Same L1 model | `725.0 KB` proof | — | `0 sats` | `3,951 MiB` RAM / **`1,159 MiB` VRAM** | Off-chain (`bitvm3_onchain_verified=false`) |
| `Flock FM06` CPU (`c6e99c5a`, 30 SHA-256 blocks, 4T CPU) | **PINNED REF** | — | — | `1,158 ms` median (4T CPU) | `888 ms` median (4T CPU) | `~2.05 s` | Same L1 model | **`167.4 KB`** proof | — | `0 sats` | `1,135 MiB` / `0 MiB` | Off-chain (`release_qualified=false`) |
| `QproofVM` PR #13 (`12699ed7`, `SLH-DSA-128f` root + `RFC 8554 LMS` delegation) | **PINNED REF** | `17,088 B` root grant | — | N/A (direct LMS hash-sig) | Core 31.3 regtest verified | — | Positive `3,022 vB` (`1,525 + 1,497`); fraud `994 vB` | `1,388 B` choice + `1,360 B` reg | **`3,022 vB`** positive / `994 vB` fraud | N/A (auth layer) | CPU / `0 MiB` | **YES** for script, **NO** output binding under ECC failure |
| `TradeLayer-Rust` Espresso PQSB-Legacy (`3f9a522f`, 2-of-2 L100 A2 / L124 A2) | **PINNED REF** | Pre-built L1 scripts | — | `1.16 s` (L100 A2) / `80.94 s` (L124 A2) on 20T CPU | `libbitcoinconsensus` | `1.16–80.94 s` | Requires direct-to-miner relay | `11.8–23.5 KB` raw tx | **`11,800–23,500 B`** (non-standard) | N/A | 20T CPU / `0 MiB` | **NO** (`-acceptnonstdtxn=0` rejects bare script; Probe L2) |
| Full `SLH-DSA` inside WHIR (`QproofVM@8ab0729e`) / BitVM3 Recursive WHIR (`c2060240`) | **PROJECTION** | `~189–192M` R1CS rows (`SLH-DSA`) | — | Multi-minute to tens of minutes projected | `69M–85M` AND gates projected for BitVM3 WHIR tree | Not implemented | Not implemented | — | Not executable on stock Core yet | — | High | **NO** (`in_circuit_recursive_whir_verifier = false`) |

---

## 6. Independent Replay, Negative Controls & Regtest Verification Summary

Every claim above is backed by committed machine-readable receipts in [`research/lightninger_pq_01/receipts/`](../research/lightninger_pq_01/receipts/) (manifest: [`ARTIFACT_MANIFEST.json`](../research/lightninger_pq_01/receipts/ARTIFACT_MANIFEST.json)):

1. **Untouched Baseline Verification:**
   - `python -m unittest discover -s research/lightninger_pq_01 -p "test_*.py"`: **5/5 PASS** (`0.025 s`).
   - `cargo test -p shz-margin -p shz-dlc -p shz-oracle -p shz-utxoref`: **100% PASS** (zero edits to any baseline crate).
2. **Proof-Settlement Unit, PQ, R1CS & WHIR Suite (`cargo test --release --lib`):** **6/6 PASS** (`14.54 s`), validating canonical 470-byte codec roundtrip, R1CS satisfaction across all 5 synthetic contracts + `+1/-1` sat tamper rejection, all 4 NIST PQ suites + classical downgrade rejection, oracle duplicate/equivocation/under-quorum rejection, real Spartan-WHIR proof/verify, and data-availability fail-closed halt.
3. **Separate-Process Independent Replay (`shz-pq-verifier.exe`):**
   - Pure-CPU `#![forbid(unsafe_code)]`, **`0` CUDA DLL imports** (PE scan confirmed only standard Windows CRT/Kernel32/ntdll/vcruntime DLLs).
   - Independently verified all 5 serialized `ProofSettlementBundleV1` JSONs (`C1`–`C5`) from disk against `k1_r1_f6_4_p16.vk.bin` (`vk_sha256 = 630df71ad5281a1160f317519e87c8a72eba5f36ff99162b02c5eb44e8bf401e`), producing 5 signed-off `verifier_receipt_C1..C5.json` artifacts (`exit 0`, `287.9–288.3 MiB` peak RSS, standalone CLI replay `1,559.8 ms` on `C1` and `1,645.2 ms` on `C5`).
4. **Fail-Closed Negative Controls (25/25 Rejected):**
   - **16/16** malformed `SHZW01` wire-envelope parser controls rejected (`exit 2`).
   - **1/1** soundness release-gate `CapacityBound` negative control rejected (`gate_passed = false`, citing Kambire `arXiv:2604.09724`).
   - **8/8** independent OS subprocess negative controls (`N1..N8`) rejected:
     - `N1` (`+1/-1` sat payout tamper): `exit 4` (Predicate 1 net fee allocation mismatch).
     - `N2` (corrupted WHIR proof byte): `exit 2` (WHIR proof deserialize/verify failure).
     - `N3` (classical-only downgrade — stripped PQ signature): `exit 3` (Predicate 2 rejects classical-only downgrade).
     - `N4` (duplicate oracle member ID `[1, 1, 1]`): `exit 3` (Predicate 3 rejects non-ascending/duplicate ID).
     - `N5` (conflicting oracle price `104,000` vs `91,000` by member 3): `exit 3` (Predicate 3 equivocation halt).
     - `N6` (withheld WHIR proof envelope): `exit 4` (`DATA_UNAVAILABLE`).
     - `N7` (tampered `OP_RETURN` anchor byte): `exit 4` (Predicate 4 anchor mismatch).
     - `N8` (redirected payout `scriptPubKey`): `exit 4` (Predicate 4 scriptPubKey mismatch).
5. **Live Isolated Core v31.1.0 Regtest Lifecycle & Banked Probes:**
   - **5/5 Honest Optimistic Settlements:** Confirmed assertion (`200–201 vB`) + wrong disprove preimage rejected (`OP_EQUALVERIFY`) + premature CSV claim rejected (`non-BIP68-final`) + final payout confirmed at `+6` blocks (`185–228 vB`) + reorg recovery (`invalidateblock` -> `reconsiderblock`, `reorg_recovered = true`).
   - **1/1 Adversarial Disprove Slash:** Tampered assertion mined at height `197` -> challenger disprove slash confirmed at height `198` (`150 vB`, `221 B` witness, depth `1` block) -> asserter timeout claim rejected (`missing-inputs`).
   - **Banked Probe L1 (QproofVM PR #13 Output-Binding Obstruction):** Live Core `v31.1.0` accepted **both** the honest payout tx and the attacker's redirected payout tx reusing the identical hash-only witness (`99,000 sats` diverted).
   - **Banked Probe L2 (TradeLayer-Rust Standardness Boundary):** Live Core `v31.1.0` (`-acceptnonstdtxn=0`) rejected bare non-standard scriptPubKey (`reason: "scriptpubkey"`).

---

## 7. Recommended Engineering Path (Non-Speculative)

1. **Keep Baseline DLC/MNR-02 Untouched in Production** until PQ L1 enforcement matures; use `ML-DSA-44` (+ hybrid BIP-340) + `Spartan-WHIR r1_f6_4_p16` (`K=1`, `2.79 s` CPU) or `r2_f6_4_p24` (`K=4+` on GPU, `~13.6 s` / `180.7 KB/c`) only in staged research/watchtower proof-settlement lanes.
2. **Widen WHIR Poseidon2 Merkle Digest Width (`8 -> >= 13` KoalaBear elements):** Directly closes Banked Limitation #4 (`81.33 b -> >= 128 b` BHT quantum collision resistance) with negligible verifier impact.
3. **Preserve Application-Layer PQ Auth + Hash Commitment (Never Full SLH-DSA-in-WHIR):** Keeps circuit size at `~262k` constraints (`2.79 s` CPU) instead of `~190M` constraints.
4. **Track Stock Bitcoin Covenant & BitVM3 Milestones Separately:** True trust-minimized PQ L1 custody without surviving ECC requires either (a) a Bitcoin covenant soft fork (`CTV`/`TXHASH`/etc.) resolving the `QproofVM` PR #13 output-binding obstruction, or (b) completing `EspressoVM` malicious-garbler soundness and full garbled WHIR verifier compilation (`PQGC-06-C`) with standard P2WSH security proof.
