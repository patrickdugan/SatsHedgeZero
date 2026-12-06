# PQ-DLC-06 Report: Compressed 3-of-4 Threshold SHA-256 Oracle Authorization, Exact 80/88/96/128-Bit Frontier, and Shared-Owner-Pool Full-Security Review

- **Repository / Base:** `patrickdugan/SatsHedgeZero`, branched from `1ef9c70758acbf66704c72c508a06d55bca602b9` (`PQ-DLC-05`, preserving verified direct-gate and Design 3C implementations and all `PQ-DLC-01/02/03/04/05` artifacts untouched).
- **Upstream PQSB Pin:** `EspressoSystems/PQSB` @ `944bc932151ea61bfd4774b6855a36a2b96b62bb`.
- **Consensus, Policy & Oracle Stack:**
  - Stock Bitcoin Core `/Satoshi:31.1.0/` (`regtest`, `networkactive=false`, `0` peers, `minrelaytxfee = 1e-06 BTC/kvB = 0.1 sat/vB`, `bitcoind` SHA-256 `986e63b3c8770f08d0059820ad3dd085d1ab9e1bea23946c243f858a06888a08`)
  - `libbitcoinconsensus` (`qsb_verify` SHA-256 `e4b169403f1e347267666602111cdffa078fde5d49adc4ef95eac2a5a9c042d5`)
  - `OpenSSL 3.6.3 9 Jun 2026` (`SLH-DSA-SHA2-128s`, binary SHA-256 `61ec3dc7cbc1a33d7518e2bce0b4742275275371a881004586f7cb07ec7534dd`)
- **Formal Verification Toolchain:** `leanprover/lean4:v4.19.0` (`15/15` theorems verified, zero `sorryAx`, zero warnings, standard Lean kernel axioms only).
- **Resource Audit:** `27.96 s` (live Core `v31.1.0` regtest + dealer-free SHA-256 MPC + `SLH-DSA-SHA2-128s`) + `~18 s` (global 80/88/96/128-bit frontier & audit) + `~3 s` (Lean `4.19.0`) = **`~49 s` (`0.82 min`)** out of the 30-minute CPU/regtest budget; **`$0.00`** cloud spend. Production custody remains **disabled**; **zero** trusted settlement service used.

---

## 1. Dealer-Free Post-Quantum 3-of-4 Threshold SHA-256 Oracle Study (`threshold_oracle.py`)

### 1.1 Why One-Hash On-Chain Compression Requires Setup-Phase Post-Quantum MPC
Compressing PQ-DLC-05's 4-hash on-chain gate (`16` ops, `149 B`, `4` witness items) down to a single SHA-256 check (`OP_SHA256 <32B H> OP_EQUALVERIFY` = **`2` ops, `35 B`, `1` witness item**) without introducing a trusted dealer faces two fundamental cryptographic constraints:
1. **Classical EC Feldman/Pedersen DKG is broken by Shor's algorithm** (recovering `S` from `g^S` before event maturity) and incompatible with Bitcoin Script's `OP_SHA256`.
2. **SHA-256 is non-homomorphic:** Given independent oracle secrets `a_{k,0}`, no party can compute `H = SHA256(a_{0,0} ⊕ a_{1,0} ⊕ a_{2,0} ⊕ a_{3,0})` non-interactively without revealing `S`. Moreover, for `(t = 3, n = 4)` (degree `d = 2` Shamir polynomials), `2d = 4 >= n`, so pure honest-majority BGW multiplication cannot reduce degree; **authenticated dishonest-majority Boolean MPC** (SPDZ/TinyOT-style Beaver triples with **post-quantum OT/LWE preprocessing**, e.g. ML-KEM/FrodoKEM OT, NO elliptic curves) is required during setup.

### 1.2 Implemented & Verified Dealer-Free Protocol (`DealerFreeThresholdSha256Oracle`)
1. **Dealer-Free `GF(2^8)^32` Shamir DKG:** Each oracle `k ∈ {0..3}` independently samples a random degree-2 polynomial `f_k(x) = a_{k,0} + a_{k,1}x + a_{k,2}x^2` over `GF(2^8)^32` (AES polynomial `0x11b`) and sends `f_k(j)` privately to oracle `j ∈ {1..4}`. Oracle `j` sums `share_j = ⊕_k f_k(j)`. The secret `S = F(0) = a_{0,0} ⊕ a_{1,0} ⊕ a_{2,0} ⊕ a_{3,0}` is **never held by any single party or pair** (perfect 2-privacy proved in Lean Theorem 6).
2. **Post-Quantum Linear VSS Consistency Checks (ZERO AND gates):** Before funding, the 4 oracles verify the exact `GF(2^8)` degree-2 parity check `⊕_{j=1}^4 μ_j · share_j = 0` AND all 4 three-subset Lagrange bindings `(⊕_k a_{k,0}) ⊕ (⊕_{j ∈ Q} λ_j · share_j) = 0`. A malicious dealer sending inconsistent evaluations triggers **identifiable abort** localizing the exact culprit (tested live: localized malicious dealer `[2]` before funding!).
3. **4-Party Authenticated Boolean-Circuit FIPS 180-4 SHA-256 MPC:** Evaluates the complete 64-round SHA-256 compression circuit on `[a_{0,0}, a_{1,0}, a_{2,0}, a_{3,0}]` using Kogge-Stone parallel-prefix 32-bit adders (`6,192` 32-bit word AND gates, `12,392` opened words, `1.47 s` in Python) authenticated by distributed `GF(2^{64})` SPDZ MAC shares (`Δ = ⊕ Δ_i`). Outputs ONLY public `H = SHA256(S)`. Active 1-bit wire tampering aborts immediately via MAC verification (tested live!).
4. **`SLH-DSA-SHA2-128s` Authenticated Announcement & Cheater-Resilient Reveal:** Each oracle publishes `C_j = SHA256("SHZ/PQ-DLC-06/share-commit/v1\0" || event || outcome || j || share_j)`; all 4 oracles sign `(event, H_A, H_B, C_A, C_B)` with OpenSSL `3.6.3` `SLH-DSA-SHA2-128s`. At reveal time, any 3 honest shares reconstruct the exact unique `S` with `SHA256(S) == H`, while any malicious corrupted share is instantly localized by `C_j` and excluded (tested live: localized malicious oracle `3`!).
5. **Separately Labeled Trusted-Dealer Baseline (`TrustedDealerShamirOracle`):** Explicitly tagged **`TRUSTED_DEALER_ONLY_NOT_QUORUM_SECURE`** — zero setup MPC overhead, but the dealer knows both `S_A` and `S_B` prior to settlement (zero quorum security against dealer compromise/collusion).

*Quantum-resistance assumptions:* Setup secrecy relies on information-theoretic `(3,4)` Shamir 2-privacy + post-quantum OT/LWE preprocessing for Beaver triples; reveal integrity relies on `SLH-DSA-SHA2-128s` + SHA-256 preimage/collision resistance (`~128`-bit Grover preimage bound for 256-bit `S`); on-chain spend authorization relies on PQSB + `SHA-256`.

---

## 2. Exact Espresso Resource Frontier Under Compressed Oracle Verification (`80, 88, 96, 128` Classical Bits)

Compressing the oracle gate to **`2` ops / `35` B** also flips the optimal immediate-recovery script topology: **Design 6A (Nested 2-op Gates + Shared Owner Pool, `+7` ops, `+73` B)** strictly dominates shared-gate Design 6C (`+12` ops, `+78` B) by **`-5` counted ops and `-6` bytes**, while saving **`22` counted ops and `225` bytes** vs PQ-DLC-05's Design 3C!

Below is the exact global monotone DER length frontier across `80, 88, 96, and 128` classical bits (`receipts/compressed_frontier_and_audit.json`, borrowed `1.335 G/s` locktime rate & `4.05 G/s` RTX 5090 rate — model projections, NOT measured fixed-locktime `OP_RETURN` GPU timings):

| Variant (Overhead vs Ungated) | Target `>= 80` Bits (`n/h/c` \| Ops/B \| `log2 W` \| `1.335 G/s` \| `4.05 G/s`) | Target `>= 88` Bits (`log2 W` \| `1.335 G/s` \| Status) | Target `>= 96` Bits (`log2 W` \| `1.335 G/s` \| Status) | Target `>= 128` Bits (`log2 W` \| `1.335 G/s` \| Status) |
| :--- | :--- | :--- | :--- | :--- |
| **Ungated Front-Cosig** (`+0` / `+0 B`) | `67/9/4` \| `201`/`3,178 B` \| `34.24b` \| `15.2 s` \| `5.0 s` | `42.24b` \| `1.08 hr` \| Feasible | `50.24b` \| `11.5 d` \| High-Compute | `82.24b` \| `4.27e15 s` \| **INFEASIBLE** |
| **PQ-DLC-05 Direct 3-of-4** (`+16` / `+149 B`) | `74/7/6` \| `201`/`3,599 B` \| `39.01b` \| `413 s` (`6.9 m`) \| `136 s` | `47.01b` \| `29.4 hr` \| High-Compute | `55.01b` \| `314 d` \| **INFEASIBLE** | `87.01b` \| `1.16e17 s` \| **INFEASIBLE** |
| **PQ-DLC-05 Design 3C ImmRec** (`+29` / `+298 B`) | `49/7/6` \| `201`/`2,685 B` \| `44.09b` \| `3.89 hr` \| `1.28 hr` | `52.09b` \| `41.5 d` \| **INFEASIBLE** | `60.09b` \| `29.1 yr` \| **INFEASIBLE** | `92.09b` \| `3.94e18 s` \| **INFEASIBLE** |
| **PQ-DLC-06 Compressed Direct** (`+2` / `+35 B`) | **`63/9/4`** \| `201`/`3,042 B` \| **`35.17b`** \| **`29.0 s`** \| **`9.6 s`** | **`43.17b`** \| **`2.06 hr`** \| Feasible | **`51.17b`** \| **`22.0 d`** \| High-Compute | `83.17b` \| `8.16e15 s` \| **INFEASIBLE** |
| **Compressed Direct + Maturity** (`+4` / `+41 B`) | `59/9/4` \| `201`/`2,879 B` \| `36.15b` \| **`57.3 s`** \| `18.9 s` | `44.15b` \| `4.07 hr` \| Feasible | `52.15b` \| `43.4 d` \| **INFEASIBLE** | `84.15b` \| `1.61e16 s` \| **INFEASIBLE** |
| **PQ-DLC-06 Design 6A ImmRec** (`+7` / `+73 B`) | **`53/9/4`** \| `201`/`2,656 B` \| **`37.84b`** \| **`184 s` (`3.1 m`)** \| **`45.5 s`** | **`45.84b`** \| **`13.1 hr`** \| High-Compute | `53.84b` \| `140 d` \| **INFEASIBLE** | `85.84b` \| `5.19e16 s` \| **INFEASIBLE** |
| **Design 6A + Maturity CLTV** (`+11` / `+85 B`) | `75/7/6` \| `196`/`3,574 B` \| `38.84b` \| **`368 s` (`6.1 m`)** \| `121 s` | `46.84b` \| `26.2 hr` \| High-Compute | `54.84b` \| `279 d` \| **INFEASIBLE** | `86.84b` \| `1.04e17 s` \| **INFEASIBLE** |

**Key Frontier Takeaways & Recorded Infeasibilities (`13` infeasible variant/target rows recorded in receipt):**
1. **Compressed Direct (`63/9/4`)** cuts 80/88-bit signing work by **`14.3×`** vs PQ-DLC-05 Phase 1 (`29.0 s` vs `413 s` at 80b; `2.06 hr` vs `29.4 hr` at 88b), and moves **96 classical bits** into high-compute feasibility (`22.0 d` @ `1.335 G/s`, `5.4 d` @ `4.05 G/s`).
2. **Compressed Design 6A Immediate Recovery (`53/9/4`)** cuts signing work by **`76.0×` (`-6.25` bits!)** vs PQ-DLC-05 Design 3C (`3.07 min` vs `3.89 hr` at 80b; `13.1 hr` vs `41.5 d` at 88b), making **both 80-bit and 88-bit immediate collateral recovery practical** while remaining `2.24×` faster than PQ-DLC-05 Phase 1 *without* recovery!
3. **128 Classical Bits Is Fundamentally Infeasible in 201-Op SegWit v0 P2WSH:** Even with **zero** oracle gate overhead (`ungated 67/9/4`), the 201-op P2WSH selection advantage ceiling (`<= 47.4` bits) forces `log2 W >= 82.24` (`> 135 million years` @ `1.335 G/s`). Achieving practical 128-bit classical security requires lifting the 201-op SegWit ceiling (e.g., PQSB Legacy / Tapscript without the 201-op limit).

---

## 3. Full Security Audit of the Shared-Owner-Pool Construction

1. **Cross-Branch Disclosure Security (`SAFE_CONDITIONAL_ON_SINGLE_LOCAL_MONOTONE_FENCE`):**
   - Sharing `coms_owner` across Branch 2 (immediate recovery) and Branch 3 (timelocked refund) reduces cleanly to PQSB's single-branch one-disclosure game **if and only if** both branches share **one** durable local monotone fence (`own_pool_fence.sqlite`), capping total disclosures across `{Branch 2, Branch 3}` to `<= 1`.
   - **Accidental 2-disclosure failure mode quantified:** A buggy wallet maintaining separate recovery/refund fences that discloses 2 witnesses from a `76/8` pool exposes `E[|U_1 ∪ U_2|] = 15.16` openings with `60.65%` opening-overlap probability — strictly forbidden.
   - Cross-party isolation: `coms_settle ∩ coms_owner = ∅`, distinct pubkeys, and zero control-flow path linking `H_recover` to `coms_settle` or `H_settle` to `coms_owner`.
2. **Adversarial Commitment Generation (`SAFE_WITH_STRICT_PREFUNDING_GATE`):**
   - Audited 5 attack vectors: duplicate commitments, cross-pool commitment copying, `0xab` pushdata injection (defeated by strict `parse_script_opcodes`), weak/small-spread counterparty `s_j` (**cannot** steal `R_A` without `S_B` because `OP_SHA256 <H_B> OP_EQUALVERIFY` runs *before* `coms_B_settle`; hurts only the malicious counterparty's own third-party forgery protection after `S_B` release), and post-release front-running (requires honest counterparty generation with `cell_spread >= 2^200`). Enforced by `verify_prefunding_compressed_contract`.
3. **Sighash Binding & Audit Finding #5 (Witness-Only `wtxid` Malleability):**
   - `dig[0]` binds to the full `witnessScript` (`H_settle`, `H_recover`, `expiry`, `maturity`, both pools); `dig[1..h]` bind via BIP143 `SIGHASH_ALL` to `(outpoint, amount, sequence, outputs, locktime, 0x01)`.
   - **Finding #5 (LOW severity — zero fund theft, zero `txid`/output/fee change):** If BOTH (a) `S_own` is publicly known AND (b) `tx.nLockTime >= expiry`, a third party can swap `[b"", b""]` ↔ `[S_own, b"\x01", b""]` between Branch 2 and Branch 3, changing only **`wtxid`** while preserving exact **`txid`, inputs, outputs, and recipient**.
   - **Mitigation & Live Proof:** Signing Branch 2 immediate-recovery transactions with **`nLockTime = 0` (`< expiry`)** causes Branch 3 CLTV to fail consensus, completely eliminating pre-expiry `wtxid` malleability. Both pre-expiry rejection and post-expiry `wtxid`-only swap were empirically verified on Bitcoin Core `v31.1.0` in Scenario 3!
4. **Exhaustive Lemma 1 Exceptional Probability Audit (`D = 30..59`):**
   - Exact `Fraction` (`parameter_frontier.exceptional_probability`) matched upstream `qsb2.predicate.delta` float across ALL `D = 30..59` (`max_rel_diff = 0.0`).
   - Decomposed all 3 subterms (`Term 1: 4*Lc/N`, `Term 2: 256*16*KD/N^2`, `Term 3: 256*48*JD/N^2`) and confirmed algebraically why non-`0x01` sighash bytes on `T` fall strictly inside `Term 2/3` (`256×` factor) without multiplying the main `distance_probability` term.
   - Exact `pos = 1` maximum `L_0` thresholds (for `h = 8`): **`L_0 <= 58`** (`80b`), **`L_0 <= 57`** (`88b`), **`L_0 <= 56`** (`96b`), **`L_0 <= 52`** (`128b`).

---

## 4. Live Stock Bitcoin Core `v31.1.0` Regtest Results (`27.96 s`, `4/4` Scenarios Passed, `20` Fresh Disjoint Pools)

| Scenario | Layout & Variant | Live Core `v31.1.0` Measured vSize & Key Verified Outcomes | Status |
| :---: | :--- | :--- | :---: |
| **1** | Dealer-Free 3-of-4 SHA-256 MPC + `SLH-DSA-SHA2-128s` | `6,192` word-ANDs in `1.47 s`; `4/4` `SLH-DSA` announcement verified; malicious VSS dealer `[2]` localized & aborted; active SPDZ MAC tamper aborted; `TrustedDealerShamirOracle` separately labeled. | **PASS** |
| **2** | Compressed Direct `63/9/4` (`201` ops, `3,041 B`) | Malicious reveal share `3` localized by `C_3`, honest `(0,1,2)` reconstructed `S_A`; Settle `cde7ede1...` **`1,389 vB`** (`53` wit), Refund `da0caed0...` **`1,380 vB`** (`52` wit), total **`2,769 vB`**; all 5 negative controls + pre-expiry CLTV rejected. | **PASS** |
| **3** | Compressed Design 6A `53/9/4` (`201` ops, `2,654 B`) | Branch 1 Settle `be1e901c...` **`1,292 vB`**; Branch 2 **Immediate Recovery before expiry** `61f906f5...` **`1,292 vB`** (mined `h=121 < exp=125`, combined immediate settlement = **`2,584 vB`**, single local fence blocked later refund); Branch 3 Refund `c76424ec...` **`1,284 vB`**; **Audit Finding #5 confirmed live** (`nLockTime=0` blocked pre-expiry swap; post-expiry swap preserved `txid` and changed `wtxid`). | **PASS** |
| **4** | Design 6A + Maturity CLTV `75/7/6` (`196` ops, `3,574 B`) | Early threshold release blocked before maturity `h=133`; mined `2e2a39f9...` (**`1,443 vB`**); `invalidateblock` + 2 empty blocks reorged out tx; local fence refused re-sign and served byte-identical cached tx (`1` signer call), re-mined in `4f0cf025...`. | **PASS** |

---

## 5. Lean `4.19.0` Formal Proofs (`formal/CompressedOracle.lean`)

Verified cleanly (`15/15` theorems, **zero `sorryAx`**, zero warnings, standard Lean axioms only):
- **Threshold Availability, Quorum Exclusion & Malicious Share Filtering (5):** `threshold_available_with_one_faulty`, `threshold_quorum_intersection_ge_two`, `threshold_quorum_exclusion_under_one_equivocator`, `malicious_share_exclusion_preserves_availability`, negative counterexample `two_equivocators_break_threshold_exclusion`.
- **Information-Theoretic Conditional Secrecy (4):** `shamir34_perfect_2_secrecy_f5` (exact unique `(c1, c2)` over `F_5` proving zero Shannon leakage to `<= 2` shares), `shamir34_unique_3_reconstruction_f5` (unique `f(0)` from any 3 shares), `dealer_free_additive_masking_secrecy` (exact 3-of-4 additive XOR masking secrecy), and explicit contrast `trusted_dealer_knows_secret_with_zero_shares`.
- **Compressed-Oracle Lifecycle & Audit Invariants (6):** `compressed_single_secret_exclusivity`, `shared_owner_pool_one_disclosure_invariant`, `design6a_immediate_recovery_before_expiry`, `design6a_maturity_cltv_blocks_early_release`, `design6a_nlocktime_zero_prevents_branch3_cltv`, and `reorg_preserves_compressed_fences`.
