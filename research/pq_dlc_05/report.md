# PQ-DLC-05 Report: Beneficiary-Controlled Post-Quantum DLC Settlement, On-Chain 3-of-4 SHA-256 Oracle Gate, and Phase 3 Immediate Collateral Recovery

- **Repository / Base:** `patrickdugan/SatsHedgeZero`, child of `research/pq-dlc-05-oracle-tranches` (`e50ec06c6080d24cbfe7108d773b3661186a928b`; parent `84f3c256abed2d7403ce827125aca91a80593842` — all prior `PQ-DLC-01/02/03/04` experiments retained unchanged).
- **Upstream PQSB Pin:** `EspressoSystems/PQSB` @ `944bc932151ea61bfd4774b6855a36a2b96b62bb`.
- **Consensus & Policy Stack:** Stock Bitcoin Core `/Satoshi:31.1.0/` (`regtest`, `networkactive=false`, `0` peers, `minrelaytxfee = 1e-06 BTC/kvB = 0.1 sat/vB`, `bitcoind` SHA-256 `986e63b3c8770f08d0059820ad3dd085d1ab9e1bea23946c243f858a06888a08`) + `libbitcoinconsensus` (`qsb_verify` SHA-256 `e4b169403f1e347267666602111cdffa078fde5d49adc4ef95eac2a5a9c042d5`).
- **Formal Verification Toolchain:** `leanprover/lean4:v4.19.0` (`16/16` theorems verified, zero `sorryAx`, standard Lean kernel axioms only).
- **Resource Audit:** `22.85 s` (all 9 live Core 31.1 regtest stages across `72` fresh disjoint pools / `4,628` commitments) + `~5 s` (exact 80/88-bit frontier screen + Lean 4.19.0 + preflight) = **`~28 s` (`0.47 min`)** out of the 30-minute CPU/regtest budget; **`$0.00`** cloud spend. Production custody remains **disabled**; **zero** trusted settlement service used.

> **Explicit Security & Scope Boundary:**
> 1. **Trusted Settlement Service Eliminated (Conditional):** Transaction authorization requires NO central custody or settlement service. Each trader exclusively owns their own refund/recovery pool and the opposing vault's settlement pool under local SQLite one-disclosure fences. Security remains conditional on honest pre-funding setup, exclusive pool secrecy, independent oracle anti-equivocation (`<= 1` equivocator in 3-of-4 quorum), honest oracle release timing (unless optional settlement maturity CLTV is added), and underlying PQSB/SHA-256/ECDSA assumptions.
> 2. **Reduced-Work Smoke DER Limits Only:** Live regtest spends use full 201-opcode scripts with reduced-work smoke limits `D = (59,) * h` — validating exact consensus, relay policy, BIP143 digests, `OP_CODESEPARATOR` parsing, witness layouts, sizes, and local fences — **NOT production PQSB security levels**.
> 3. **Projected 80/88-Bit Timings:** Exact `parameter_frontier.py` DER screenings report borrowed `1.335 G/s` locktime rates with Monte Carlo empirical retention `f`; they are model projections, not measured fixed-locktime `OP_RETURN` GPU timings.
> 4. **Conditional Lean Proofs:** Part 1 proves exact natural-number conservation; Part 2 proves 3-of-4 quorum intersection & anti-equivocation; Part 3 proves conditional lifecycle and Phase 3 one-disclosure invariants — NOT cryptographic proofs or real-world chain liveness.

---

## 1. Phase 1 & Phase 2: Direct On-Chain 3-of-4 SHA-256 Oracle-Gated Tranches (`66/8/4`)

For deposits `(50,000, 50,000)`, fixed risk-spend fees `(1,250, 1,250)`, and binary gains `(41,250, 41,250)`:
- Each trader retains `7,500` sats under their own control and funds only risk tranche `R_A = 42,500` and `R_B = 42,500`.
- `oracle_tranche_script.py` inserts the `16`-op, `149`-byte 3-of-4 SHA-256 `oracle_gate(H)` directly after `OP_IF` and before `<pub_settle> OP_CHECKSIGVERIFY` in PQ-DLC-02's `shared_script_front_cosig`, retaining ordinary `SIGHASH_ALL`, `201` counted ops, `3,259–3,261` script bytes (`<= 3,600 B`), `51` witness items on settlement (`47` on refund — zero oracle slots).
- **Strict Opcode Parsing (`parse_script_opcodes`):** Properly skips pushdata payloads (`1..75`, `PUSHDATA1/2/4`). In live Scenario 1, **`11` literal `0xab` bytes** appeared inside random pushed hashes/commitments and were safely skipped; parsed `OP_CODESEPARATOR` offsets `[0, 3152, 3167, 3182, 3197, 3212, 3227, 3242, 3257]` matched `qsb2.script.separators_after` and independent `bip143_sighash_ref` (`9/9` digests exact match, `8` tail suffixes cross-checked against `split_model.sighash`). A dedicated `0xab`-poisoned fixture (`125` pushed `0xab` bytes) verified zero false `OP_CODESEPARATOR` hits.

### Live Stock Bitcoin Core `v31.1.0` Regtest Validation (`regtest_oracle_tranche.json`, `9/9` Stages Passed in `22.85 s`)

| Stage / Scenario | What Was Validated Live on Core `v31.1.0` + `libbitcoinconsensus` | Key Measured Receipts | Status |
| :--- | :--- | :--- | :---: |
| **Stage A** | Standalone `oracle_gate + OP_1` (`16` ops, `150 B`) across all 16 bitmasks + wrong order/outcome/event + `0xab` poison | **16/16 masks exact match** (`5` accepted, `11` rejected) on both `libbitcoinconsensus` & Core mempool; mask `0111` mined (`125` pushed `0xab` safely skipped). | **PASS** |
| **Scenario 1** | Phase 1 `66/8/4` Outcome A (`R_B → A`, `R_A` refund by A; zero settlement service) + all negative controls | Settle `c8a0e52d...` (`1,412 vB`, `51` wit, `42` trials / `0.006 s`), Refund `a04b93c3...` (`1,387 vB`, `47` wit), total **`2,799 vB`**, realized `(90,000, 7,500)`. All 9 negative controls (`0/1/2` preimages, swapped order, wrong outcome B, wrong event, `-1 sat` payout mutation w/ repaired cosig, selector flip, wrong amount) + pre-expiry `non-final` + CLTV consensus rejected. | **PASS** |
| **Scenario 2** | Phase 1 `66/8/4` Outcome B (mirror direction: `R_A → B`, `R_B` refund by B) | Settle `1,412 vB`, Refund `1,387 vB`, realized `(7,500, 90,000)`. | **PASS** |
| **Scenario 3** | All remaining accepting quorums `(0,1,3)`, `(0,2,3)`, `(1,2,3)`, `(0,1,2,3)` on **4 separate fresh `66/8/4` pools** | All 5 accepting quorum masks (`>= 3`) mined on Core `31.1` with zero pool reuse / zero multi-disclosure. | **PASS** |
| **Scenario 4** | Oracle outage (`0` preimages released) → independent owner refunds | Both owners independently refunded `41,250` sats (`+ 7,500` retained = `48,750` each) post-expiry. | **PASS** |
| **Scenario 5** | Anti-equivocation + **faulty 2-equivocator negative case** | Honest oracle anti-equivocation blocked conflicting release; simulating 2 faulty equivocators unlocked BOTH opposing spends on Core, empirically proving `<= 1` equivocator is required. | **PASS** |
| **Scenario 6** | Competing spends (6A Refund wins, 6B Post-expiry settle wins) + 6C Reorg & identical-byte replay | 6A: Refund invalidated cached settlement (`missing-inputs`). 6B: Cached settlement mined post-expiry (CLTV not an upper bound). 6C: `invalidateblock` + 2 empty blocks reopened `R_B`; Trader A's local SQLite fence refused re-sign and served byte-identical cached tx (`1` signer call total), re-mined cleanly. | **PASS** |
| **Scenario 7** | Optional Settlement Maturity CLTV (`71/7/6`, `+2` ops, `201` ops, `3,477 B`) | Early oracle release before maturity blocked by Core (`non-final`) and consensus CLTV; mined at maturity (`1,435 vB`). | **PASS** |
| **Stage C (Phase 3)** | Immediate Collateral Recovery **Design 3C** (`71/7/4` & `49/7/6`) across ALL 3 branches | Both layouts mined Branch 1 (beneficiary settle), Branch 2 (**owner immediate recovery BEFORE expiry**, `h=174 < exp=178` and `h=186 < exp=190`, single local owner fence blocking later refund, cross-branch selector attacks rejected), and Branch 3 (oracle-outage timelocked refund). | **PASS** |

---

## 2. Phase 3: Immediate Collateral Recovery — Design Comparison & Frontier Analysis

In Phase 1, the winning trader claims the opposing risk tranche immediately upon oracle attestation, but must still wait until `expiry` to refund their own risk tranche. Phase 3 adds a third authorization condition to each vault `R_X` (owner `X`, beneficiary `Y`):
1. **Opposing trader `Y` wins:** 3-of-4 `H_Y` oracle quorum + `Y`'s settlement PQSB pool.
2. **Original owner `X` wins (Immediate Recovery):** 3-of-4 `H_X` oracle quorum + `X`'s **shared** owner PQSB pool (NO CLTV wait!).
3. **Oracle unavailable (Timelocked Refund):** `<expiry> OP_CLTV OP_DROP` + `X`'s **same** shared owner PQSB pool.

### Key Architectural Insights
1. **Sharing `X`'s PQSB commitment pool across Immediate Recovery and Timelocked Refund is 100% One-Disclosure Compatible:** Both paths belong exclusively to owner `X` and are guarded by **one** local monotone fence (`own_pool_fence.sqlite`). `X` discloses at most one witness from `own_owner_pool` (either immediate recovery upon `H_X` or timelocked refund after `expiry`, never both — proved formally in Lean Theorem 12 and tested live in Stage C). Avoiding a 3rd commitment pool saves `21·n ≈ 1,000–1,500` bytes (`+2.75` bits / `6.7×` faster signing!).
2. **Design 3C (Shared 20-Op Oracle Gate + Altstack Branch Binding) Strictly Dominates Design 3A (Nested Gates):**
   ```
   OP_IF                                     # is_oracle_attested? (1=settle or immediate recovery, 0=refund)
     OP_DUP OP_TOALTSTACK                    # bind branch_sel (1=Y settles, 0=X recovers) cryptographically
     OP_IF <H_Y[0..3]> OP_ELSE <H_X[0..3]> OP_ENDIF
     <shared 20-op, 24-byte 3-of-4 SHA-256 oracle gate>
     OP_FROMALTSTACK                         # restores bound branch_sel
   OP_ELSE
     <expiry> OP_CLTV OP_DROP OP_0           # forces branch_sel=0 (X's pool) after expiry
   OP_ENDIF
   OP_IF <pub_Y> OP_CHECKSIGVERIFY <coms_Y> OP_ELSE <pub_X> OP_CHECKSIGVERIFY <coms_X> OP_ENDIF
   <shared PQ-DLC-02 front-cosig PQSB verifier>
   ```
   - **Marginal overhead of Design 3C over ungated front-cosig:** `+29` counted ops, `+298` bytes (`+13` ops, `+149` B over Phase 1) — saving **`6` counted ops and `3` bytes** vs Design 3A (`+35` ops, `+301` B) and **`21·n` bytes** vs a 3rd pool!
   - Adding optional **maturity CLTV** right after the outer `OP_IF` in Design 3C gates **both** settlement and immediate recovery simultaneously for only **`+2` ops** (vs `+4` ops in Design 3A).

### Complete Comparison: Original (Phase 1) vs Immediate-Recovery Designs vs Prior Protocols

| Variant | Gate Overhead vs Ungated | Old-Model Optimum `(n/h/c)` (Ops / B / Adv) | Exact `>= 80`-Bit DER Optimum `(n/h/c)` (Ops / B / Emp. `f` / `log2 W` / Borrowed `1.335 G/s`) | Exact `>= 88`-Bit DER `log2 W` | Live Core `v31.1.0` Measured vSize (Settle / Rec / Refund / Combined) |
| :--- | :---: | :---: | :--- | :---: | :--- |
| **PQ-DLC-03** (2-in `SIGHASH_ALL`, `front_cosig`) | `0` ops / `0 B` | `76/8/6` (`47.41b`) | `67/9/4` (joint product `~2^{68.5}`, infeasible) | `~2^{84.5}` | `2,751 vB` (2-in CET) / `1,402 vB` (ref) |
| **PQ-DLC-04** (1-in trusted service, `front_cosig`) | `0` ops / `0 B` | `76/8/6` (`47.41b`) | `67/9/4` (`201`/`3,178 B`, `f=0.930`, `34.23b`, **`15.1 s`**) | `42.23b` (`1.08 hr`) | `1,458 vB` (2-out CET) + `1,414 vB` (ref) = **`2,872 vB`** |
| **PQ-DLC-05 Phase 1 Direct Gated** (no service) | `+16` ops / `+149 B` | **`66/8/4`** (`201`/`3,261 B`/`42.36b`) | **`74/7/6`** (`201`/`3,599 B`, `f=0.937`, `39.00b`, **`413 s` = `6.9 min`**) | `47.00b` (`29.4 hr`) | `66/8/4`: **`1,412 vB`** (settle) + **`1,387 vB`** (ref) = **`2,799 vB`** |
| **Phase 1 + Maturity CLTV** | `+18` ops / `+155 B` | `71/7/6` (`201`/`3,477 B`/`41.65b`) | `71/7/6` (`201`/`3,477 B`, `f=0.929`, `39.50b`, **`581 s` = `9.7 min`**) | `47.50b` (`41.3 hr`) | `71/7/6`: **`1,435 vB`** (settle at maturity) |
| **Phase 3 Design 3C (Shared Gate, 2 pools)** | **`+29` ops / `+298 B`** | **`71/7/4`** (`201`/`3,599 B`/`39.40b`) | **`49/7/6`** (`201`/`2,685 B`, `f=0.860`, `44.08b`, **`13,922 s` = `3.87 hr`**) | `52.08b` (`41.3 d`) | `71/7/4`: `1,450 + 1,450 = 2,900 vB` (ref `1,424`); `49/7/6`: **`1,238 + 1,237 = 2,475 vB`** (ref `1,212`) |
| **Phase 3 Design 3C + Maturity CLTV** | `+31` ops / `+304 B` | `67/7/4` (`201`/`3,435 B`/`38.75b`) | `45/7/6` (`201`/`2,521 B`, `f=0.833`, `45.21b`, **`8.45 hr`**) | `53.21b` (`90.1 d`) | *(compiled: `201` ops, `2,521 B`)* |
| **Phase 3 Design 3A (Nested Gate, 2 pools)** | `+35` ops / `+301 B` | `70/7/3` (`201`/`3,549 B`/`37.41b`) | `71/6/4` (`192`/`3,579 B`, `f=0.978`, `46.01b`, **`14.7 hr`**) | `54.01b` (`157.1 d`) | *(dominated by Design 3C by `3.81×` at 80b/88b & `4.0×` old-model)* |
| **Phase 3 Design 3B (3rd Separate Pool)** | `+29` ops / `+298+21n B` | `47/7/6` (`200`/`3,587 B`/`36.65b`) | *(strictly dominated by Design 3C by `6.7×` in old model)* | — | *(dominated)* |

**Takeaway on Phase 1 vs Phase 3 Tradeoff:**
- **Phase 1 (`66/8/4` / exact 80b `74/7/6`)** delivers **trustless-authorization settlement in `~6.9 min`** (at borrowed `1.335 G/s`, ~`2.3 min` at `4.05 G/s` RTX 5090) and only **`2,799 vB`** total blockspace (`37 vB` smaller than PQ-DLC-03 and `73–158 vB` smaller than PQ-DLC-04!), at the cost of the winner waiting until `expiry` to refund their own risk tranche.
- **Phase 3 Design 3C (`49/7/6` / `71/7/4`)** unlocks **immediate zero-wait capital recovery for the winner** (`2,475 vB` combined at `49/7/6`!) while preserving strict one-disclosure security and dominating nested/3-pool designs by **`3.8×–6.7×`**, at the cost of **`+5.07` bits (`33.7×`)** more signing work than Phase 1 (`~3.87 hr` @ `1.335 G/s`, `~1.27 hr` @ `4.05 G/s`) due to the 13 additional counted opcodes spent on the second 3-of-4 hash check.
- **Later-design note (Threshold Secret Release):** Replacing 4 independent 32-byte oracle hashes (`16` ops, `149 B`) with a single threshold preimage (`OP_SHA256 <H> OP_EQUALVERIFY` = `2` ops, `35 B`) would eliminate almost all gate overhead (`~47` bits advantage even with immediate recovery), **provided** key generation uses a post-quantum distributed threshold protocol without a single trusted dealer (a trusted dealer does NOT preserve 3-of-4 quorum security).

---

## 3. Lean `4.19.0` Formal Proofs (`formal/OracleTranche.lean`)

Verified with `(cd research/pq_dlc_05/formal && lean --version && lean OracleTranche.lean)` (`receipts/lean_proof_check.txt`, **16/16 theorems**, **zero `sorryAx`**, standard Lean kernel axioms only):
- **Part 1 — Binary Tranche Conservation (6 theorems):** `tranche_risk_plus_retained_a`, `tranche_risk_plus_retained_b`, `tranche_outcome_a_conservation`, `tranche_outcome_b_conservation`, `tranche_neutral_conservation`, `example_50k_tranche_verified`.
- **Part 2 — 3-of-4 Quorum Intersection & Equivocation (4 theorems):** `quorum_intersection_ge_two`, `honest_quorum_excludes_conflicting_release` (`<= 1` equivocator excludes dual outcome quorums), `quorum_available_with_one_offline`, and negative counterexample `two_equivocators_break_exclusivity`.
- **Part 3 — Conditional Beneficiary & Phase 3 Immediate Recovery Lifecycle (6 theorems):** `no_dual_beneficiary_spend_under_honest_quorum`, **`phase3_owner_pool_single_disclosure`** (sharing `own_owner_pool` across immediate recovery & timelocked refund under one local fence preserves strict one-disclosure), `settle_pool_identical_byte_replay`, `phase3_immediate_recovery_before_expiry`, `oracle_outage_both_owners_refund`, and `reorg_preserves_local_fences`.

---

## 4. Reproducibility & Artifact Map

See [README.md](README.md) for the complete file map and copy-paste rerun commands, [receipt.json](receipt.json) for SHA-256 hashes of all deliverables, and `bundles/pq-dlc-05-bundle.tar.gz` (`bundles/SHA256SUMS`) for the scrubbed reproducible archive.
