# PQ-DLC-03 Report: Split Collateral, Atomic Two-Input `SIGHASH_ALL`, Separate Refund Authority, and `0x81` ACP Security Investigation

- **Repository / Base:** `patrickdugan/SatsHedgeZero`, child of `research/pq-dlc-03-split-collateral` (`c5d7e28d27534fd0f38f6d9449bdf4520525e7db`; parent `88bc1ec5ca98e85f5dca9a69f51df129fb869065`, retaining `research/pq_dlc_01/` unchanged).
- **Upstream PQSB Pin:** `EspressoSystems/PQSB` @ `944bc932151ea61bfd4774b6855a36a2b96b62bb`.
- **Consensus & Policy Stack:** Stock Bitcoin Core `/Satoshi:31.1.0/` (`regtest`, `networkactive=false`, `bitcoind` SHA-256 `986e63b3c8770f08d0059820ad3dd085d1ab9e1bea23946c243f858a06888a08`) + `libbitcoinconsensus` (`qsb_verify` SHA-256 `e4b169403f1e347267666602111cdffa078fde5d49adc4ef95eac2a5a9c042d5`).
- **Formal Verification Toolchain:** `leanprover/lean4:v4.19.0` (`16/16` theorems verified, zero `sorryAx`, standard Lean axioms only).
- **Resource Audit:** `174.44 s` (split regtest) + `10.76 s` (ACP `0x81` study) + `~2 s` (Lean check) = **`187.2 s` (`3.12 min`)** within the 30-minute CPU/regtest budget; **`$0.00`** cloud spend. Production custody remains **disabled**.

> **Explicit Scope & Trust Boundary Disclaimer:**
> 1. **Reduced-Work Smoke Parameters Only:** All live regtest spends run the full 201-opcode PQ-DLC-02 shared-verifier scripts (`altstack 74/8/6` and `front_cosig 67/9/4`) with reduced-work smoke short-signature limits `D = (59,) * 8` and `D = (59,) * 9`. This validates exact consensus/policy mechanics, BIP143 indexing, transaction weights, and custody fences within the 30-minute CPU budget — **NOT production PQSB security levels**.
> 2. **Settlement Trust Assumptions:** This is **not** a trustless DLC settlement design. The settlement signer and oracle retain the trust assumptions from PQ-DLC-01; an ordinary ECDSA cosignature is **not** a quantum-resistant substitute for distributed PQSB authority.
> 3. **Conditional Refund Liveness:** Independent refund liveness is conditional on each owner retaining their refund pool secret material, finding a valid witness, and obtaining chain confirmation. CLTV does **not** upper-bound settlement validity: a cached settlement CET can still race with refunds after expiry, and reorgs can reopen unfinalized spends.
> 4. **Conditional Lean Proofs:** The Lean 4 theorems prove conditional state-machine invariants over the abstract exact-CET lifecycle model; they do **not** prove quantum resistance, hash security, or signer/chain liveness.
> 5. **`0x81` (`SIGHASH_ALL|ANYONECANPAY`) Disabled in Custody:** Studied strictly on isolated synthetic fixtures and empirically shown to violate exact-CET atomicity via live Core 31.1 input substitution.

---

## 1. Architecture & Pre-Funding Verification

Each split-collateral contract creates **two collateral P2WSH UTXOs** funded together (`50,000 + 50,000` sats, `2,500` sats CET fee, `2,000` sats refund fee, payouts `(90,000, 7,500)` / `(7,500, 90,000)`) reusing PQ-DLC-02's unmodified `shared_script_altstack` and `shared_script_front_cosig` builders from `research/pq_dlc_01/pq_dlc_02_study.py`:

- **Four fresh, pairwise-disjoint commitment pools per contract:** `(settle_A, refund_A, settle_B, refund_B)`. Across the 7 regtest contracts executed in `run_regtest_split.py`, **28 fresh disjoint pools (`2,312` distinct commitments)** were generated with zero pool reuse and zero multi-disclosure.
- **Strict secret isolation:** `ContributorSecrets(owner="A")` holds only `refund_A`; `ContributorSecrets(owner="B")` holds only `refund_B`; `SettlementSignerSecrets` holds only `(settle_A, settle_B)` and zero refund keys.
- **Pre-funding gate (`verify_prefunding_terms`):** Funding proceeds only after verifying value conservation, dust bounds, distinct recipient scriptPubKeys, pairwise disjointness of all 4 pools, exact funding output scripts/amounts, and each contributor's independent verification of their own refund branch ownership and key recovery.
- **Three durable SQLite fences (`SplitCollateralCustody`):**
  1. One **contract-level monotone settlement fence** binding both `vout 0` and `vout 1` via combined script hash and canonical settlement plan; no partial 1-input witness is ever cached or exported.
  2. Two **independent owner refund fences** (`owner_a_refund_fence.sqlite` on `vout 0` and `owner_b_refund_fence.sqlite` on `vout 1`), completely decoupled from the settlement fence so a settlement claim or mid-claim crash never touches either refund fence.

---

## 2. Measured Transaction Sizes & CPU Smoke Signing Costs

`EXECUTION_BUNDLE.md` noted that roughly doubling PQ-DLC-02's `1,475 vB` single-vault fixture (`~2,950 vB`) was only a planning estimate. Below are the **actual measured consensus/mempool transaction sizes and reduced-work CPU signing costs** on stock Bitcoin Core `v31.1.0` regtest using the full 201-opcode PQ-DLC-02 scripts:

| Architecture & Layout | Profile (Smoke — NOT Prod) | Script Ops / Size | Transaction Kind | Raw Bytes | Weight (WU) | Virtual Size (vB) | Total Witness Items | Measured CPU Smoke Search |
| :--- | :--- | :---: | :--- | :---: | :---: | :---: | :---: | :--- |
| `altstack` (`74/8/6`, `c=2`) | `D=(59,)*8` | `201 ops` / `3,472 B` | **Two-input `SIGHASH_ALL` CET** | `10,751 B` | `11,342 WU` | **`2,836 vB`** | `98` (`49 + 49`) | `130,523` trials in `7.125 s` (`18.3k/s`) |
| `altstack` (`74/8/6`, `c=2`) | `D=(59,)*8` | `201 ops` / `3,472 B` | **Single-input Owner Refund** | `5,402–5,403 B` | `5,777–5,778 WU` | **`1,445 vB`** | `49` | `35–489` trials in `0.005–0.021 s` |
| `front_cosig` (`67/9/4`, `c=120`) | `D=(59,)*9` | `201 ops` / `3,177 B` | **Two-input `SIGHASH_ALL` CET** | `10,412 B` | `11,003 WU` | **`2,751 vB`** | `104` (`52 + 52`) | `3,763,783` trials in `148.730 s` (`25.3k/s`) |
| `front_cosig` (`67/9/4`, `c=120`) | `D=(59,)*9` | `201 ops` / `3,177 B` | **Single-input Owner Refund** | `5,232 B` | `5,607 WU` | **`1,402 vB`** | `52` | `731` trials in `0.031 s` (`23.3k/s`) |

**Key size findings:**
- The measured `altstack` two-input CET (`2,836 vB`) is **`114 vB` smaller** than `2 × 1,475 = 2,950 vB` (and `54 vB` smaller than `2 × 1,445 = 2,890 vB`) because the transaction header, recipient outputs, and 32-byte `OP_RETURN` nonce output are shared once across both inputs.
- `front_cosig (67/9/4)` saves an additional **`85 vB`** on the two-input CET (`2,751 vB`) and **`43 vB`** on single-input refunds (`1,402 vB`) due to its shorter `3,177 B` witness script (`295 B` smaller per input), at the cost of higher joint two-input work at `h=9`.

---

## 3. Live Bitcoin Core `v31.1.0` Regtest & Negative-Control Results

All 6 scenarios in `run_regtest_split.py` passed (`receipts/regtest_split_collateral.json`, `174.443 s`):

| Scenario | Description | Key Verified Outcomes & On-Chain Receipts | Status |
| :---: | :--- | :--- | :---: |
| **1** | Atomic two-input `SIGHASH_ALL` CET (`altstack 74/8/6`) + all negative controls | `18/18` BIP143 digest parity (`16` tail suffixes also cross-checked with `split_model.sighash`); CET mined (`c4ee9d48...`, `2,836 vB`); conflicting Outcome B refused by settlement fence; all 9 negative controls rejected (see below). | **PASS** |
| **2** | Settlement signer **offline**, independent refunds in order **`A → B`** | Settlement fence remained unclaimed (`claimed=false`); Refund A (`af1572ad...`, `1,445 vB`) and Refund B (`497df269...`, `1,445 vB`) both mined independently after expiry. | **PASS** |
| **3** | Settlement signer **crashes mid-claim**, independent refunds in reverse order **`B → A`** | Mid-claim crash burned settlement fence (refused retry A, alt B, and release-without-artifact) while leaving both owner refund fences untouched (`claimed=false`); Refund B (`a7e104e3...`) then Refund A (`6794e152...`) mined cleanly. | **PASS** |
| **4A** | Post-expiry race — **Refund wins** | Valid cached CET verified before refund; confirmed Refund A (`6aafe9bf...`) immediately invalidated cached CET (`testmempoolaccept` rejected: `missing-inputs`); Owner B refunded Vault B (`b8783c24...`). | **PASS** |
| **4B** | Post-expiry race — **Cached CET wins** | Cached Outcome B CET mined at height `136 > expiry 134` (`b077809a...`), empirically proving CLTV does **not** upper-bound settlement validity; subsequent Refund A rejected (`missing-inputs`). | **PASS** |
| **5** | **Chain reorg** + **byte-identical replay** | Mined CET (`0ff669e2...`, block `34990ba6...`); `invalidateblock` + 2 competing empty blocks reopened both funding UTXOs; settlement fence refused re-signing and served exact byte-identical cached CET (`0` extra signer calls), re-mined in block `5b593fcc...` (`confirmations=1`). | **PASS** |
| **6** | `front_cosig (67/9/4)` CET + single-input Refund measurements | `20/20` BIP143 digest parity (`18` tail cross-checks); CET mined (`d25370f4...`, `2,751 vB`, `3,763,783` trials); Refund A mined (`184fc728...`, `1,402 vB`, `731` trials). | **PASS** |

**Negative consensus & policy controls verified in Scenario 1 (all rejected):**
1. Cross-pool input swap (Vault A witness supplied to Vault B input) → rejected by `libbitcoinconsensus`.
2. Refund pool substituted into settlement branch → rejected by `libbitcoinconsensus`.
3. Selector bit flipped on Input 0 (`b"\x01"` → `b""`) and Input 1 → both rejected by `libbitcoinconsensus`.
4. Altered payout (`-1 sat` to A, `+1 sat` to B) **even with repaired ECDSA cosignatures on both inputs** → rejected on both inputs by `libbitcoinconsensus` (PQSB short-sig predicates bind the exact output list).
5. Mutated Input 1 outpoint **even with repaired ECDSA cosignature on Input 0** → Input 0 rejected by `libbitcoinconsensus` (proving `SIGHASH_ALL` cross-input outpoint binding).
6. Wrong input amount (`collateral_a + 1`) → rejected by `libbitcoinconsensus`.
7. Early refund before expiry (`height 111 < expiry 118`): rejected by Core mempool (`non-final`), and lowering `nLockTime` below `expiry` rejected by `libbitcoinconsensus` (`OP_CHECKLOCKTIMEVERIFY`).

---

## 4. Separate Investigation: `SIGHASH_ALL|ANYONECANPAY` (`0x81`) Input-Local Search (Synthetic Only — Disabled in Custody)

Executed separately in `acp_investigation.py` (`receipts/acp_investigation.json`, `10.756 s`):

### 4.1 Upstream `944bc932` Compatibility Blockers (`upstream_supports_0x81_out_of_the_box = false`)
Inspecting the pinned `EspressoSystems/PQSB` source confirmed **5 hard blockers**:
1. `qsb2/tx.py`: `bip143_preimage()` hardcodes `ALL = 0x01` (always hashes `hashPrevouts` and `hashSequence`, no sighash parameter).
2. `qsb2/ecc.py`: `der(r, s)` hardcodes trailing sighash byte `b"\x01"`.
3. `qsb2/predicate.py`: `items()` emits hardcoded `0x01` signatures; moreover, the 4-check ECDSA relation `(Σ, A)@z1`, `(T, B)@z1`, `(Σ, B)@z0`, `(T, A)@z0` algebraically requires `Σ` and `T` to share the **same** sighash type (mixing `Σ = 0x01` with `T = 0x81` requires `z0_ACP + z0_ALL ≡ z1_ACP + z1_ALL (mod N)`, which fails with probability `1 - 2^{-256}`).
4. `qsb2/p2wsh_pins.py`: `PinLock` commits `HASH160(der(r, s))` with hardcoded `0x01` (so no existing `0x01` commitment pool can ever be spent under `0x81`), and `try_tx()` hardcodes input index `0` and `0x01`.
5. `solver/search.cu`: upstream CUDA/CPU solver precomputes BIP143 SHA-256 midstates strictly for `0x01`.

### 4.2 Synthetic `v1` & `v2` Input-Local Sequence Search & BIP143 Parity
Using an isolated synthetic fixture (`SyntheticAcpVault`, **never** registered in custody):
- **BIP143 parity:** `0x01` verified across all 18 `OP_CODESEPARATOR` slots and `0x81` verified against both `libbitcoinconsensus` and Core `v31.1.0` on both inputs.
- **`tx_v1` (BIP68 disabled by `nVersion = 1`, nonfinal sequences):** Input 0 solved in `469` trials (`seq = 0x1d5`, `0.049 s`), Input 1 solved in `79` trials (`seq = 0x4f`, `0.011 s`); Input 0's `0x81` digests remained completely invariant across Input 1's sequence search; `-1 sat` output mutation rejected on both inputs; accepted & mined by Core `31.1` (`306ee18a...`, `2,836 vB`).
- **`tx_v2` (BIP68 disabled by sequence bit 31 `0x80000000`, nonfinal domain):** Input 0 solved in `232` trials (`seq = 0x800000e8`, `0.024 s`), Input 1 solved in `984` trials (`seq = 0x800003d8`, `0.108 s`); invariant digests + output commitment confirmed; accepted & mined by Core `31.1` (`61216ad9...`, `2,836 vB`).

### 4.3 Live Negative Security Criterion: Input Substitution Breaks Exact-CET Atomicity
> **Classification:** `NEGATIVE_SECURITY_CRITERION_NOT_OPTIMIZATION_SUCCESS`

1. Funded three UTXOs in `f517fa1c24dd6f8f...`: `vout 0` = Vault A (`50,000` sats), `vout 1` = Vault B (`50,000` sats), `vout 2` = unrelated P2WPKH UTXO C (`50,000` sats).
2. Signed a valid two-input `0x81` CET spending Vault A + Vault B to Outcome A `(90,000, 7,500)`.
3. Advanced chain past expiry and confirmed Owner B's independent refund of Vault B (`16c9cfca3e39e0f0...`).
4. Confirmed the original two-input CET was rejected by Core (`missing-inputs`).
5. Constructed a spliced transaction replacing Vault B (`vout 1`) with the unrelated UTXO C (`vout 2`), **reusing Vault A's exact unmodified `0x81` witness verbatim**.
6. **Result:** `libbitcoinconsensus` returned `1` on Input 0, and **Bitcoin Core `v31.1.0` accepted and mined the spliced transaction** (`txid = a4fc598cdaa8cfa97988f1503dd795b68e8a6a7171d7e67e898c0289927c62dc`, block `56eeb28fe3c3b105...`), draining Vault A after Vault B had already been refunded!

### 4.4 Required Formal Security-Proof Changes Before Any `0x81` Scheme Could Claim Security
1. **Pool commitment redesign:** `Σ` openings must commit to trailing `0x81` (incompatible with all `0x01` pools) and re-audit `δ(D)` for sighash-byte cross-terms.
2. **Explicit weakening of atomicity:** Input-set atomicity (`utxoA = settled ↔ utxoB = settled`) is **false** under `0x81`; any protocol would require an external game-theoretic or covenant-level guarantee against value-preserving input splicing.
3. **Refund-race semantic break:** Post-expiry refund of one vault no longer invalidates the other vault's `0x81` settlement witness; an adversary holding Input A's witness can supply `50,000` sats externally to collect `90,000` sats (`+40,000` sats net from Vault A).
4. **One-disclosure & exact-byte fence invalidation:** PQSB-01's exact-byte replay fence assumes a witness is valid for one unique `txid`/input-set; under `0x81`, identical witness bytes remain valid across infinitely many distinct `txid`s.
5. **Partial-witness epoch leakage:** During staged input-local search (`A` then `B`), any leakage of Input A's intermediate `0x81` witness on a failed Input B epoch immediately exposes Input A to external splicing.

---

## 5. Lean 4.19.0 Formal Proofs (`formal/SplitCollateral.lean`)

Verified with `(cd research/pq_dlc_03/formal && lean SplitCollateral.lean)` (`receipts/lean_proof_check.txt`, **16/16 theorems**, **zero `sorryAx`**):

| Theorem | Formal Statement Summary | Axioms |
| :--- | :--- | :--- |
| `cet_value_conservation`, `refund_a_conservation`, `refund_b_conservation`, `smoke_contract_valid` | Exact satoshi conservation + dust bounds for CET outcomes and independent refunds; concrete `50k+50k` smoke contract satisfies `ValidSplitContract`. | Standard / None |
| `exact_cet_atomic` | Along every reachable `SIGHASH_ALL` exact-CET trace, `utxoA = settled ↔ utxoB = settled` (and both hold iff the settled CET was cached). | `[propext, Quot.sound]` |
| `settlement_decision_immutable` | Once claimed for an outcome, the settlement fence never mutates to another outcome. | `[propext]` |
| `identical_byte_replay` | Once a CET artifact is cached, its exact bytes remain immutable across reorgs and replays. | `[propext]` |
| `reorg_preserves_fences` | Chain reorg reopens UTXOs without clearing `settleClaim`, `settleCached`, `refundFenceA`, or `refundFenceB`. | None |
| `settlement_ops_leave_refund_fences_untouched`, `crash_leaves_refund_fences_unclaimed` | Settlement claim/cache/confirm/crash transitions never claim either owner's refund fence. | None |
| `separate_refund_authority_A`, `separate_refund_authority_B`, `both_refund_orders_after_crash` | After expiry, either owner can independently claim and confirm their refund even if the settlement signer is offline or crashed, in both `A → B` and `B → A` orders. | None |
| `prior_refund_blocks_exact_cet` | Once either UTXO is refunded, no exact-CET confirmation transition is enabled (`¬ Step s t`). | None |
| `post_expiry_cet_race_possible` | Existence witness of a valid trace where a cached CET confirms after `expired = true` (CLTV is not an upper bound on settlement). | None |
| `acp_input_substitution_breaks_atomicity` | Negative counterexample theorem: adding the `0x81` input-substitution step produces a reachable state with `utxoA = settled ∧ utxoB = refunded`, refuting `utxoA = settled ↔ utxoB = settled`. | `[propext]` |

---

## 6. Reproducibility & Artifact Map

See [README.md](README.md) for the full file map and copy-paste rerun commands, [receipt.json](receipt.json) for SHA-256 hashes of all deliverables, and `bundles/pq-dlc-03-bundle.tar.gz` (`bundles/SHA256SUMS`) for the scrubbed reproducible archive.
