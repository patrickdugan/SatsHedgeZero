# PQ-DLC-04 Report: Single-Input Net-Transfer Settlement with Ordinary `SIGHASH_ALL`

- **Repository / Base:** `patrickdugan/SatsHedgeZero`, child of `research/pq-dlc-04-net-transfer` (`f741a836b1abf2619f540233a70d45b691f345fb`; parent `dd785fb23d9cc1fd0162c9c64f12bc935a80ef48` — all prior `PQ-DLC-01/02/03` artifacts and disabled ACP variant retained unchanged).
- **Upstream PQSB Pin:** `EspressoSystems/PQSB` @ `944bc932151ea61bfd4774b6855a36a2b96b62bb`.
- **Consensus, Policy & Oracle Stack:**
  - Stock Bitcoin Core `/Satoshi:31.1.0/` (`regtest`, `networkactive=false`, `0` peers, `minrelaytxfee = 1e-06 BTC/kvB = 0.1 sat/vB`, `bitcoind` SHA-256 `986e63b3c8770f08d0059820ad3dd085d1ab9e1bea23946c243f858a06888a08`)
  - `libbitcoinconsensus` (`qsb_verify` SHA-256 `e4b169403f1e347267666602111cdffa078fde5d49adc4ef95eac2a5a9c042d5`)
  - `OpenSSL 3.6.3 9 Jun 2026` (`SLH-DSA-SHA2-128s`, binary SHA-256 `61ec3dc7cbc1a33d7518e2bce0b4742275275371a881004586f7cb07ec7534dd`)
- **Formal Verification Toolchain:** `leanprover/lean4:v4.19.0` (`19/19` theorems verified, zero `sorryAx`, standard Lean kernel axioms only).
- **Resource Audit:** `179.35 s` (live regtest suite with real 3-of-4 `SLH-DSA-SHA2-128s` signatures) + `~3 s` (Lean 4.19.0 + preflight) = **`~182.4 s` (`3.04 min`)** out of the 30-minute CPU/regtest budget; **`$0.00`** cloud spend. Production custody remains **disabled**; no `0x81` ACP path used.

> **Explicit Trust Model, Scope & Semantic Differences:**
> 1. **Trusted Custody Settlement Service (NOT a trustless DLC):** Off-chain 3-of-4 `SLH-DSA-SHA2-128s` oracle approvals rely on honest quorum anti-equivocation and an honest custodian enforcing the contract-wide monotone decision fence. A malicious holder of both settlement pools' secrets can bypass off-chain policy.
> 2. **Reduced-Work Smoke Parameters Only:** Live regtest spends execute full 201-opcode PQ-DLC-02 shared-verifier scripts (`altstack 74/8/6` and `front_cosig 67/9/4`) with reduced-work smoke limits `D = (59,) * 8` and `D = (59,) * 9` — validating consensus, relay policy, sizes, fees, dust, and fences, **NOT production PQSB security levels**.
> 3. **Intentional Semantic Shift vs PQ-DLC-03:** Eliminating the joint two-input search removes strict joint input consumption:
>    - A **winner's confirmed refund does NOT cancel** the authorized losing-vault CET (empirically confirmed in Scenario 6A).
>    - A **loser's confirmed refund DOES cancel** the losing-vault CET (`missing-inputs`, Scenario 6B).
>    - **CLTV does NOT upper-bound settlement validity:** a cached losing-vault CET can still race and confirm after expiry (Scenario 6C).
>    - **Oracle timeout or signer crash** leaves both owners able to independently refund after expiry, cancelling the intended economic transfer (Scenario 5).
>    - The payout equation describes **entitlements**, not simultaneous spendable funds (a winner's refund may remain pending until expiry/confirmation, and owner-chosen refund fees can shift realized net receipts relative to the fixed-fee model).
> 4. **Conditional Lean Proofs:** Part 1 proves unconditional arithmetic conservation/nonnegativity over `Int`/`Nat`; Part 2 proves conditional state invariants given an honest contract-wide decision fence — **NOT** quantum security, hash security, or real-world signer/chain liveness.
> 5. **GPU Compatibility Note:** The optional bounded GPU smoke was intentionally omitted because pinned upstream `solver/search.cu` (`944bc932`) hardcodes single-pool `p2wsh_pins.script_of` without the dual-pool `OP_IF/OP_ELSE/OP_CLTV` shared-verifier script prefix/cosig; no upstream GPU rate is transferred by assumption.

---

## 1. Architecture: Contract-Wide Decision Fence + Single-Input `SIGHASH_ALL` Net Transfer

Each contract funds two independently refundable dual-pool P2WSH vaults (`50,000 + 50,000` sats, fixed fee allocations `fee_a = 1,250`, `fee_b = 1,250`, baselines `A0 = 48,750`, `B0 = 48,750`, maturity `< expiry`) with **4 fresh pairwise-disjoint commitment pools** (`44` fresh disjoint pools / `3,200` distinct commitments across `11` regtest contracts; zero reuse, zero multi-disclosure):

- **Exact Integer Payout Decomposition (`net_transfer.py` + `net_transfer_settlement.py`):**
  For any valid conserved outcome `(P_A, P_B)` with `P_A + P_B = A0 + B0`, let `d = P_A - A0`:
  - `d > 0` (**Outcome A**): spend **Vault B only** via one `SIGHASH_ALL` CET paying `(d → A, B0 - d → B)` (omitting zero-valued outputs); Owner A independently refunds `A0` after expiry.
  - `d < 0` (**Outcome B**): spend **Vault A only** via one `SIGHASH_ALL` CET paying `(A0 + d → A, -d → B)` (omitting zero-valued outputs); Owner B independently refunds `B0` after expiry.
  - `d = 0` (**Neutral**): **zero** outcome-dependent CETs signed; both owners independently refund `(A0, B0)` after expiry.
- **3-of-4 `SLH-DSA-SHA2-128s` Oracle Authorization:** Every decision message binds `DOMAIN || contract_id || outcome || sha256(canonical_template)` across BOTH outpoints, BOTH vault script hashes, amounts, fees, maturity/expiry, recipient P2WSH scripts, outcome table, and all 4 oracle DER SPKI public keys.
- **Three Durable SQLite Fences (`NetTransferCustody`):**
  1. **One contract-wide monotone decision fence (`contract_settlement_fence.sqlite`)** spanning BOTH settlement pools (`settle_A` and `settle_B`). Claiming Outcome A (Pool B) or Neutral irreversibly blocks rival Outcome B (Pool A) before Pool A can ever be touched. (Lean Theorem 19 proves separate per-pool fences without a contract-wide fence fail and allow double transfer.)
  2. **Two independent owner refund fences** (`owner_a_refund_fence.sqlite`, `owner_b_refund_fence.sqlite`), completely untouched by settlement claims, neutral decisions, or mid-claim crashes.

---

## 2. Measured Transaction Sizes, Fees & Direct Comparison Against PQ-DLC-03

All measurements below are actual stock Bitcoin Core `/Satoshi:31.1.0/` `testmempoolaccept` + mined `getrawtransaction` verdicts using full 201-opcode PQ-DLC-02 scripts, ordinary `SIGHASH_ALL`, and 34-byte P2WSH recipient outputs (`fee_a = fee_b = 1,250` sats → `0.83–0.88 sat/vB`, which is `> 8×` stock Core `31.1`'s `minrelaytxfee = 0.1 sat/vB`; under a legacy `1.0 sat/vB` relay policy, `fee >= 1,500` sats for `altstack` or `>= 1,458` sats for `front_cosig` would be required):

| Architecture & Smoke Profile (NOT Prod) | Script Ops / Bytes | Transaction Kind | Raw Bytes | Weight (WU) | Virtual Size (vB) | Actual Fee / Rate | Witness Items | Measured CPU Smoke Search |
| :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: | :--- |
| `altstack` (`74/8/6`, `D=(59,)*8`) | `201` / `3,472 B` | **Single-input 2-out CET** | `5,458 B` | `5,998 WU` | **`1,500 vB`** | `1,250 sat` (`0.833 sat/vB`) | `49` | `114` trials / `0.056 s` |
| `altstack` (`74/8/6`, `D=(59,)*8`) | `201` / `3,472 B` | **Single-input 1-out Endpoint CET** | `5,416 B` | `5,827 WU` | **`1,457 vB`** | `1,250 sat` (`0.858 sat/vB`) | `49` | `112` trials / `0.060 s` |
| `altstack` (`74/8/6`, `D=(59,)*8`) | `201` / `3,472 B` | **Independent Owner Refund** | `5,414 B` | `5,825 WU` | **`1,457 vB`** | `1,250 sat` (`0.858 sat/vB`) | `49` | `34` trials / `0.047 s` |
| `front_cosig` (`67/9/4`, `D=(59,)*9`) | `201` / `3,177 B` | **Single-input 2-out CET** | `5,289 B` | `5,829 WU` | **`1,458 vB`** | `1,250 sat` (`0.857 sat/vB`) | `52` | `2,266` trials / `1.132 s` |
| `front_cosig` (`67/9/4`, `D=(59,)*9`) | `201` / `3,177 B` | **Single-input 1-out Endpoint CET** | `5,245 B` | `5,656 WU` | **`1,414 vB`** | `1,250 sat` (`0.884 sat/vB`) | `52` | `768` trials / `0.234 s` |
| `front_cosig` (`67/9/4`, `D=(59,)*9`) | `201` / `3,177 B` | **Independent Owner Refund** | `5,244 B` | `5,655 WU` | **`1,414 vB`** | `1,250 sat` (`0.884 sat/vB`) | `52` | `875` trials / `0.265 s` |

### Side-by-Side Comparison: PQ-DLC-04 (Net-Transfer) vs PQ-DLC-03 (Two-Input Exact CET)

| Metric | `altstack` (`74/8/6`, `D=(59,)*8`) | `front_cosig` (`67/9/4`, `D=(59,)*9`) |
| :--- | :---: | :---: |
| **PQ-DLC-03 Two-Input `SIGHASH_ALL` CET vSize** | `2,836 vB` | `2,751 vB` |
| **PQ-DLC-04 Total Blockspace (2-out CET + Winner Refund)** | **`2,957 vB`** (`1,500 + 1,457`) | **`2,872 vB`** (`1,458 + 1,414`) |
| **PQ-DLC-04 Total Blockspace (1-out Endpoint CET + Refund)** | **`2,914 vB`** (`1,457 + 1,457`) | **`2,828 vB`** (`1,414 + 1,414`) |
| **Blockspace Overhead vs PQ-DLC-03 (2-out / 1-out)** | **`+121 vB` (`+4.3%`) / `+78 vB` (`+2.8%`)** | **`+121 vB` (`+4.4%`) / `+77 vB` (`+2.8%`)** |
| **PQ-DLC-03 Measured Smoke Search (Joint 2-Input)** | `130,523` trials (`7.125 s`) | `3,763,783` trials (`148.730 s`) |
| **PQ-DLC-04 Measured Smoke Search (Single-Input CET / +Refund)** | `114` trials (`0.056 s`) / `148` total | `2,266` trials (`1.132 s`) / `3,141` total |
| **Measured Smoke Trial Reduction (CET / CET+Refund)** | **`1,144.9×` / `881.9×`** | **`1,661.0×` / `1,198.3×`** |
| **Asymptotic Search Complexity (`SIGHASH_ALL`)** | `W_A + W_B` (sum) vs `W_A · W_B` (product) | `W_A + W_B` (sum) vs `W_A · W_B` (product) |

*Note on the `+121 vB` blockspace delta:* `+36 vB` comes from PQ-DLC-04 enforcing 34-byte P2WSH recipient outputs (`3` total payout outputs × `+12 vB` vs PQ-DLC-03's 22-byte P2WPKH recipients), and the remaining `+85 vB` is the inherent second-transaction overhead (tx header, second 32-byte `OP_RETURN` nonce output, and one extra payout output in the 2-out case; `+42 vB` in the 1-out endpoint case). In exchange, ordinary `SIGHASH_ALL` signing drops from the infeasible product `W_A · W_B` (~9,610 years projected at nominal 80 in PQ-DLC-03) to two independent single-input searches (`W_loser` + `W_winner_refund`), without introducing `0x81` ACP input-substitution vulnerabilities.

---

## 3. Live Isolated Bitcoin Core `v31.1.0` Regtest Scenarios (10/10 Passed)

Executed via `run_regtest_net_transfer.py` (`receipts/regtest_net_transfer.json`, `179.345 s`):

| Scenario | Description | Verified On-Chain Receipts & Core / Consensus Verdicts | Status |
| :---: | :--- | :--- | :---: |
| **1** | Outcome A (`d = +41,250`, `altstack`) + all pre-claim & consensus negative controls + cross-pool conflict | `9/9` pre-claim oracle/terms/window controls rejected (`fence.claimed=false`); `9/9` BIP143 parity (`8` tail cross-checks); Vault B CET mined (`510c9c97...`, `1,500 vB`, `fee=1,250`); valid Outcome B quorum targeting **Vault A's pool** blocked by contract-wide fence (`pool_A_signer_invoked=false`); `5/5` consensus mutation controls rejected; early refund rejected (`non-final` + CLTV consensus); Winner A refund mined (`35fd3270...`, `1,457 vB`); realized `(90,000, 7,500)` + `2,500` fees. | **PASS** |
| **2** | Outcome B (`d = -41,250`, mirror direction) | Quorum `(1,2,3)` authorized Vault A CET (`0bae4eac...`, `1,500 vB`, `(7,500 → A, 41,250 → B)`); rival Outcome A targeting Pool B blocked; Winner B refund mined (`766ee7f7...`, `1,457 vB`); realized `(7,500, 90,000)`. | **PASS** |
| **3** | Neutral Outcome (`d = 0`) — ZERO CETs | Quorum `(0,1,3)` recorded neutral decision on contract fence with **`0` PQSB signer calls**; rival Outcome A and Outcome B blocked across both pools; Refund A (`daed051a...`) & Refund B (`081f3433...`) both mined (`48,750` each). | **PASS** |
| **4** | Endpoint zero-output omission `(97,500, 0)` + Core per-output dust boundary | Zero-valued B output omitted → 1-output CET (`67a8092c...`, `1,457 vB`, `48,750 → A`) + Refund A (`d7ddfea8...`) = `97,500 → A`. `decompose(..., dust_floor=330)` rejected `(97,171, 329)`; live Core `31.1` rejected `329`-sat P2WSH output as **`dust`** and accepted `330`-sat P2WSH output; sub-relay fee rejected as `min relay fee not met`. | **PASS** |
| **5** | Settlement signer crash mid-claim | Mid-claim crash burned contract fence (blocked retry A, rival B on Pool A, and release without artifact), left BOTH owner refund fences untouched; Refund B (`962decc5...`) & Refund A (`30024880...`) mined cleanly. | **PASS** |
| **6A** | Winner refunds BEFORE transfer confirms | Winner A confirmed Refund A (`47c89db6...`) first; cached Losing-Vault B CET (`31355004...`) **still accepted & mined by Core**, confirming `(90,000, 7,500)` (intentional difference vs PQ-DLC-03). | **PASS** |
| **6B** | Loser refunds BEFORE transfer confirms | Loser B confirmed Refund B (`6153f4cc...`) first; cached Losing-Vault B CET rejected by Core (`missing-inputs`); Winner A refunded Vault A (`b01c185b...`). | **PASS** |
| **6C** | Post-expiry race: cached CET wins | Cached Losing-Vault A CET (`ea1e0130...`) mined at height `171 > expiry 169`; Loser A's subsequent refund rejected (`missing-inputs`); Winner B refunded (`4ab5e141...`). | **PASS** |
| **7** | Chain reorg + byte-identical replay | Mined CET (`82987965...`, block `17da1919...`); `invalidateblock` + 2 empty blocks reopened Vault B; contract fence blocked re-sign A & rival B and served exact byte-identical cached CET (`1` total signer call), re-mined in block `73b9d19b...` (`confirmations=1`). | **PASS** |
| **8** | `front_cosig (67/9/4, D=(59,)*9)` measurements | 2-out CET (`7128eb16...`, `1,458 vB`, `2,266` trials / `1.132 s`), 1-out endpoint CET (`3aba1269...`, `1,414 vB`), and Refund A (`7f273bd3...`, `1,414 vB`) all mined cleanly. | **PASS** |

---

## 4. Lean 4.19.0 Formal Proofs (`formal/NetTransfer.lean`)

Verified with `(cd research/pq_dlc_04/formal && lean --version && lean NetTransfer.lean)` (`receipts/lean_proof_check.txt`, **19/19 theorems**, **zero `sorryAx`**, standard Lean kernel axioms only):

- **Part 1 — Exact Arithmetic Decomposition & Conservation (10 theorems):**
  `decompose_int_nonneg` (nonnegativity over `Int` for all 4 outputs), `decompose_vault_a_conservation`, `decompose_vault_b_conservation`, `decompose_global_payout_a`, `decompose_global_payout_b`, `decompose_global_fee_conservation`, `decompose_single_cross_owner_transfer` (`¬ (vA_to_B > 0 ∧ vB_to_A > 0)`), `decompose_neutral_zero_transfers`, `decompose_endpoint_zero_omitted`, and `example_50k_contract_verified`.
- **Part 2 — Conditional Net-Transfer Lifecycle Invariants (8 theorems):**
  `single_transfer_invariant` (`¬ (utxoA = transferred ∧ utxoB = transferred)` and neutral never caches/transfers), `decision_fence_immutable`, `identical_byte_replay`, `reorg_preserves_all_fences`, `settlement_crash_leaves_refunds_unclaimed_and_available`, `winner_refund_preserves_loser_transfer`, `loser_refund_blocks_transfer`, `post_expiry_transfer_race_possible`.
- **Part 3 — Negative Counterexample (1 theorem):**
  `separate_pool_fences_allow_double_transfer` — proves formally that separate per-pool fences without a contract-wide decision fence allow contradictory outcomes transferring BOTH vaults simultaneously.

---

## 5. Reproducibility & Rerun Commands

See [README.md](README.md) for the complete file map and copy-paste rerun commands, [receipt.json](receipt.json) for SHA-256 hashes of all deliverables, and `bundles/pq-dlc-04-bundle.tar.gz` (`bundles/SHA256SUMS`) for the scrubbed reproducible archive.
