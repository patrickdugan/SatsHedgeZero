# SatsHedgeZero Post-Quantum Migration Security & Architecture Review

- **Review date:** 2026-12-06
- **Repository:** `patrickdugan/SatsHedgeZero`
- **Base `main`:** `c9f6e934c8194ad34aa30d41d6b9a2a271b5dd49` (0 post-quantum files merged on `main`)
- **Scope:** All 9 unmerged post-quantum migration and research branches (PRs #37, #38, #45–#51)

---

## 1. Executive Verdict & Branch Landscape

The post-quantum migration effort is unusually disciplined in its documentation—explicitly marking experimental gates, preserving failure receipts, and verifying real cryptographic libraries (`fips205`, `fips204`, `pqcrypto-mldsa`, `shrincs`, `warp`, `spartan-whir`, Bitcoin Core regtest, NEAR Sandbox, Lean 4). All 11 tested Rust `--release --locked` test targets, all Linux Python/Go/Node suites, and 9 of 10 Lean files pass live verification.

**However, none of the 9 branches is ready to merge to `main` as-is.** Independent adversarial review uncovered **10 Critical** and **13 High** vulnerabilities across cryptography, Bitcoin Script binding, verifier soundness, venue/browser authorization boundaries, NEAR slashing, and stateful key durability—plus **severe cross-branch duplication and hard merge collisions** caused by four parallel tracks implementing overlapping crates and primitives.

| PR | Branch | Head SHA | Lineage vs `main` | Scope | Verdict |
| --- | --- | --- | --- | --- | --- |
| #37 | `research/crr-oracle-agility` | `98726ca` | +7 / -5 | Test-only BIP-340 oracle envelope/rotation harness (`tests/crypto_agility.rs`) | **Do not merge as-is** (0 production code; hardcoded BIP-340; HMAC recovery DoS) |
| #38 | `research/hash-dlc-01` | `af47b76` | +40 / -5 | Python/JS/Lean Hash-DLC, PBFT Lamport books, 2-of-4 Shamir custody, CTV model | **Archive / supersede** (31.8% dust loss, $t=2 < q=3$ custody break, superseded by #45/#49) |
| #45 | `feat/shz-pq-01-06` | `d9c9738` | +3 / 0 | `shz-pq` (ML-DSA-65+BIP340), `shz-hdc` (P2WSH), `shz-pq-channel`, `shz-proof-runtime`, `shz-utxoref::pq`, Spartan-WHIR | **Block merge** (`shz-hdc` **Critical** cross-CET theft; `shz-pq-channel` fence/revocation flaws; zero mainline wiring) |
| #46 | `research/shz-arc-01-pq-mode` | `9a8ce1c` | +5 / 0 | Standalone `shz-proof-runtime` (Nova / WARP / Arc over V3 clearing R1CS) | **Block merge** (**Critical** `end.keys` verifier bypass + **30–38b QROM** soundness; full-opening witnesses) |
| #47 | `research/shz-pq-07-compact-signatures` | `65ddf2e` | +4 / 0 (on #45) | Standalone `crates/shz-pq-signatures` (Winternitz trees/channels), `shrincs.golf` RV64IM probe | **Block merge / rename crate** (hard `add/add` collision with #49; missing randomizer $R$ -> $2^{64}/2^{96}$ collision) |
| #48 | `research/pqsb-01` | `274d126` | +4 / 0 | Espresso PQSB nonce search (CPU/CUDA), SQLite custody fence, parameter frontier, Lean audit | **Research only** (in-flight SegWit-80..95 margin `40–47.5b` Grover; `/tmp` plaintext key writes) |
| #49 | `research/shz-pq-signatures` | `1288a2c` | +19 / 0 | End-to-end hybrid SLH-DSA/BIP340 venue/DEX/WASM/UI, NEAR bond escrow, SHRINCS/SHRIMPS, P2MR Hash-DLC/channels | **Best foundation for production track, but BLOCKED** (**Critical** classical-only withdrawal/transfer bypasses, browser `autoSign()` blind-signing oracle, WAL replay DoS, NEAR gas/replay bugs, WASM provenance/path leak) |
| #50 | `research/pqsb-01-lightninger-handoff` | `2494f93` | +5 / 0 (on #48) | Durable reserve delivery outbox, block-hash reorg + CPFP, `LegacyBoundary.lean`, capital model, `SOL_PROMPT.md` | **Consolidate with #51** (better delivery/reorg semantics than #51; conflicts architecturally with #51) |
| #51 | `research/pqsb-02` | `25a1a03` | +5 / 0 (on #48) | `shz-utxoref::{authorization, pqsb_reserve}`, `shz-nova-bitvm::pqsb_binding`, `Reserve.lean`, Metal kernel | **Block merge** (**Critical** Rust verifier skips $\mu$, `SIGHASH_ALL`, script/pool validation; drops #50's outbox/CPFP; liquidation deadlock) |

---

## 2. Cross-Branch Architecture, Duplication & Merge-Conflict Matrix

### Hard Git Merge Collisions (verified via `git merge-tree --write-tree`)

| Branch Pair | Merge Result | Conflicting Paths |
| --- | --- | --- |
| PR #47 (`shz-pq-07-compact-signatures`) + PR #49 (`shz-pq-signatures`) | **CONFLICT** | `crates/shz-pq-signatures/Cargo.toml` (**add/add**), `crates/shz-pq-signatures/src/lib.rs` (**add/add**), `Cargo.lock`, `crates/shz-utxoref/Cargo.toml`, `crates/shz-utxoref/src/lib.rs` |
| PR #49 (`shz-pq-signatures`) + PR #51 (`pqsb-02`) | **CONFLICT** | `Cargo.lock`, `crates/shz-utxoref/Cargo.toml`, `crates/shz-utxoref/src/lib.rs` |
| PR #47 (`shz-pq-07-compact-signatures`) + PR #51 (`pqsb-02`) | **CONFLICT** | `crates/shz-utxoref/Cargo.toml`, `crates/shz-utxoref/src/lib.rs` |
| PR #50 (`pqsb-01-lightninger-handoff`) + PR #51 (`pqsb-02`) | Git-clean, **architecturally divergent** | Both edit `research/pqsb_01/` on different files; #50 targets new `crates/shz-pqsb` + `pqsb-reserve-regtest` + CPFP + Lean 4.36.0; #51 targets `crates/shz-utxoref` + `pqsb-regtest` + `NO_RBF` + Lean 4.19.0 |
| PR #46 (`shz-arc-01-pq-mode`) + PR #45 (`feat/shz-pq-01-06`) | Git-clean, **binary/crate name collision** | Both define a package/binary named `shz-proof-runtime` (`crates/shz-proof-runtime` vs `research/shz_arc_01/runtime`) |

### Parallel Duplication Across Tracks

1. **Hybrid Signatures & Off-Chain Authorization (3 incompatible designs):**
   - PR #45: `crates/shz-pq` (BIP340 + ML-DSA-65 via `pqcrypto-mldsa`, unintegrated).
   - PR #47: isolated `crates/shz-pq-signatures` (custom SHA-256 Winternitz trees/channels, unintegrated).
   - PR #49: workspace `crates/shz-pq-signatures` (BIP340 + FIPS 205 SLH-DSA-SHAKE + optional FIPS 204 ML-DSA + SHRINCS + SHRIMPS, wired into `shz-dex`/`shz-venue`/`shz-wasm-sign`/`ui/venue`).
   - PR #51: `crates/shz-utxoref/src/authorization.rs` + `pqsb_reserve/policy.rs` (separate trait & direct `fips205` 3-of-5 SLH-DSA committee).
2. **Hash-Conditioned DLCs (3 incompatible designs):**
   - PR #38 (`research/hash-dlc-01`): Python Lamport + CTV simulator (superseded).
   - PR #45 (`crates/shz-hdc`): Stock Bitcoin Core 31.1 P2WSH 3-of-5 SHA-256 hashlocks + 2-of-2 ECDSA (4 CETs; broken by `CRIT-01`).
   - PR #49 (`crates/shz-dlc/src/hash_contract.rs` + `crates/shz-utxoref/src/hash_dlc.rs`): Patched Bitcoin Core 32.1 BIP-360 P2MR + SLH-DSA-SHA2-128s + 4-of-5 dyadic hashlocks (benchmarked to 19,192 CETs).
3. **PQ Channels (2 incompatible designs):**
   - PR #45 (`crates/shz-pq-channel`): Lab state machine with SLH-DSA-SHA2-128s + POSIX `SigningFence` (no revocation/penalty, no tx builder).
   - PR #49 (`crates/shz-utxoref/src/pq_channel.rs`): Patched regtest P2MR + SLH-DSA commitment/revocation tx builder (no durable fence).
4. **PQ Clearing Proofs (2 tracks):**
   - PR #45 (`research/pq_proof_runtime/spartan_smoke`): Hash-based Spartan-WHIR (KoalaBear + Poseidon2, 1–4 rows local / 8–32 rows CI, 116-bit classical config, no recursion/ZK, unlicensed upstream).
   - PR #46 (`research/shz_arc_01/runtime`): Hash-based WARP + Arc over BN254-Fr RS codes (2–64 batches, broken `end.keys` check + 30–38b QROM soundness, non-succinct full witness openings).

---

## 3. Independent Verification & Live Replay Matrix

Executed independently across detached worktrees on Linux (WSL Ubuntu 24.04, `rustc 1.100.1`, Go 1.25/1.27, Node v18.19.1, Python 3.12) and Windows (Python 3.12, Lean 4.19.0):

| Suite | Environment | Command / Target | Result |
| --- | --- | --- | --- |
| `crr` Rust | WSL Linux | `cargo test --release --locked -p shz-oracle --test crypto_agility` | **PASS** (18/18, 19s) |
| `pqsb-02` Rust | WSL Linux | `cargo test --release --locked -p shz-utxoref -p shz-nova-bitvm --features pqsb-regtest` | **PASS** (22/22, 53s) |
| `pq07` workspace PQ crates | WSL Linux | `cargo test --release --locked -p shz-pq -p shz-hdc -p shz-pq-channel -p shz-proof-runtime -p shz-utxoref` | **PASS** (all passed, 61s) |
| `pq07` standalone `shz-pq-signatures` | WSL Linux | `cargo test --release --locked` (`crates/shz-pq-signatures`) | **PASS** (7/7, 9s) |
| `pq07` `spartan_smoke` | WSL Linux | `cargo test --release --locked` (`research/pq_proof_runtime/spartan_smoke`) | **PASS** (9/9, 54s) |
| `pq-sigs` `shz-pq-signatures` | WSL Linux | `cargo test --release --locked -p shz-pq-signatures --all-features` | **PASS** (7 passed, 1 ignored, 30s) |
| `pq-sigs` `shz-dex` PQ durable | WSL Linux | `cargo test --release --locked -p shz-dex --features pq-authorization --test hft06_tiered_durable` | **PASS** (17 passed, 1 ignored, 54s) |
| `pq-sigs` `shz-venue` hybrid | WSL Linux | `cargo test --release --locked -p shz-venue --features pq-authorization hybrid_` | **PASS** (4/4, 31s) |
| `pq-sigs` oracle/dlc/utxoref/relay/wasm | WSL Linux | `cargo test --release --locked -p shz-oracle -p shz-frost-member -p shz-relay -p shz-dlc -p shz-utxoref -p shz-wasm-sign --all-features` | **PASS** (all passed, 84s) |
| `pq-sigs` NEAR bond contract | WSL Linux | `cargo test --release --locked` (`research/shz_pq_signatures/near_bond`) | **PASS** (2/2, 135s) |
| `arc-01` runtime | WSL Linux | `cargo test --release --locked --all-features -- --test-threads=1` (`research/shz_arc_01/runtime`) | **PASS** (12 passed, 2 ignored, 281s) |
| `pq-sigs` Go SHRIMPS | WSL Linux | `go test -mod=readonly ./...` | **PASS** (9.2s) |
| `pq-sigs` UI Node tests | WSL Linux | `node --experimental-global-webcrypto --test ui/venue/test/*.test.mjs` | **PASS** (37/37; requires Node >=20 for default `globalThis.crypto`) |
| `pq07` Python suites | WSL Linux / Windows | `pq_migration` (18), `pq_proof_runtime` (27) | **PASS on Linux** (18/18, 27/27); **FAIL on Windows** (`os.killpg`, CRLF blob hash mismatch, unclosed SQLite handles, unconditional `import resource`) |
| `pqsb-handoff` / `pqsb-02` Python | WSL Linux / Windows | `pqsb_01` (88), `extensions` (19), `pqsb_02` (3) | **PASS on Linux** (77 pass/11 skip, 19/19, 3/3); **FAIL on Windows** (POSIX `O_DIRECTORY` fail-closed + SQLite handle cleanup) |
| `hash-dlc-01` Python | Windows | `python -m unittest discover` | **PASS** (53/53, 7.3s) |
| Lean 4 formal files | Lean `v4.19.0` | `lean <file>` on all 10 `.lean` files across #38, #49, #50, #51 | **9/10 PASS** (0 `sorry`, 0 custom `axiom`); `hash-dlc-01/HashDLC.lean` **FAILS** standalone (`unknown module prefix 'Mathlib'`) |

---

## 4. Ranked Findings Register

### Summary Table (Critical & High)

| ID | Severity | Branch / PR | Component | Finding |
| --- | --- | --- | --- | --- |
| **PQ-C01** | **CRITICAL** | #45/#47 (`feat/shz-pq-01-06`) | `crates/shz-hdc` | Missing `OP_CODESEPARATOR` lets any CET's oracle preimages unlock any other pre-signed CET payout (100% classical theft) |
| **PQ-C02** | **CRITICAL** | #49 (`shz-pq-signatures`) | `crates/shz-venue`, `shz-dex` | Classical-only BIP340 bypass on `collateral_withdraw`, `option_transfer`, `settlement_signature`, `agent_grant_*` for PQ-enrolled accounts |
| **PQ-C03** | **CRITICAL** | #49 (`shz-pq-signatures`) | `ui/venue/venue.js`, `wallet.js` | Browser `autoSign()` blind-signing oracle over raw server-supplied 32B hashes; `wallet.js` signs Nostr/BIP340 before checking PQ policy pin |
| **PQ-C04** | **CRITICAL** | #46 (`shz-arc-01-pq-mode`) | `shz_arc_01/runtime/src/warp.rs` | Public-wire deduplication silently drops all 18 `end.keys` scalars in WARP & Arc verifiers (forged account-key substitution) |
| **PQ-C05** | **CRITICAL** | #46 (`shz-arc-01-pq-mode`) | `warp.rs`, `arc_clearing.rs` | Concrete soundness error is only 59–75b classical (53–69b for 64-batch tree) and **~30–38b QROM** ($\rho \approx 0.416, t=119$) |
| **PQ-C06** | **CRITICAL** | #48/#50/#51 (`pqsb-*`) | `parameter_frontier.py`, `pqsb_reserve.rs` | In-flight CRQC (`~40–47.5b` Grover) & classical ASIC (`800 EH/s` vs `80.09b`) forgery margin collapse on all standard SegWit PQSB profiles |
| **PQ-C07** | **CRITICAL** | #51 (`pqsb-02`) | `crates/shz-utxoref/src/pqsb_reserve.rs` | Rust verifier skips arrangement cutoff ($\mu$), `SIGHASH_ALL`, `witnessScript`/pool layout, and relay limits; `Statement::digest` omits profile/script |
| **PQ-C08** | **CRITICAL** | #38 (`hash-dlc-01`) | `tx_boundary.py`, `template_tree.py` | Sub-dust rejection silently drops 64/201 (31.8%) prices, bricking winning settlements into forced refund |
| **PQ-C09** | **CRITICAL** | #38 (`hash-dlc-01`) | `threshold_custody.py` | Shamir custody threshold $t=2 < q=3$ consensus allows 2 holders to forge arbitrary outcomes; stateless `Holder.release()` + untrusted dealer |
| **PQ-H01** | **HIGH** | #47 (`shz-pq-07`) | `crates/shz-pq-signatures` (PR #47) | Omitted per-signature randomizer $R$ + truncated digest drops Winternitz trees to $2^{64}$ ($n=16$) / $2^{96}$ ($n=24$) classical collision |
| **PQ-H02** | **HIGH** | #45/#47 (`feat/shz-pq-01-06`) | `crates/shz-pq-channel` | `LabChannel::recover` never checks current-seq or $\ge \text{seq}+2$ fence entries (empty fence silently bypasses history) |
| **PQ-H03** | **HIGH** | #45/#47 (`feat/shz-pq-01-06`) | `crates/shz-pq-channel` | Zero revocation, penalty, or dispute mechanism; stale co-signed states can be broadcast unchallenged |
| **PQ-H04** | **HIGH** | #49 (`shz-pq-signatures`) | `crates/shz-dex/src/routing/tiered_durable*` | Replayed/rejected PQ orders append & fsync 35–60 KB frames to `router.wal` before sequence/expiry/BIP340 checks (WAL DoS) |
| **PQ-H05** | **HIGH** | #49 (`shz-pq-signatures`) | `near_bond`, `shz-oracle`, `shz-relay` | NEAR bond: no min challenge window, 175/300 TGas single-vote cap risks unslashable equivocation, `bonded.rs` replay skips sig & distinct-member checks, `withdraw` callback lock, no price-deviation slashing |
| **PQ-H06** | **HIGH** | #49 (`shz-pq-signatures`) | `research/shz_pq_signatures/shrimps` | Go SHRIMPS overwrites state in-place (`WriteAt(0)`), lacks lagging-replica catch-up, and zeroes backend `FallbackCtr` |
| **PQ-H07** | **HIGH** | #51 (`pqsb-02`) | `pqsb_reserve.rs`, `CAPITAL.md` | Unbumpable stuck txs (`NO_RBF`, no operator CPFP anchor, full sweep impossible, `1,250 vB` cap blocks Paper-91) + CRQC pinning |
| **PQ-H08** | **HIGH** | #50 vs #51 (`pqsb-*`) | Cross-branch | #51 drops #50's durable outbox, block-hash reorg anchoring, and CPFP; conflicting crates, feature flags, and Lean toolchains |
| **PQ-H09** | **HIGH** | #51 (`pqsb-02`) | `pqsb_reserve.rs` (`LegacyVerifier`) | `LegacyVerifier` ignores `_chain` (cross-chain replay) and cannot freeze `nLockTime`/`nSequence` pre-signing |
| **PQ-H10** | **HIGH** | #50/#51 (`pqsb-*`) | `reserve_manager.py`, `custody.py` | Non-atomic two-DB enrollment crash bricking, pre-fence registry mutation, and missing per-commitment cross-pool overlap check |
| **PQ-H11** | **HIGH** | #51 (`pqsb-02`) | `pqsb_binding.rs`, `policy.rs` | BitVM3/Nova chicken-and-egg (`txid` depends on PQSB nonce) + missing witness binding; `Path::Liquidation` deadlocks without debtor consent |
| **PQ-H12** | **HIGH** | #46 (`shz-arc-01-pq-mode`) | `warp.rs`, `arc_clearing.rs`, `clearing.rs` | Non-succinct plaintext witness openings (14–28 MB / 891 MB tree), Arc degree off-by-1 breaking recursion, live journals zero `pre.chain` & hardcode regtest |
| **PQ-H13** | **HIGH** | #37 (`crr-oracle-agility`) | `crates/shz-oracle/tests/crypto_agility.rs` | Test-only harness (0 production changes), structurally hardcoded BIP-340, symmetric HMAC recovery conflates verifier/admin + `StaleHead` rotation DoS |

---

### Detailed Critical Findings

#### PQ-C01 — `shz-hdc`: Cross-CET Witness-Branch Substitution Enables 100% Classical Theft (PR #45 / #47)
- **Where:** `crates/shz-hdc/src/lib.rs:465-504` (`witness_script`), `:512-534` (`presign_cet_template`), `:824-839` (`PreparedSpend::signature_hash`); `evidence/pq04_regtest.json:24`; `research/pq_hdc/regtest.py:177-178`.
- **Broken property:** `docs/SHZ_PQ_04_HDC.md:54,60` claims *"Bitcoin learns the payout range through the selected hashlock branch"* and *"Redirecting a payout ... invalidates both pre-signed authorizations."*
- **Cause & Exploit:** `witness_script()` places the refund and all 4 CET branches inside `OP_IF`/`OP_ELSE` with **zero `OP_CODESEPARATOR` (`0xab`)** opcodes, identical `maturity_height`, and identical `2 <pk0> <pk1> 2 CHECKMULTISIGVERIFY` checks. BIP-143 hashes the entire `witness_script` as `scriptCode` and does not commit to witness stack items (selectors or preimages). When honest oracles publish CET 0's openings (Short wins 100%), malicious Long takes pre-signed `tx_CET_3` + valid pre-signed `sigs_3` (Long wins 100%), pairs them with CET 0's branch selector and CET 0's revealed preimages, and Bitcoin Core accepts `tx_CET_3` through CET 0's branch. `regtest.py:177-178` missed this because its negative control swapped openings without swapping the selector.
- **Fix:** Insert `OP_CODESEPARATOR` (`0xab`) before `push_multisig` in every branch and slice `scriptCode` after the branch's `OP_CODESEPARATOR` in `PreparedSpend::signature_hash()` (134/201 opcodes, still fits), or isolate each CET in its own Taproot/P2MR script leaf, or derive distinct per-CET funding pubkeys. Add a regtest negative test grafting `(openings_j, selectors_j)` onto `tx_CET_i`.

#### PQ-C02 — `shz-venue` / `shz-dex`: Classical-Only Authorization Bypass on Withdrawals, Transfers, Agent Grants, and On-Chain Settlement (PR #49)
- **Where:** `crates/shz-venue/src/core/collateral.rs:820-854` (`collateral_withdraw`), `:1023-1042` (`settlement_signature`); `crates/shz-venue/src/core/options.rs:592-627` (`option_transfer`); `crates/shz-venue/src/core/agents.rs:295-331` (`agent_grant_create`/`revoke`); `crates/shz-venue/src/main.rs:93-110`.
- **Broken property:** Enrolled accounts must require both BIP340 and SLH-DSA authorization so a Shor-recovered or leaked secp256k1 key cannot steal funds or alter account authority.
- **Cause & Exploit:** Even with `--features pq-authorization`, `--pq-order-policy`, `--pq-desk-orders`, and `--pq-settlement` all active:
  1. `POST /api/settlement/withdraw` (`collateral_withdraw`) drains an enrolled flat account's on-chain BTC collateral to an attacker `spk` using **BIP340 alone** (also lacks `wallet_check` and `time_us` freshness bounds).
  2. `POST /api/settlement/signature` (`settlement_signature`) submits L1 Taproot `SIGHASH_SINGLE|ANYONECANPAY` co-signatures using **BIP340 alone**.
  3. `POST /api/options/{fund,defund,deposit,withdraw}` (`option_transfer`) moves BTC between sub-accounts and withdraws stablecoins using **BIP340 alone**.
  4. `agent_grant_create` / `agent_grant_revoke` accept **BIP340 alone**, allowing revoking legitimate grants or minting rogue agent grants; further, `--pq-desk-orders` and `--pq-settlement` default OFF even when `--pq-order-policy` is set.
- **Fix:** Add canonical `shz_pq_signatures::Action` variants and router-journaled hybrid checks for `CollateralWithdraw`, `OptionTransfer`, `AgentGrant`, `AgentRevoke`, and `OnChainSettlementSign`; reject classical-only calls for any account in `pq_orders`; default `--pq-desk-orders` and `--pq-settlement` ON whenever any PQ order policy exists.

#### PQ-C03 — `ui/venue`: Browser `autoSign()` Blind-Signing Oracle & Pre-Policy-Check Wallet-Link Signing (PR #49)
- **Where:** `ui/venue/venue.js:414-445` (`autoSign`); `ui/venue/wallet.js:43-54` (`connectNostr`), `:76-84` (`lnurlFinish`).
- **Cause & Exploit:**
  1. `autoSign()` silently signs every server-supplied `a.pending_signatures` raw 32-byte `x.message` with `bip340Sign(unhex(x.message, 32), key)` (`:430`) and `signer.signSettlement(x, owner, policy)` (`:436`) with zero user prompt and zero local preimage recomputation. A compromised venue or MITM can feed any arbitrary 32-byte digest (`withdraw_msg`, `transfer_digest`, `AgentGrant::id()`, Taproot sighash) to harvest raw BIP340 signatures (chaining directly with **PQ-C02**) and SLH-DSA settlement envelopes over fabricated deltas.
  2. `wallet.js` executes `nostr.signEvent` (`:49`) and `bip340Sign(unhex(c.hash, 32), tradeSecret)` (`:52`, `:81`) **before** `authorize()` (`:53`, `:82`) validates the browser's `localStorage` PQ policy pin, and only recomputes `linkHash` when `c.pq`/`s.pq` is truthy. Stripping `c.pq` turns an enrolled browser into a BIP340/Nostr signing oracle before downgrade detection fires.
- **Fix:** Deliver full structured batch/clearing/option-ack preimages, recompute and verify tagged digests locally in `ui/venue/crypto.js` before signing, and always recompute `linkHash` + validate pinned PQ policy **before** calling `nostr.signEvent` or `bip340Sign`.

#### PQ-C04 — `shz_arc_01`: Account Public-Key Immutability Bypass in WARP & Arc Verifiers (PR #46)
- **Where:** `research/shz_arc_01/runtime/src/warp.rs:157-177, 194-213`; `warp/public.rs:52-104`; `checkpoint.rs:24-42`; `research/lightninger_bitvm3_clearing/src/clearing_step.rs:108-118`.
- **Cause & Exploit:** `ClearingStep::synthesize` shares wire IDs `12..29` between `pre.keys` (public-wire indices `11..29`) and `end.keys` (indices `42..60`). `clearing_index()` deduplicates `public_wires` with `seen.insert(w)`, **dropping indices `42..60` (`end.keys`)**. When `proving == false`, `Prepared::new` builds verifier R1CS instances solely from `positions` and **never checks `pre.keys == end.keys`**. An adversary can take any valid 2-batch transition `(S_0 -> S_1 -> S_2)`, overwrite `S_2.keys` (or intermediate `S_1.keys` in a 4–64 batch tree) with attacker keys $K'$, recompute `UtxoRefL2SettlementStatementV0` over `S_2'`, and re-run `WARP::prove`/`arc::prove` with unchanged honest witnesses `(w_0, w_1)`—passing both `warp-verify-public` and `arc-verify-public`.
- **Fix:** Record duplicate-wire pairs `(first_pos, dup_pos)` in `clearing_index()` and enforce `boundary[first_pos] == boundary[dup_pos]` (and `batch.step.pre.keys == batch.end.keys`) unconditionally in `Prepared::new`, `Span::from_batches`, and `Claim::prepare`; add a negative-control test mutating `end.keys`.

#### PQ-C05 — `shz_arc_01`: Concrete Soundness Far Below Post-Quantum & 80-Bit Classical Security (PR #46)
- **Where:** `research/shz_arc_01/runtime/src/warp.rs:49-52`; `warp/arc_clearing.rs:18-19`; `SCALING.md:21-29`; `SECURITY.md:7, 13`.
- **Mathematical Proof:** With private witness length $k = 436,396$ (Arc `folded_g`: $436,517$) and evaluation domain $N = 2^{20} = 1,048,576$, the RS rate is $\rho \approx 0.4162$. With $t = 119$ queries:
  - Unique decoding radius $\delta_{\text{UD}} = (1-\rho)/2 \approx 0.2919 \implies (1-\delta_{\text{UD}})^{119} \approx \mathbf{2^{-59.3}}$ (**59.3 bits classical**).
  - Johnson bound ($\delta_J = 1-\sqrt{\rho} \approx 0.3548 \implies \mathbf{2^{-75.2}}$; with $1.05\sqrt{\rho}$ margin $\implies \mathbf{2^{-66.9}}$).
  - Over a 64-batch WARP tree (63 invocations), union bound loses $\log_2(63) \approx 6.0$ bits (**53.3–69.2 bits classical**).
  - Under the QROM state-restoration bound $O((q+r)^2 \varepsilon_{\text{rbr}})$ cited in `SECURITY.md:13`, Grover search breaks proximity soundness in $q \approx \varepsilon_{\text{rbr}}^{-1/2} \approx \mathbf{2^{30}\text{–}2^{37.6}}$ quantum queries (**30–38 bits PQ**). Furthermore, 256-bit BLAKE3 Merkle commitments cap QROM collision extraction at $\approx 85.3$ bits, and `spongefish::StdHash` is `Shake128` (heuristic, mislabeled as `keccak` in `warp.rs:54`).
- **Fix:** Expand domain to $N \ge 2^{21}\text{–}2^{22}$, scale query count $t$ to meet target QROM state-restoration security (e.g., $t \ge 256$ at $N=2^{21}$), widen Merkle digests or explicitly bound collision budget, and use proven duplex `Keccak`/SHAKE256.

#### PQ-C06 — `pqsb-01` / `pqsb-02`: In-Flight CRQC & Classical-ASIC Forgery Margin Collapse on Standard SegWit PQSB (PR #48 / #50 / #51)
- **Where:** `research/pqsb_01/parameter_frontier.py:50-76, 334-346`; `extensions/analysis/capital_model.py:96-108, 274-291`; `pqsb-02/crates/shz-utxoref/src/pqsb_reserve.rs:106-114, 228`.
- **Cause & Impact:** Once a spend enters the mempool (or is shared off-chain), Shor immediately breaks the ECDSA cosignature, exposing $h$ openings and $c$ pin tags:
  - `REGTEST_64` (only profile hardcoded in `pqsb-02`): 64b classical / **~32b Grover**.
  - `SegWit-80` (`79/9/4`): 80.09b classical / **~40.05b Grover** — already reachable **classically** within 1–2 hours by global Bitcoin ASIC hashrate (`~800 EH/s ≈ 2^{69.4}` SHA256d/s, ~100x above `capital_model.py:277`'s `10^{18}` assumption).
  - `SegWit-88..95`: **~44.05–47.50b Grover** (while requiring `30.4 TB`–`7.7 PB` of OS-random nonces and hours of RTX 5090 grinding).
  - Sharing `witnessScript` off-chain exposes $N$ 160-bit `HASH160` commitments (**~76.7b** single-vault / **~71.7b** 1,000-vault multi-target Grover).
- **Fix:** Keep PQSB strictly regtest/bounded-research gated; never use SegWit PQSB for high-value mainnet reserves, presigned DLC CETs, or Lightning channels; size any pilot shard caps against real ASIC + CRQC attacker budgets; target native consensus PQ opcodes (BIP-360 P2MR + native SLH-DSA/compact hash sigs) for production custody.

#### PQ-C07 — `pqsb-02`: Rust Verifier (`pqsb_reserve.rs`) Skips Arrangement Cutoff ($\mu$), `SIGHASH_ALL`, Script/Pool Identity, and Relay Limits (PR #51)
- **Where:** `crates/shz-utxoref/src/pqsb_reserve.rs:146-205, 226-239, 373-437, 459-508`.
- **Cause & Impact:** `Frozen::inspect()` and `Authorization::verify_artifact()` only verify tx equality modulo `OP_RETURN PUSH32`, `sha256(witnessScript) == funding.script_pubkey[2..]`, `vsize <= 1250`, and consensus-only `ScriptVerifier::verify_input` (`qsb_verify`). They **never verify**:
  1. `arrangements <= enrollment.parameters.arrangement_cutoff` ($\mu$) — a buggy/compromised worker returning 5,040 arrangements passes Rust verification silently, collapsing forgery bound $\alpha$.
  2. Strict `SIGHASH_ALL` (`0x01`) suffix on the cosignature and all $2h$ gate signatures (`qsb_verify` allows `SIGHASH_NONE`/`SINGLE`/`ANYONECANPAY`, enabling mempool output malleability).
  3. Canonical PQSB `witnessScript` bytecode matching `enrollment.parameters` and `key_identity(coms) == enrollment.pool` (an enrolled `OP_TRUE` or 1-of-1 ECDSA P2WSH UTXO passes end-to-end).
  4. P2WSH standardness limits (`<=3600 B`, `<=100` items, `<=80 B`/item).
  5. `Statement::digest()` (`:168-204`) omits `enrollment.scheme`, `enrollment.parameters`, and `funding.script_pubkey`.
- **Fix:** Parse and validate canonical PQSB `witnessScript`, recomputed `pool`, strict `0x01` sighash bytes, independent arrangement recount $\le \mu$, and P2WSH standardness inside Rust `verify_artifact()`; add `scheme`, `parameters`, and `sha256(funding.script_pubkey)` to `Statement::digest()` (v2 tag).

#### PQ-C08 & PQ-C09 — `hash-dlc-01`: 31.8% Price-Outcome Dust Loss & $t=2 < q=3$ Custody Break (PR #38)
- **Where:** `research/hash-dlc-01/tx_boundary.py:79-83, 95-100`; `template_tree.py:15-23`; `threshold_custody.py:14-59`.
- **Cause & Impact:**
  - **PQ-C08:** `template_tree.intervals()` catches `ValueError('dust policy')` and `continue`s, silently omitting 64 of 201 price points (31.8%). Settling at any omitted price leaves no valid settlement template, handing the loser a free refund after `expiry`.
  - **PQ-C09:** `threshold_custody.py` uses Shamir degree-1 ($t=2$ of $4$) while consensus requires $q=3$, allowing 2 holders to reconstruct all 512 Lamport preimages and forge arbitrary prices without a QC. `Holder.release()` is stateless (no one-shot lock), and `deal()` is an unverified trusted dealer with no VSS.
- **Fix:** Archive PR #38 as superseded by PR #45/#49; if reusing its oracle-consensus ideas, use independent per-member hashlock seeds (no shared secret) or match $t=q$ with VSS + durable one-shot locks, and fold sub-dust outputs rather than omitting prices.

---

### Detailed High Findings

- **PQ-H01 (`shz-pq-07`, `crates/shz-pq-signatures/src/lib.rs:89-93`, `stateful.rs:67-79, 424-439, 568-579`):** `RootPublic::statement` hashes only public inputs (no secret/per-signature randomizer $R$) and `ChainParameters::digits` truncates the digest to `width` (`16` or `24` bytes), enabling offline chosen-message birthday collisions in $2^{64}$ ($n=16$) or $2^{96}$ ($n=24$; $\sim 2^{64}\text{–}2^{77}$ quantum) hashes—also hitting terminal `ChannelHead` updates where `next_key = [0; 32]`. **Fix:** Include a per-signature randomizer $R$ in the signature and statement hash (per RFC 8391 / FIPS 205) or sign the full 32-byte digest.
- **PQ-H02 (`shz-pq-channel`, `lib.rs:311-380`, `signing_fence.rs:93-99, 131-136`):** `LabChannel::recover` only checks `seq + 1` and `.closing`; it never checks that `<domain>-<snapshot.sequence>.decision` exists/matches or that no `>= seq + 2` decision exists, so passing an empty or newly created fence directory silently bypasses all fence history. **Fix:** Verify current sequence digest exists in fence and scan/enforce `max_seq <= snapshot.sequence + 1`.
- **PQ-H03 (`shz-pq-channel`, `lib.rs:72-88, 381-420`):** No revocation secrets, asymmetric commitments, penalty path, or eltoo dispute transition during `exit_delay_blocks`; a malicious peer can broadcast a stale co-signed state unchallenged. **Fix:** Implement LN-Penalty hash-revocation or LN-Symmetry dispute handling before exiting lab status.
- **PQ-H04 (`shz-pq-signatures`, `tiered_durable/pq_desk_orders.rs:47-110`, `tiered_durable.rs:152-162, 672-677, 714-720, 904-906`, `pq_settlement.rs:113-191`):** `DurableTieredRouter::record` appends and `fsync`s 35–60 KB frames into `router.wal` before `state.apply()` validates sequence monotonicity (`SubmitOptionPq`/`SubmitSpotPq`), expiry/BIP340 (`SubmitPq`), PQ enrollment (`SubmitAgent`), or non-empty ack bundles (`Resolve*`), allowing disk exhaustion and restart-replay DoS (contradicting `README.md:21`). **Fix:** Run read-only sequence, expiry, BIP340, enrollment, and structural pre-flight validation before `self.append(&event)`.
- **PQ-H05 (`shz-pq-signatures`, `near_bond/src/lib.rs:161-166, 329-485`, `shz-oracle/src/near_bond.rs:214-223, 333-341`, `pq_quorum.rs:385-433`, `shz-relay/src/pq_public/bonded.rs:259-287`):** (1) `Escrow::new` allows `challenge_blocks = 1` and `Pin` enforces no minimum challenge floor; (2) single `128f` vote already consumes `175.24 / 300 TGas` while `Mark::parse` accepts 60 KiB arbitrary nested JSON + `256s`, risking unslashable equivocation via NEAR's 300 TGas limit; (3) `bonded.rs` `Journal::open` never re-verifies SLH-DSA signatures, FROST signatures, or distinct ascending member IDs (`[1, 1, 1]` replays cleanly); (4) `withdraw()` sets `pending = true` without verifying prepaid gas for `settle_payout`; (5) `observe_with` omits `view_access_key_list` (FullAccess lock check) and balance-solvency check; (6) `near_bond` implements equivocation slashing only (50% challenger / 50% treasury), omitting `main`'s `DeviationFraudProof` off-market price slashing and counterparty restitution. **Fix:** Enforce `minimum_challenge_blocks`, strict fixed-schema `Mark::parse` verified under 200 TGas across all permitted algorithms, full cryptographic re-verification on `bonded.rs` replay, prepaid gas assertion + unlock path on `withdraw()`, locked-account/solvency checks in `observe_with`, and price-deviation slashing design parity.
- **PQ-H06 (`shz-pq-signatures`, `research/shz_pq_signatures/shrimps/journal.go:109-130`, `wallet.go:173-188`):** In-place `file.WriteAt(record[:], 0)` tears primary on mid-write crash and bricks `recover()` even when secondary is intact; `recover()` fails to catch up the lagging replica; `Device.Sign` zeroes backend `DeviceCounter`/`FallbackCtr`/`NDsig` on every call without testing repeated fallback independence. **Fix:** Use append-only or temp-write+fsync+atomic-rename journals, catch up lagging replicas on `recover()`, and avoid mutating internal backend counters.
- **PQ-H07 (`pqsb-02`, `pqsb_reserve.rs:25, 278-316`):** Sets `ENABLE_LOCKTIME_NO_RBF`, provides no operator CPFP anchor (output 0 is external recipient—classical P2WPKH key break allows mempool pinning—and output 1 is a fresh PQSB vault), forbids `remaining_sats == 0` (cannot fully sweep/close a reserve), restricts payout to P2WPKH only, and hardcodes `MAX_SIGNED_VBYTES = 1_250` (smaller than Paper-91's `1,259 vB`). **Fix:** Add bounded operator CPFP / TRUC ephemeral-anchor support, allow optional rollover when `remaining_sats == 0`, allow P2WSH/PQSB payouts, and derive `MAX_SIGNED_VBYTES` from the enrolled profile.
- **PQ-H08 (`pqsb-handoff` vs `pqsb-02`):** PR #51 drops PR #50's `DeliveryStore` (persistent outbox, ambiguous-send recovery, block-hash equal-height reorg detection, CPFP regtest), duplicates capital modeling, splits crates/features (`shz-pqsb`/`pqsb-reserve-regtest` vs `shz-utxoref`/`pqsb-regtest`), and splits Lean toolchains (4.36.0 vs 4.19.0). **Fix:** Consolidate onto one integration branch porting `DeliveryStore`'s invariants into Rust.
- **PQ-H09 (`pqsb-02`, `pqsb_reserve.rs:519-594`, `regtest.py:75-96`):** `LegacyVerifier::new` ignores `_chain` (digest omits genesis/deployment -> cross-chain replay) and compares against a full `template` including `nLockTime`/`nSequence` that Legacy PQSB itself grinds (so templates cannot be frozen pre-signing). **Fix:** Bind genesis/deployment in `LegacyVerifier` digest and freeze/mask nonce fields explicitly.
- **PQ-H10 (`pqsb-01`/`pqsb-02`, `reserve_manager.py:31-45, 58-72`, `custody.py:194-208`):** Crash between `fence.enroll` and `registry`/`vault` commit permanently bricks `key_id`; `reserve_manager.py` persists statement/template before fence claim; neither `Registry` nor `IndependentFence` indexes individual 20-byte commitments to block cross-pool commitment overlap. **Fix:** Add unique per-commitment index in `IndependentFence`, make enrollment resumable/idempotent before reservation, and claim fence before mutating registry metadata.
- **PQ-H11 (`pqsb-02`, `pqsb_binding.rs:18-58`, `policy.rs:190-266`):** `UtxoRefL2SettlementStatementV0` commits to `settlement_txid`, which depends on the PQSB nonce discovered *during* signing (chicken-and-egg; lab uses hardcoded `[9; 32]` Schnorr fixture with `zk_proof_verified: false`); `PqsbProofBinding::try_bind` omits `wtxid`/`artifact.sha256` and never verifies `existing.commitment_hash == settlement.next_state`. In `policy.rs:243-256`, `Path::Liquidation` demands `bilateral_consent` with no fallback to `ExistingIndependentExit` until maturity, letting an underwater counterparty deadlock liquidation. **Fix:** Bind pre-signing ZK proofs to the nonce-independent unsigned template hash + `next_state`; add an independent-exit liquidation fallback in `policy.rs`.
- **PQ-H12 (`shz-arc-01`, `warp.rs:418-422`, `arc_clearing.rs:286, 374-384`, `clearing.rs:50-57`, `main.rs:23-37`, `nullifiers.rs:54-66`):** Both WARP and Arc open full unmasked witnesses (14–28 MB for 2 batches; 25 MB stripped / 891 MB full for 64 batches); Arc `folded_g` degree `k + QUERIES + 1` leaves quotient degree `k > k - 1` (breaking multi-level recursion) and omits pre-`alpha` point `x1` from `sf`; `clearing.rs` zeroes `pre.chain` on live journal imports; `main.rs` hardcodes `Regtest`/`[0; 32]` even on Testnet4 receipts; MNR-05 duplicate-outpoint check runs in host Rust outside R1CS. **Fix:** Fix Arc degree/OOD check, preserve real `pre.chain` and network metadata, move duplicate-outpoint checks in-circuit, and pair with a succinct ZK terminal decider before any settlement use.
- **PQ-H13 (`crr-oracle-agility`, `crates/shz-oracle/tests/crypto_agility.rs`):** Zero production code touched; `Policy` has no algorithm field and `ENVELOPE_LEN = 213` hardcodes BIP-340; symmetric HMAC recovery conflates verifier with admin and suffers live-compromise `StaleHead` DoS because a compromised active signer can continuously advance `next_sequence`. **Fix:** Implement multi-suite envelopes in `crates/shz-oracle/src/` with threshold PQ recovery keys and epoch-superseding emergency revocation decoupled from exact `next_sequence`.

---

### Summary of Medium & Low Findings

| ID | Sev | Branch | Summary & Location |
| --- | --- | --- | --- |
| **PQ-M01** | Med | #49 | **WASM provenance mismatch & local path leak:** Checked-in `ui/venue/sign-pq.wasm` (254,585 B, SHA-256 `866f5ab8...`) disagrees with `README.md:87` (254,358 B) and `browser-chromium-windows.json` (`ba6caa95...`), leaks local Windows build paths (`C:\Users\<USER>\Documents\Codex\...`), omits `{ cache: 'no-store' }` (`pq_signer.js:84`), and is never built or hash-checked in CI. |
| **PQ-M02** | Med | #49 | **Silent 256 KiB HTTP truncation & non-atomic `/api/signatures`:** `shz-venue/src/http.rs:74` clamps `Content-Length` with `cl.min(256*1024)` instead of returning `413` (>=5 `256s` envelopes silently truncate); `core.rs:1055-1120` partially mutates `pending` before failing on later items. |
| **PQ-M03** | Med | #49 | **SHRINCS state edge bugs (`shrincs_state.rs:65-94, 135, 162, 184`):** `budget + 1` wraps/panics at `u64::MAX` (depth-64 balanced tree); raw secret key fed directly into HMAC without replica ID domain separation; `open()` skips lagging-replica catch-up; `create()` omits dir `fsync`. |
| **PQ-M04** | Med | #49 | **Windows `curl.exe` CWD hijack & 0-skew clock check:** `near_bond.rs:263-268, 383`, `http.rs:617`, `bonded.rs:228-230` invoke unqualified `curl.exe` (CWD search on Windows) and reject NEAR blocks 1 µs ahead of local wall clock. |
| **PQ-M05** | Med | #49 | **Bitcoin L1/DLC/reserve gaps:** `hash_dlc::cooperative_net` (`:492-539`) burns sum of all $N$ `fee_reserve_sats` with no refund; `Compiled::build` allows `refund_height == maturity + 1`; `settlement.rs:289-305` `shares_key()` returns empty for `Scheme::P2mr`; `pq_channel.rs` rejects single-funded channels and all-zero seeds. |
| **PQ-M06** | Med | #49 | **Global browser key exposure & journal gaps:** `ui/venue/venue.js:577` exposes `window.__shz = st` (live BIP340 secret key + unlocked SLH-DSA WASM signer); pre-PQ wallet links live only in `venue.jsonl`; `shz-pq-oracle-member vote-bonded` persists no NEAR min-height checkpoint. |
| **PQ-M07** | Med | #45/#47 | **Channel `SigningFence` & `shz-pq-signatures` crash-durability:** `signing_fence.rs:178-184` writes directly to final path (mid-write crash permanently bricks channel) and fails unconditionally on Windows; PR #47 `journal.rs:35-40` omits parent-dir `fsync` on creation (power-loss OTS slot-0 reuse risk). |
| **PQ-M08** | Med | #45/#47 | **`shz-hdc` sub-dust CETs & `shz-utxoref::pq` exposure undercounting:** `shz-hdc/src/lib.rs:756-764` emits sub-dust (`1..329` sat) outputs rejected by standard mempools; `shz-utxoref/src/pq.rs:49-61, 137-150` misses bare multisig, drops `Exposed`/`known_spend` on `Other`/`WitnessV2Candidate` due to match-arm ordering, and does not propagate reuse across identical `script_pubkey`s. |
| **PQ-M09** | Med | #45/#47 | **`shz-pq` unbounded serde + `pqb_worker.py` ELF execution:** Missing `OracleCertificate::from_wire` and unbounded `serde::Deserialize` `Vec`s (`shz-pq/src/{crypto,intent,oracle}.rs`); `pqb_worker.py` executes un-rebuilt third-party `sxlab`/`t03lab` ELFs without pre-exec SHA-256 assertion or OS network sandboxing. |
| **PQ-M10** | Med | #48/#50/#51 | **PQSB plaintext `/tmp` keys, uncompiled Metal kernel, `DeliveryStore` theft loop:** `accelerated_nonce.py:62-69` writes plaintext secret scalars to `/tmp/pqsb-nonce-job-*/job.bin` every batch and `nonce_search.cu`/`worker.mm` never scrub RAM/VRAM; `nonce.metal:65-75` is uncompiled and lacks an `at >= count` bounds guard; `reserve_delivery.py:281-320` loops infinitely on double-spend theft without calling `gettxout`, mutates `first_audience` before validation, and `custody.py:288-294` has a `status()` TOCTOU race. |
| **PQ-M11** | Med | #48/#50/#51 | **PQSB capital model, kernel limits & CI toolchain:** `pqsb_02/capital.py` reports finite inventory when `utilization >= 1` (unstable queue); `nonce_search.cu` hardcodes input 0, caps outputs at 247 B, and has an off-by-8 offset validation (`- 41` vs `- 49`); `shz-pqsb-02.yml:83-89` downloads Lean 4.19.0 without SHA-256 check and only greps `sorryAx` (missing custom axioms/`ofReduceBool`). |
| **PQ-M12** | Med | #46 | **WARP/Arc metadata & domain-sep issues:** `warp.rs:54` mislabels `Shake128` as `keccak`; `Blake3CRH`/`Blake3TwoToOneCRH` lack explicit `0x00`/`0x01` leaf/internal separators; `Span::id()` hashes `serde_json::to_vec`; WARP merge redundantly re-proves 2 fresh batches per merge node. |
| **PQ-M13** | Med | #38 | **Hash-DLC-01 Merkle malleability & uncompiled Lean:** `template_tree.py:33` duplicates trailing odd nodes (CVE-2012-2459 malleability); `HashDLC.lean` is uncompiled, tautological, and `RECEIPT.json` covers only 7 of 30 files. |
| **PQ-L01..L08** | Low | All | Windows Python portability failures (`os.killpg`, `import resource`, CRLF blob check, unclosed SQLite handles in `pq_migration`/`pq_proof_runtime`/`custody.py`); `near_bond` `stage_deposit()` never refunded; `shz-hdc` non-participating hashlock slot `wtxid` malleability; `probe.cpp` executes `SRA`/`SRAI` as logical shifts; `evidence/pq/validation/summary.json` has 2 stale hashes after `d9c9738`; `shz-pq` ML-DSA secret key not zeroized on drop; `run_shrincs.py` omits `--no-replace-objects`; `pqsb-02` allows `lock_height > tip_height` (burning one-use key on non-final tx); `shz-pq-signatures.yml` mixes Rust `1.96.1` and `1.99.0` and never runs Lean checks in CI. |

---

## 5. Docs, Receipts & Formal Proofs Audit

- **Overall transparency is high:** `SHZ_PQ_05_PROOFS.md` honestly discloses classical Nova vs 116-bit hash-based Spartan-WHIR, signal-9 OOM failures on `rows-8`, 3/5 failing upstream `leanvm_m0` tests, and missing upstream license on `ethereum/spartan-whir`. `shz_arc_01` honestly discloses `prover_kernel_executed: false` on `cuda_smoke.py` and plaintext full-opening deciders.
- **Concrete doc/receipt contradictions requiring correction:**
  1. `docs/SHZ_PQ_04_HDC.md:54,60` claims branch binding prevents payout redirection—**refuted by PQ-C01**.
  2. `research/shz_pq_signatures/README.md:21` claims consumed sequences are rejected before envelope storage—**refuted by PQ-H04** for option/spot and rejected perp envelopes.
  3. `research/shz_pq_signatures/README.md:87` (`254,358 B`) and `receipts/browser-chromium-windows.json` (`ba6caa95...`) disagree with checked-in `ui/venue/sign-pq.wasm` (`254,585 B`, `866f5ab8...`, leaking local build paths)—**PQ-M01**.
  4. `research/shz_arc_01/runtime/src/warp.rs:54` labels the sponge `keccak` while using `spongefish::StdHash = Shake128`—**PQ-M12**.
  5. `evidence/pq/validation/summary.json` retains 2 stale hashes (`nova_row.rs`, `measure_nova.py`) from before `d9c9738`.
- **Lean 4 formal models (10 files total):**
  - The 7 files in PR #49 (`research/shz_pq_signatures/formal/*.lean`), `LegacyBoundary.lean` (PR #50), and `Reserve.lean` (PR #51) all compile cleanly on Lean 4.19.0 with zero `sorry` and zero custom `axiom`s (`OracleQuorum.lean` uses `native_decide`).
  - However, **all are abstract state-machine/arithmetic lemmas disconnected from Rust/Go/NEAR/Bitcoin Script**—none catch the real implementation defects (**PQ-C02**, **PQ-C07**, **PQ-H04**, **PQ-H06**, **PQ-M03**), and PR #49's Lean suite is not wired into CI. `hash-dlc-01/HashDLC.lean` (PR #38) is uncompiled and tautological.

---

## 6. Recommended Consolidation & Remediation Roadmap

1. **Choose ONE canonical production PQ track (`research/shz-pq-signatures`, PR #49) and fix its blockers before merging:**
   - Fix **PQ-C02** (cover `collateral_withdraw`, `settlement_signature`, `option_transfer`, `agent_grant_*`; default `--pq-desk-orders`/`--pq-settlement` ON for enrolled deployments).
   - Fix **PQ-C03** (eliminate `autoSign()` blind signing via local tagged-digest recomputation; reorder `wallet.js` policy checks; remove `window.__shz`).
   - Fix **PQ-H04** (pre-flight validate sequence/expiry/BIP340/structure before WAL append).
   - Fix **PQ-M01 / PQ-M02** (deterministic `--remap-path-prefix` WASM CI build matching `sign-pq.wasm`, `413` on oversized HTTP bodies, atomic `/api/signatures`).
   - Fix **PQ-H05** (NEAR `minimum_challenge_blocks`, strict `Mark::parse` gas-bounded below 200 TGas, cryptographic `bonded.rs` journal replay, `withdraw` prepaid-gas guard, locked-account/solvency check, and add price-deviation slashing parity).
   - Fix **PQ-H06 / PQ-M03** (atomic SHRIMPS journal + lagging-replica catch-up; SHRINCS `u64::MAX` guard + replica-domain MAC).
   - Port the useful exposure inventory from PR #45's `crates/shz-utxoref/src/pq.rs` **after** fixing **PQ-M08** (bare multisig, match-arm ordering, cross-UTXO reuse propagation).
2. **Quarantine & repair experimental Bitcoin L1 / compact-signature / proof research branches:**
   - **PR #45 (`feat/shz-pq-01-06`) & PR #47 (`shz-pq-07-compact-signatures`):** Fix **PQ-C01** (`OP_CODESEPARATOR` in `shz-hdc`) and **PQ-H01** (add randomizer $R$ in Winternitz signing) + **PQ-M07** (atomic `SigningFence` + dir `fsync`). Rename PR #47's crate from `shz-pq-signatures` to `shz-pq-compact-lab` to eliminate the hard collision with PR #49, and decide whether `shz-pq` (ML-DSA-65) is folded into PR #49's `shz-pq-signatures` rather than maintaining two hybrid crates.
   - **PR #46 (`shz-arc-01-pq-mode`):** Fix **PQ-C04** (`pre.keys == end.keys` duplicate-wire assertion) immediately; re-parameterize (**PQ-C05**, $N \ge 2^{21}$, $t \ge 256$, accurate `PARAMETER_TAG`) and keep strictly research-gated until a succinct ZK terminal decider exists. Rename binary/crate to avoid colliding with `crates/shz-proof-runtime`.
   - **PR #48 / #50 / #51 (`pqsb-*`):** Merge #50 and #51 into a single research branch; fix **PQ-C07** (native Rust verification of $\mu$, `SIGHASH_ALL`, script/pool, standardness, v2 `Statement::digest`), **PQ-H07** (CPFP/anchor + full sweep), **PQ-H09/H10/H11** (`LegacyVerifier` chain binding, per-commitment overlap index, liquidation independent-exit fallback), **PQ-M10** (pipe-fed worker eliminating `/tmp` key writes + VRAM scrub + Metal bounds check), and keep strictly regtest/bounded-research gated due to **PQ-C06**.
3. **Archive / close superseded branches:**
   - **PR #38 (`research/hash-dlc-01`):** Archive as superseded by PR #45/#49 (preserving only the oracle-operator durable lock + BFT consensus requirement for future Rust member hardening).
   - **PR #37 (`research/crr-oracle-agility`):** Close as test-only prototype; fold real multi-suite rotation and threshold PQ recovery into `crates/shz-oracle/src/` alongside PR #49's `pq_quorum`.
