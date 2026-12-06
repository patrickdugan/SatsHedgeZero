# PQ-DLC-01 Execution Results & Verification Report

Base commit: `d2923806d71403406e1c6b3ddecc4761ff11a0a6` on branch `research/pq-dlc-01-oracle-policy`.  
Pinned EspressoSystems/PQSB upstream commit: `944bc932151ea61bfd4774b6855a36a2b96b62bb` (verified via `git archive` against 63 Git blob objects; manifest SHA-256 `0a01eb689e9bdadfded76911addeb1ac7428b306b14d0cb9438957f364db93e1`).  
Existing `research/pqsb_01` and `research/pqsb_02` modules remain unchanged.

## Precise Trust Model & Scope

- **Trusted single-custody service, NOT a trustless DLC.** A single entity holding a funding pool's one-time PQSB openings and ECDSA co-signature key can bypass off-chain policy and sign an arbitrary transaction; off-chain 3-of-4 SLH-DSA-SHA2-128s oracle approvals (23,568 bytes) do not constrain an arbitrary custodian on-chain.
- **On-chain spending authority** is the PQSB P2WSH witness (level 64 smoke preset: `N=79, h=9, c=4`, cutoff `120` arrangements — **not production secure**).
- **Quorum safety** (`n=4, t=3`) relies on at most one equivocating oracle and persistent single-outcome signing by honest oracles; oracle anti-equivocation storage and external event feeds are outside this prototype.
- **Durability fence**: The independent SQLite fence enforces monotonic claim-before-sign and persists across reorgs and vault-only rollbacks; production deployment requires an independently retained rollback domain.
- **No live keys, no mainnet/testnet, zero cloud spend, no persisted source secrets, and zero multi-disclosure from any pool.**

## 1. Policy, Real Registry/Fence, and PQ-DLC-02 Unit Tests

Executed under Python `3.12.3` with OpenSSL `3.6.3 9 Jun 2026` (`SLH-DSA-SHA2-128s`, 7,856-byte signatures):

- **16 / 16 passed** in `5.302 s` (`receipts/unit_tests.json`):
  - 7 policy tests (`test_policy.py`): all 8 valid outcome/quorum combinations, settlement/refund height windows, invalid/corrupted SLH-DSA approvals, contract/funding binding, terms validation, mock registry interface, and quorum intersection.
  - 4 real PQSB-01/02 `Registry` + `IndependentFence` integration tests (`test_registry_integration.py`): claim/reorg/exact replay + stale-vault rollback rejection, early/post-expiry refund, crash-burns-claim, and concurrent conflicting-quorum race (`ThreadPoolExecutor`).
  - 5 PQ-DLC-02 unit tests (`test_pq_dlc_02.py`): `refund_budget.py` baseline assertions, shared-verifier opcode/byte checks (`<= 201` ops, `<= 3,600` bytes), disjoint pool guard, >25-bit advantage dominance over naive duplication, and exact satoshi conversion.
- Cross-checked all three unsigned templates (`A`, `B`, `refund`) against pinned `qsb2.tx.parse_tx` and `validate_frozen_template`.

## 2. Live Private Bitcoin Core 31.1 Regtest Execution (`receipts/regtest_live.json`)

Executed on isolated stock Bitcoin Core `/Satoshi:31.1.0/` (`bitcoind` SHA-256 `986e63b3c8770f08d0059820ad3dd085d1ab9e1bea23946c243f858a06888a08`, `-networkactive=0 -connect=0 -dnsseed=0 -discover=0`, 0 peers) and `libbitcoinconsensus` `qsb_verify` (SHA-256 `e4b169403f1e347267666602111cdffa078fde5d49adc4ef95eac2a5a9c042d5`), total wall time **`17.372 s`**:

- **Pool hygiene**: 12 fresh level-64 pools generated (`4` funding + `8` distinct P2WSH recipients), 12 distinct pool IDs, 12 distinct script hashes, **948 / 948 pairwise disjoint commitments**. Zero source secret material persisted.
- **BIP 143 digest parity**: `256` deterministic public vectors × `10` hash contexts = `2,560` exact comparisons passed.
- **Pre-claim negative controls (12/12 rejected with `fence.claimed == False`)**: settlement before maturity, refund before maturity, 2-of-4 quorum, duplicate oracle index, 1-bit corrupted SLH-DSA signature, wrong-outcome signatures, early refund at maturity, mismatched contract binding, early refund at `expiry - 1` (`119`), settlement A at expiry (`120`), settlement B at expiry (`120`), and refund with non-empty approvals.
- **Contract terms**: `100,000` sats confirmed funding input, `2,500` sats fee, maturity `115`, expiry `120`, `A = (90,000, 7,500)`, `B = (7,500, 90,000)`, `refund = (48,750, 48,750)`, `VaultBinding.deployment = terms.contract_id`.

| Scenario | Quorum | Trials / Search (s) | Rate (trials/s) | vSize / Fee (sats) | Payouts A / B (sats) | Final Txid | Reorg + Identical Replay | Mutations Rejected |
|---|---:|---:|---:|---:|---:|---|---|---:|
| `outcome_A` | `(0,1,2)` | `79,963` / `0.235 s` | `340,262` | `1,159` / `2,500` | `90,000` / `7,500` | `6cd6b0d4...757a2239` | Pass (new block, 1 signer call) | `7/7` |
| `outcome_B` | `(0,2,3)` | `100,335` / `0.298 s` | `337,160` | `1,159` / `2,500` | `7,500` / `90,000` | `2dcb7a7b...01915afb` | Pass (new block, 1 signer call) | `7/7` |
| `refund` | `()` | `69,300` / `0.209 s` | `331,552` | `1,159` / `2,500` | `48,750` / `48,750` | `88b1feb2...1fa25ed` | Pass (+ `non-final` at `h=119`) | `7/7` |
| `crash_after_claim` | `(1,2,3)` | injected crash | — | — | unspent (`100,000`) | — | Burned claim blocks B & post-expiry refund | — |

Key checks verified across all 3 spend scenarios:
- `validate_adapter` accepted model, `libbitcoinconsensus`, zero relay errors, `120 <= 120` arrangements, exact frozen template with sole 32-byte zero-value `OP_RETURN` nonce addition.
- Stale pre-claim vault DB snapshot rejected (`rollback` / `reserved`) against independent fence.
- All 7 `mutate_spend` controls (with repaired ECDSA co-signature) rejected by both model and `libbitcoinconsensus` (and Core mempool for payment/nonce mutations).
- After `invalidateblock`, `observe_reorg()` preserved `fence.claimed == True`, competing outcomes and refund were rejected, reopened registry/fence returned byte-identical cached transactions (`signer_calls == 1`), and transactions re-confirmed in distinct blocks with exact P2WSH UTXO payouts and `2,500`-sat fee conservation.
- For `refund`, temporarily invalidating tip to `119` (`expiry - 1`) verified Bitcoin Core mempool rejects the signed `nLockTime=120` transaction as `non-final` without generating any second witness.

## 3. Lean 4 Formal Checks (`formal/OraclePolicy.lean`, `receipts/lean-4.19-wsl.txt`)

Checked with `Lean (version 4.19.0, x86_64-unknown-linux-gnu, commit 6caaee842e94, Release)` (executable SHA-256 `92c3d35b5bfaa5e0fea413a775d504cf46cd95e1345df61c2274f76779e7e023`). **16 theorems verified, zero `sorryAx`**, conditional on trusted verifier and monotone fence (no cryptographic proof claim):

- **Quorum intersection & availability**: `quorum_intersection_ge_two`, `quorum_intersection_has_honest`, `quorum_available_with_one_offline`, `no_conflicting_valid_certificates`.
- **Contract terms, disjoint windows & conservation**: `example_contract_valid`, `settlement_refund_windows_disjoint`, `admissible_height_satisfies_locktime`.
- **Immutable choice, replay, crash burn & conservation**: `immutable_settlement_choice`, `immutable_outcome_and_payouts`, `at_most_one_distinct_artifact`, `identical_replay_bytes`, `reorg_keeps_fence`, `crash_after_claim_blocks_alternative_decision`, `crash_without_artifact_cannot_release`, `cached_artifact_verified_and_conserved`, `exposed_artifact_verified_and_conserved`.
- **Axioms used**: standard Lean kernel axioms only (`propext`, `Quot.sound`, and `Classical.choice` only on `quorum_available_with_one_offline`; `reorg_keeps_fence` uses zero axioms).

## 4. PQ-DLC-02 Shared Verification Machinery Summary

See [`PQ_DLC_02_REPORT.md`](PQ_DLC_02_REPORT.md) and [`receipts/pq_dlc_02_study.json`](receipts/pq_dlc_02_study.json).

- Reproduced `refund_budget.py` verbatim (`50/4/2` at 98 ops -> `log2(W/mu) = 21.1537` bits; `99/8/5` at 201 ops -> `49.4033` bits) and verified the old-model opcode formula against pinned `qsb2.p2wsh_pins.script_of` across 13 layouts plus a compiled 201-op naive dual-branch script.
- Sharing the **complete** pick/pin/cleanup/gate machinery (branching only over disjoint commitment pushes, CLTV, and distinct co-signature pubkeys) cuts dual-branch overhead from `~103` ops down to **`+7` ops (altstack)** or **`+6` ops (front-loaded cosig)**:
  - Standard-relayable (`<= 201` ops, `<= 3,600` bytes): `74/8/6` (`201` ops, `3,474` bytes, `47.0588` bits) and `76/8/6` (`201` ops, `3,558` bytes, `47.4131` bits) — **+26.26 bits (~80,000,000× speedup)** over naive duplication, within `1.99` bits of the single-branch 201-op ceiling.
  - At strict 80.09-bit classical target (`67/9/4`, `201` ops, `3,178` bytes, empirical `f=0.9326`), expected work drops from `>= 12.3 years` (naive duplication) to **`15.07 s`** at the borrowed 1.335 G/s rate (`4.97 s` at 4.05 G/s).
  - Asymmetric `OP_0` dead-slot padding (`85/67` at `h=8, c=5`, `201` ops, `3,571` bytes) trades settlement vs refund pool size inside 3,600 bytes at zero extra opcodes.
- Live Bitcoin Core 31.1 regtest + `qsb_verify` validated **both** `OP_IF` settlement and `OP_ELSE` CLTV refund paths for symmetric (`74/74`, `h=8, c=6`) and asymmetric `OP_0`-padded (`85/67`, `h=8, c=5`) dual-pool scripts across 8 fresh disjoint pools (zero multi-disclosure), including negative controls for cross-branch selector flip, payout mutation with repaired cosig, and pre-expiry CLTV rejection.

## 5. Bring-Up Failures Recorded

1. **OpenSSL / Python PATH collision**: Prepending an external OpenSSL 3.6.3 `bin/` directory ahead of `/usr/bin` initially shadowed system `python3` with a build lacking `_sqlite3`, failing `test_registry_integration.py` with `ModuleNotFoundError: No module named '_sqlite3'`. Resolved cleanly by symlinking only `openssl` into an isolated bin directory (implemented automatically by `--openssl` in `run_regtest.py`).
2. **Decimal JSON-RPC serialization**: Passing a `Decimal` directly to `qsb2.check.Node.call("sendtoaddress", ...)` failed stdlib `json.dumps`; fixed by formatting exact 8-decimal BTC strings (`"0.00100000"`).
3. **Asymmetric `h=8, c=6` opcode cap**: Initial PQ-DLC-02 live config `(82, 66, h=8, c=6)` tripped `assert counted_ops <= 201` (`205 > 201`), confirming that `h=8, c=6` already saturates 201 ops symmetrically at `74/74` (`3,474` bytes), while `h=8, c=5` is the configuration where asymmetric `OP_0` padding reaches `(85, 67)` at `201` ops and `3,571` bytes.

## 6. Exact Rerun Commands

From the repository root (POSIX host / WSL with Python 3.12+, OpenSSL >= 3.5, Lean 4.19.0, stock Bitcoin Core 31.1 `bitcoind`, `qsb_verify`, and pinned Espresso `PQSB` at `944bc932151ea61bfd4774b6855a36a2b96b62bb`):

```bash
# 1. Unit tests (7 policy + 4 real registry/fence + 5 PQ-DLC-02) and refund_budget baseline
python3 -m unittest discover -s research/pq_dlc_01 -p 'test_*.py' -v
python3 research/pq_dlc_01/refund_budget.py

# 2. Live private Bitcoin Core 31.1 regtest harness (PQ-DLC-01)
python3 research/pq_dlc_01/run_regtest.py \
  --source /path/to/PQSB \
  --bitcoind /path/to/bitcoin-31.1/bin/bitcoind \
  --verifier /path/to/qsb_verify \
  --openssl /path/to/openssl-3.5+ \
  --receipt /tmp/pq_dlc_01_regtest.json

# 3. Lean 4.19.0 formal checks
(cd research/pq_dlc_01/formal && lean OraclePolicy.lean)

# 4. PQ-DLC-02 shared verification study + live dual-pool regtest validation
python3 research/pq_dlc_01/pq_dlc_02_study.py \
  --source /path/to/PQSB \
  --bitcoind /path/to/bitcoin-31.1/bin/bitcoind \
  --verifier /path/to/qsb_verify \
  --samples 5000 \
  --receipt /tmp/pq_dlc_02_study.json
```
