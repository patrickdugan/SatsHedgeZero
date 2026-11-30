# SHZ-MVP-02: Funded autonomous clearing

Base: a852b320f0a9940b6ba23607537f4e4192197979. Testnet/regtest only. This branch is an engineering candidate, not a live rollout. No fund transfers, remote hosts, oracle shares or credentials accessed. Do not enable funded Lightning settlement from these changes alone.

## Gate ledger

| Gate | Implemented here | Remaining exit evidence |
|---|---|---|
| A | Optional external startup pin for both WALs; checkpoint in status, fail on missing files/forged tips, valid-prefix regression | Independent authenticated monotonic checkpoint writer; rollback of whole venue and external service; real filesystem faults; never assume same directory check proves independent failure domain |
| B | Clamp newly emitted venue marks to configured Standard visibility floor; early-window boundary regression | All mark producers must adopt rule; replay legacy journals without reinterpretation; measure actual arrival/publication delays on independent sites |
| C | LDK adapter version 2 persists exact sequence + clearing digest before sending; rejects stale, overlapping, substituted batch; OS entropy; model forbids abort after start | Actual venue integration and force-close/partial recovery; reserve obligations outside rollbackable storage; explicit router commit acknowledgement before next sequence |
| D | Existing LDK regtest path hardened; real evidence remains separate from venue's simulated adapter | Remote owner/monitor protocol, real LDK node lifecycle and authenticated monitor attestation, independently pinned monitor heads, connect commit to venue only after C exit |
| E | Exact-integer bounded preflight model reserves gross outgoing value, fees, refund-loss reserve, per-lane capacity and horizon | Connect authenticated channel/UTXO liquidity; physically fund testnet clearing pool; reserve concurrently across batches |
| F | Reference model rejects reorg/refund-horizon admission and quarantines uncertain payments; new regtest mutation controls | Real Core reorg, force-close, refund-vs-CET/settlement race and process kill; recover with pinned chain state |
| G | Federation deployment acceptance below | Separate hosts and operators, independent network paths, ceremony, signer storage anti-rollback, signed observations |
| H | Campaign receipt contract below | 24 h actual funded Testnet4, independent agents, stop conditions |
| I | Measurement definitions below | Run and publish raw receipts with reproducible aggregation, confidence intervals |
| J | External review scope below | Independent auditor, reproduced attacks, fixes and explicit sign-off |

## A: recovery procedure

On a quiescent verified staging instance, read `GET /api/status` field `journal_checkpoint`. Verify and retain its two minimum tips in independent trusted storage; use a separately mounted/managed path, not the venue data volume. Capture after all durable obligations are flushed. Start with `--journal-pin /independent/shz/pin.json` in addition to the original arguments. Legacy mode without this flag stays available for existing demo workflows. Missing or malformed pins and missing journal files in pinned mode fail startup. A valid older pin detects rollback only past that pin. Do not automatically overwrite the pin with an older snapshot or accept unauthenticated public HTTP as its trust root.

The fee ledger is repaired from recorded router acknowledgements at startup, then reconciled. Errors during normal perp fee accrual/resolution latch a local fault; restart and reconcile before resuming. The broader venue metadata journal, option/spot fees, signer state, LDK state and checkpoint writer require independent durability work. Recovered fee accrual timestamps use recovery time when a commit record is missing.

## B: replay compatibility

Historical Mark events retain their original release fields. New venue ingestion uses the configured floor. A general router-wide enforcement change would require versioned replay rules, because previously recorded early fills must not disappear on replay. Measure the actual mark release clock separately; source slot timestamps alone do not prove a realized 200 ms advantage.

## C/D: settlement boundary

The existing venue remains simulated. An integration must persist Prepare(sequence, batch digest, clearing digest, exact rows, reserved collateral, chain checkpoint, policy) and durably lock all obligations before any LDK send. Once external settlement starts, ordinary timeout abort is prohibited. On failure or restart, reconcile each lane from both persisted monitors and authenticated payment records. Pending/ambiguous/closed lane -> quarantine; no acknowledgement. Release reservations only after durable router resolution plus reconciled external balances. Require independent monitor signer and source of truth, not venue-owned simulated peer/monitor keys.

Adapter V2 refuses automatic legacy state migration; first reconcile old state against both channel monitors and router journal on an isolated copy. Never discard a state file to reset a live channel. Batch completion in the adapter means every lane moved, not the router committed; integration must enforce that separate fence. A whole-volume rollback and arbitrary state edits are still outside this local adapter's guarantees. Secret salt storage requires restricted permissions.

## E/F: model and adversarial exits

`node research/shz_mvp02/settlement_model.mjs` executes a finite three-lane state exploration and negative controls. The isolate result is {"states":45,"accepted":149,"rejected":706,"committed":1,"aborted":1,"negativeControls":17}. The abstraction models monitor evidence as booleans and does not prove cryptographic or Bitcoin validity. Gross outgoing obligations are reserved without counting pending incoming payments. Fee and refund-loss reserves must be sized from the authenticated worst-case obligation, never from demo credit.

Live drills: kill venue and account processes before send, after send before persist, after one lane completes and before ledger commit; close a channel during each phase; reorg collateral deposit and rollover, attempt CLTV refund before/at maturity, race refund with settlement, reject stale block hash and proof. Check no double pay, no premature release, no orphaned realized PnL; all UTXOs, monitor records and ledger obligations reconcile. Funding and authorization must remain testnet only.

## G: independent FROST qualification

Use five separate operators/hosts with a distinct signing key roster; DKG transcript and proof of possession; per-member independently validated source packets and persistent decision locks. Verify 3-of-5 packet signing and the actual 4-of-5 DLC decision lock policy separately; exercise two unavailable members, equivocation, stale clock, rolled-back lock/nonce state, withheld inputs and corrupted observations. Do not describe 3-of-5 as tolerating two outages for a four-lock decision. No shares in CI or repository. Publish public group/roster fingerprints, software hashes, network diversity evidence and signed redacted receipts only. No deployment credentials supplied to this branch.

## H/I: 24-hour funded testnet acceptance

Only after A–G exits. Dedicated capped Testnet4 wallet, fixed BTC collateral caps, zero demo assets and no mainnet keys. Two or more independently operated agents; start with standard zero-fee inverse BTC perpetual only. Require start/end chain checkpoints, deposit and withdrawal txids, actual channel funding outpoints, independently signed monitor heads, full batch sequence/digest/phase history, per-lane payment IDs and hashes, raw latency events and fee evidence, fault logs, price provenance, and operator spend receipts. Reconcile exact integer sats at each epoch and at final close.

Stop trading if any unpinned journal, missing or stale source, reorg, invalid signature, unresolved payment, over-reserved lane, lost monitor, duplicate obligation, unknown clearing deficit or unexplained sat discrepancy occurs. Preserve raw logs. Never substitute a simulated or replayed receipt for live funds.

Report admission/ack/prepared/first payment/last persisted monitor/commit/withdrawal latency p50/p95/p99 with sample counts, payment retries and failure reasons, realized PnL vs chain delta, peak gross reserved liquidity vs peak net liquidity, capital utilization, shortfall, refunds and operator fees. Separate local/remote and simulated/live. Verify full campaign duration and record host/network configuration.

## J: external audit packet

Pin exact commit, lockfile, all proof/verifying key hashes and accepted statement schema. Supply FROST ceremony and threat model, nonce lifecycle, BIP340/327/341 vectors, signed replay fixtures, WAL fault tests, exact V3 waterfall, maximum loss and rounding invariants, clearing fund assets and liabilities, refund/reorg timing assumptions, agent grant scope, UI signing prompts, and all known trust gaps. Full BitVM3 verifier enforcement remains a separate gate, as do HASH-DLC and post-quantum research branches. Request written review and repeat against fixed commit. No mainnet claims or paid priority before qualification and appropriate counsel.

## Verification status

The bounded model ran in an ECMAScript isolate. Rust compilation, Clippy, new regression tests and physical Core/LDK qualification are pending hosted CI at creation. No live deployment or independent chain query. Keep this PR draft until those gates and deployment migration are reviewed.

## Operator tools

See [ops/mvp02](../ops/mvp02/README.md) for the independent, monotonic checkpoint publisher (both WAL frame chains verified; snapshot and external destination trust still operational) and the full-day campaign receipt structural/arithmetic validator. The latter passed 13 isolate negative controls. Neither replaces chain/monitor signature verification. Python unit tests and Node CLI replay remain CI gates.
