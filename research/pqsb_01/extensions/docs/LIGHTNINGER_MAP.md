# PQSB integration map for Lightninger

Inspected on 2026-12-05. Paths in the tables are relative to `patrickdugan/SatsHedgeZero`. The repository identifies its product as Lightninger in `docs/ARCHITECTURE.md`.

## Repository and branch pins

| Role | Branch or source | Exact commit | Local inspection path |
| --- | --- | --- | --- |
| Lightninger main | `main` | `c9f6e934c8194ad34aa30d41d6b9a2a271b5dd49` | `/workspace/scratch/27fec483bc32/target-satshedge` |
| Existing PQSB research | `research/pqsb-01` | `274d126e3adf810108e3ee8afd91f71db33923d3` | `/workspace/scratch/27fec483bc32/target-pqsb-existing` |
| This handoff | `research/pqsb-01-lightninger-handoff` | Resolve the final handoff commit from the supplied checkout or PR; its parent baseline is the preceding row | `/workspace/scratch/27fec483bc32/pqsb-integration` |
| Espresso source | `EspressoSystems/PQSB` | `944bc932151ea61bfd4774b6855a36a2b96b62bb` | `/workspace/scratch/27fec483bc32/upstream-pqsb` |

The first two inspection worktrees were left clean. No repository `AGENTS.md` was found in the inspected target tree. Read any instructions present in Sol's eventual checkout before editing.

The existing research branch adds `.github/workflows/shz-pqsb-01.yml` and `research/pqsb_01/`; it leaves the venue and wallet paths untouched. PR [#48](https://github.com/patrickdugan/SatsHedgeZero/pull/48) is the existing draft. Its exact-head [PQSB workflow run](https://github.com/patrickdugan/SatsHedgeZero/actions/runs/47440477961) completed successfully for both `cpu-and-regtest` and `lean-kernel`. This is evidence about commit `274d126`, with later handoff validation recorded separately.

## Concurrent work and composition decision

| Existing work | Exact head inspected | Overlap relevant to Sol |
| --- | --- | --- |
| [PR #49](https://github.com/patrickdugan/SatsHedgeZero/pull/49), `research/shz-pq-signatures` | `1288a2cf65caf97a56861f004627a0277d61cfa7` | Real hybrid authorization in `crates/shz-pq-signatures`, venue PQ flags, reserve descriptors and migration planner in `crates/shz-utxoref/src/{reserve,settlement}.rs` |
| [PR #45](https://github.com/patrickdugan/SatsHedgeZero/pull/45), `feat/shz-pq-01-06` | `d9c9738b84bf29f160159dc913bab60b83b730d2` | Separate PQ migration family: `shz-pq`, `shz-hdc`, `shz-pq-channel`, a signing fence and proof runtime |
| [PR #47](https://github.com/patrickdugan/SatsHedgeZero/pull/47), `research/shz-pq-07-compact-signatures` | `65ddf2eb2707555a6a27cbab18bab01909db3827` | Builds on PR #45 and independently adds a crate also named `crates/shz-pq-signatures`, with a different few-time/stateful experiment API |
| [PR #46](https://github.com/patrickdugan/SatsHedgeZero/pull/46), `research/shz-arc-01-pq-mode` | `9a8ce1c570330dd7fc0c3c3b044b2e3c603804ae` | Clearing-proof research with its own activation boundary |

Create the reserve implementation in a new crate, **`crates/shz-pqsb`**, on a fresh branch from the final handoff commit. Keep its schema and feature distinct. This avoids the existing `shz-pq-signatures` collision while allowing later adapter work against a deliberately selected authorization branch. Sol should record the existing heads again before opening its integration PR because these branches can move.

## Exact application locations

| Responsibility | Existing location and symbols | Required integration |
| --- | --- | --- |
| Executable configuration | `crates/shz-venue/src/main.rs`, `main`, `collateral_enable` call | Add a disabled-by-default `pqsb-reserve-regtest` feature and explicit runtime configuration. Validate network and genesis before starting its worker. |
| Venue state and durable events | `crates/shz-venue/src/core.rs`, `Venue` | Add a reserve inventory/view and bounded operations. Keep one-use reservation authoritative outside the ordinary venue journal rollback domain. |
| Current collateral scripts | `crates/shz-venue/src/core/collateral.rs`, `AccountScript::new`, `ChainCfg`, `CollState` | The current account uses Taproot owner/batcher and refund paths. Add a separate direct-P2WSH reserve descriptor and adapter in `shz-pqsb`. |
| Existing settlement flow | `collateral.rs`, `settlement_package`, `settlement_signature`, `settlement_result`, `settlement_confirmed` | Preserve the current account flow. A PQSB withdrawal freezes a single-input `SIGHASH_ALL` transaction before releasing its witness. |
| Chain observations | `collateral.rs`, `watch_once`, `run`, `rpc` | A dedicated reserve observer must pin the active tip and each confirming block hash. The present collateral watcher uses height changes, which cannot identify every equal-height reorg. |
| HTTP surface | `crates/shz-venue/src/http.rs` | Expose authenticated reserve inventory and job status behind the feature. Mutation must resolve an operator/owner policy and a receiver-owned authorization policy before reserving a key. |
| Settlement daemon | `research/lightninger_dlc_batcher/src/bin/shz_batcher.rs` | Coordinate a separate reserve job with an immutable parent and controlled fee child. The current batcher is written in Rust. |
| Batcher deployment | `ops/shz-batcher/README.md`, `shz-batcher.service`, `drill_regtest.sh` | Add explicit private-regtest drill commands and independent fence configuration. |
| Existing durable authority pattern | `crates/shz-ldk/src/durable_capability.rs`, `docs/SHZ_DURABLE_AGENT_AUTHORITY.md` | Reuse the claim/checkpoint contract and ambiguous-outcome reasoning where suitable. Preserve the distinction between payment authority and a one-use PQSB pool. |
| Frontend | `ui/venue/collateral.js`, `settle.js`, `venue.js`, `settings.js` | Show reserve state, profile, chain, funding outpoint, frozen fee, disclosure state and confirmation anchor. Separate an unavailable reserve from spendable credit. |
| Python SDK | `sdk/python/lightninger/client.py`, `encoding.py` | Add versioned request/response support and decimal-string satoshi parsing. |
| TypeScript SDK | `sdk/ts/src/client.ts`, `encoding.ts`, `index.ts` | Add the same API with bigint-safe amounts and fixed canonical vectors. |
| Existing regression jobs | `.github/workflows/shz-rust-ci.yml`, `shz-ldk-settlement-regtest.yml`, `shz-lncap-recovery-regtest.yml` | Keep existing gates; add a feature-on reserve drill and a feature-off build. |

Pinned source links: [venue entry point](https://github.com/patrickdugan/SatsHedgeZero/blob/c9f6e934c8194ad34aa30d41d6b9a2a271b5dd49/crates/shz-venue/src/main.rs), [collateral](https://github.com/patrickdugan/SatsHedgeZero/blob/c9f6e934c8194ad34aa30d41d6b9a2a271b5dd49/crates/shz-venue/src/core/collateral.rs), [batcher](https://github.com/patrickdugan/SatsHedgeZero/blob/c9f6e934c8194ad34aa30d41d6b9a2a271b5dd49/research/lightninger_dlc_batcher/src/bin/shz_batcher.rs).

## Existing research components to reuse

| Existing component | Concrete role | Boundary |
| --- | --- | --- |
| `research/pqsb_01/pinned_source.py`, `sources.json` | Extract and verify the exact upstream Git tree | A mutable Python worktree must not silently replace the reviewed source. |
| `nonce_reference.py`, `nonce_search.cu`, `accelerated_nonce.py`, `run_accelerated.py` | Random 32-byte `OP_RETURN` nonce search and independent CPU verification of candidates | The upstream locktime/sequence benchmark and this random nonce experiment have different candidate distributions and traffic. |
| `kernel_parity.py`, `run_reference.py`, `run_upstream.py` | Hash, transaction and Core verification checks | Run receipts identify hardware, binaries, profile and exact source. |
| `selection_conformance.py`, `formal_audit.py`, `formal_review.md` | Finite selector checks and Lean assumption audit | The base work does not establish an end-to-end theorem for the serialized Bitcoin script. |
| `parameter_frontier.py`, `parameter_frontier.md` | Parameter scan under Script limits and modeled arrangement cutoffs | A sample acceptance fraction supplies a conditional estimate; it is not a guaranteed signing latency. |
| `custody.py`, `test_custody.py` | Persistent claim, seal, exposure and cached replay with an independent fence | The local SQLite fence models a separate rollback domain. Restoring all copies defeats that assumption. |
| `run_custody_regtest.py`, `test_custody_adapter.py` | Exact template, funding binding, witness validation, one-input spend and independent arrangement recount | Its original temporary fixture retains no production wallet secrets. |
| `reserve_delivery.py`, `test_reserve_delivery.py` in this handoff | Persistent outbox, ambiguous send recovery, exact-byte retransmission and block-hash confirmation state | Private-regtest node observer with an explicit ancestry-scan bound. No signer callback exists in delivery/reconciliation. |
| `run_delivery_regtest.py` in this handoff | Real Core acceptance with a deliberately lost response, same-height reorg, CPFP and a fresh-pool second spend | Ephemeral plaintext secrets are written with mode `0600` for this controlled test only. |

The focused delivery suite executed 18 tests successfully during this work. The parent session also ran the genuine delivery fixture: one accepted send lost its reply, reopening found it in the mempool, a block at height 112 was replaced at the same height, and the original bytes later confirmed. Its CPFP example used a 1,147-vB parent, a 110-vB child and fees of 2,000 plus 6,000 satoshis, giving a floor rate of 6,364 sat/kvB. A second distinct pool was restored from its private test file and spent into an 88,000-satoshi reserve. Each used pool invoked its signer once. The receipt belongs to the handoff's `research/pqsb_01/receipts/` directory and is the authoritative record for the run.

## Runtime gaps the integration must close

**Key persistence begins before a funding address leaves the service.** Create a fresh commitment pool, persist its encrypted secret reference, bind its policy and record its enrollment before publishing its P2WSH script. Match a single funding outpoint. An unsolicited second funding to the same script must enter quarantine; it cannot acquire a second signing allowance. The service needs a durable registry across every reserve, not just one SQLite file per fixture.

**Freeze the whole spend.** The binding includes deployment, genesis, funding amount/outpoint, witness-script hash, pool identity, profile and exact transaction template. The adapter currently allows only the appended zero-value 32-byte nonce output to differ from the frozen unsigned template. Recipient changes, amount changes, an RBF replacement, a second CET, a refund alternative and a fresh grind all request another authorization once the pool is claimed. The service must reject those attempts after claiming it, including after reboot or reorg.

**Persist disclosure before exposing a witness.** A counterparty, watchtower, browser download or relay can receive it before a Bitcoin node does. That starts the relevant exposure period. Private key encryption does not undo a released witness. Every delivery path returns the same cached artifact, and an unknown send outcome retains the reservation.

**Block identity drives accounting.** Store the transaction id, full artifact digest, confirming block hash and height, observed tip hash/height and policy confirmation depth. Observe a reorg even if the tip height is unchanged. Detaching a confirmation removes any pending confirmation credit and leaves the one-use pool claimed. A missing outpoint does not by itself identify a successful withdrawal.

**Fees need a real spend path.** Choose the parent fee and any controlled fee output before freezing the parent. `required_child_fee` supplies arithmetic; the wallet must also verify child ownership, dust, child relay fee, ancestry/package policy and the available anchor value. A conventional fee output exposes only its explicitly budgeted value to its conventional key security. A PQSB fee child consumes a different one-use pool and has its own signing latency.

**Migration needs inventory and settlement checks.** Authenticate source UTXOs from the node, identify prior exposure, confirm that collateral is unencumbered, freeze migration destinations and reserve fee budget, then track both the spend and the fresh destination through reorgs. Existing PR #49's migration planner can later supply ordinary-source checks, after an explicit integration of that branch. Its generic `RBF_SEQUENCE` cannot authorize a changed PQSB parent.

## Security and product boundaries

The current reserve path uses direct P2WSH. Adding an alternative spending path changes the claim. A Taproot wrapper exposes a key-path spending condition, including when the original internal key came from a NUMS construction. The present 201-opcode preset also requires re-budgeting if a script gains refund, signer or timelock logic.

Current account settlements use `SIGHASH_SINGLE|ANYONECANPAY` (`0x83`), whereas the reviewed PQSB adapter requires `SIGHASH_ALL`. Use a distinct reserve lane and an explicit transfer into the existing hot settlement lane. The ordinary co-signature in the research construction does not create threshold PQ custody.

The initial runtime feature accepts regtest only. Keep mainnet and public-network funding unavailable. UI wording should state the tested profile and experimental scope. Record a CPU/CUDA/Metal result only after that backend has executed on identified hardware. A compiled CUDA kernel is a compile result. Formal claims must name the actual theorem and assumptions.

## Delivery API available now

```python
outbox = DeliveryStore.create(path, vault, expected_txid=validated_txid)
first = outbox.broadcast(node)             # submitted or unknown
outbox = DeliveryStore(path, reopened_vault)
observed = outbox.reconcile(node)          # mempool, confirmed or missing
retried = outbox.broadcast(node)           # reconciles before any retry
status = outbox.status()
```

`node.call(method, *params)` must reach the authenticated, enrolled regtest node. Reconciliation walks immutable ancestors from a pinned tip and verifies exact bytes for a discovered transaction. RPC errors and scan exhaustion leave ambiguity intact. A live worker holds a nonblocking POSIX process lock; a crashed worker's lock releases while its persisted `attempting` state remains. The default scan bound is 4,096 blocks. A production observer will need an indexed implementation with equivalent ancestry and tip checks.

`status` returns `schema`, `network`, `state`, `txid`, `artifact_sha256`, `attempts`, `last_error`, `confirmation`, `tip` and audit events. The confirmation is `{height, blockhash}`. All states retain the original one-use custody fence.
