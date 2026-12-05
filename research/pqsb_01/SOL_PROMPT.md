# Sol prompt: wire the PQSB handoff into Lightninger

Use this prompt with the completed `research/pqsb-01-lightninger-handoff` checkout or its final PR. Record its exact commit before implementation. The handoff descends from `research/pqsb-01` at `274d126e3adf810108e3ee8afd91f71db33923d3` in `patrickdugan/SatsHedgeZero`.

---

Implement the Lightninger PQSB reserve integration in `patrickdugan/SatsHedgeZero`. Start a fresh branch from the supplied PQSB handoff commit. Read repository instructions, `docs/ARCHITECTURE.md`, `research/pqsb_01/HANDOFF.md`, `research/pqsb_01/extensions/docs/LIGHTNINGER_MAP.md`, `research/pqsb_01/custody_design.md`, the formal audit and every receipt used for a product or security claim. Preserve existing user changes. Record the exact baseline and tested head in your results.

The completed work must provide a private-regtest reserve path through the venue, an operator CLI and SDK status surfaces. Reuse the reviewed experiments and port the persistent safety state into a dedicated Rust crate named `crates/shz-pqsb`. Carry the work through an end-to-end regtest drill and a reviewable PR. Open the PR as a draft against the supplied handoff branch if repository policy permits. Production activation requires a separate decision.

## 1. Establish the integration boundary

The venue executable is `crates/shz-venue/src/main.rs`. Its main state lives in `crates/shz-venue/src/core.rs`, collateral logic in `crates/shz-venue/src/core/collateral.rs`, and HTTP routes in `crates/shz-venue/src/http.rs`. The settlement daemon is `research/lightninger_dlc_batcher/src/bin/shz_batcher.rs`; `ops/shz-batcher` contains deployment and drill support.

Add a Cargo feature named `pqsb-reserve-regtest`, disabled by default, to the venue and appropriate new crate dependencies. Runtime configuration must explicitly select regtest, a genesis hash, a deployment identifier, an authenticated local node, storage paths and a permitted security profile. Reject mainnet and public-testnet configuration at startup. A release build without the feature must retain its existing API and behavior.

Use direct P2WSH for the reserve script. Keep this reserve lane distinct from the current owner/batcher Taproot account settlement that uses `SIGHASH_SINGLE|ANYONECANPAY`. The PQSB adapter binds one input under `SIGHASH_ALL`. An ordinary co-signature, a Taproot wrapper or an alternate refund branch cannot be presented as threshold PQ reserve protection. Every newly introduced spending branch requires its own threat model, Script budget and consensus tests.

Keep `crates/shz-pqsb` independent of the conflicting `crates/shz-pq-signatures` packages in PR #49 (`1288a2c`) and PR #47 (`65ddf2e`). PR #49 also contains reserve migration and receiver-owned PQ authorization components. Record compatibility with that work in a table. Integrate one deliberately selected branch only if it is needed for this scope and the branch composition is authorized. A wholesale merge of unrelated research branches would expand the task beyond this reserve integration.

## 2. Build the registry and one-use authority

Port the contracts implemented by `research/pqsb_01/custody.py` and `reserve_delivery.py` to Rust with meaningful parity tests. Keep the Python implementation as a readable reference. One-use authority belongs to a persistent registry spanning all reserve pools and funding outpoints.

Use an immutable pool identifier derived from the full commitment set, independent of commitment order and the ordinary co-sign key. The existing `key_identity` implementation in `run_custody_regtest.py` supplies the reference domain and encoding. Bind each enrolled pool to network/genesis, deployment, security profile, witness-script hash and a single funding outpoint. Store the funding amount from authenticated node data. An unexpected second output to an already issued pool script must be quarantined. Generate independent fresh secrets for every pool and retain an index of its secret-derived commitments. Reject overlap with any previously issued pool, including a spent pool. Different full-pool identifiers can still share an entry, so test that case explicitly.

Persist a fresh pool's secret reference and encrypted key material before returning its funding script or address. Use an operator-controlled keystore abstraction; keep secrets out of HTTP responses, logs, fixtures, receipts and browser storage. A temporary test keystore is allowed only in the private-regtest drill and must make its limitations explicit. Mode `0600` alone supplies filesystem permissions, without encryption or rollback protection.

Implement the following monotone authority transitions:

1. Enroll a fresh pool and validate its complete public binding.
2. Claim an exact plan durably before invoking any solver or signer.
3. Validate and cache the exact artifact, then seal its digest in the independent fence.
4. Persist its first disclosure before returning bytes to any audience.
5. Replay only the cached artifact through delivery, confirmation, reorg and recovery.

The fence must reside in an independent rollback domain. Provide an interface for compare-and-set claim/seal/expose and a separate test implementation. Restoring a venue journal, a reserve database or an old backup must never create a new signing allowance. A second process racing the same pool must fail before entering the signer. A crash after claim but before durable artifact recovery leaves the pool unavailable for new signing. Surface that state for operator recovery; preserve the claim.

Treat an owner request, a counterparty download, watchtower export, operator export and node submission as possible disclosure. A timeout or reorg cannot revoke disclosure. The service must reject a changed recipient, value, fee, sequence, locktime, second CET, refund alternative, same-plan regrind and duplicate-pool funding attempt once claimed.

## 3. Define a versioned Rust/API contract

Introduce strict versioned structs with unknown-field rejection and bounded sizes. Hashes and txids use lowercase 32-byte hex, amounts use exact integers internally and decimal strings at the JSON boundary, and every request carries network/genesis/deployment. Keep canonical encoding test vectors in one shared location for Rust, Python and TypeScript.

Suggested public records:

| Record | Required fields |
| --- | --- |
| `ReserveDescriptorV1` | `version`, `network`, `genesis_hash`, `deployment_id`, `pool_id`, `profile_id`, `witness_script_sha256`, `script_pubkey_hex`, secret reference held only by the operator |
| `ReserveCoinV1` | Descriptor id, funding txid/vout, node-verified amount, funding block hash/height, exposure state, encumbrance state, current plan/artifact ids |
| `SpendPlanV1` | Idempotency id, reserve coin id, ordered recipients and amounts, fresh change descriptor, fixed parent fee, fee-child policy, exact unsigned-template hash, nonce mode, solver budget |
| `SealedSpendV1` | Plan id, full artifact SHA256, txid, serialized length/weight/vsize, validated fee, independent arrangement count, verified profile, first disclosure audience |
| `DeliveryStatusV1` | State, attempt count, txid, artifact digest, latest observed tip hash/height, confirmation block hash/height, finality depth, ambiguous-outcome/error category |
| `MigrationPlanV1` | Verified source inventory and exposure, encumbrance check, destination descriptor, bounded fee, source authorization method, destination funding and confirmation state |

The service surface may follow these proposed operations, with exact names documented in the code:

```text
reserve.enroll(profile_id, keystore_reference) -> descriptor
reserve.attach_funding(descriptor_id, outpoint) -> verified_coin
reserve.plan_withdrawal(verified_coin, destination, fee_policy) -> immutable_plan
reserve.authorize_and_seal(plan_id, authorization) -> sealed_spend
reserve.enqueue(sealed_spend_id) -> delivery_status
reserve.reconcile(delivery_id) -> delivery_status
reserve.retry_delivery(delivery_id) -> delivery_status
reserve.plan_fee_child(delivery_id, controlled_output, target_rate) -> fee_child_plan
reserve.plan_migration(verified_inventory, destination, budget) -> migration_plan
reserve.status(reserve_or_delivery_id) -> public_status
```

Only `authorize_and_seal` may reach the one-use signer, after successful persistent claim. Reconcile and retry have no signer parameter and no route back to a new plan. Authenticated operators may change a plan only before its pool is claimed. An idempotency key must bind canonical request bytes; reuse with different bytes is an error.

Wire authenticated status and inventory into the venue. Add a bounded operator CLI for mutation during this initial integration. If HTTP mutation is implemented, use a receiver-owned authorization policy bound to the canonical action, owner, chain, deployment, nonce and expiry. The existing BIP340 account signature does not by itself establish a PQ-safe off-chain approval path. Document the selected authorization assumption clearly and keep the reserve in the experimental lane.

## 4. Preserve transaction and nonce semantics

Use the pinned upstream source at `944bc932151ea61bfd4774b6855a36a2b96b62bb`. Reuse `pinned_source.py` provenance checks for any worker invocation. Avoid importing a mutable local upstream checkout into an otherwise pinned process.

The reviewed random-nonce profile appends one zero-value `OP_RETURN` output containing exactly 32 bytes from an OS CSPRNG. The parent template otherwise remains byte-for-byte frozen. Keep this distinct from the upstream locktime/sequence search mode in benchmarks and receipts. A GPU worker must receive independently generated candidate material according to the documented random-oracle model, and any selected candidate must pass an independent CPU verifier.

Implement an allowlist of profile identifiers and their complete parameters. Match script limits, maximum witness elements, arrangement cutoff, nonce mode and proof assumptions to each profile. The small level-64 fixture is suitable for bounded regtest execution. A UI label or numeric bit target cannot authorize a new profile. Experimental parameter-frontier results need dedicated consensus tests and documented profile qualification before becoming accepted wallet policies.

Validate the spend independently before caching it: exact prevout and amount, the direct-P2WSH script, canonical serialization, frozen recipient outputs and fee, `SIGHASH_ALL`, the appended nonce rule, witness shape, independent arrangement recount, consensus verifier result and relevant relay policy. Return explicit failure when the verifier is unavailable. A signer return value or truthy status is insufficient to seal an artifact.

If a worker process is needed before the Rust search port is complete, define a fixed local executable with a bounded JSON or binary ABI, a pinned source/binary digest, timeout/resource limits and operator-controlled arguments. Invoke it without a shell. The Rust host owns the registry, fence, validation decision and artifact cache. User fields must not select executable paths, modules or arbitrary command arguments.

## 5. Deliver and observe without creating another signature

Port the durable outbox semantics from `reserve_delivery.py`. Commit a send attempt before the network request. A transport timeout, response loss or unknown RPC exception yields an ambiguous state. After restart, reconcile the same txid and artifact against the enrolled node before retrying identical bytes. A wrong returned txid is an error. Concurrent live workers must not race an outbox submission.

Track `txid + artifact_sha256 + confirmation_blockhash + height`. Hash the entire witness-bearing artifact because witness changes can preserve the txid. Reconcile against a pinned active tip and verify exact returned transaction bytes. The reference implementation follows immutable block ancestry with a 4,096-block bound; production indexing must preserve its chain identity checks. A missing transaction can be reported only after a successful, complete observation within the chosen scope. RPC failure or scan exhaustion preserves ambiguity.

An equal-height reorg must detach the old block identity. Remove confirmation-dependent credit, retain the independent one-use claim, and permit exact cached replay. Track confirmation depth separately from observed inclusion. Test ancestor confirmations that remain active when only a later tip changes, as well as a transaction reappearing in a different block at the same height. Startup must reconcile persisted state before presenting a reserve as spendable. The inherited vault confirmation height is a compatibility mirror. Reconciliation repairs cross-store crash gaps; venue accounting must use the committed outbox block anchor and finality policy.

## 6. Implement fee policy and migration

Before freezing the parent, choose its fee and an operator-controlled output that can fund CPFP. Check the parent's relay admissibility, child ownership and script, the child's own minimum fee, dust, ancestor/package limits and the maximum fee budget against the configured node. Use integer satoshis and sat/kvB throughout.

The package-rate arithmetic is:

```text
required_total_fee = ceil((parent_vbytes + child_vbytes) * target_sat_per_kvb / 1000)
child_fee >= max(child_minimum_relay_fee, required_total_fee - parent_fee)
```

Freeze the parent's exact bytes. CPFP creates a separate child. A conventional fee output is allowed only with an explicit value limit and a UI label describing that output's conventional key policy. A fresh PQSB child needs its own independent pool and solver budget. RBF signaling in a transaction sequence cannot bypass the parent fence.

Implement reserve rollover into a freshly persisted pool for every new UTXO. Test a second genuine spend after dropping the original in-memory key objects and reopening the fresh keystore record. Reject duplicate commitment sets and attempts to assign two funding outpoints to one pool.

Migration begins with live-node inventory, previous exposure evidence, ownership/descriptor checks, minimum confirmations and encumbrance checks. Reject channel-bound, pledged or presigned source funds. Review PR #49's `crates/shz-utxoref/src/reserve.rs` and `settlement.rs` if that work is present in the selected integration base; they already define inventory and an ordinary-source migration planner. Add a versioned PQSB descriptor through `shz-pqsb` with explicit conversion rather than overloading an existing P2WSH ECDSA descriptor. Watch the source spend and destination funding through reorgs before updating credited balances.

## 7. Wire the research results into operations

Expose benchmark, profile, formal-scope and reserve-capital information as operator evidence. Each measured result records source hashes, toolchain, processor/GPU model, backend, exact candidate count, time, nonce distribution and verifier outcome. CPU/CUDA/Metal rows without a successful hardware run remain marked unexecuted. The CUDA compile result cannot supply a GPU rate, and the Macbook announcement cannot supply a local Metal result.

Connect the parameter frontier to a read-only profile inspection command. Show all assumptions, the empirical acceptance fraction, resource limits and the distinction between a mean and a quantile. Use the reserve-capital model for admission limits based on measured service capacity, percentile delay, arrival volume, independent signing slots and fee reserve. If the model lacks a required measurement, show the missing input and retain a conservative configured cap. A signing-time reduction does not determine an institution's reserve requirement on its own.

Provide a developer command that replays the Lean audit and selector checks. Publish the names and scopes of the actual theorems, the printed axiom set and finite-check counts. Clearly label any remaining assumption connecting the abstract model to concrete Bitcoin serialization and execution.

## 8. Verification and deliverables

Carry forward the existing research test suite, then add Rust tests for persistence races, corrupted state, restored old journals, lost RPC replies, changed-spend rejection, witness substitution, funding duplication and equal-height reorgs. Use fault injection at claim, cache, seal, exposure and send boundaries. Check that each failure leaves the pool claimed and that replay is byte-for-byte identical.

Create one end-to-end private-regtest venue drill that persists fresh secrets before funding, funds a reserve, plans a withdrawal, seals one artifact, loses an accepted send response, reopens the service, reconciles from the node, funds a real CPFP child, confirms the spend, replaces its confirming block at the same height, replays the cached parent, and spends the fresh rollover pool. Record signer calls per pool. Include explicit wrong-network and wrong-genesis failures and API idempotency conflict checks.

Extend CI with feature-off Rust checks, feature-on reserve tests, the existing Python/Core research checks and the actual venue drill. Retain dedicated Lean and hardware-benchmark jobs. Hardware jobs must skip with a recorded reason when their required device is unavailable, without manufacturing performance numbers. Source and binary hashes belong in every receipt that will be used as evidence.

Deliver a PR with the implemented crate, venue/CLI/SDK wiring, strict schema vectors, a deployment document, the full regtest receipt and a security-scope section. Explain the actual reserve behavior and unresolved activation boundaries. Give exact commands for reproducing the feature-on drill and the feature-off build. Keep mainnet actions absent from tests and default workflows.

Finish with a table that maps each requirement to implemented paths, tests and any remaining blocker. Do not stop at an architecture proposal or a new research harness when the requested venue wiring is still missing.

---

## Implementation evidence supplied with this handoff

The starting branch already contains the CPU search/parity work, transaction adapter, Script checks, parameter scan, Lean audit, finite selector checks and one-use custody reference. The handoff extends delivery and reserve modeling. Its `DeliveryStore` API is executable and covered by 18 focused fault/recovery tests. The genuine Core delivery runner passed with a lost accepted reply, a same-height reorg, a real CPFP child and two independent one-use pools. Re-run these receipts at Sol's final integration head and keep the original evidence available for comparison.
