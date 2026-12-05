# PQSB-01 continuation for Lightninger

This branch extends the PQSB-01 research at `274d126e3adf810108e3ee8afd91f71db33923d3`. It supplies an executable reserve delivery layer, further proof work and capital models for the Lightninger integration. The application wiring is specified in [SOL_PROMPT.md](SOL_PROMPT.md), with exact repository paths in [LIGHTNINGER_MAP.md](extensions/docs/LIGHTNINGER_MAP.md).

All Bitcoin execution in this continuation used a private Bitcoin Core 31.1 regtest node. The upstream source remains pinned to [`944bc932151ea61bfd4774b6855a36a2b96b62bb`](https://github.com/EspressoSystems/PQSB/tree/944bc932151ea61bfd4774b6855a36a2b96b62bb). The inherited receipts retain their original provenance. Fresh receipts appear under `receipts/handoff/` and `extensions/results/`.

## A–H coverage

| Workstream | Executed or implemented | Remaining scope |
| --- | --- | --- |
| A. CPU, CUDA and Metal benchmarks | A fresh Legacy-124 CPU spend passed consensus and private mining after 418,041,261 trials and 25.2 solver seconds. Three fresh random-nonce level-64 CPU spends also passed. The existing CUDA kernel and its `sm_120` compile receipt remain available. | This host supplied CPU execution. M4/Metal, RTX 5080 and TPU device measurements require the named hardware. The two nonce modes have separate timing evidence. |
| B. Script resources and consensus | The existing exact resource model and 89,288 SegWit selector cases are retained. New comparison code checked 25 mathematical terms across all 13 upstream profiles. The live delivery run used the consensus-linked verifier, default relay and actual private blocks. | New frontier profiles still require dedicated consensus and policy qualification before wallet admission. Legacy-124 funding and spending fail default relay policy despite consensus acceptance. |
| C. Lean assumptions | The pinned-source scan verified 87 files, including 78 Lean files with 687 theorem declarations and zero flagged proof escapes. The inherited full builds contain 50 axiom reports. | The source scan and abstract game proofs have distinct scopes. The full serialized Script implementation and a quantum-query composition proof remain outside the established theorem set. |
| D. Legacy selector proof | Four new Lean theorem audits passed. Independent enumeration checked all 131,070 Boolean extraction patterns for 1–16 selectors; 168 production fetch-depth equalities passed across seven Legacy settings. | The new proof assumes the fixed-index and final-key guards. Deriving these from arbitrary accepting Script traces, including the auxiliary-commitment exception and `FindAndDelete`, remains open. |
| E. Parameters | Preserved the exact canonical search over 2,927,980 points, reduced to 42,504 evaluations and 204 optimistic frontier entries. Replayed all 13 configured profiles against immutable upstream routines. | Empirical arrangement retention and borrowed hardware rates remain identified inputs. A rounded preset label cannot enforce a strict security threshold. |
| F. Reserve capital and exposure | Added exact shared-budget attacker allocation, heterogeneous shard values, separate public-commitment accounting, fee calculations and a signing-capacity/mean-liquidity model. Thirteen model tests passed. | Scenario inputs need deployment measurements. Queue tails, exposure duration and a concrete quantum attacker cost require additional models. |
| G. Custody backend | Added a persistent outbox with ambiguous-send recovery, full-artifact identity, process serialization and block-hash confirmation anchors. Eighteen focused tests passed. The real Core drill exercised lost replies, CPFP, an equal-height reorg and a fresh-pool second spend. | Sol must port the authority and delivery contracts into the venue, supply an encrypted keystore and place the fence outside the venue backup's rollback domain. |
| H. Hash batching and accelerators | Preserved the CPU/CUDA candidate kernel; measured nonce generation and transport; checked 98,304 prefix-hash comparisons; added an exact `uint32` tensor SHA256d probe with 2,048 NumPy lanes matching `hashlib`. | The tensor probe is a hash component. Full TPU/Metal search integration and device execution remain hardware work. |

## The live reserve result

[`delivery_regtest.json`](receipts/handoff/delivery_regtest.json) records the complete execution. The first reserve held 100,000 regtest sats. Its immutable parent paid 90,000 sats into a fresh PQSB reserve, assigned 8,000 sats to an operator-controlled conventional fee output and paid a 2,000-sat parent fee.

The broadcaster submitted the parent to Core and deliberately lost the successful RPC reply. The outbox persisted `unknown`. Reopening the vault, fence and delivery store found the exact artifact in the mempool. The signer remained at one call for that pool.

A genuine child spent the fee output, paying 6,000 sats and retaining 2,000 sats in the Core wallet. The parent occupied 1,147 vB and the child 110 vB. The observed package paid 8,000 sats across 1,257 vB, giving a floor rate of 6,364 sat/kvB. Core's mempool accepted both transactions.

After confirmation, the drill invalidated the confirming block and generated an empty replacement at the same height, 112. Reconciliation detached the old block hash and found the parent back in the mempool. It preserved the original artifact bytes and suppressed a duplicate submission because Core already held the transaction. The missing-parent retransmission path is covered by a separate unit test. Mining again restored the confirmation anchor.

The test then dropped its original in-memory lock objects, restored the next pool from its private temporary file, and made a second genuine spend into an 88,000-satoshi fresh PQSB reserve. The two used pools each invoked their signer once. The receipt contains source/binary hashes and public execution data; ephemeral secret files were excluded.

The drill's `0600` plaintext files model restart persistence only. Deployment needs an encrypted keystore. Its separate SQLite fence models an independent rollback domain; simultaneous restoration of all stores is outside that model.

## Delivery contract

[`reserve_delivery.py`](reserve_delivery.py) exposes:

```python
outbox = DeliveryStore.create(path, vault, expected_txid=validated_txid)
first = outbox.broadcast(node)
outbox = DeliveryStore(path, reopened_vault)
observed = outbox.reconcile(node)
retried = outbox.broadcast(node)
status = outbox.status()
```

The delivery object has no signer callback. Every read rechecks the artifact against the sealed custody fence. It hashes the complete witness-bearing transaction because equal txids alone cannot establish artifact identity. A send attempt is committed before the RPC request, while a process lock serializes live senders. A timeout retains the ambiguous outcome until the enrolled node has been queried successfully.

The observer follows immutable ancestors from a pinned tip, then rechecks the tip and genesis. Confirmation records contain both height and block hash. Its default 4,096-block bound suits the private fixture; an indexed production observer must preserve the same identity and ambiguity rules. RPC errors and an exhausted scan cannot establish absence.

The older `VaultStore` confirmation height is a compatibility mirror. A crash can occur between its update and the outbox commit; reconciliation repairs the mirror. Venue credit must depend on the outbox's committed block anchor and finality policy. It must never use that height alone as the accounting authority.

## Measurements and models

The fresh Legacy-124 run in [`legacy124_cpu_replay.json`](receipts/handoff/legacy124_cpu_replay.json) is one shared-CPU observation. It uses upstream's locktime/sequence search. Its 9,987-byte script, 199 counted operations and 617-item peak stack passed the linked consensus verifier and private block inclusion. Default relay rejected its funding and spend. An initial receipt parser looked for the SegWit mining log phrase; the corrected receipt preserves the original output and hashes the original recorder result.

The three executions in [`accelerated_cpu_replay.json`](receipts/handoff/accelerated_cpu_replay.json) use the fresh 32-byte `OP_RETURN` nonce path. Complete searches took approximately 0.092, 0.324 and 0.063 seconds at the level-64 fixture. Those are observed random search lengths, with final-batch overshoot, on this shared CPU. All three were accepted and mined. Mutation controls recomputed the ordinary co-signature before checking the PQSB constraints.

[`PARAMETERS_CAPITAL_KERNELS.md`](extensions/docs/PARAMETERS_CAPITAL_KERNELS.md) develops the exact models and benchmark procedures. At the pinned upstream arrangement-retention estimate, a SegWit-80 search expects 118.657 GB of 32-byte random nonce input. The level-88 profile expects 30.376 TB. Bounded batches limit memory use while total input volume remains substantial.

Host nonce generation measured 8.40–11.77 million candidates per second. Temporary-file write/read measured 25.64–36.65 million candidates per second through the page cache. The prefix-state fixture checked 98,304 matching SHA256d results; its longest 9,984-byte prefix showed a 14.25-fold component improvement from reusing the prefix state. Upstream already uses midstates, and this component result supplies no end-to-end signer speedup claim. The tensor probe measured roughly 173,220 SHA256d operations per second on 32-byte messages using NumPy on CPU. The JAX path checks the selected platform and synchronizes device timing.

The capital model allocates one global attacker budget across target-specific forgery tests. With equal per-output security and the modeled budget below saturation, smaller shards reduce the bound on expected direct loss in proportion to their value. The bound on any successful theft remains `min(1, Q * alpha)`. A separate term counts the wallet's public hash targets. These equations require the paper's per-query assumptions; the query unit is explicit in every scenario.

In the supplied hypothetical 100 BTC scenario, 1,000 equal outputs produce a 1,000-fold reduction in the expected direct-loss bound. Funding and fully withdrawing those outputs costs 0.06125 BTC at the stated 5 sat/vB and transaction-size assumptions. The scenario treats every output as disclosed and uses a hypothetical attacker rate; it supplies neither a measured attack cost nor an allocation recommendation.

## Proof scope

[`FORMAL_AUDIT.md`](extensions/docs/FORMAL_AUDIT.md) states the new theorem hypotheses and the unfinished extraction work. The four audited dependencies contain only `propext` and `Quot.sound`. The recurrence argument handles every finite selector count under its guards. Its independent finite checker exhausts selector counts 1 through 16.

Legacy scalar selection can reach an auxiliary commitment. A future concrete extraction theorem must retain the exceptional witness `SHA1(Sigma) = C_e` and account for that hash event. The implementation's ordinary co-signature does not establish threshold PQ custody. The reported bit targets concern classical forgery search under the paper's model; generic Grover exponents and hardware costs need separate treatment.

## Integration boundary

The inspected Lightninger main commit is `c9f6e934c8194ad34aa30d41d6b9a2a271b5dd49`. Its current account settlement uses an owner/batcher Taproot script and `SIGHASH_SINGLE|ANYONECANPAY`. The reviewed PQSB adapter supports one direct-P2WSH input with `SIGHASH_ALL`. Sol should build a separate reserve lane in `crates/shz-pqsb`, feature gated for private regtest, and transfer into the existing settlement lane through explicit operations.

PR #47 and PR #49 both define `crates/shz-pq-signatures` with different APIs. The map records their exact inspected heads. The new reserve crate avoids that naming collision. Any later combination needs a deliberate choice of authorization API and a compatibility review.

Key enrollment must persist secret material before returning a funding address. A registry must bind the complete commitment pool to one funding outpoint and quarantine duplicate funding. It must retain an index of every issued secret-derived commitment and reject overlap across pools, including spent pools; the reference full-pool fingerprint alone detects identical pools. The irreversible claim precedes search; the exact validated artifact precedes disclosure. Reorgs and fee changes preserve that one-use authority. CPFP receives a separately bounded fee budget.

## Reproduce the continuation

Use the upstream pin and dependency setup in the main [README](README.md). With the compiled native nonce solver in `PQSB_NONCE_BINARY`, run:

```bash
python3 -m unittest discover -s research/pqsb_01 -p 'test_*.py' -v
python3 -m unittest discover -s research/pqsb_01/extensions/tests -p 'test_*.py' -v

python3 research/pqsb_01/run_delivery_regtest.py \
  --source "$PQSB_SOURCE" \
  --bitcoind /path/to/bitcoin-31.1/bin/bitcoind \
  --verifier "$PQSB_SOURCE/pqai-btc-everything/implementation-app/verifier/target/release/qsb_verify" \
  --receipt /tmp/pqsb-receipts/delivery.json

python3 research/pqsb_01/extensions/analysis/capital_model.py \
  --research research/pqsb_01 --upstream "$PQSB_SOURCE" \
  --output-dir /tmp/pqsb-receipts/capital

python3 research/pqsb_01/extensions/formal/legacy_boundary.py \
  --source "$PQSB_SOURCE" --research research/pqsb_01 \
  --lean /path/to/lean-4.36.0-linux/bin/lean \
  --receipt /tmp/pqsb-receipts/legacy-boundary.json

python3 research/pqsb_01/extensions/analysis/tensor_sha_probe.py \
  --backend numpy --require-platform cpu --batch 2048 --repeats 3 \
  --receipt /tmp/pqsb-receipts/tensor-numpy.json
```

The complete local suite passed 107 tests with zero failures, errors or skips, recorded in [`complete_tests.json`](receipts/handoff/complete_tests.json). The workflow runs the extension suite, parameter comparison, tensor parity, real delivery drill and conditional Legacy proof alongside the inherited CPU/Core and full Lean jobs. Hardware instructions are in the extension document and [RTX5080.md](RTX5080.md). Each receipt reports the work it executed.
