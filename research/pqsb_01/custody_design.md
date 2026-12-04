# PQSB-01F/G/H: reserve custody and settlement

## Implemented experiment

`custody.py` adds a durable one-use wrapper for a PQSB signer. It reserves a key before running a signer, saves the resulting artifact, and records disclosure before returning its bytes. Every later delivery reuses that cached artifact. The lifecycle experiment supplies public synthetic bytes so that CI can exercise failure recovery; `run_custody_regtest.py` supplies the adapter for an actual PQSB reserve spend.

The receipt is [`receipts/custody_demo.json`](receipts/custody_demo.json). Run it from the repository root:

```bash
python3 -m unittest discover -s research/pqsb_01 -p 'test_custody.py' -v
python3 research/pqsb_01/custody.py --receipt /tmp/pqsb-custody.json
```

Twenty tests exercise competing requests through independent SQLite handles, an interrupted signer, the gap between artifact caching and sealing its hash, restoration of an old vault database, and substituted transaction bytes. The tests also cover a second settlement, a changed fee, counterparty delivery, reorganization, and exact rebroadcast. The `validator` callback is the boundary where a Bitcoin adapter must check the transaction. Its current fixture compares synthetic bytes. The receipt records that scope.

## Actual reserve rollover on private regtest

`run_custody_regtest.py` connects the durable wrapper to the pinned PQSB signer and Bitcoin Core 31.1. In the saved [custody regtest receipt](receipts/custody_regtest.json), one signer invocation ran after its durable claim, using fresh 256-bit nonces in an appended OP_RETURN output. The strict adapter allowed that nonce as the sole change to the frozen unsigned transaction. It checked the funding binding, Script acceptance, relay limits and the independently recounted 120 arrangements through the upstream model and Bitcoin's consensus library.

Core accepted the transaction into its isolated mempool and mined it. The transaction used 1,116 virtual bytes, paid 2,000 sats and moved 98,000 regtest sats into a fresh PQSB reserve output. Counterparty and broadcaster received identical cached bytes. Reopening the persisted custody store returned those same bytes, while a fee replacement and a second search failed before another signer invocation. The experiment used the 64-bit test level and left the next reserve output unspent.

```bash
python3 research/pqsb_01/run_custody_regtest.py \
  --source /path/to/PQSB \
  --bitcoind /path/to/bitcoin/bin/bitcoind \
  --verifier /path/to/qsb_verify \
  --receipt /tmp/pqsb-custody-regtest.json
```

The seven tests in `test_custody_adapter.py` exercise frozen-template changes, nonce encoding, witness substitution, required consensus verification and commitment-pool identity. `PQSB_SOURCE` enables the checks that use the pinned transaction parser. The full regtest receipt adds actual cryptographic signing and consensus acceptance to the synthetic lifecycle tests above.

## Source and repository context

The upstream source is `EspressoSystems/PQSB` at `944bc932151ea61bfd4774b6855a36a2b96b62bb`. Relevant files are:

| Source | Use in this work |
| --- | --- |
| [`qsb2/cli.py`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqai-btc-everything/implementation-app/qsb2/cli.py) | The spend command checks `spent_by`, constructs and saves a spend, then updates the lock file. Its `--force` option bypasses the previous-spend check. |
| [`qsb2/p2wsh_pins.py`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/pqai-btc-everything/implementation-app/qsb2/p2wsh_pins.py) | The commitment pool, pin rules and standard preset resources constrain any extra settlement branches. |
| [`Paper/introspection-pqsb.tex`](https://github.com/EspressoSystems/PQSB/blob/944bc932151ea61bfd4774b6855a36a2b96b62bb/Paper/introspection-pqsb.tex) | The forgery game permits one released spend per one-time key. The exposure discussion assumes the secrets remain private until spending. |

The existing migration work was inspected in a separate local SatsHedgeZero checkout at `d9c9738b84bf29f160159dc913bab60b83b730d2`. That checkout contains the following integration surfaces:

| Observed path | Existing responsibility | PQSB consequence |
| --- | --- | --- |
| `crates/shz-pq-channel/src/signing_fence.rs` | Stores a single proposal per channel sequence and a terminal close decision. | A PQSB fence must cover the whole one-time key, across every sequence and settlement alternative. |
| `research/pq_migration/stateful_counter.py` | Burns a stateful signature index before use and requires an external recovery floor. | The new experiment uses a separate durable claim per PQSB key. |
| `crates/shz-pq-channel/src/lib.rs` | Authenticates channel state with SLH-DSA and binds a funding epoch, balances and settlement journal. | This supplies a state transcript for an application adapter. Its exit plan still requires a Bitcoin transaction construction. |
| `crates/shz-utxoref/src/pq.rs` | Classifies public-key exposure and builds funding research templates. | Inventory must include off-chain script disclosure and PQSB openings held by counterparties. |
| `crates/shz-dlc/src/lib.rs` and `musig2.rs` | Build and complete curve-based adaptor signatures for alternative CETs. | Replacing that completion protocol requires a separate construction. |

This work starts from repository base `c9f6e934c8194ad34aa30d41d6b9a2a271b5dd49`. The migration crate paths above belong to the observed local revision and are not dependencies of this self-contained Python experiment. Integrating those branches will require resolving their final interfaces at merge time.

## One-time custody contract

The adapter enrolls a key identifier together with the funding outpoint, witness-script hash, chain genesis and deployment. Changing one of these fields causes the store to reject the request. Key identity must be derived by a trusted key-generation component from the complete one-time public commitments. The same secret material must retain the same identity across devices and backups.

A transaction plan contains the intended transaction fields before puzzle search. Its digest includes the enrolled funding binding. The adapter must define that serialization precisely, including recipient scripts and amounts, fees, locktime, sequences, any change output, the nonce representation, and the intended input position. This experiment accepts opaque plan bytes and documents that verification boundary.

| State | Permitted action | Persisted condition |
| --- | --- | --- |
| Enrolled | Reserve one plan | Key and funding binding agree with the independent fence. |
| Reserved | Continue the original signer invocation | The key's claim already reached durable storage. |
| Cached | Seal the cached artifact's digest; release those bytes | The local artifact has a matching SHA-256 digest. |
| Disclosed | Replay the identical artifact | The independent fence records the first audience. |
| Confirmation observed | Retain the spent key record | Confirmation names the cached artifact. |
| Reorganization observed | Rebroadcast the cached artifact | The key remains claimed and exposure remains recorded. |

`generate_once` commits its independent claim before it invokes the callback. An interruption with an empty cache leaves the key claimed. This sacrifices availability when the process cannot establish what happened to its output. Once a complete artifact has reached the cache, `resume_seal` can finish the interrupted seal using those existing bytes.

`release` writes the exposure event before it returns. The first destination can be a counterparty, watchtower, broadcaster, or an operator export. Later deliveries preserve the first-audience record. The wrapper retains a byte hash for the complete transaction artifact, which includes witness data when the adapter supplies a serialized transaction. That hash is an artifact identifier; a Bitcoin adapter also needs to decode and verify the transaction's own txid and wtxid.

The independent SQLite database models a separate rollback domain. Restoring an old vault database leaves its claim visible in the fence, which blocks another signer invocation. Restoring both databases to the same old state defeats that protection. A production adapter must put the claim operation behind a service or device whose monotonic state survives the wallet's recovery process. All access to the signing secrets must use that service. The prototype performs POSIX directory syncing and requires a trusted filesystem.

## Exposure begins when openings leave the signer

Counterparties may hold a fully authorized settlement for hours or months. Their attack window begins when they receive its openings. A later broadcast does not reset that clock.

The public witness script matters separately. P2WSH initially reveals a script hash. Sharing the script for channel setup exposes the commitment layout and digest contexts, which permits precomputation of candidate challenges even while the secret openings remain private. Once a usable spend arrives, the recipient can test the disclosed material against those contexts. The paper's mempool-only discussion therefore applies to a narrower custody flow than a presigned DLC.

One chain confirmation also leaves a reorganization question. The prototype preserves the burned key across a detached confirmation and only replays its original transaction. A settlement policy must choose its confirmation depth and track competing spends from validated chain observations.

For several disclosed spends under one key, let `U` be the union of revealed scalar openings and `T` the union of pin tags. The attack surface is the full set of assignments accepted using `(U,T)`. A per-spend count such as 24 or 120 arrangements cannot be carried over to that union. A new proof would need to bound accepted assignments under adaptive repeated disclosure, including the use of a revealed opening to derive its own tag. The current adapter prevents that experiment from happening with its custody key.

## Fee changes, retries and timelocks

A new puzzle search can choose different openings even when the requested recipients are unchanged. Repeating the signing procedure after a lost response therefore differs from resending a saved transaction. The wrapper implements only the latter recovery path.

Changing a parent payment to increase its fee changes the transaction being authorized. Once a PQSB artifact has been released, ordinary RBF through a newly solved parent spends another portion of the one-time key's information budget. The wrapper rejects that second signing request.

A child transaction can pay for its parent through CPFP while the parent's bytes stay fixed. The original plan must include a suitable spendable output, and a wallet must retain the ability to authorize its child. `required_child_fee` calculates the extra fee needed for a selected package rate:

\[
 f_c=\max\left(0,\left\lceil r(v_p+v_c)/1000\right\rceil-f_p\right),
\]

where `r` is in satoshis per 1,000 virtual bytes. The test fixture uses a 1,103-vB parent paying 1,103 sats, a 150-vB child, and a target of 5,000 sat/kvB. The child contributes 5,162 sats. An actual wallet must also evaluate the child's individual fee, available output value, ancestry rules and relay policy. A child's own authorization and any subsequent child replacement require their own custody design.

A deadline must cover the distribution of search times. Under an independent geometric search model, the 99.9th-percentile completion budget approaches 6.91 times the mean. The practical bound also depends on throughput, hardware contention, restarts, fee negotiation and propagation. Timelock parameters should be derived from a measured service target and its failure probability. They cannot be inferred from one successful benchmark.

Adding CLTV, CSV or a second spending branch consumes script resources. The upstream SegWit presets already use 201 counted operations. A timelocked custody variant must reallocate commitment entries and rerun the resource and forgery calculations before its spend reaches a node. The nonce adapter must preserve the intended locktime and sequence semantics while searching.

## Reserve custody integration

The first integration target is a fresh P2WSH PQSB reserve output with one authorized withdrawal. A reserve controller should issue a withdrawal plan only after the application's authenticated state fixes the payment. The complete flow is:

1. Generate fresh one-time commitments and enroll their funding binding in the independent fence.
2. Construct and fund the pinned PQSB witness script, then record the observed UTXO and its script hash.
3. Admit the withdrawal through the application's existing account and oracle rules. Serialize the chosen transaction plan and reserve its key.
4. Run the solver, validate the resulting transaction against the funding transaction and intended plan, then seal the exact bytes in custody.
5. Record disclosure, relay the cached transaction and follow its confirmation. Any change that remains in reserve goes to a fresh PQSB key.

The adapter's validator verifies the actual Script witness, its pool arrangement count, amount conservation, SIGHASH behavior, nonce shape and destination scripts. It fails if the solver output rewrites a fee output or changes the reserve destination. The actual reserve rollover exercises that transaction boundary on private regtest. The synthetic custody fixture supplies its failure-recovery checks.

This protects the reserve output under the chosen construction's assumptions. The security of the off-chain accounting system still determines which withdrawal the controller authorizes. An SLH-DSA application statement, a Nova proof or a committee certificate needs an enforcement path before it can control a Bitcoin spend on its own.

## DLC, threshold control and unilateral exits

SatsHedgeZero's current adaptor flow combines scalar arithmetic with curve points, including completion with an oracle scalar. PQSB exposes hash-committed values after solving transaction-specific constraints. A PQSB reserve signer can act after the oracle event has resolved, which gives a workable cooperative settlement experiment. A counterparty who needs a unilateral exit before that event needs an additional protocol.

Placing a fresh PQSB key on every terminal branch would preserve one-use per branch, provided key generation separates all their secrets. The output must still enforce which branch can spend and how obsolete states are revoked. A large collection of branches also consumes P2WSH script space and operations, including operations in unexecuted branches under the v0 rules. Creating a separate funded output per alternative changes the capital requirements. Those costs belong in the Lightninger reserve model.

FROST provides threshold control over its curve signing key. Keeping an ordinary FROST or ECDSA cosignature beside PQSB adds a classical control, while the PQSB key's custody determines the post-quantum threshold claim. Distributing one-time secrets among operators requires a protocol for joint key generation, puzzle search, partial disclosure and recovery. This work has no threshold-PQSB proof. A single PQSB key held by one machine remains a single signing authority.

For a unilateral channel exit, the counterparty must hold enough data to exercise a valid spend without cooperation. That release starts the relevant exposure interval and requires a bound for the channel's full lifetime. The standard one-spend experiment does not establish a safe repeated-update protocol. Its concrete use here is reserve withdrawal and a settlement adapter after one outcome has been chosen.

## PQSB-01H: consensus extension study

The sources below were read on 2026-12-05. A BIP's document status describes its process stage; deployment requires its activation conditions and node enforcement.

| Candidate | Concrete capability | Design work it leaves |
| --- | --- | --- |
| [BIP 360 P2MR](https://github.com/bitcoin/bips/blob/master/bip-0360.mediawiki), draft | Commits to a script tree while removing the Taproot key-spend path. | The leaf still needs transaction authorization that survives the chosen attack model. |
| [BIP 348 CHECKSIGFROMSTACK](https://github.com/bitcoin/bips/blob/master/bip-0348.md), draft | Checks a Schnorr signature against a stack message. | Its specified curve signature algorithm and the binding of that message to the spending transaction need separate treatment. |
| [BIP 347 OP_CAT](https://github.com/bitcoin/bips/blob/master/bip-0347.mediawiki), complete specification | Concatenates stack values, subject to a 520-byte result limit. This supports richer hash constructions. | An exact transaction-binding construction and resource budget must be specified. P2TR's key path still matters under curve-key recovery. |
| [BIP 119 CHECKTEMPLATEVERIFY](https://github.com/bitcoin/bips/blob/master/bip-0119.mediawiki), draft | Enforces a hash of selected transaction fields and outputs. | A changing channel still needs authenticated state selection and rules for obsolete templates. |
| [BIP 342 upgrade hooks](https://github.com/bitcoin/bips/blob/master/bip-0342.mediawiki), deployed tapscript specification | Defines unknown key types and `OP_SUCCESS` upgrade paths. | A PQ signature extension must define encodings, verification cost and witness handling. |

### Constructive sketch: keyless output plus a native PQ verifier

A research fork can combine a script-only commitment output with a dedicated PQ signature instruction. Its first profile should fix one reviewed hash-based algorithm and one transaction commitment mode. The suite identifier belongs to the committed leaf, so a supplied witness cannot negotiate a weaker verifier.

The candidate signature transcript should commit to the transaction version, locktime, every input outpoint, each spent amount and scriptPubKey, all sequences, every output, the executing input index and the current leaf. Annex handling and code-separator behavior must have exact rules. The initial profile can restrict its hash mode to all inputs and outputs, which reduces the cases needed for the security argument. These are design choices for a research specification; the code in this directory implements custody around existing PQSB transactions.

A verifier profile also needs a bounded encoding for signatures larger than one stack element. It could consume a fixed, algorithm-specific number of chunks through a dedicated opcode, or define a new leaf version with an explicit witness parser. Existing tapscript's 520-byte element rule affects both routes. Verification must charge a predictable cost per signature and reject malformed lengths before expensive work. Selecting an algorithm from the current signature work should follow measured verification cost, signature size, repeated-use security and recovery requirements.

This extension removes puzzle search from ordinary signature generation and permits a reusable signature scheme whose security game covers multiple messages. A channel design would still have to authenticate its latest state, handle revocation and enforce unilateral exits. CTV-style templates can help encode exits and fee-reserve paths when their transaction fields are fixed. A general state update requires further covenant or dispute rules.

The next executable milestone for this sketch is a small regtest interpreter fork with a frozen transcript, complete decode vectors, malformed-witness cases and measured verification budgets. It must use an output whose only spend paths enforce the chosen PQ rule. The existing PQSB experiment can serve as a performance and deployment baseline while that fork is evaluated.
