# Published Char source and native qualification

The adapter targets [`judica-org/char` at `36a0fa8a88cf4373d00f4a7973d19b223bed6952`](https://github.com/judica-org/char/tree/36a0fa8a88cf4373d00f4a7973d19b223bed6952), on the published `snapshot` branch. Its Bitcoin Core base is `d0f6d9953a15d7c7111d46dcb76ab2bb18e5dee3` (v30). The integration accepts only the known Bitcoin regtest genesis and a loopback cookie-authenticated RPC connection.

`NativeObservation.upstream_revision` identifies the adapter's wire specification. RPC responses cannot authenticate the running executable. Qualification pins the source checkout, checks that tracked files are pristine, and records the executable's SHA-256. Operators must repeat this step for their own executable.

## Source findings that affect the gate

| Finding in the published revision | Integration behavior |
| --- | --- |
| `DecisionRoll::EnoughProposalWeight` accepts `3 * amount >= 2 * total` and uses `uint64_t` multiplication. | The consumer uses `u128` arithmetic and requires `3 * endorsed > 2 * total`, then applies the separate strict application certificate rule. Exact two thirds fails. |
| `DecisionRoll::ContextualVerify` includes a warning about callbacks counting inactive bonds. | Each proof's anchor is queried against the active stake snapshot for the roll's block; inclusion, ignored status, weight and snapshot identity must agree. |
| `PreVerify` orders distinct attestation hashes. | The consumer also rejects repeated anchor IDs, derives each domain chain ID and binds ballot, domain, payload and block. |
| The source exposes `ImpossibleRoll`; the current website discusses `BallotSkipCertificate` and stronger skip semantics. | An `impossible` RPC result freezes progress through that ballot. Timeout and missing data cannot advance the application cursor. |
| `ImpossibleRoll` checks `(observed weight - largest candidate weight) * 3 > total weight`. | This legacy condition receives no application skip authority. A future skip adapter needs separately pinned code, adversarial-budget semantics, complete proof verification and a protocol revision. |
| `domain_registry` is the source's scheduling RPC. | The adapter uses `domain_registry ["schedule", preimage_hex, info]`. Website names from another version are excluded. |
| `addreferendumvote` chooses a pending ballot inside the node; background null-fill can advance it. | `publish_expected` checks `next_ballot` and local leadership before publication. Only a later exact ballot-and-payload match can authorize application replay. A staging acknowledgment grants no authority. |
| The node signs opaque application bytes. | Independent operators replay the Lightninger command batch before producing application signatures. Native Char signatures alone cannot certify the orderbook transition. |

The relevant source is [decision_roll.h](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/char/primitives/decision_roll.h), [impossible_roll.h](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/char/primitives/impossible_roll.h), [char_rpc.cpp](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/rpc/char_rpc.cpp), and the upstream [resolution functional test](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/test/functional/char_rpc_getreferendumdecisionroll.py). The website's current [consensus](https://char.network/docs/consensus) and [RPC](https://char.network/docs/rpc) pages describe an evolving interface; the pinned source controls this adapter.

## Exact RPC contract

All hashes below use the node's displayed hexadecimal byte order. `preimage_hex` contains the original domain bytes. The domain identity is `reverse(SHA256(CompactSize(length) || preimage))`.

| Method and positional arguments | Fields consumed |
| --- | --- |
| `getblockchaininfo []`, `getblockhash [0]` | `chain == "regtest"`; genesis `0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206` |
| `getblockchaininfo []`, `getblockhash [height]` | `blocks`, `bestblockhash`; canonical history checks before another apply or effect |
| `getdomaininfo [preimage_hex]` | `next_ballot`, `is_next_leader_mine`; ballots begin at zero |
| `domain_registry ["schedule", preimage_hex, info]` | `success` |
| `addreferendumvote [[{preimage_hex: payload_hex}], "is_leader"]` | Boolean keyed by `preimage_hex`; staging only |
| `attestbonds [true]` | Asynchronous qualification nudge; background signing may already have consumed the staged vote. The `false` form waits synchronously and can take tens of seconds while preparing PureSign proofs. |
| `getreferendumresolution [preimage_hex, start, end, 2]` | Inclusive, ordered range of at most 100 results; each has `domain_hash`, `ballot_number`, `found`, `resolution_type` |
| `getblockheader [roll_block_hash, true]` | `hash`, `height`, positive `confirmations`; orphan or insufficiently confirmed anchors fail |
| `getcharstakesnapshotinfo [roll_block_hash]` | `context_blockhash`, `active`, `snapshot_blockhash`, `snapshot_height`, `active_from_height`, `active_until_height`, `total_weight`, `quorum_reachable` |
| `explaincharbondstake [anchor_id, roll_block_hash]` | `bond_txid`, `context_blockhash`, `snapshot_blockhash`, `included`, `locally_ignored`, `weight` |
| `getattestationforbondatballot [domain_chain_id, ballot]` | `char_hash`, `chain_id`, `ballot_number`, `block_hash`, one `{key: domain_hash, value: payload_hex}` entry |
| `get_leader_for_ballot_current_block [[{key: preimage_hex, start_ballot, end_ballot}]]` | Upstream diagnostic response: array containing `key`, `blockhash`, `selections: [{ballot, bond}]`; the adapter's publication gate uses `getdomaininfo` |

A decision result contains `decision_roll: {roll_hash, data_hash, serialized, data, attestation_hash, proofs}`. `serialized` is the plain `DecisionRoll` encoding; each `proofs` entry is a plain serialized `CheckableAttestation`. At verbosity two, the adapter compares those separate proof bytes against the embedded proof sequence. The top-level `attestation_hash` must equal the final proof's canonical hash.

Stake amounts arrive as BTC decimal numbers. `serde_json` preserves decimal lexemes through `arbitrary_precision`; conversion to satoshis uses checked integer arithmetic. Strings are accepted for reproducible fixtures. Scientific notation, negative values, sub-satoshi precision and overflow fail.

## Wire commitments

`H(x)` means a single SHA-256. Bitcoin header hashes use double SHA-256. Internal serialized hashes are 32 raw bytes; RPC displays them in reverse order. Every CompactSize value must use its shortest encoding. Trailing bytes fail.

| Object | Serialized fields in order |
| --- | --- |
| `DecisionRoll` | Payload leaf hash, Bitcoin block hash, CompactSize proof count, proofs, CompactSize total weight, CompactSize added weight, CompactSize ballot |
| `CheckableAttestation` | Chain ID, predecessor attestation hash, CompactSize ballot, CompactSize header count and 80-byte headers in tip-first order, domain, payload leaf hash, genesis binding, signature |
| Genesis binding | Anchor ID, domain, CompactSize initial ballot |
| Signature | 32-byte `r`, CompactSize nonce-proof length, PureSign proof bytes, 32-byte `s` |

The referendum leaf contains `CompactSize(0) || CompactSize(payload length) || payload`. Its hash uses Bitcoin's tagged SHA-256 with tag `CHAR/raw-data`, over the CompactSize-prefixed leaf bytes. The attestation body hashes `chain || predecessor || ballot || block tip || encoded headers || leaf hash || H(genesis binding)`. Its canonical hash is `H(body hash || encoded signature)`.

The published `Char::TaggedHash(const char*)` constructor has a separate compatibility detail. `HashWriter << const char*` resolves to the boolean serialization overload and writes `01`. As a result, this revision derives a domain chain as `H(H(01) || anchor raw bytes || domain raw bytes)`. The adapter follows those bytes. [tag_probe.cpp](tag_probe.cpp) reproduces the overload with the upstream headers and exits successfully only when the output is `01`. This behavior is visible in [txid_types.h](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/char/primitives/txid_types.h), [attestation_chain_namespace.h](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/char/primitives/attestation_chain_namespace.h), and [serialize.h](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/serialize.h).

Attestation hash and serialization rules come from [attestation.h](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/char/primitives/attestation.h), [bamboo_value.cpp](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/char/primitives/bamboo/bamboo_value.cpp), and [util.h](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/char/util/util.h). Proof ordering follows raw-byte `memcmp` in [uint256.h](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/uint256.h).

## Verification and trust boundary

Rust reparses persisted evidence before journal replay. A live observation independently fetches native stake and the exact attestation identities, checks each enrolled anchor's current activity, and rereads the canonical block after those calls. A node-held PureSign verification result remains part of the trust boundary: this crate does not implement the upstream PureSign proof verifier. The application quorum uses its own BIP340 signatures and pinned operator-to-anchor mapping.

`verify_electorate` requires the complete configured application electorate's weights to equal the native snapshot denominator. Each member must be active, locally unignored and represented with its exact native weight. New stake, expiry or a changed ignored-anchor set requires an explicit new configuration before progress can resume. Application key ownership is established during enrollment; an RPC stake lookup cannot authenticate that mapping.

The native parser caps RPC bodies at 16 MiB, decisions at 8 MiB, proofs at 4,096, payload and nonce proof sizes at 1 MiB, headers per proof at 4,096, and historical anchor inputs per check at 65,536. A roll's proofs must all bind the proposal's exact Bitcoin context. Consumers retain every accepted historical anchor and freeze if any canonical hash changes. The current block's accepted receipt may be replayed locally; a fresh RPC check is required before subsequent authority or external effects.

Native bond slashing belongs to upstream's signer-key and bond machinery. [Attestation verification](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/char/primitives/attestation.cpp) validates PureSign topics; [SlashManager](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/char/services/slash_manager.cpp) reacts to leaked bond keys, ignores affected anchors and attempts bond transactions. An application orderbook error or an omitted receipt does not by itself produce that cryptographic evidence. Application fault evidence stays separate from claims about Bitcoin-enforced penalties.

## Control the native signing cadence

The published node automatically fills an idle tracked domain with an empty vote during a normal signing pass. Its pending tracker initializes the wait duration to zero. Unscheduling a domain only changes priority; the worker continues to visit it. These behaviors are implemented in [app_pending_tracker.h](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/char/storage/app_pending_tracker.h) and [pending_bamboo.h](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/char/storage/pending_bamboo.h).

The integration's private regtest configuration uses `-charattestintervalms=86400000`, a 24-hour periodic interval, and explicitly wakes a signing pass after staging each exact proposal. The CLI's `publish` operation verifies local replay, stages the expected ballot and requests one asynchronous attestation pass. [The native scheduler](https://github.com/judica-org/char/blob/36a0fa8a88cf4373d00f4a7973d19b223bed6952/src/char/services/attestation_scheduler.cpp) resets its periodic deadline after this wake. This gives the application time to gather its next certificate before another normal pass fills the next ballot.

Every native signer node in this operational setup needs the same controlled cadence. A wake can also visit other tracked domains. Operators must keep those domains under compatible control and handle a failed or ambiguous wake by checking the exact resolution before retrying. The periodic timer still runs after an idle day; it can consume an empty ballot and force this integration to stop. The consumer does not advance across such opaque ballots or a legacy `ImpossibleRoll`. The local qualification covers consecutive batches under explicit wakes. It establishes no protocol liveness guarantee for independent remote signers.

## Reproduce the native qualification

Build the exact source outside the SatsHedgeZero checkout. On a Debian-derived host, CMake, Ninja, a C++20 compiler, Boost headers, libevent and SQLite development packages satisfy this build. The qualification uses wallet support.

```sh
git clone https://github.com/judica-org/char.git /tmp/shz-char-source
git -C /tmp/shz-char-source checkout --detach 36a0fa8a88cf4373d00f4a7973d19b223bed6952
cmake -S /tmp/shz-char-source -B /tmp/shz-char-source/build -G Ninja \
  -DBUILD_GUI=OFF -DBUILD_TESTS=OFF -DBUILD_BENCH=OFF \
  -DENABLE_IPC=OFF -DWITH_ZMQ=OFF -DCMAKE_BUILD_TYPE=Release
cmake --build /tmp/shz-char-source/build --target bitcoind bitcoin-cli -j 2
cargo build -p shz-char --example native_probe
cargo build -p shz-char-router --features mock-regtest
python3 research/shz_char_01/upstream/qualify_native.py \
  --char-source /tmp/shz-char-source \
  --bitcoind /tmp/shz-char-source/build/bin/bitcoind \
  --probe target/debug/examples/native_probe \
  --router-binary target/debug/shz-char-router \
  --receipts /tmp/shz-char-native-receipts
```

The runner starts one temporary node with all peer networking disabled, creates a wallet and five separate 0.1 BTC stake anchors, mines the configured snapshot activation delay, publishes an application commitment and validates the returned real native evidence. Each amount is regtest-only. The temporary cookie and wallet disappear when the runner exits. The receipt records five anchors under one local operator. It offers no evidence about independent operators or a network partition.

`native_probe` uses a synthetic command to qualify the transport, native proof parser and application certificate. Its receipt explicitly identifies whether router replay was exercised. With `--router-binary`, the runner also invokes `qualify_router.py` against a separate fresh domain on the same private node. The helper prepares consecutive real router `Process` commands, gathers five durable application votes after replay for each batch, publishes each exact proposal to native Char, and applies its real decision through six native router instances. It checks cursor progression, idempotent retry and restart from an independently saved journal tip, then invalidates and reconsiders the accepted Bitcoin block to exercise the freeze path. The generator feature supplies public test identities; all running services select native evidence mode.

The runner writes `qualification.json`, `regtest-setup-rpc.json`, `native-observation.json`, optional `native-router.json`, and public node diagnostics. A failed run retains `qualified: false` with its observed error. Current checked-in receipts, when present, are evidence from the actual run and should be interpreted at their recorded scope. These local runs exercise neither production order flow nor remote venue execution.

Checked-in receipts live under [../receipts/native](../receipts/native). Earlier attempts are retained in numbered subdirectories; the top-level qualification receipt describes the current canonical run.
