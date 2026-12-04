# PQ-06: channel signatures and recovery

`crates/shz-pq-channel` implements a channel state machine signed by two independent SLH-DSA-SHA2-128s keys. A separate runner exercises the pinned SHRINCS reference over channel lifecycle messages. The saved receipts report actual signatures and verification outcomes. Bitcoin consensus support and Lightning interoperability remain explicit gates.

## SLH-DSA channel lab

The Rust crate pins `fips205 = 0.5.0` and uses its FIPS 205 SLH-DSA-SHA2-128s implementation. Every accepted state requires both 7,856-byte signatures. The signing context is `SatsHedgeZero/PQ-06/channel-lab/v1`.

Canonical state bytes bind the schema and suite to a domain containing the chain genesis, deployment, channel identifier, and both peer public keys. A state also binds its operation, predecessor digest, sequence, funding epoch and outpoint, capacity, both balances, exit fee reserve, exit delay, and settlement-journal digest. Checked arithmetic enforces monetary limits and exact balance conservation.

Funding creates sequence zero after the supplied confirmation condition passes. An update preserves its funding outpoint and epoch. A splice advances the funding epoch and names a different outpoint; both peers sign the revised capacity and balances. Every successor increments the sequence and commits to the prior accepted state. The fixture supplies synthetic confirmation observations.

### Preventing conflicting proposals

`SigningFence` records one proposal digest per channel domain and sequence in a trusted directory. `create_new` makes the store once. `open_existing` checks its marker and file type. Reserving a new slot uses exclusive creation, writes the fixed-length digest, and syncs the file and directory before signature generation. A matching proposal can be retried. A conflicting proposal, incomplete file, or malformed store returns an error.

The channel tracks a pending proposal until it receives both signatures and applies that exact state. Recovery compares the supplied snapshot with an independently retained `RecoveryPin`, then reconciles the next-sequence reservation on disk. A pending signed successor blocks an exit from its predecessor until the peers reconcile the state. The external pin also carries closing and closed state so reopening a snapshot preserves the exit decision.

A checksummed close record shares an advisory file lock with signing reservations. The lock gives a concurrent close and successor reservation one order across processes. Recovery also adopts a close decision written before its external pin was saved. Once close is recorded, signing and state acceptance through that store fail closed.

These durability operations use POSIX directory syncing. The current implementation rejects unsupported directory-sync platforms. The application must protect the store and retain its recovery pin outside a rollbackable backup. File durability cannot detect restoration of every trusted record to the same old snapshot. Every signer for a channel must use the same trusted store or a separately qualified distributed equivalent.

### Exit and recovery

`force_close` returns a laboratory exit plan bound to the accepted state and a block-height delay. A pending proposal must be resolved first. `complete_lab_exit` rejects an observation earlier than that delay. Closing and closed snapshots refuse further updates.

The example executes fund, update, and splice; it then recovers the accepted state, creates an exit plan, and completes the delayed laboratory exit. It uses public deterministic fixture keys and no network connections. `authorize_production` always rejects. There is no transaction broadcaster or Lightning peer transport in this crate.

```bash
cargo test --locked -p shz-pq-channel
cargo run --release --locked -p shz-pq-channel --example pq_channel_lab \
  > /tmp/shz-slh-channel.json
```

The recorded run is [`evidence/pq/slh_channel.json`](../evidence/pq/slh_channel.json). It includes signature and state hashes, measured signing/verification times, recovery, and the closed pin.

## SHRINCS reference experiment

The Python runner pins [SHRINCS commit `ab78e53e09736576adc53a76a0e6aa0efbc8b6b7`](https://github.com/SHRINCS/shrincs-bip/tree/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7). It compares `impl/shrincs.py` with the exact Git blob, compiles those bytes directly, and bypasses Python's bytecode cache. Tests cover poisoned caches and source edits hidden through Git's `assume-unchanged` setting.

The selected unbalanced tree has three stateful leaves. The runner burns counter zero before signing to model a crash. Fund and update consume counters one and two. Splice, force-close, and recovery then use the reference's stateless path after exhaustion. All five signatures verify. Mutated message, context, signature, truncated encoding, and public-key controls yield 25 rejections.

| Signature path in this fixture | Observed signature bytes | Count |
| --- | ---: | ---: |
| Stateful, depth-two unbalanced tree | 564 | 2 |
| Stateless after exhaustion | 5,777 | 3 |
| Rust SLH-DSA-SHA2-128s channel signature | 7,856 | 6 across three jointly signed states |

Those values come from [`evidence/pq/shrincs.json`](../evidence/pq/shrincs.json) and the SLH channel receipt. SHRINCS is an experimental variable-time reference with experimental parameters. Its message sequence measures signature paths; the Rust state machine supplies the separate transition checks.

### Stateful counter durability

`StatefulCounter` commits a leaf reservation with SQLite before the caller invokes the signer. An immediate transaction serializes competing reservations. Reopening requires the trusted key ID and capacity; malformed types, capacity changes, mismatched keys, and a counter below the independently supplied floor fail closed. Exhaustion returns the stateless-path indicator.

The caller must durably advance its independent counter floor after reservation and before publishing a signature. A crash in that interval may waste a leaf. Restoring an old database without the independent floor could reuse one. The fixture keeps its floor in memory and labels that boundary in its receipt. An application adapter for an independent durable floor remains required.

```bash
python3 -m unittest discover -s research/pq_migration -p 'test_*.py' -v
python3 research/pq_migration/run_shrincs.py \
  --source /path/to/pinned/shrincs-bip \
  --receipt /tmp/shz-shrincs.json
```

## Fee accounting and consensus boundary

`witness_cost` counts CompactSize prefixes, all witness stack items, and the transaction marker/flag once. It uses checked arithmetic and rounds weight to virtual bytes before applying the fee rate. All-empty witness stacks preserve the non-witness transaction weight.

The fixture with a 100-byte stripped transaction, two 7,856-byte signatures, and a 71-byte script occupies a hypothetical 16,193 weight units, or 4,049 vB. At 2 sat/vB it would cost 8,098 sats. This calculation describes an encoding under proposed support. The signatures exceed the existing legacy stack-item limit, and the receipt explicitly marks the encoding as hypothetical.

A deployable channel needs a concrete activated transaction verifier, a Lightning protocol extension, durable state/revocation handling, fee recovery, and chain-reorganization handling. The code leaves `bitcoin_pq_consensus_verified`, `lightning_interop_verified`, and production authorization false until those paths have actual evidence.

## References

- [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).
- [Pinned `fips205` 0.5.0 API](https://docs.rs/fips205/0.5.0/fips205/).
- [SHRINCS reference at the executed commit](https://github.com/SHRINCS/shrincs-bip/tree/ab78e53e09736576adc53a76a0e6aa0efbc8b6b7).
- [Complete migration source register](../research/pq_migration/sources.json).
