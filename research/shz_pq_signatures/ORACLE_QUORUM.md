# SIG-02 oracle quorum and migration

The delayed public relay publishes BTC/USD marks. The offline prototype in `shz-oracle`, `shz-frost-member` and `shz-relay` adds three independent FIPS 205 SLH-DSA signatures to the existing FROST packet, or uses the SLH-DSA quorum alone under a different pinned epoch. The two command-line tools share the wire types with their host crates. Operator-approved files provide the proposals, pins and checkpoints. The running relay and its venue subscribers still use the classic network path.

## Signed bytes and receiver policy

A roster pins a stable 32-byte deployment scope, positive epoch, five fixed member positions numbered 1 through 5, a revocation bitmap and a mark verification mode. All five public keys use the versioned `SHZK` encoding and the roster epoch. Duplicate key material, non-SLH-DSA keys and rosters with fewer than three active positions fail validation. In hybrid mode the roster also pins a particular BIP340 group key. The roster ID is SHA3-384 over the domain and canonical binary encoding.

Each `SHZS` envelope signs the roster ID and exact statement under the common Lightninger authorization scheme. The member ID is right-aligned in the 32-byte principal. Mark request IDs are the big-endian stream sequence in the last eight bytes of a zero-padded request ID. An event request ID is the 32-byte event identifier. Marks, commitments and attestations have distinct action IDs. A certificate carries exactly three envelopes with strictly ascending member IDs. The receiver checks each envelope using the key for that member in its independently provisioned roster.

A mark signs the full existing public relay body, including status, source metadata, sequence, timestamp and predecessor. It uses compact, sorted JSON, with printable ASCII strings and signed integers in the interoperable 53-bit range. The prototype caps the canonical mark at 60 KiB. Every mark is scoped to the delayed BTC/USD stream. A mark in the hybrid epoch also requires a valid BIP340 group signature over the existing tagged SHA-256 digest of that same body. `frost_signers` is informational and outside that group signature. The 32-byte legacy chain digest stays in use for continuity. Its collision strength and trust in the initial checkpoint remain separate from SLH-DSA statement authentication. The cursor advances only for the next sequence, the expected predecessor digest and a strictly greater slot timestamp. Consumer freshness needs a trusted clock and a maximum-age policy.

An event commitment signs the event ID, a big-endian maturity in microseconds and an opaque 32-byte commitment. An attestation adds a big-endian outcome in price e8. The verifier checks both certificates and exact equality of the event, maturity and commitment. It accepts at or after the supplied trusted time reaches maturity. An event may span rotation with independently pinned historical and current rosters from the same deployment. The timestamp check governs acceptance and cannot establish when the votes were produced. Opening semantics for the opaque commitment, unique event allocation, oracle secrecy and an on-chain spend path belong to SIG-04.

## Member fencing and evidence

Each voter provisions one exclusive journal per deployment and member. Reuse that journal across key rotations. Before emitting a vote, it synchronously records the chosen decision and any higher active roster. The same statement can be retried after interruption. A different body for the same mark sequence, or a different outcome for the same event and action, is refused across restarts and across roster epochs. Refreshing the sources or timestamp of a signed mark would change its signed decision. A damaged journal fails closed. Exclusive file locks fence processes sharing the same local file. Trusted custody must protect against copying, restoring a valid older prefix, moving to a new journal with the same seed, or splitting the signer across hosts. The test workflow provides no external monotonic storage.

Equivocation evidence verifies two different statements from the same member, action, request and pinned roster. Sorting their decision fingerprints gives a canonical evidence identifier that stays stable if a signer re-signs one decision with fresh entropy. Historical rosters must remain pinned for evidence verification. The NEAR sandbox contract uses the same Rust verifier, ties deposits to member accounts, and consumes each offending slot at most once. Its retired epochs retain a finite challenge window. Challengers and the treasury can claim their share with a retryable transfer. Independent evidence gives a slash proof without nonce reuse or private-key recovery. [Contract and reproduction](near_bond/README.md)

Any two three-member subsets of five share at least one member. One equivocating member can be the whole intersection, for example when members 1, 2 and 3 sign one mark while members 1, 4 and 5 sign another. The Lean model proves intersection, the one-double-signer example and uniqueness under the assumption that each member signs at most one decision. It also proves conservation for the slashing split. Three available members suffice to certify a common proposal. Mutually incompatible locked proposals can stop progress. Production needs finalized proposal coordination and a consistent roster transition across receivers.

## Source and custody assumptions

| Path | Authentication and remaining trust |
| --- | --- |
| Existing Python delayed public relay | HTTPS fetching and member-side median checks underpin the signed packet. Source response hashes bind evidence but carry no verified provider signature. A valid group signature authenticates the body under the pinned group key. |
| Native Pyth Pro Solana adapter | The Rust verifier pins Ed25519 keys and verifies the provider envelope before parsing the price payload. Classical recovery of the provider signing keys would still compromise this source. [Pyth developer documentation](https://docs.pyth.network/pro/use-prices-on-blockchain/solana) |
| Chainlink Data Streams adapter | The Rust path recovers an ECDSA secp256k1 signer set against the pinned DON configuration. Source authenticity still depends on those keys and correct DON provisioning. [Chainlink documentation](https://docs.chain.link/data-streams/overview) |
| NEAR oracle bond custody | The new sandbox escrow verifies PQ vote pairs and transfers synthetic NEAR from an attached per-roster deposit. Its governance pins operator accounts and deadlines. The classic Rust Borsh vault models FROST nonce-reuse evidence. The separate Pyth NEAR research contract verifies Ed25519 provider and relayer signatures. Public deployment depends on independently governed custody and finalized roster publication. |

Three independent keys produce three independent SLH-DSA hypertrees. Their authentication paths use separately seeded roots. A multi-proof inside a shared tree would require a new scheme or a separate commitment layer. A membership Merkle proof alone removes no bytes from the three independent signatures and conveys little benefit with five provisioned keys. Before envelope and hex overhead, the three-signature floor is 23,568 bytes for SHAKE-128s, 51,264 for SHAKE-128f, 48,672 for SHAKE-192s and 89,376 for SHAKE-256s. The existing FROST group signature is 64 bytes. A genuine hash-based threshold signing scheme would need a single group verification instance, a distributed signing protocol and security under compromised participants, aborts, recovery and roster updates. Aggregate compression remains a research option. [NIST FIPS 205](https://csrc.nist.gov/pubs/fips/205/final)

## Reproduction

```sh
cargo build --release --locked -p shz-frost-member --bin shz-pq-oracle-member -p shz-relay --bin shz-pq-oracle-relay
python research/shz_pq_signatures/oracle_benchmark.py \
  target/release/shz-pq-oracle-member target/release/shz-pq-oracle-relay /tmp/oracle-quorum.json
lean research/shz_pq_signatures/formal/OracleQuorum.lean
```

The archived public FROST packet is verified with newly generated fixture SLH-DSA signatures from separate processes. The experiment checks both modes, a rotated roster with revocation, an event across epochs, signing-journal behavior and invalid inputs. The resulting oracle receipt includes process timings and packet sizes. To combine it with signature and order-admission results, pass the two binary paths to `benchmark.py` via `--oracle-member` and `--oracle-relay`.
