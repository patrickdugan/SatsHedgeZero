# Lightninger post-quantum signatures

The first SIG-01 slice implements application authorization with BIP340, four SLH-DSA SHAKE profiles and an opt-in ML-DSA comparison. The crate takes a receiver-owned policy and a caller-provided entropy source. The application must supply canonical action bytes and commit request consumption together with the resulting state change.

## Reproduce native measurements

```sh
cargo +1.96.1 test --release --locked -p shz-pq-signatures --no-default-features
cargo +1.96.1 test --release --locked -p shz-pq-signatures --all-features
cargo +1.96.1 build --release --locked -p shz-pq-signatures --features lattice-comparison --example signature_bench
python -m pip install psutil==7.2.2
python research/shz_pq_signatures/benchmark.py target/release/examples/signature_bench /tmp/signature-cpu.json --lattice
```

Each algorithm runs in a separate CPU process. The Rust example measures key generation, signing plus encoding, and decoding plus verification of the same persisted wire representation in memory. The receipt includes individual timings and sampled peak resident memory. Signing and verification here cover a single local policy and a constant-size synthetic trading intent. Venue admission, browser performance, hardware acceleration and consensus spending require separate experiments.

The first Windows CPU receipt used five samples per algorithm. Times below are medians in milliseconds.

| Algorithm | Key bytes | Signature bytes | Keygen ms | Sign and encode ms | Decode and verify ms |
| --- | ---: | ---: | ---: | ---: | ---: |
| BIP340 | 32 | 64 | 0.120 | 0.116 | 0.092 |
| SLH-DSA-SHAKE-128s | 32 | 7,856 | 253.240 | 2,277.584 | 1.929 |
| SLH-DSA-SHAKE-128f | 32 | 17,088 | 3.581 | 82.357 | 4.881 |
| SLH-DSA-SHAKE-192s | 48 | 16,224 | 469.341 | 4,036.177 | 2.850 |
| SLH-DSA-SHAKE-256s | 64 | 29,792 | 293.595 | 3,673.964 | 5.241 |
| ML-DSA-44 | 1,312 | 2,420 | 0.127 | 0.240 | 0.109 |
| ML-DSA-65 | 1,952 | 3,309 | 0.165 | 0.208 | 0.150 |

SLH-DSA follows FIPS 205 using the pinned `fips205` 0.5.0 implementation. ML-DSA follows FIPS 204 via `fips204` 0.5.0 and requires `lattice-comparison`. The checked-in lockfile includes the package checksums. These research builds have no module-validation claim. [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)

## Wire and authority

Public key records encode ASCII `SHZK`, an 8-bit version of one, a 64-bit big-endian epoch, an algorithm byte and the full fixed-size public key. An envelope encodes ASCII `SHZS`, the same version and epoch format, a one-byte count, then one algorithm byte and fixed-size signature per entry in ascending algorithm order. An empty entry list, duplicate algorithms, unknown identifiers, invalid lengths and trailing bytes fail decoding.

The signed bytes start with the domain string `Lightninger authorization v1` and a zero byte. They then include the active epoch, the complete ordered algorithm/key list, the 32-byte deployment and principal identifiers, the action byte, a 32-byte request identifier, the big-endian 32-bit payload length and the entire payload. The limit is 64 KiB. FIPS signing also uses the non-NUL domain string as its context. The application chooses the expected deployment, principal, policy and action independently of the envelope.

An AND policy accepts exactly its configured signer set and current epoch, with every signature valid over the same intent. The verifier rejects a stripped entry, key changes or a relabelled epoch even when the available signature is otherwise cryptographically valid. Replay of the exact same bytes requires an application-level one-use check. Persist request consumption in the same transaction as admission, account effects or channel acknowledgement, and restore it consistently with the trusted key registry. The native tests cover malformed data, cross-action and cross-request substitution, downgrade, epoch changes and entropy failure. Persistent venue admission, restored backups and a concurrent signer state machine remain open.

One option for high-frequency authorization is to sign a Merkle root over (m) exact ordered intents. A receiver that caches the authenticated root amortizes one signature verification over (m) actions and checks a membership path per action. It still consumes each request identifier independently. A safe format needs separate leaf and branch domains, an exact leaf count and index, and the same deployment, principal and policy epoch binding as a single action. This batches fixed actions. Session delegation instead authorizes a constrained future signer and requires an explicit instrument scope, notional and rate limits, expiry, revocation and a separate replay namespace.

## Threat model

| Threat | Affected authority and qualification criterion |
| --- | --- |
| Classical elliptic-curve breakthrough or fault-tolerant Shor execution | Exposed EC public keys lose their discrete-log defense. Inventory both application keys and on-chain authorization. A hybrid conjunction binds an independent hash-based key, while an unmodified Bitcoin EC spend path or Lightning identity retains its own exposure. A NUMS Taproot internal key changes classical knowledge of the scalar and retains a public point. |
| Efficient classical tensor simulation | A concrete classical reduction, oracle complexity and measured resource estimate would establish which cryptographic problem becomes practical. Track advances in quantum-circuit simulation separately from evidence of an efficient attack on deployed keys. |
| Lattice complexity breakthrough | Evaluate the optional FIPS 204 profiles separately under the applicable lattice results. Compare size and throughput independently from migration eligibility. |
| Generic quantum hash attacks | Analyze preimages, collisions, multi-target losses and lifetime signature budgets separately. Track the actual hash outputs and the number of signatures and verification targets in each protocol. |
| Crash, restored backup or concurrent device | Persist epoch and anti-replay state across restart. A stateful signature path must reserve each signing position durably before releasing a signature. A backup restore needs a safe fallback, fresh key epoch or device isolation that prevents reuse of consumed positions. |

## Migration status

| Track | Classification | Evidence required for migration |
| --- | --- | --- |
| SIG-01 BIP340 and off-chain hash authorization | Existing BIP340 baseline is deployable today. New authorization is experimental under current consensus. | Integrate the verified policy into venue, DEX and browser entry points with durable replay controls and production key rotation. Qualify SHRINCS and SHRIMPS against their pinned implementations. |
| SIG-02 oracle confederation | Independent hash quorum certificates are an off-chain experiment under current consensus. | Verify membership and distinct signers, bind event and outcome, rotate epochs, and validate slashing under the actual NEAR custody and finality rules. |
| SIG-03 settlement descriptors | Existing P2TR and P2WSH are deployable today under their existing assumptions. P2MR and proposed PQ signature leaves are soft-fork dependent. | Validate inventory, recovery, witness templates and fee models on regtest. Admission of experimental funding must be tied to a qualified consensus environment. |
| SIG-04 DLCs | Hash-conditioned unilateral settlement requires new protocol research. | Define exact settlement transactions, oracle commitment and release rules, refund liveness and how shared outcome prefixes constrain payouts. |
| SIG-05 channels | Existing LDK is deployable today. A PQ-native channel needs experimental interoperability and settlement qualification. | Audit fund, update, revoke, transport, gossip and unilateral-exit dependencies. Prove safe resolution under timeouts and signer rollback. |
| SIG-06 current consensus custody | PQB, QSB and Binohash-derived spending are experimental under current consensus. | Independently reproduce the upstream regtest witness, mutation failures, weight, fee-bump and miner-policy results. Qualify the time-critical unilateral exit separately from reserves. |

Bitcoin BIP revision `1c7f8c0385d6984efd52e6e05f9cc087f9608b54` lists BIP360 v0.12.1 and BIP361 as drafts. P2MR removes the Taproot key-path spend and requires a separate choice of script authorization. BIP361 describes a staged migration and legacy-signature sunset. [BIP360](https://github.com/bitcoin/bips/blob/1c7f8c0385d6984efd52e6e05f9cc087f9608b54/bip-0360.mediawiki) · [BIP361](https://github.com/bitcoin/bips/blob/1c7f8c0385d6984efd52e6e05f9cc087f9608b54/bip-0361.mediawiki)

The SIG-06 upstream source pin is Fireblocks PQB `e99da3d2ed5d7e248bfdadb6f935ca837214572d`. Its upstream qualification and any miner-policy findings remain pending on this branch. [Fireblocks PQB source](https://github.com/fireblocks-labs/pqb/tree/e99da3d2ed5d7e248bfdadb6f935ca837214572d)
