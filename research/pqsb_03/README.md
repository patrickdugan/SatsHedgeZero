# PQSB-03 hybrid custody observation adapter

Source: [JB-PQVM-04 immutable bundle](https://github.com/patrickdugan/jurassic-bitcoin/tree/a63ec2836182142522e5ea1b12ff392534a9e69a/research/jb-pqvm-04), [Core and Lean CI](https://github.com/patrickdugan/jurassic-bitcoin/actions/runs/47642637153). The archived hybrid run reports 41/41 checks; live legacy CPU fixture has reduced D=(59,59,59,59). Its level-124 geometry is distinct from a full-strength signing demonstration.

This is a read-only UTXORef integration, under the existing pqsb-regtest feature. It imports the existing Statement digest and private-regtest scope. An independently reviewed graph manifest must associate its reserve with the statement's remaining allocation. The graph pins identify exact safe holding and terminal outputs, including outpoints, script hashes and satoshi values. Recovery debits and the sweep fee must conserve that allocation.

The adapter recomputes a location report from an authenticated active-chain observation. The safe holding output remains the reported location until the sweep is observed with sufficient confirmations; conflicting outputs or mismatched lineage fail. Reorgs are handled by re-observation, leaving the existing independently retained one-time custody fence intact. A reduced fixture never becomes a level-124 result just because it confirms. An absent output is unresolved, not proof that funds arrived elsewhere.

This prototype does not implement a graph compiler, construct transactions, sign, broadcast, verify external observations, verify Script, or authenticate the supplied graph pins. The caller must independently verify those things. It cannot authorize a sweep using a PQSB-02 statement alone. No production routing or custody changes. No guarantee that the P2WSH stage inherits the terminal security profile.

Run:
```sh
cargo +1.96.1 test --locked -p shz-utxoref --features pqsb-regtest hybrid_audit
```

Next integration gates: a native private-regtest observer feeding this interface from validated raw graph transactions, a statement-to-graph proof adapter, and independent one-time setup and reorg fences covering every graph edge. Keep the urgent dispute path standard-relayable; the legacy sweep is asynchronous.

## Raw evidence adapter

The `hybrid_audit::raw_evidence` module adds an evidence-checked path. The receiver supplies a trusted snapshot of active-chain block identities, heights, and exact confirmed UTXO observations at one tip. Full raw blocks are separate untrusted inputs. The verifier checks canonical decoding, block-hash equality, block weight, txid Merkle root, and BIP141 witness commitment. It locates exact pinned outputs by txid and vout, checks amounts and SHA256 of raw scriptPubKeys, and checks a P2WSH safe output. For a terminal observation it authenticates the safe-parent and sweep blocks, derives the spend lineage and fee from the actual one-input/one-output sweep, and checks the revealed witness script hashes to the safe output. Same-block ordering and adjacent-block links are checked. A full independent active-chain/UTXO proof is outside the interface.

The original `inspect` method is a lower-level classifier and relies on preverified observations. Use `inspect_raw` for raw evidence delivered by another component. Neither method creates a spend or authenticates graph enrollment. Terminal profile labels are receiver-pinned research metadata, not inferred security levels. Missing current outputs remain unresolved.

The new unit tests use synthetic block commitments and no proof of work; they cover reorg reconciliation, wrong lineage, damaged transaction and witness commitments, missing evidence, trailing bytes, incorrect amounts and inconsistent snapshots. Native Core capture of the exact JB-PQVM-04 graph at every active-chain checkpoint is the next integration gate. The archived JB-PQVM-04 receipt lists txids and block hashes but does not include all raw blocks; do not substitute synthetic fixtures for that evidence.

## Native Core cross-repository replay

The CI job pins [Jurassic Bitcoin's capture hook](https://github.com/patrickdugan/jurassic-bitcoin/tree/c30bd301946d83cda89ef177cf564a8c7bfaaf59/research/jb-pqvm-05), the original Espresso revision, and the stock Core 31.1 binary hash. The hook observes the existing hybrid fixture on network-disabled regtest and exports only public test block bytes, fixture output pins, and consistent active-tip observations. The Rust ignored test is required by CI with the capture path supplied. It checks safe holding (285,000 sats), reduced-profile terminal holding (250,000 sats), terminal spent (unresolved), and reorg to reserve (unresolved). Corrupt raw block bytes and stale evidence at an unresolved snapshot must be rejected.

The generating node and fixture plan supply the trust roots. This test constructs a synthetic statement envelope for the reserve amount of 300,000 sats; it is not a production accounting authorization or a proof verifier. Full active-chain and unspentness are observed from the private node, and no new cryptographic or custody authorization is created. The terminal profile is deliberately fixed to the reduced CPU fixture.

Local replay, after capturing and verifying SHA256SUMS:
```sh
PQVM_NATIVE_CAPTURE=/path/to/capture cargo +1.96.1 test --locked -p shz-utxoref --features pqsb-regtest hybrid_audit_native_capture -- --ignored --nocapture
```
