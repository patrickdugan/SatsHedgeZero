# PQ-01 through PQ-06 implementation

This change adds hybrid authorization, PQ oracle certificates, funding exposure tools, hashlocked settlement, a bounded proof runtime, and channel-signature experiments. Each component exposes its verification scope. Existing mainline settlement remains on its current cryptographic assumptions while the new modules supply the migration interfaces and reproducible research evidence.

## Status by workstream

| Workstream | Implemented behavior | Remaining deployment gate |
| --- | --- | --- |
| PQ-01 | Mandatory BIP340 + ML-DSA-65 signatures over versioned, domain-bound intents; bounded decoder and replay-store interface | Authenticated key enrollment, durable atomic business-action admission, custody integration, and review |
| PQ-02 | Three through five distinct hybrid signatures from an enrolled five-member committee; outcome binding and authenticated equivocation evidence | Independent operators, durable signer state, and a settlement verifier for any bond penalty |
| PQ-03 | Public-key exposure inventory, sorted 2-of-2 P2WSH construction, specification-pinned P2MR research gate, pinned PQB experiment | Actual wallet exposure data and a qualified on-chain PQ spending path |
| PQ-04 | Compressed hashlocked CET plans, PQ-certificate-bound releases, actual presigned P2WSH spends and unilateral refund on regtest | PQ transaction authorization, larger schedules, wallet persistence, fee recovery, and Lightning integration |
| PQ-05 | Bounded leaf scheduling, pinned manifests and checkpoints, exact Nova export/adapter, and actual Spartan-WHIR proofs of the Nova v2 transcript/accounting relation for 1/2/4 rows | Qualified recursive full settlement proof, larger proof workloads, GPU measurements, and a concrete Bitcoin dispute verifier |
| PQ-06 | Two-party SLH-DSA channel state machine with durable signing fence; real SHRINCS stateful/exhausted signatures; fee accounting | Activated Bitcoin support, Lightning interoperability, independent recovery storage, and production key handling |

## Cryptography and wire boundaries

[`shz-pq`](../crates/shz-pq/README.md) pins `pqcrypto-mldsa = 0.1.2` and uses the workspace's BIP340 implementation. Every accepted hybrid authorization verifies both components. The Schnorr component signs SHA-256 of the canonical transcript. ML-DSA uses the complete transcript and the `SHZ/HYBRID/V1` context. Version and suite identifiers, deployment, chain, account, action, policy, key fingerprint, nonce, and validity window all enter the authenticated bytes.

The account's trusted enrollment supplies the public key. `ReplayStore::consume` provides a compare-and-advance boundary; the included adapter keeps it in process memory. Services must make the authorized business action and its nonce advance one durable transaction.

PQ-02 enrolls exactly five members and rejects repeated member identities or repeated component keys. A certificate verifies every supplied vote and requires at least three distinct enrolled members. Its private verification receipt carries the authenticated statement and member IDs into PQ-04. A changed outcome, mismatched policy or epoch, expired vote, malformed signature, or downgrade fails verification.

The [PQ-01/PQ-02 README](../crates/shz-pq/README.md) defines the complete transcript and certificate formats. [NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) specifies ML-DSA; [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) specifies SLH-DSA. These algorithm choices carry no claim of FIPS module validation for this integration.

## Measured evidence

The local hybrid benchmark ran 32 iterations on an Intel Xeon Platinum 8573C. Its mean signing time was 843.531 microseconds, hybrid verification took 254.094 microseconds, and verification of a three-member certificate took 991.438 microseconds. A hybrid signature occupies 3,373 bytes; the compact certificate occupies 10,459 bytes. See the [complete receipt](../crates/shz-pq/benchmarks/local-2026-12-04.json) for parameters and encoding sizes.

Bitcoin Core 31.1 confirmed seven PQ-04 transactions: all four supported CET branches, two additional quorum selections, and the presigned refund. Nine malformed or premature transactions were rejected. The 1,156-byte witness script produced CETs of 435–483 vB and a 441-vB refund. The [regtest receipt](../evidence/pq04_regtest.json) records the actual transactions. Both parties' ECDSA signatures still authorize every spend.

The [SHRINCS receipt](../evidence/pq/shrincs.json) records five verified signatures and 25 negative controls. A burned leaf models a crash. The next two stateful signatures are 564 bytes each, followed by three 5,777-byte stateless signatures after exhaustion. The [SLH channel receipt](../evidence/pq/slh_channel.json) separately measures real 7,856-byte SLH-DSA signatures while running funding, update, splice, recovery, and delayed laboratory exit.

The [PQB baseline](../research/pq_migration/PQB_BASELINE.md) passed all 45 selected upstream tests with zero skips. Its real seeded script is 4,696 bytes with 199 counted opcodes. The pinned Core-linked helper accepted an elided-puzzle rehearsal and rejected the unground full-puzzle candidate. The runner records helper digests and declared source provenance. GPU grinding and a confirmed full PQB spend remain open.

The [proof report](SHZ_PQ_05_PROOFS.md) and [proof receipts](../research/pq_proof_runtime/results) separate native replay from cryptographic proof measurements. Runtime workloads contain 64, 256, 1,024, and 4,096 total rows in leaves of at most 32 rows. The hash-based proof runner preserves the Nova v2 transcript/accounting semantics while using byte-valued public inputs over KoalaBear.

| Rows in the actual relation proof | Prove time | Verify time | Proof bytes | Peak RSS |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 0.759 s | 0.220 s | 485,287 | 483,819,520 bytes |
| 2 | 23.445 s | 0.691 s | 603,291 | 873,562,112 bytes |
| 4 | 17.815 s | 1.245 s | 604,379 | 1,274,380,288 bytes |

These diagnostic samples use different recommended WHIR parameter schedules and include grinding work. The large verifier keys occupy about 73–219 MB and can be regenerated from the pinned circuit. Persisted proofs reverify, and coherent adversarial fixtures fail the arithmetic and accepted-order constraints. Two eight-row attempts ended with signal 9 during setup; their failure receipts are preserved. The observed exits establish no specific cause of the kill.

Signature verification, nullifier rules, and the wider native settlement checks remain outside this proof relation, matching the existing Nova boundary. WARP and Arc accumulation adapters remain unavailable. The RTX 5080 target and its 16 GiB budget require a run on that device. A CPU native-replay rate cannot establish the target of ten cryptographically proven settlement batches per second.

## Recovery and trust

Each persistent or external boundary has an independent pin. An account enrolls its hybrid key and policy. HDC peers retain their finalized contract plan and verified presigned transactions. The proof scheduler accepts an independently retained manifest digest and rechecks completed witnesses during restore. The external Nova adapter requires the verifier executable, verifier key, exact journal, and expected statement to match operator-retained hashes.

The channel signing fence reserves a domain/sequence slot durably before creating a signature. Its recovery logic reconciles the next reservation, including a crash after signing but before saving a new recovery pin. A signed pending successor prevents closure from the older accepted state. A trusted directory and independent recovery record remain application requirements.

The SHRINCS counter burns stateful leaves with a SQLite transaction. The caller also maintains an independent floor so restoring an old counter database cannot reuse a signature leaf. The example labels its in-memory floor; a deployed signer needs a durable adapter.

## Reproduction

The root workspace uses one locked dependency graph. External proof experiments have their own pinned workspace and lockfile. The dedicated workflow, [`.github/workflows/shz-pq-ci.yml`](../.github/workflows/shz-pq-ci.yml), runs the CPU and regtest checks and uploads fresh receipts.

The [local validation record](../evidence/pq/validation/summary.json) contains 380 passing workspace tests, three existing ignored Core-dependent tests, a successful workspace Clippy run with warnings denied, 18 migration Python tests, and 16 proof-tool Python tests. The standalone circuit tests and upstream qualification results are recorded with the proof experiment. CI requires fresh output and verifies report flags, artifact hashes, and byte counts before accepting a proof run.

```bash
cargo test --workspace --locked
cargo clippy --workspace --all-targets --locked -- -D warnings
python3 -m unittest discover -s research/pq_migration -p 'test_*.py' -v
python3 -m unittest discover -s research/pq_proof_runtime/tests -v
```

| Detailed run | Instructions |
| --- | --- |
| Hybrid signatures and oracle certificates | [`crates/shz-pq/README.md`](../crates/shz-pq/README.md) |
| Funding exposure, PQB, SHRINCS, channel state | [`research/pq_migration/README.md`](../research/pq_migration/README.md) |
| Bitcoin Core HDC spends | [`research/pq_hdc/README.md`](../research/pq_hdc/README.md) |
| Native workloads and hash-based proof experiments | [`research/pq_proof_runtime/README.md`](../research/pq_proof_runtime/README.md) |

The general [source register](../research/pq_migration/sources.json) and [proof source register](../research/pq_proof_runtime/sources.json) bind the reports to exact upstream revisions. Research production gates remain closed until their documented acceptance criteria have corresponding evidence.
