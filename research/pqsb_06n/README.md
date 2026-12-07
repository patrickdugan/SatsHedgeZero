# PQSB-06N: finalized-order-first ML-DSA receipts

Base 17458fb2bdcc6bc1ee89454c7714496a138574f4; draft PR #71. Research only; no signer release or real funds.

## CI repair

06M CPU build failed (run 47767343794, job 146455469404) because serde_json::json! rejects Rust repeat-array syntax in object values. Bind arrays to local variables before passing into json!. The new probe has not been locally compiled. Prior 06K native qualification remains green; check all current exact-head workflows before claiming 06M native subprocess qualification.

## Executed local receipt

Python 3.13.5, OpenSSL 3.5.5, finalized_pq.py: 10 tests passed in 3.122s. Git blob 47c8e62df7fcd35dbe057ec2d4754c555b88be07. Reproduce from repository root: python3 research/pqsb_06n/finalized_pq.py and the same with --bench. 30 benchmark operations per primitive, median sign 6.831929 ms and verify 5.134261 ms, including CLI process and temp file overhead. ML-DSA-65 canonical DER SPKI 1974 bytes (1952 raw key bytes), signature 3309 bytes. Three replica signatures plus order signature 13236 bytes, excluding keys, identifiers and evidence. Not measured network latency, native auth latency or p99.

Four independent test keys and SQLite files, one centralized signed ideal ordering oracle and a synthetic one-frame history verifier. The ML-DSA-65 suite is enforced by SPKI OID/length and signature length. The signed order binds context, sequence, prior head and history hash, derived head and evidence hash; a receipt additionally uses a separate domain. Each replica checks the order signature and locally derives the expected extension before calling the durable CAS. Reject mismatched order before commit. Three distinct verified receipt signatures plus the signed order form a historical certificate. Old receipts do not establish fresh state. Test scope assumes immutable trusted context, trusted OpenSSL executable, no key compromise, deterministic verifier, serialized ideal ordering, and bounded synthetic evidence.

Competing unfinalized previews do not acquire durable locks; a single finalized order permits the same history to reach all intact replicas. This avoids creating a first-write split in a new deployment. It cannot safely recover already conflicting durable grants, as the legacy-split test demonstrates. Never clear or roll back a durable pin to perform view change. An equivocating order oracle and one rolled-back replica cannot form a second conflicting three-of-four certificate; two resets can. The signed oracle is not BFT, durable, concurrent-safe, or a real finalized Char proof. The tests also cover signature substitution, stale context, classical-suite rejection, sequential catch-up, and incorrect derived digest before commit. Replica files, keys and authority run on a single host. Ed25519 remains in the prior harness, and BIP340/PureSign/native verification are unchanged. ML-DSA receipt authentication alone does not make the whole protocol post-quantum.

## Next qualification

Replace the single oracle with a reviewed BFT ordered-log implementation and explicit proof of finality for the exact independently validated state transition, with prepare/view-change state separate from irreversible exposure history. Verify stable membership, persistent locking, timeout/view change, catch-up, retained grant and quarantine state, independent operators and lifetime fault assumptions. Already issued grants must survive reorgs and epoch handover. Use an explicit global registry identity and fresh authenticated read/egress barrier. Independently pin verified native evidence and measure under load. Never authorize from provisional orders, raw certificate mocks, local pin replay or this prototype. No live funds, deployment or claim of PQ native consensus.
