# HD-02B qualification

Local command: `python -W error::ResourceWarning -m unittest discover -v`

21 tests, 0.487 seconds, OK. Original 9, durable 4, replicated 8. Six tested source/test files matched GitHub blob hashes after the SQLite handle fix.

Safety: fixed authenticated membership, durable honest per-key locks, at most f faulty replica identities over the key lifetime, and mandatory reservation before signing. Two q-sized quorums intersect in at least 2q-n > f identities, forcing an honest overlap. This proof is mathematical prose, not a new compiled Lean theorem.

Liveness counterexample: issue A on replicas 0,1,2; roll back replica 0; request B locks 0 and previously unused 3 but is rejected by 1,2. Neither A nor B can now obtain quorum. A separate test shows recovery succeeds if A is retried before conflicting B. Two equivocators also admit conflicting signatures as expected outside the bound. The tests demonstrate these counterexamples; a passing regression test is not evidence of guaranteed liveness.

Local interfaces model authenticated independent replicas. Network authentication, distributed seed custody, membership changes, a BFT agreement protocol and Bitcoin enforcement are absent. Never use these public test seeds or this simulator with funds. Lean compilation remains pending.

Next: HD-02C, agreement before irreversible one-time reservation, with explicit view changes and recovery; HD-03, transaction enforcement.
