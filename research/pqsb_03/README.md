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
