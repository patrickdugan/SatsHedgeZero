# Unilateral exits during a native halt

The native five-node drill induced a legacy impossible roll, reopened the frozen Char WAL from its pin, and disconnected all five P2P nodes. While the application cursor remained frozen, separate Bitcoin Core 31.1 private-regtest chains exercised the existing DLC and UTXORef custody paths. The observed application status and pins stayed the same before, during and after both exit runs. The exit fixtures use their own funding outpoints. An end-to-end drill with the same collateral enrolled in the native trading fixture is still open. [Combined halt and exit evidence](receipts/exit-baseline/during-native-halt.json.gz)

| Case | Verified private-regtest result |
| --- | --- |
| DLC with matching attestation | The early unilateral CET was non-final. The signed CET confirmed at the eligible height. |
| DLC with missing attestation | A different event's attestation could not complete the CET. The pre-signed refund stayed non-final until its CLTV threshold. |
| Refund reorg | Invalidation detached the lock-height and confirmation blocks. Core restored the funding outpoint and rejected the refund at height 269. On the alternate branch the same refund and CPFP child reconfirmed at 271. Core rejected duplicate submission. |
| UTXORef with Bob offline | Core confirmed the signed clearing transaction and the unilateral CLTV fallback, and the six-block watchtower reorg drill passed. The original Taproot and custody-signature rules supplied authority. |

[Refund and reorg](receipts/exit-baseline/dlc-refund-reorg.json) · [Offline UTXORef and watchtower](receipts/exit-baseline/utxoref.json)

The independent on-chain paths use preauthorized spend material and the existing settlement prerequisites. A missing or stale Char proof supplies no new authorization. A missing oracle attestation can leave the refund as the available DLC path. Neither the native committee nor the archive can replace a custody signature, and an external Lightning payment must be reconciled through its own durable evidence.

To repeat the combined drill, run `native_faults.py` as described in [the native qualification](NATIVE.md) with `--case impossible --exit-cli target/debug/shz --core /path/to/bitcoin-core-31.1/bin/bitcoind`.
