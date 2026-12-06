# Private BitVM and payment-recovery baselines

The existing MNR-05 research fixture was rebuilt and run on private Bitcoin Core 31.1. Core exercised the honest Taproot payout, challenge-delay and two disprove paths. The same run confirmed the fixture's double-offline clearing transaction and unilateral fallback spends. These executions retain the original funding scripts, custody keys, and fee rules. [Raw Core receipt](receipts/bitvm-baseline/core_regtest_receipt.json)

The fresh bundle proves eight BIP340 authorizations and a three-fold unified batch over the exact MNR-05 private-regtest transactions. The Secq256k1 authorization proof is 11,980 bytes, and the BN256/Grumpkin unified proof is 12,784 bytes. Independent verifier setup reconstructed both pinned keys, accepted both proofs, and rejected each mutated public state and proof. [Public claims and proof bytes](receipts/bitvm-baseline/) · [Independent verification](receipts/bitvm-baseline/independent_verification.json)

A separate LDK regtest test submitted 1,000,000 msat and deliberately lost the response. Recovery reopened the operation journal, reconciled the terminal result from durable channel monitors and blocked a duplicate dispatch. The native Char effect fixture and this LDK payment use separate operation IDs. [Lost-response and deduplication receipt](receipts/ldk-baseline/capability.json)

The Stage 6 bridge is a separate run. It links a native-accepted Char reservation to a single BTC spend and uses the original custody keys with a boundary-enforcing Taproot leaf. The circuit and Bitcoin checks, including the remaining permissionless verification gap, are described in the [Stage 6 report](STAGE6.md).

Use the existing MNR-05 CLI `run-all <private-bitcoind> <output>` and `verify-persisted <output>` to regenerate and verify the baseline. The artifact directory contains only synthetic-private-regtest public evidence and compressed proofs.
