# PQSB-06K: native qualification and independent exposure pin

Research only. Base PQSB-06J 7f849b54ef0ac9c68f19d93071201ffcfaf61cd8, draft PR #71.

## Executed local CPU work

exposure_pin.py: SQLite FULL synchronous append-only checkpoint sequence, atomic compare-and-set, HMAC-SHA256 domain-separated request and reply authentication; fresh challenge binds response to exact request. Registry and policy are pinned. A caller retries only the exact old/new transition. Two concurrent competing advances allow one winner. No raw witness data. Run python3 research/pqsb_06k/exposure_pin.py.

Local Python 3.13.5: 10/10 unittest assertions passed in 0.116s. Source Git blob 7bf7841f2e02af47c7e1e6be54eb002c14bbccb7, SHA256 a11aa88d465df035ef403441213f01e887bac600fd479f49f5d3641fbba8dba7. Negative controls intentionally reproduce authority snapshot rollback and acceptance of arbitrary next digest from a trusted writer.

The transport is an in-process callable in this prototype, not an independently deployed service. HMAC is shared-key authentication; holders can forge responses. Trust the writer to verify exact native history extension; compare-and-set alone does not establish validity of the next digest or global commitment uniqueness across independently provisioned registries. Trust the authority not to roll back or fork; freshness of challenge is not a proof of monotonic storage. External key management, authenticated remote transport, quorum fault domains and recovery remain open. No connection to Rust signer or native metadata append.

## Authored native qualification (pending hosted result)

pqsb_native_probe.rs reuses the existing isolated native qualification harness with a fresh dedicated domain. Five synthetic local anchors, all controlled by one operator. Publish real registry-specific proposal, wait for native decision, verify application certificate and append durable metadata; close/reopen at expected head and refuse stale genesis head. Then invalidate the pinned regtest block, verify refusal/freeze, unchanged journal and preserved reservation. A separate workflow builds pinned Char 36a0fa8a88cf4373d00f4a7973d19b223bed6952, runs the probe and uploads receipts. Qualification must be confirmed at exact head; local Rust/bitcoind unavailable. The first native journal record is tested; multi-record live append, independent operators, network latency distribution and process-crash injection remain future gates. No witness release or real funds.

The current head pin and native journal remain separate components. Before enabling egress, independently verify an append-only history extension at the pin or use a reviewed replicated authority that validates all commands, reconcile local/external commits after crashes, preserve irreversible history across native reorg, and validate actual transactions/contract permissions. Do not claim post-quantum consensus authentication. No mainnet deployment.
