# Native read-transport optimization (SHZ-CHAR-02)

Base evidence: 86251d40e090ee88113be0248b1340fd84878026. Historical timing analysis uses all 15 cells and the two trading ballots in each completed cell. Failures are retained separately. Run `node research/shz_char_02/rpc_analysis.mjs` and compare to `receipts/rpc-analysis.json`.

Native decisions still dominate the sequential path. On an authenticated local node, several independent reads are currently serialized: per-anchor membership, per-proof stake and attestation lookups, historical anchor hashes. This change adds bounded read-only JSON-RPC batching. Batch size is limited to 16 items and the existing aggregate HTTP cap and absolute deadline. Each result is bound to a distinct request ID, restored in request order, and fails closed on duplicate, unknown, missing IDs, errors, non-array responses, or length mismatch. Read method allowlist excludes voting, wakeups and all writes. No automatic downgrade on malformed batch, no cache, no changed native quorum or signatures. The initial chain and final ancestry/maturity checks remain; a batch is not an atomic snapshot. Legacy transport behavior remains the default via `batch_rpc_reads: false`. The default trait transport remains serial. Existing response fields and stake checks still run after receiving the batch. If the native daemon cannot handle the request or its response exceeds bounds, the application reports failure rather than proceeding.

Model of successful HTTP exchanges (no wall-clock claims): for five enrolled anchors, electorate validation drops from 10 to 6 exchanges; for four decision proofs, observation drops from 15 to 8. Historical anchor verification changes from one request per distinct height to one per group of up to 16. Read batching does not shorten relay/attestation consensus directly.

## Qualification

```sh
cargo test --locked -p shz-char
cargo test --locked -p shz-dex --features char-regtest --test char_ordering
cargo check --locked -p shz-char-router --no-default-features
node research/shz_char_02/rpc_analysis.mjs
```

New loopback tests exercise out-of-order response IDs, duplicates, missing and unknown IDs, error redaction, non-array and missing result, read bounds, and mutation rejection before I/O. Reuse the existing native qualification tests for all ancestry and binding failures. Run the actual five-node A/B experiment with the pinned Char binary and exact recipe from NATIVE.md, once as-is and once with `--batch-rpc-reads`. Compare successful and failed cells, RPC counts and stage timing; confirm identical semantic outcomes, independent pinned recovery, same quorum, reorg failure, and native null/skip halt. Repeat with isolated RPC vs P2P injection and profile leader publication and propagation separately. Do not infer a latency win before measuring it. The batch adapter has not run against the pinned native daemon in this session.

## Next steps
The fundamental consensus issue is seconds-long native roll propagation. Use per-node timestamped trace events for publish acceptance, leader attestation produced, each peer receives the exact leader digest, each follower wake, each follower signature, local decision, and verify/WAL. Parallelize read-only follower observations, without waking a signer until it has seen the exact leader vote and confirming it has not advanced. A staged digest is never a settlement authorization. Study a two-tier fast app certificate followed by Char checkpoint, with provisional state clearly separate and no irreversible effect until native checkpoint. Preserve all owner/peer/monitor custody rules, full logical WAL and reorg freeze. Native quorum recovery and safe skip semantics remain open. The stage-6 proof authenticates an exact bounded BTC spend with custody signers; full in-circuit matching/clearing and permissionless on-chain Nova verification are separate gaps. No live venue changes.
