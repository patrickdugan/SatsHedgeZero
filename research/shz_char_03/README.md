# SHZ-CHAR-03: fast provisional certificates with native checkpoints

Base: SHZ-CHAR-02 at 7b5ad3a044f854c8189d2a78898643c32debb5c5. Experimental private-regtest work. No deployment, real funds or claim of production BFT.

## Evidence that motivates this stage

The existing five-node test used separately funded local daemons on one host. Two trading ballots without injected delay had approximately 3.953 s median native publish-to-roll time and about 4.085 s when the four phase medians are summed. The older injected-delay study completed 10/15 cells. See ../shz_char_02/NATIVE.md and ../shz_char_02/receipts/rpc-analysis.json. The inherited Stage 6 BTC proof still uses original custody signers; permissionless on-chain Nova verification is open. The parent PR's five reported PR workflows are green at the pinned base. No later performance result is inferred.

## Implementation and authority boundary

- New `CertifiedWindowPolicy::CheckpointV1` opt-in for fresh receipt-enabled domains. Commits interval, per-cut limits and maximum windows (1..32); original policy encoding remains unchanged. Perpetual orders only for this checkpoint variant; options and spot intentionally unsupported by its trading path.
- The native proposal may concatenate several exact canonical receipt cuts. Each cut is reconstructed at its position from the replayed queue state, not the initial state. Reject interleaving, truncation, wrong order, excessive window count and invalid receipts. Check conservation and existing settlement authorization invariants at every cut boundary. Still one original native proposal, application certificate and native evidence, one authoritative WAL append. Control events remain separate. No new settlement authorization.
- Read-only `char_plan_window_after` plans a later cut against the replay of the entire pending prefix. `char::fast` derives a different proposal domain, with fixed slot = native ballot * 32 + prefix index. A fast proposal commits the cumulative bytes and all normal roots, and refers to the previous fast proposal digest (or initial native parent). An independently pinned fast signer journal must survive checkpoint and Bitcoin anchor changes. A fast certificate uses the original app electorate weights in a domain-separated context. It cannot verify as the native proposal. The current fast API does not run RPC/native history validation itself and relies on callers for anchor freshness, independent storage and replay approval. It is not a network BFT protocol or safe view-change mechanism.
- `verify_prefix` replays and verifies every fast certificate. `check_checkpoint` checks exact full-prefix promotion against the native proposal and command bytes. The authoritative native gate continues to require the original app certificate and native observation; it does not require the fast sidecar. Native consensus may choose a different legal history; a provisional client must invalidate mismatched previews and freeze on reorg. Do not market provisional receipts as completed fills, guaranteed inclusion or BTC-slashable finality. No external approvals, channel signatures, reservation release, withdrawal, or settlement effect may be produced from provisional state. DurableSigner is reused in separate domain; signers must not replace its namespace or discard old decisions. There is no fast service or persistent fast-chain store in this pilot.
- Only one pending prefix at a time. Replaying all cumulative prefixes costs O(K²) work (bounded by K<=32 and existing command/WAL limits). No speculative next-epoch signing, lock transfer, cross-epoch proof or recovery protocol. No double-buffer assumption in the implementation.

## Reproduce

```sh
cargo test --locked -p shz-dex --features char-regtest --test char_ordering
cargo check --locked -p shz-dex --no-default-features
node research/shz_char_03/model.mjs > /tmp/char03.json
diff -u research/shz_char_03/receipts/model.json /tmp/char03.json
```

The Rust suite adds a two-window signed trading fixture, four actual application votes using durable signer journals, rejection of fast certificate as native authority, prefix mutations, exact promotion, no authoritative WAL writes during preview and pinned replay after mock-native application. No native daemon or real settlement used by this test. CI must qualify compilation and regression outcomes.

## Capacity model

The model computes two conditional optimistic rates:
`K / (K * F + C)` for the one-prefix design and `min(1/F, K/C)` for ideal full overlap (not implemented), where F is assumed fast certificate service and C is fixed historical checkpoint service. Unit conversion yields windows/s. Uses historical phase medians, not fitted latency distributions; no checkpoint cost scaling and no failure recovery. Sweeps 50/100/250ms arrival, F=25/50/100ms, K=1/8/16/32/64/128. K>32 exceeds current bounds and is illustrative only. At 100ms arrivals even a hypothetical 25ms fast service and 32 windows cannot sustain all arrivals with the historical native costs; the native service alone requires at least 41 windows per checkpoint in the no-delay historical smoke run. Need native speed improvement, much larger verified bounds, or a real pipelined checkpoint protocol. Do not call modeled capacity a measured performance gain.

## Handoff

1. Run CI and independent code review; fix all compile failures. Add model/Lean proofs for fixed-domain fast quorum, slot injectivity, exact prefix promotion, no external effect, bounded backpressure, mismatch and reorg freeze. Prove abstraction/refinement gaps explicitly.
2. Implement persistent fast receipts and an opt-in authenticated operator service. Ensure independently pinned signer journals, monotonic slot fencing and read-only state across restart. No separate namespace reset per anchor/epoch. Validate native ancestry before signing. Bind fast certificate chain into a versioned mandatory checkpoint witness if the market promises fast inclusion; signers/consumers/replay must all enforce it. Define recovery for abandoned and conflicting prefixes; no timeout equivocation. Preserve native and application quorum.
3. Add measured fast network protocol (leader dissemination, independently controlled keys, view-change or explicit fail-closed behavior, signed receipt query, backpressure). Keep control and oracle events ordered. Measure signed orders, fills, cancellations, p50/p95/p99 by phase, physical pins, data availability and actual sustainable throughput. No trading with stale mark/expired collateral, no hidden optimistic credit.
4. Run pinned five-node native A/B qualification including SHZ-CHAR-02 batching and follower-local wake. Sweep checkpoint K=1/8/16/32, realistic signed traffic and independent RPC/P2P latency. Include native halt, forked or withheld payload, signer crashes, stale anchor, three/four votes, conflict, owner refusal and same-collateral exit. Keep all failures. No real funds, no live venue.
5. Investigate a next-epoch pipeline with explicit dependency lock and abort semantics. Never issue unconditional next-epoch receipt against unaccepted native parent. Distinguish conditional previews from finalized matching and from payment. Test data reconstruction and capacity at high input load. Permissionless on-chain Nova/BitVM proof remains a separate Stage 6 task; no conflation with application quorum.
6. Push each verified stage with immutable artifact URLs to draft PR. Do not merge or deploy.
