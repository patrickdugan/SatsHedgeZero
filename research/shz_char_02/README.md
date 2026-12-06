# SHZ-CHAR-02: Hyperliquid/Lighter parity qualification

Branch builds on SHZ-CHAR-01 commit f2a32b71b18643f8c3e042471e30aa1ff90345aa. Research-only; private regtest, no live venue or real funds. Source comparison: https://hyperliquid.gitbook.io/hyperliquid-docs/hypercore/order-book (semantic block ordering), https://hyperliquid.gitbook.io/hyperliquid-docs/hypercore/overview (reported 200 ms median committed latency; 0.9 s p99, co-located), https://hyperliquid.gitbook.io/hyperliquid-docs/for-developers/api/nonces-and-api-wallets (out-of-order nonce set). Lighter proof verification is an architectural target, not implemented here.

## Concrete implementation
- Existing TieredRouter already drains due cancels before other queued orders. Its admission tracks monotonically increasing account sequences. Reordering admissions would invalidate valid signed intents and violate certified receipt FIFO.
- Opt-in proposer/checker helper `crates/shz-dex/src/routing/char_parity.rs`: compose a fresh certified cut into all FIFO submissions followed by process attempts. Restrict to perpetuals, zero order delay and empty prior queue. Preserve normal replay/mark/entitlement checks. Reject same-cut post/cancel dependencies; investigate them separately. Caller must explicitly invoke checker before signing; V1 gate itself does not mandate this policy. Never assert global arrival order or use signed gateway receipts alone as slashing evidence.
- Payload prefetch checks proposal command/availability roots; fetch may overlap parent acceptance, but endorsement and authoritative application remain parent-gated. Archive identity, distribution, retention and independent availability attestation remain open.
- Accepted-effect binding commits exact accepted proposal, execution prefixes, clearing root and exact stable settlement authorization. Requires authorization event in the accepted payload, durable matching authorization, current parent/cursor and unfrozen gate. It is a public-statement digest; no actual Nova proof, BitVM verifier, or payment authority. Existing proofs have different statement semantics; do not splice their journal bytes without a verified refinement.
- Rust regressions exercise identical proposals across two replicas, cancel-vs-take competition, refusal of same-cut dependencies and exact binding/changed amounts/freeze. Rust toolchain unavailable in this session; CI compiles and tests the pushed branch.

## Reproducible model results
`node research/shz_char_02/model.mjs` produces the checked-in deterministic JSON. Executed in JavaScript before publication. Paired synthetic trials (4096 isolated resting quotes, independent from each other). The toxic flag is a generated proxy for a stale quote after a price movement. Maker cancel probability 87% in toxic cases and 20% otherwise, uniform modeled reaction delays, no fees, queue depth, price formation, tier-delay or strategic equilibrium. Windows are half-open; ties cancel first. Baseline processes immediately, candidate admits the whole cut then processes. These are illustrative experimental inputs, not fit to market data.

| window ms | toxic fills | benign fills | added p50 ms |
|---:|---:|---:|---:|
| 0 | 1258 | 2095 | 0 |
| 25 | 1040 | 2031 | 13 |
| 50 | 831 | 1970 | 26 |
| 100 | 541 | 1886 | 51 |
| 250 | 354 | 1840 | 125 |
| 500 | 293 | 1819 | 248 |

A second modeled workload uses 256 consecutive ballots per cell, fixed five equal operators, fourth response for each of two serial certificates. Independent prefetch can hide only fetch time, no speculative signatures. Synthetic one-way delays 10/25/100ms plus sampled service times; this is an optimistic stylized stage model, not an RPC measurement. At 100ms modeled delay the 100ms cadence accumulates over 34 seconds of p99 backlog even with prefetch, while 250ms cadence stays near 252ms. Regional independent nodes and direct network measurements are essential. 16 abstract scenario checks and all 32 equal-stake unavailable subsets also executed; two offline operators prevent four-vote quorum. These abstract checks do not prove the actual protocol.

## Next-stage handoff
See HANDOFF.md for concrete qualification sequence, acceptance conditions and unimplemented items. Do not merge to main or deploy until separately reviewed.
