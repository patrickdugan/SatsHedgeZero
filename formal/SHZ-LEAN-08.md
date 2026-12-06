# SHZ-LEAN-08: certified marginal route value

Stacked on SHZ-LEAN-07 at 50d6b2596634346d692c55b6de7e8b365e051757. This base repairs the Rust fixture's bitmask literal types; the prior revision passed Lean but failed Rust test compilation. Fresh CI required.

## Objective

Freeze all existing supplies, obligations, fees, capital offers and paid route offers. Append a zero-cost hypothetical same-domain non-self arc from one specified vault to one tagged vault/payout destination. Evaluate capacities 0 and a strictly increasing requested grid of at most 64 positive increments. Effective capacity is min(requested, total demand). Every point independently maximizes service then minimizes the original weighted cost. An extra free arc leaves all paid offers unchanged. This is a conditional route-value diagnostic, not a route authorization, a fee quote, or an actual channel opening.

Let F(k) be optimal serviced demand, C(k) the minimum cost at F(k), and p(k) any verified reduced-cost potential vector. For k1<=k2 (effective capacity), write delta=k2-k1. Tight cuts prove 0<=F(k2)-F(k1)<=delta. Only when service is unchanged do we report cost savings S=C(k1)-C(k2).

Define shadow(k)=max(0,p_head(k)-p_tail(k)) for the new free arc. Both endpoint certificates imply

    delta * shadow(k2) <= S <= delta * shadow(k1).

The upper bound may additionally be clipped by the nonnegative cost at k1. The lower and upper endpoint dual bounds follow from comparing reduced costs at equal node balances with one changed arc capacity. Potential degeneracy can yield a range rather than a single marginal price. Consecutive intervals on the same service plateau share a middle potential, giving nonincreasing average savings, even for unequal interval widths. No slope claim is made across service changes.

## API

analyze_route_sensitivity(snapshot, expected_hash, policy, request)
verify_route_sensitivity(snapshot, expected_hash, policy, request, report)

The report includes scenario-specific joint plans, a canonical extra arc at every capacity (including zero), requested and effective capacities, its actual usage, shadow, interval certificate and cost saving relative to baseline when defined. Scenario plans contain one extra arc and must be verified through the report API, not the standalone joint expansion verifier. The verifier reconstructs the expected request/policy and every graph, checks primal/cut/potentials and all interval/summary claims without invoking search.

Example: A has 2 sats, B has 0, B needs 3, paid A->B capacity 1 at cost 2, B top-up up to 3 at cost 5, elastic self retention. Costs for additional free A->B capacity 0,1,2,3 are 12,7,5,5; service is 3 throughout. Marginal savings are 5,2,0 cost ticks. This is a small synthetic example, not market data.

## Scope and tests

- 8,192 optimal points across 2,048 tiny policy-worlds, four capacities each; independent brute-force matrix allocation oracle.
- Mutations of primal summaries, shadows, interval bounds, capacity grid, ordering, snapshot and endpoint identities.
- Exact service-changing case, zero-cost plateau and full-width requested-capacity clipping.
- Lean proves general finite-graph capacity growth, dual sensitivity bracket and diminishing stable-service average savings. Unconditional witness existence, compiled Rust refinement, real liquidity, topology authorization and opening fixed costs remain open.

```sh
python3 formal/verify.py --check-audit-rejections
cargo test --locked -p shz-utxoref
cargo test --locked --release -p shz-utxoref --lib route_sensitivity -- --nocapture
```

The report is diagnostic. No deployment, merge, signature or new UTXO. Per-grid-point solver budget remains the prior 65,536-augmentation limit; no latency benchmark performed.
