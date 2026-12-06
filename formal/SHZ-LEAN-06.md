# SHZ-LEAN-06: certified minimum-capital placement

Base 7a7067071d52f746bbf865af15b73ce0cfa051ac, SHZ-LEAN-05 green across four workflows.

## Optimization model

Keep liabilities, fees, explicit permissions, existing vaults and collateral domains fixed. Add nonnegative supply z_i to existing vaults. FixedRoutes freezes all capacities. ElasticSelfRetention increases each vault's single implicit self-retention arc by its own top-up, as the settlement graph would do.

Let B be the base maximum flow, D total demand, and R the maximum useful demand with unrestricted placement behind the permitted routes. For fixed routes R = sum_j min(d_j, sum_i c_ij). For elastic self retention, the home vault capacity may cover its whole retained demand; all explicit routes remain fixed. The irreducible connectivity deficit is D-R. When D=R the minimum added capital is D-B. Otherwise the plan minimizes added capital to reach R (best effort, no complete settlement).

A tight base cut bounds any expanded flow by B + sum_i z_i: min(s+z,c+w) <= min(s,c)+z if w<=z. This includes a unique elastic self arc. A feasible expanded allocation at the route ceiling with exactly R-B additional supply therefore certifies optimality. The solver preserves its base residual flow, raises source capacities (and self capacities under the elastic policy), augments, and computes canonical top-ups max(0, outgoing_i-original_i). No augmenting path revisits the super-source. The Lean module proves the relevant sum and monotonic-source-usage bounds, plus weak-duality optimality; the Rust acceptance checker does not rely on solver termination or path selection.

## API

analyze_capital_placement(snapshot, expected_hash, policy) -> CapitalPlacementPlan
verify_capital_placement(snapshot, expected_hash, policy, plan) -> Result<(), UtxoRefError>

The certificate includes the original tight cut when B<D, final allocations, per-vault top-ups, irreducible per-target route shortfalls and exact objective values. The verifier reconstructs the problem from the authenticated snapshot and checks all claims without running max flow. When B=D, the zero-top-up final allocation itself establishes base feasibility. No legacy settlement or serialized batch schema changes.

The batch input u64 limit is reported separately as fits_batch_u64 (original inputs plus top-ups, fees frozen). A mathematical plan can exceed that bound. A plan is diagnostic only and may not authorize or broadcast a settlement. Real input availability, change scripts, fee changes, top-up limits and custody remain external.

## Evidence and reproduction

- Exhaustive 729 two-vault worlds x two policies; independent brute force maximizes serviced demand then minimizes top-up cost.
- Certificate mutation checks, full-width boundary and legacy input overflow.
- Existing capital-cut and CET regression suites.

```sh
python3 formal/verify.py --check-audit-rejections
cargo test --locked -p shz-utxoref
cargo test --locked --release -p shz-utxoref --lib capital_placement -- --nocapture
```

CI must pass before making runtime verification claims. This is a mathematical specification with reviewed source correspondence, not automated Rust refinement or an unconditional theorem about termination. Additional map passes and diagnostic latency are unmeasured.
