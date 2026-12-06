# SHZ-LEAN-07: certified joint collateral and route expansion

Base 56f0712695929c8ade0b8bfa0e1f8909293e0bf7, SHZ-LEAN-06 green across all four workflows.

## Objective

Given a validated snapshot with frozen obligations, fees and liabilities, a
policy lists bounded additional funding offers at existing vaults and bounded
linear-cost capacity offers on specified same-domain cross-vault or payout
routes (including hypothetical new routes). The optimizer first maximizes
served demand, then minimizes sum_i cost_i*z_i + sum_ij cost_ij*y_ij. Each
quantity is integer satoshis; costs are arbitrary nonnegative integer ticks per
sat. We model no fixed channel opening cost, latency or liquidity uncertainty.

The graph has parallel free/paid supply arcs and parallel free/paid route arcs,
plus demand sink arcs. FixedRoutes freezes the implicit self-retention cap;
ElasticSelfRetention allows the self route up to total demand, since the
source's actual total funded flow bounds its self use. Explicit paid self
route offers are rejected. The global legacy total-input u64 limit is
reported as fits_batch_u64, rather than imposed on the diagnostic objective.
Per-vault additional supply is capped to the representable u64 supply domain.
All numeric overflow in the objective or verifier is rejected.

## Independent certificate

A primal flow satisfies edge capacities and conservation. A source-side cut
with capacity equal to the flow value proves no competitor serves more demand.
Potentials p_v provide reduced costs r_e=c_e+p_tail-p_head: on an edge with
remaining capacity r_e>=0, and on an edge with positive flow r_e<=0.
Thus r_e*(g_e-f_e)>=0 for any alternative feasible flow g, and the potential
terms cancel because balances agree. This proves minimum weighted cost at
maximum service without trusting the solver's search.

The Rust diagnostic uses Bellman-Ford shortest augmenting paths, including
reverse arcs, with a simple tight-edge BFS path. It generates final potentials
from an artificial zero-cost super-source, and independently verifies the
certificate. A 65,536 augmentation cap fails closed; no general runtime bound
or completeness theorem is asserted. The verifier invokes no search.

## API

analyze_joint_expansion(snapshot, expected_hash, policy)
verify_joint_expansion(snapshot, expected_hash, policy, plan)

Plan includes top-ups, route expansions, actual allocations, cost, unfilled
demand, cut, potentials and canonical arc-flow vector. The expected policy
must be supplied to verification; all candidate expansion routes are checked
for known endpoints and domain isolation. It is a hypothetical plan and never
issues actual permissions, spends UTXOs or authorizes signatures. Zero-cost
ties can choose any optimal flow; no tertiary raw-capital objective.

## Tests

4,096 exhaustive tiny policy-worlds (two vaults, binary supplies/demands,
existing and offered cross-route capacities, per-source top-up limits, two
cost schedules, both self policies), compared to independent enumeration of
integer allocation matrices. Additional tests cover reverse-edge rerouting,
cost trade-offs, certificate/policy mutations, tagged payout destinations,
cross-domain and duplicate offers, and full-width arithmetic rejection.

Run from repository root:
```sh
python3 formal/verify.py --check-audit-rejections
cargo test --locked -p shz-utxoref
cargo test --locked --release -p shz-utxoref --lib joint_expansion -- --nocapture
```

The Lean theorem is a finite graph certificate result, not automated Rust
refinement. The graph construction and interpretation of paid capacity are
source-pinned and tested; actual capital availability, fee changes and
channel setup are external. No merge or deployment. Runtime measurements
and fresh CI required before further claims.
