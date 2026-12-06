# SHZ-LEAN-09: fixed-charge topology optimization

Stacked on SHZ-LEAN-08 at dbedf2bdf2e4dc11a7ae1b446eac0f08570ecbe8. Fresh CI required.

## Model

Given frozen liabilities, existing supply and linear paid offers, choose a subset
of at most twelve hypothetical directed route-capacity offers to activate.
Activating a candidate charges its full fixed cost and reserves its full offered
capacity against a shared committed-capacity budget; using it incurs its linear
cost. A shared source-side gate bounds total added capital across all vaults,
in addition to the existing per-vault top-up limits. Existing always-available
route offers are not charged against the candidate reservation budget. The
objective first maximizes serviced demand and then minimizes total fixed plus
linear costs. These are nonnegative integer cost ticks supplied by the caller.

No actual channel opening, bidirectional balance or simultaneous route liquidity
is inferred from the snapshot. A candidate is a directed capacity permission
offer. Coupled two-direction channel activation and other shared per-path
liquidity constraints are not modeled. Fees and obligations are frozen.

## Certificate

Construct one canonical all-offers graph with an additional shared funding gate.
Every candidate arc has capacity zero when disabled; all arc indices stay fixed.
An activation mask is represented by the ordered candidate bits, MSB first.
A prefix of depth d represents a contiguous interval of width 2^(n-d).
Its forced mask is the low endpoint, and its relaxed mask is the high endpoint
minus one. The relaxation enables all undecided candidate arcs, ignores their
fixed charges and ignores their reservation-budget consumption, while keeping
the shared capital gate.

A prefix can be excluded if its forced reservation exceeds the budget, or
bounded by a feasible relaxation with a tight max-flow cut and verified
reduced-cost potentials. Its lower cost bound is minimum variable cost at
relaxed maximum service plus forced fixed charges. A cost bound is used only
if the relaxed maximum service equals the incumbent's service; a strictly lower
service can always be pruned. No cost comparison prunes a possible service
increase. Each leaf is itself an exact topology witness.

The winning feasible scenario and a disjoint gap-free prefix cover of
[0,2^n) establish global optimality. verify_topology reconstructs the graph
and checks every prefix, every relaxed certificate and the winner without
executing search. The Lean model proves the finite cover, relaxation and
lexicographic comparison principles. Exact bitmask decoding and Rust graph
refinement are still reviewed correspondence rather than kernel-proved code.

## API

analyze_topology(snapshot, expected_hash, policy)
verify_topology(snapshot, expected_hash, policy, plan)

The winner scenario includes the extra gate and masked candidate arcs and must
be checked through the topology API, not the standalone joint-expansion API.
The existing legacy input u64 fit flag remains diagnostic. All candidate
identities and domains are validated, even for impossible or disabled masks.

The exact search is exponential in the worst case (12 candidates, 4096 masks).
Each min-cost solve retains the 65,536 augmentation fail-closed budget. No
performance benchmark, deployment, signature or merge is claimed.

## Reproduction

- 1152 two-vault policy-worlds with two binary candidate offers, fixed and elastic
  self retention, and three values each for the two shared budgets, against
  independent enumeration of all activation masks and integer allocations.
- Fixed activation versus collateral example, shared gate, cover and witness
  mutations, malformed and excessive candidate offers.

```sh
python3 formal/verify.py --check-audit-rejections
cargo test --locked -p shz-utxoref
cargo test --locked --release -p shz-utxoref --lib topology -- --nocapture
```

Current-head CI must pass before claiming Rust test or Lean proof success.
