# SHZ-LEAN-11: minimum-cost periodic rebalancing

Base 1b12b9edeb84e54303990edbb3655c555f8cdfbe. This base repairs the prior tranche's Rust mutation-test borrow conflict; its Lean audit previously passed. Fresh CI required.

## Feasibility obstruction

A physical channel of fixed principal capacity evolves by its signed block
transfer s. Finite capacity works for arbitrarily many repetitions of a fixed
block exactly when drift is zero and the initial block is feasible. The prior
summary theorem gives K_n = L+R+(n-1)|s|. A closed cycle contributes zero net
outward principal to each node, as the path endpoint contributions telescope.
Consequently nonzero net outward principal of any node in any collateral
domain cannot be cancelled using closed cycles alone. Changing routing of the
same endpoint payments does not remove that obstruction; external replenishment
or reverse economic demand would be needed.

## Exact finite optimization

Freeze a one-block payment trace, including any mandatory cycles. Each supplied
candidate is a simple closed path at a named epoch with a strictly increasing
positive integer amount list and implicit zero. Validate all candidates even
if unused. Select one amount per candidate, require zero final drift on every
channel, and minimize

    capital_weight * capital + rebalance_weight * gross_rebalance_resource_cost

Capital is one of minimum total capacity, additional fixed-split funding, or
additional funding with independently realizable arbitrary initial splits.
Payment paths/cost are constant across choices. Candidate resource costs are
gross principal ticks per hop and not channel fee debits. There is no implicit
rebalance credit from external wallets. GrossReserved and hypothetical AtomicNet
keep their previous semantics.

At most 12 offers and 4096 mixed-radix worlds are accepted. The search's prefix
intervals cover the grid. A prefix is impossible if a preserved node imbalance
is nonzero, or if any channel's final drift interval excludes zero. Remaining
unselected cycle contributions use their minimum/maximum signed bounds; this
ignores correlation safely. The cost of mandatory and already selected cycles
is a lower bound (capital and remaining costs nonnegative). A leaf evaluates
the exact prior sizing formula on the chosen schedule. The winner and cover
are independently checked by recomputing all local obligations, with no search
in the verifier. No winner means impossibility within this finite choice grid.
A node-imbalance witness additionally excludes any closed-cycle correction
under the fixed endpoint-principal model.

## API

shz_ldk::temporal_liquidity::periodic::analyze_periodic_rebalancing(trace, expected_hash, policy)
shz_ldk::temporal_liquidity::periodic::verify_periodic_rebalancing(trace, expected_hash, policy, plan)

The winner includes chosen amounts, exact objective, and the complete liquidity
report for the selected trace. Its report hash commits to the selected schedule.
The outer plan binds the independently expected original trace hash and policy.
No live LDK call, channel opening, payment, signature or authorization is made.

## Reproduction

768 policy-worlds over a three-channel ring, all 64 binary forward/reverse
payment patterns, two execution semantics, three capital objectives and two
rebalance weights; 18 amount worlds each. An independent oracle enumerates
amount triples and initial balance splits by direct epoch simulation. Includes
fixed principal imbalance impossibility, finite grid infeasibility, selected
cycles and certificate mutations, input limits and invalid routes.

```sh
python3 formal/verify.py --check-audit-rejections
cargo test --locked -p shz-ldk --lib periodic_rebalancing -- --nocapture
cargo test --locked --release -p shz-ldk --lib periodic_rebalancing -- --nocapture
```

Theorems concern exact arithmetic, finite prefix coverage and path telescoping;
no automated compiled Rust refinement, unrestricted cycle discovery, real
Lightning channel guarantees, performance benchmark, deployment or merge.
