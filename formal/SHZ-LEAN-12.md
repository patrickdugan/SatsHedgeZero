# SHZ-LEAN-12: constructive integer circulation decomposition

Base 41da62b18cd2f818f7b800e4dcf8e70a0583491e, SHZ-LEAN-11 green across four workflows.

## Mathematical result

Orient each nonzero drift edge opposite to its original signed drift and use
its absolute integer amount as residual flow. If node divergence vanishes,
this is a nonnegative integer circulation. Every positive edge admits a
positive return walk: otherwise the set reachable from its head has no
positive outgoing edge but a positive incoming edge, contradicting zero
divergence. Shortening yields distinct edges and a first arrival at the
return destination. Closing the original edge gives a positive closed walk.
Subtract the minimum flow on that walk. It preserves nonnegativity and
balance and strictly decreases support. Induction on support constructs a
decomposition with at most the original number of edges. The Lean model
proves this existence result for edge-simple closed walks; the Rust routine
follows positive outgoing edges until a node repeats, giving node-simple
cycles (including two parallel channels). The signed-to-oriented incidence
identity and signed correction existence are separately proved. Compiled Rust
refinement remains reviewed rather than kernel-extracted.

For nonnegative directional unit costs, any exact correction must send at
least max(0,-s) forward and max(0,s) reverse on each channel. Sign-compatible
cycles attain the sum of these unavoidable costs. This is a minimum gross
resource cost without timing or funding constraints, not a minimum of total
capital plus fees over arbitrary schedules.

## Runtime

shz_ldk::temporal_liquidity::cycle_decomposition::decompose_channel_drift
shz_ldk::temporal_liquidity::cycle_decomposition::verify_channel_drift
shz_ldk::temporal_liquidity::cycle_decomposition::append_correction_epoch
shz_ldk::temporal_liquidity::cycle_decomposition::correction_timing_offers

The report is bound to the independently supplied one-block trace hash.
A node-imbalance witness names a domain, node and nonzero outward amount.
A balanced witness lists ordered simple cycles and wide amounts. Its checker
replays each correction against the original directed support, validates the
unit path through the existing path checker, requires a bottleneck exhausted
at every step and zero residual at the end, and recomputes gross cost.

The schedule helper appends one new epoch, verifies its exact zero drift and
returns its temporal sizing report. It does not promise the original balance
split funds that epoch. The timing helper creates whole-amount cycle offers
at selected existing epochs, for the prior periodic optimizer, with at most
12 binary offers. It optimizes only those timings; alternative decompositions,
amount splits and external funding are not included. Wide cycle amounts that
cannot fit one u64 movement are rejected by both scheduling helpers.
No actual LDK action, authentication of node state, fee debit, signature or
permission change is performed.

## Evidence

- 15,625 signed drift worlds on a six-edge multigraph (five signed values
  per edge), against independent explicit node incidence; every balanced
  case is checked for exact cancellation, support bound, gross cost and
  appended schedule.
- Triangle timing via the existing periodic optimizer, parallel channels,
  separate domains, wide amounts, and certificate mutations.
- Strict Lean audit and inherited runtime tests.

```sh
python3 formal/verify.py --check-audit-rejections
cargo test --locked -p shz-ldk --lib cycle_decomposition -- --nocapture
cargo test --locked --release -p shz-ldk --lib cycle_decomposition -- --nocapture
```

Fresh CI required. No merge or deployment. No latency measurements.
