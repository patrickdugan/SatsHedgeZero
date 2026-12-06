# SHZ-LEAN-13: minimum-capital split scheduling

Base 6e46da5c0c562d20ddaa18ec58e9fa3aff9b90f0, SHZ-LEAN-12 green across four workflows.

## Model

Hold the validated corrective cycle decomposition and the original payment
trace fixed. A common positive quantum q divides each cycle amount. For
eligible epochs t choose nonnegative integer units a[k,t] summing to the
cycle's total units. With q=1 this is the entire integral split grid.
The last eligible epoch is forced to take the remaining amount. The signed
correction and its minimum gross linear resource cost are invariant under
these splits. Optimize minimum total channel capacity, fixed-split additional
funding or freely redistributed initial-split funding, using the exact
temporal summary. All schedules have zero drift and can repeat mathematically
if funded. None guarantees current channel spendability.

## Bounds and certificate

A partial schedule completes all epochs strictly before its next partially
assigned eligible epoch. The minimum directional balances of that prefix
are monotone lower bounds for any extension. Under GrossReserved, a
mandatory epoch's two gross sends additionally lower-bound total channel
capacity, even before any correction timing is chosen. Take the maximum
of these bounds per channel, translating to the selected capital objective.
Under hypothetical AtomicNet, the mandatory gross floor is zero.

Count weak compositions into remaining slots by binomial coefficients.
Choose each epoch's cycle amounts in lexicographic order. Each prefix owns
a contiguous rank interval whose width is the product of its remaining
composition counts. The verifier decodes the prefix, recomputes rank and
width by counting skipped siblings, checks gap-free coverage and every
capital bound, and checks the incumbent by rebuilding the schedule and
running the temporal sizing formula. It does not run the optimizer.
Exact leaves also verify the objective equals the prefix bound.

At most 12 cycles, 16 eligible epochs and 4096 complete schedules, with
checked arithmetic and fail-closed rejection. Amounts larger than u64
remain outside the scheduling interface. The Lean model proves the exact
composition relation, split conservation, prefix/gross floor inequalities
and cover optimality. Binomial rank correspondence and compiled Rust
refinement are reviewed and tested, not kernel-extracted.

## Example and reproduction

Two rounds of one-sat payments around a triangle need a two-sat corrective
cycle. A whole cycle after either payment requires 2 sats of capacity on
each channel (6 total). One sat of correction after each payment requires
1 sat per channel (3 total) with the same 12 gross correction cost ticks
at a reverse price of two ticks per sat-hop.

The Rust oracle enumerates 81 shared-edge two-triangle patterns, both
policies, two eligible timing pairs, three capital objectives: 972
policy-worlds. It enumerates every two-slot amount split and directly
simulates initial balances, without using summary algebra or rank counts.
Mutation tests cover ranking/coverage, winner, bound, policy and quantum,
plus full-width single-slot amounts and world-limit rejection.

```sh
python3 formal/verify.py --check-audit-rejections
cargo test --locked -p shz-ldk --lib split_schedule -- --nocapture
cargo test --locked --release -p shz-ldk --lib split_schedule -- --nocapture
```

This is diagnostic only. No actual payment, channel opening, signing,
deployment or merge. Actual fee debits, reserve/HTLC constraints and
fixed per-move fees remain outside the model. No latency benchmark.
Fresh CI required.
