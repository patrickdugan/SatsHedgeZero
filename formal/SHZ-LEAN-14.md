# SHZ-LEAN-14: grid-free integer linear capital certificates

Base e77610574c2f7d21e44c1e52be763441c9b79b0f, SHZ-LEAN-13 green.

For a verified fixed correction decomposition and common quantum q, use
cumulative integer counts x[k,t] of executed cycle units at the eligible
epochs. They are nonnegative, monotone, and the final count is total/q.
Each channel has initial directional balance variables L,R. All variables
are nonnegative integers; every row is A*x >= b and cost is c*x.

Let G be the base drift before an epoch, F/R the base gross outgoing sends,
and P+/P- the cumulative correction principal in the two directions.
For gross reservation the two constraints are

    L >= G + F + P+_current - P-_previous
    R_initial >= R_base - G + P-_current - P+_previous

Under idealized AtomicNet, require both post-epoch balances nonnegative
for every epoch, with nonnegative initial balances. This covers all
opening and closing boundaries. The three capital objectives use L+R or
nonnegative auxiliary top-ups bounded below by their exact deficits.
Cycle totals preserve zero drift and the gross resource bill.

The sparse model is exported by build_linear_schedule_model. The verifier
rebuilds it from pinned trace/decomposition/policy, checks an integer
primal vector and reconstructs the original temporal schedule. The model
objective must equal the independent temporal sizing objective.

A proof tree is a preorder list. Bound nodes have nonnegative integer
multipliers y and positive denominator d; check A^T y <= d*c and
ceil(b^T y/d) >= incumbent. Infeasible nodes have nonnegative multipliers
with A^T y <= 0 and b^T y > 0. Split nodes partition integer cumulative
variable x_j at k/k+1; append the two branch inequalities to the respective
subtrees, and verify both. No floating point or optimization in the verifier.
Exact i128 checks reject overflow. Proof size <=8191 nodes, depth <=128;
model limits 64 cycles, 64 eligible epochs, 128 channels, 256 base epochs,
1,000,000 sparse terms. No bound on the composition count.

Run:
```sh
python3 formal/verify.py --check-audit-rejections
cargo test --locked -p shz-ldk --lib linear_schedule -- --nocapture
cargo test --locked --release -p shz-ldk --lib linear_schedule -- --nocapture
```

Tests: trillion-sat payment rounds, both policies and three objectives,
with single-node exact dual witnesses; fractional rounding, integer split
and Farkas certificates, mutations, and exhaustive small schedule/model
parity. This is a certificate interface, not a claim of universally
efficient integer solving. Actual balances, HTLC constraints, fees,
alternative decompositions and compiled Rust refinement remain outside
scope. No deployment, signing, or channel action.
