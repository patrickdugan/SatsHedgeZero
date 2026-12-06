# SHZ-LEAN-05: certified funding deficits and capacitated Hall bounds

Base 126264cd71ce75f24d88f9a88f34f616df0eeaf3 (SHZ-LEAN-04, all four workflows green).

For a partial allocation x satisfying source, destination and route bounds,
and a sink-side destination subset T, define B(T) = sum_i min(s_i, sum_{j in T} c_ij).
The total flow is bounded above by D(outside T) + B(T). Thus D(T)-B(T) is a
lower bound on the unfilled demand for every feasible allocation. Equality of a
feasible primal witness and this cut proves both optimality and the exact deficit.
The mathematical module also proves that the residual reachability closure
conditions imply equality, and derives Hall sufficiency given a tight certificate.
An unconditional existence theorem for a tight witness (or Edmonds-Karp
termination/completeness) remains open.

A useful capital theorem: if arbitrary direct destination funding is permitted,
the sum of residual destination demands in an optimal partial allocation is the
minimum additional direct funding. Adding capital to existing vaults behind
unchanged routes can fail even when the same number of sats is added.

## Runtime

The legacy solve_and_verify_pnl_batch API and serialized batch are retained.
The new analyze_pnl_batch_funding API returns a full verified batch or a
diagnostic FundingCutCertificate containing the snapshot hash, unique tagged
blocked targets, partial allocations, required/routed value, blocked demand,
blocked capacity, cut capacity and exact deficit. Partial allocations are
never settlement authorizations. Before reporting a deficit, the solver
extracts residual reachability and verifies the certificate independently.

verify_funding_cut(snapshot, expected_snapshot_hash, certificate) recomputes
the validated liabilities and aggregates the original sparse route permissions,
checks every partial route/source/target capacity, reconstructs the cut, and
requires primal value = cut capacity. It never calls max flow. The caller is
responsible for authentication of the expected snapshot hash. The shared
accounting preparation has been factored out of the original solver.

## Evidence

- 4,825 small worlds (729 two-vault and 4,096 three-vault), compared with an
  independent exhaustive destination-subset oracle, including the legacy error.
- Mixed vault and payout target keys, domain isolation, malformed/tampered
  witnesses, snapshot binding, and full-width parallel-route capacity.
- Strict Lean source and axiom checks, existing workspace/regtest tests.

Run:
```sh
python3 formal/verify.py --check-audit-rejections
cargo test --locked -p shz-utxoref
cargo test --locked --release -p shz-utxoref --lib funding_cut -- --nocapture
```

Theorems describe finite mathematical matrices; Rust correspondence remains
reviewed and regression tested. The additional cost of deficit verification has
not been benchmarked. All new claims require green CI on the pinned revision.
No merge or deployment.
