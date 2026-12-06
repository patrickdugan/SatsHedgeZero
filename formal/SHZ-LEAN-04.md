# SHZ-LEAN-04: obligation graphs and vault allocation certificates

Base: f31f62d004772cb73d9a4eeccfceddb5b1e3f77c. The preceding tranche passed all four pull-request workflows.

## Arithmetic and accounting

The obligation model starts at zero and traverses directed debit/credit edges.
Each edge subtracts its amount from the debtor and adds it to the creditor.
For a unique closed set of account keys, its contribution sums to zero.
This includes self obligations and repeated endpoint pairs. Specialize to each
netting domain using endpoint membership and domain equality, then compose with
the checked account-step theorem from tranche 01. The runtime replaces unchecked
signed accumulation and account intermediates with checked arithmetic; per-domain
zero sum is an explicit release-mode guard.

## Independent allocation acceptance

The solver still finds an allocation with Edmonds-Karp. The new checker reads the
validated snapshot and proposed result, independently of the residual graph. It
reconstructs aggregate permission capacities (parallel routes add, self routes
use the implicit self-retention cap), verifies source supply, exact retained
liabilities and payouts, and assigns unused supply back to its original vault.
It checks every domain's input against fees, payouts and residuals before the
batch is accepted. The final global accounting check is also enforced in release.
Residual-network arithmetic and output reconstruction use checked operations.

The new mathematical definitions use noncomputable declarations to avoid compiler-generated unsafe specialization helpers; the strict dependency audit is unchanged.
The Lean model counts every arc once on either side, with distinct source keys
and tagged destination keys. Vault identities and exact sink demand yield
conservation in any closed domain. The certificate theorem assumes the validated
route, demand and membership relations; it does not prove solver completeness,
max-flow/min-cut, optimality, execution, or full Rust refinement. Infeasibility
claims remain solver-dependent. Runtime validation has extra map/route passes;
performance overhead has not been measured. The serialized batch is unchanged.

## Verification

- Mutation tests cover excess aggregate parallel capacity, cross-domain flow,
  unauthorized/unknown routes, dropped/zero flow, residual redistribution,
  changed account payout/equity, missing output and changed permission capacity.
- A separate brute-force enumerator compares all 729 small two-vault worlds with
  the solver's acceptance and exact deficit, including zero capacities.
- The original seven tranche-01 regression cases remain in the suite.

Run from repository root:
```sh
python3 formal/verify.py --check-audit-rejections
cargo test --locked -p shz-utxoref
cargo test --locked --release -p shz-utxoref --lib allocation_certificate -- --nocapture
```

The draft requires green Lean/Rust CI on the current commit before claiming these
results. Source pins and the existing strict dependency audit remain enabled.
