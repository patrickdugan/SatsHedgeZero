# Lean verification: first tranche

**SHZ-LEAN-14:** see [Grid-free linear capital certificates](SHZ-LEAN-14.md) for sparse cumulative scheduling and exact integer dual/branch proofs.

**SHZ-LEAN-13:** see [Minimum-capital split scheduling](SHZ-LEAN-13.md) for exact quantum compositions and temporal prefix certificates.

**SHZ-LEAN-12:** see [Constructive integer cycle decomposition](SHZ-LEAN-12.md) for circulation existence, support-bounded extraction and automatic timing offers.

**SHZ-LEAN-11:** see [Periodic rebalancing](SHZ-LEAN-11.md) for node-imbalance obstructions and finite optimal cycle selection.

**SHZ-LEAN-10:** see [Temporal channel liquidity](SHZ-LEAN-10.md) for exact directional sizing and repeated-block drift bounds.

**SHZ-LEAN-09:** see [Fixed-charge topology optimization](SHZ-LEAN-09.md) for shared budgets and complete prefix-cover certificates.

**SHZ-LEAN-08:** see [Certified route-value sensitivity](SHZ-LEAN-08.md) for dual interval bounds and capacity sweeps.

**SHZ-LEAN-07:** see [Joint collateral and route expansion](SHZ-LEAN-07.md) for the min-cost certificate and diagnostic API.

**SHZ-LEAN-06:** see [Minimum-capital placement](SHZ-LEAN-06.md) for collateral optimization and connectivity limits.

**SHZ-LEAN-05:** see [Certified funding deficits](SHZ-LEAN-05.md) for the capital bounds and min-cut diagnostic API.

**SHZ-LEAN-04:** see [Obligation graphs and allocation certificates](SHZ-LEAN-04.md) for the subsequent verification tranche.

**SHZ-LEAN-03:** see [Payoff order and CET coverage](SHZ-LEAN-03.md) for the subsequent proof tranche and regression suite.

**SHZ-LEAN-02:** see [Exact inverse arithmetic](SHZ-LEAN-02.md) for the subsequent tranche, full-width fixtures, current proof scope and commands. Counts and receipts below describe SHZ-LEAN-01.

This project checks 68 named theorems with Lean 4.19.0 and its bundled `Std`
library. It covers selected accounting and custody invariants in SatsHedgeZero.
The accompanying Rust changes repair five cases found while establishing those
invariants. [FINDINGS.md](FINDINGS.md) records the repairs and remaining arithmetic
counterexamples.

## Run the check

From the repository root, with the pinned Lean toolchain available:

```sh
python3 formal/verify.py --check-audit-rejections
```

For a downloaded Lean release:

```sh
python3 formal/verify.py \
  --lean-bin /path/to/lean-4.19.0-linux/bin/lean \
  --check-audit-rejections
```

The script checks the compiler version and commit, verifies the Rust source
hashes, builds the entire Lean library with warnings treated as errors, then
audits every logical declaration in the project namespace. Each source theorem
must appear by its exact qualified name in the audit. The command writes a JSON
receipt and compiler logs under `formal/artifacts/`.

Rust checks used for this tranche:

```sh
cargo +1.96.1 test --locked -p shz-utxoref -p shz-margin -p shz-ldk
cargo +1.96.1 test --locked --release -p shz-utxoref --lib lean_verification_regressions
```

The LDK package includes three ignored Bitcoin Core integration tests. Those
require a configured private node and are reported separately from ordinary
unit and process-crash tests.

## What the proofs establish

| Module | Named theorems | Main result | Corresponding Rust |
| --- | ---: | --- | --- |
| [PnlAccounting.lean](SatsHedgeZero/PnlAccounting.lean) | 13 | An accepted account update preserves `equity + delta = next + payout`, respects locked collateral, and fits `u64`. Summing accepted rows preserves total equity when their deltas sum to zero. | `solve_and_verify_pnl_batch`, account loop |
| [PnlReservation.lean](SatsHedgeZero/PnlReservation.lean) | 19 | Replay history grows across modeled transitions. Reservations reject historical obligations and outpoints; confirmation checks the reserved digest and epoch. | `DurablePnlBatchBook` methods |
| [Margin.lean](SatsHedgeZero/Margin.lean) | 19 | Clamped payouts conserve collateral. The CET midpoint conserves value and satisfies the stated error bound under its endpoint assumptions. Concrete accepted-input witnesses expose remaining arithmetic defects. | `InverseContractSpec`, `compress_dyadic_node`, bounds in `payoff.rs` |
| [LightningBudget.lean](SatsHedgeZero/LightningBudget.lean) | 17 | Every reachable unfrozen projected state satisfies `spent + held <= budget`. Settlement records observed spending and freezes on a breach. A claimed attempt retains its hold after an unknown outcome. | `durable_capability.rs::State::apply` |

### Account conservation

The account model follows the implementation's guard order. It checks the
payout against positive net PnL, enforces the locked-equity floor, and then
requires the result to fit `u64`. These guards give an exact conversion from the
signed result to the stored balance.

For an arbitrary list of accepted rows:

\[
\sum_i E_i + \sum_i \Delta_i
= \sum_i E'_i + \sum_i P_i.
\]

The zero-sum hypothesis `sum(delta) = 0` yields conservation after payouts. The
proof states that hypothesis explicitly. Establishing it from the complete
obligation graph and its Rust map traversal remains a further proof task.

### Reservation history

The replay proofs quantify over arbitrary modeled transition traces. The Rust
fix checks incoming outpoints against the book's own history, including when the
caller supplies an empty snapshot history. Confirmation binds the supplied
snapshot to the epoch and digest accepted before signing.

The Lean phase carries a snapshot as ghost data. Rust stores its digest and
verified batch. Claims about the original reserved entries therefore assume
that the two compared snapshot digests bind their replay entries. The theorem
signature exposes this assumption.

### Lightning budget semantics

The invariant is conditional on an unfrozen state:

\[
\texttt{frozen = false}
\Longrightarrow \texttt{spent + held <= maxTotal}.
\]

An observed payment can exceed its allowance. The implementation records the
actual spend and freezes subsequent activity. A checked Lean example starts with
a budget of 1,000, reserves 110, and records an observed spend of 1,200 in a frozen
state. That example fixes the intended meaning of the budget theorem.

Each modeled transition focuses on a selected attempt. Its status and payment
hash must correspond to the stored map entry, while `otherHeld` must equal the
sum of the remaining reservations. This relation is a documented premise of the
Rust/model correspondence.

## Proof trust and coverage checks

The compiler is pinned to `leanprover/lean4:v4.19.0`, commit `6caaee842e94`.
There are no third-party Lean packages. CI also checks the SHA-256 of the
downloaded Linux compiler archive.

The dependency audit permits only Lean's standard logical axioms:
`propext`, `Quot.sound`, and `Classical.choice`. It rejects project axioms and
dependencies such as `sorryAx` and `Lean.ofReduceBool`. A source scan also rejects
explicit proof placeholders, native evaluation proofs, unsafe declarations and
partial definitions.

Lean generates unsafe `_cstage1` and `_cstage2` copies for runtime compilation.
The audit excludes those runtime copies and reports their count. Safe proofs
cannot depend on them; the original logical definitions and their dependencies
remain checked. An explicit unsafe declaration in a source model fails the
source scan even if its name resembles a compiler copy.

The optional corruption checks exercise ten failure cases on temporary inputs:

- Changed Rust source bytes, an unmapped model, a commented-out import, an
  incorrect model namespace, and explicit unsafe code with a compiler-like name.
- A proof placeholder, a project axiom, a dependency on an external custom axiom,
  a native-evaluation axiom, and an unsafe declaration.

The placeholder test locally permits the usual compiler warning so the test
must observe the dependency auditor rejecting `sorryAx`.

[source-map.json](source-map.json) ties each model to exact Rust file hashes and
lists its claims and limits. A source change causes the verification command to
fail until its correspondence has been reviewed and the hash updated. Updating
that file is a review decision. The hash check establishes which source was
reviewed; mathematical correspondence still comes from the model review and
regression evidence.

## Assurance boundary

These are hand-written models checked by Lean's kernel. A formal refinement
proof from compiled Rust remains future work. The current results rely on the
following boundaries:

| Area | Boundary |
| --- | --- |
| Signed arithmetic | Account proofs assume exact accumulated deltas. They bound accepted account intermediates, while complete bounds for arbitrary rejected inputs and delta accumulation remain open. |
| Inverse payoff | The payout model receives computed integer PnL. Correct rational evaluation and overflow safety have separate obligations. |
| CET compression | The midpoint error theorem assumes the true payout lies between endpoint payouts. Complete coverage and inverse-payoff monotonicity remain open. |
| Book state | Trace results apply when the checked transitions govern changes. The Rust book exposes mutable/deserializable fields; clones, external mutation, process exclusivity and persistence need separate treatment. |
| Hash binding | Reserved-entry theorems carry an explicit binding premise for the compared snapshot pair. |
| Lightning | Map correspondence, finite-width representation, journal I/O and checkpoint trust remain external. |
| Cryptography and chain execution | Signer correctness, Bitcoin confirmation authenticity, reorg observation, FROST, Nova and BitVM verification remain outside this tranche. |

## Existing PQSB work

The starting `main` revision was `c9f6e93`. Its tree contained no Lean project.
The reserve model in the open `research/pqsb-02` branch at commit
`25a1a03653c556de95c2f6fd0678b7997768a18d` was also replayed using the pinned
compiler. Its result is recorded in
[receipts/pqsb-baseline.json](receipts/pqsb-baseline.json).

That branch's `research/pqsb_02/formal/Reserve.lean` proves an abstract reserve
lifecycle. Its `scriptVerified` input is an explicit trust boundary. This tranche
adds a verification project based on `main`; PQSB's existing branch remains a
separate review unit.

## Next proof targets

1. Repair the accepted-input inverse-contract overflow and narrowing cases in
   [FINDINGS.md](FINDINGS.md), then prove the chosen arithmetic and its rounding.
2. Derive zero-sum net deltas from actual obligation traversal and show that every
   account appears exactly once in the batch sum.
3. Prove the pro-rata allocator's conservation and capacity bounds, then connect
   those results to clearing and fee accounting.
4. Establish the attempt-map relation used by the Lightning projection, including
   persistent uniqueness and crash recovery.
5. Prove CET interval coverage and error from the inverse payoff itself, and
   connect the reserve lifecycle to its concrete persistence and Bitcoin checks.
