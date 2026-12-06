# SHZ-LEAN-03: exact payoff order, liquidation search and CET coverage

Stacked on SHZ-LEAN-02 at 24395e52bcdcc40143fc512ff38f5adddb5393f4. The prior branch's strict Clippy failure was fixed by using checked_div for the long liquidation fast path.

## Scope and reproducibility

- PayoffMonotonicity.lean: prove monotonicity of rounded exact rational magnitudes by cross multiplication, and signed/clamped inverse payoff including price zero.
- LiquidationSearch.lean: kernel-reducible fuel-bounded first/last true search models, using the same midpoint and branch updates as the wide Rust fallback. Correctness includes the bracket endpoint, extremal predicate and termination bound of 64 steps over u64 prices. The short theorem assumes the upper endpoint satisfies the predicate.
- CetCoverage.lean: model the power-of-two recursion with exclusive endpoints, forced root split and midpoint representative. Prove exactly one hit per in-domain price and the tolerance guarantee, specialized to the monotone inverse payoff.
- cet_formal_regressions.rs: exhaustive 559,104 price comparisons across 32 deterministic contracts, three bit widths and four tolerances; check prefix agreement, interval continuity, clamped lookup, conservation and both payout errors.

The model uses exact arithmetic. Search and interval recursion use explicit Nat.rec with native compilation disabled to avoid generated partial-recursion helpers; their reduction equations are kernel-checked. The dependency audit remains unchanged. Source hashes connect it to reviewed Rust, but no automated Rust refinement or proof of binary prefix serialization/binary lookup is supplied. The price-domain guarantee applies to the clamped oracle price. Liquidation uses continuous unrounded thresholds; rounded zero payouts may occur earlier. Large CET allocation limits and invalid direct struct construction are outside scope.

Run from the repository root:

```sh
python3 formal/verify.py --check-audit-rejections
python3 formal/replay_inverse_oracle.py
cargo test --locked -p shz-margin
cargo test --locked --release -p shz-margin --test cet_formal_regressions -- --nocapture
```

CI uploads the proof audit and runtime logs. This tranche is a draft until the new proofs and tests pass. Preserve failures and final receipts.
