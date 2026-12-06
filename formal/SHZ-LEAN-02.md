# SHZ-LEAN-02: full-width inverse arithmetic

Stacked on SHZ-LEAN-01, commit 3ca4119f5a99c6f855bbbfbf63374b5231bbc7a5. This tranche targets historical findings 06–08. The Rust implementation retains the validated positive-price / u64 contract domain and uses no additional dependency.

For scaled quantity A and ordered positive prices L,H, decompose A/L = a + r/L and A/H = b + s/H. Set d=L*H, x=r*H and y=s*L. The exact absolute PnL quotient and remainder are (a-b,x-y) if x>=y, otherwise (a-b-1,d-(y-x)). Both fractional products fit u128. The fast path uses checked multiplication. Rounding compares r with d-r, breaking ties toward an even whole number.

Liquidation prices retain the continuous, unrounded rational clamp semantics required by the max-loss engine. The normal path uses checked numerator and denominator arithmetic. Wide cases use a bounded binary search over the u64 price domain using the exact floor magnitude predicate. The short result distinguishes Covered, BeyondU64 and WithinU64. The legacy Option<u64> method returns None for either absent representable threshold. Callers that need to distinguish coverage must use the classification or is_covered_synthetic_usd_short. A rounded satoshi payout may reach zero before a continuous threshold; this tranche deliberately preserves the continuous breakpoint contract.

## Evidence

- Frozen 3958 deterministic full-width Rust fixtures with independent Python rational replay.
- Boundary tests for overflowing products, exact maximum representable short threshold, and half-even rounding with large remainders.
- New Lean module proves the normalization identity, remainder bound, threshold predicate, complement rounding rule and arithmetic width bounds. The new module must pass the same axiom audit as SHZ-LEAN-01.
- The previous 68 theorems and receipts are retained as historical evidence. CI generates the new receipt and logs.

Run:
```sh
python3 formal/replay_inverse_oracle.py
python3 formal/verify.py --check-audit-rejections
cargo test --locked -p shz-margin
cargo test --locked --release -p shz-margin --lib inverse_arithmetic
```

The current tranche requires successful Lean and Rust CI before calling the implementation verified. The hand-written Lean model does not yet refine compiled Rust or prove the binary-search control flow. Source pins enforce review on changed Rust files. Invalid direct struct construction and portfolio aggregate overflow are separate obligations. No deployment or merge is performed.

Next: prove monotonicity of the exact rational floor predicate and binary search invariant; derive net-delta zero sum from actual obligation traversal; connect exact rounding and CET partition coverage.
