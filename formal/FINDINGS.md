# Verification findings

**Follow-up:** [SHZ-LEAN-02](SHZ-LEAN-02.md) changes the runtime paths for findings 06–08. The original witnesses and first-tranche status below are historical; see the follow-up for its verification status.

First tranche prepared on 2026-12-06 from `main` at `c9f6e93`.
The source mapping and receipts record the exact files checked.

## Repaired in this branch

All five failing regression cases below were reproduced against the original
implementation. The seven-test regression group initially had five failures and
two passing boundary/history checks. The repaired implementation passes all
seven in both debug and release profiles.

| ID | Finding | Repair and evidence |
| --- | --- | --- |
| SHZ-LEAN-01 | A successor snapshot could reuse a previously spent vault outpoint by omitting the old outpoint from its own replay list. The reservation method checked the book's consumed obligations but relied on caller history for outpoints. | Check every incoming `(txid, vout)` against the book's stored spent outpoints before solving or reserving. Regression: `reservation_rejects_book_spent_input_when_snapshot_omits_history`. |
| SHZ-LEAN-02 | Confirmation accepted a different supplied snapshot after checking the transaction ID. Its replay history could omit the original obligation or substitute another outpoint. | Check both epoch and snapshot digest against the reserved batch before changing state. The regression tests removed obligations, substituted inputs and changed epochs; a subsequent confirmation of the original snapshot succeeds. |
| SHZ-LEAN-03 | Post-batch equity used `as u64`. An accepted example with creditor equity `u64::MAX` and a one-satoshi incoming obligation stored zero equity. | Use `u64::try_from` and reject an out-of-range result. Regressions cover the overflowing input and the exact `u64::MAX` boundary. `PnlAccounting.lean` proves the checked account conservation and bounds. |
| SHZ-LEAN-04 | The positive net PnL limit was narrowed to `u64` before the payout comparison. A net delta of `2^64` became a zero payout cap. | Compare the `u64` payout after widening it to `i128`. The regression demonstrates that a valid account-level payout reaches the later global demand-overflow check. This case repairs the guard's arithmetic and rejection reason. |
| SHZ-LEAN-05 | Computing `last_settled_epoch + 1` could panic in debug builds and wrap in release builds at `u64::MAX`. | Use `checked_add(1)` and reject the terminal epoch. The regression requires rejection with unchanged state. The Lean model proves accepted successor epochs remain representable. |

The repaired Rust file is `crates/shz-utxoref/src/pnl_batch.rs`.
Ordinary snapshot mismatches preserve the signed reservation. The existing
transaction-ID mismatch path still freezes the book.

## Open arithmetic findings with Lean witnesses

The following inputs pass the numeric guards in
`InverseContractSpec::validate_v0`. Set `collateral = VanillaBtc` and
`fee_policy = ZeroFeePolicy::ZERO` to satisfy its remaining guards. Both margins
are one satoshi in every witness.

### SHZ-LEAN-06: inverse-PnL multiplication overflow

Set quantity to `u64::MAX`, entry price to `1`, and settlement price to
`u64::MAX`. The product

```text
quantity * 100_000_000 * (settlement_price - entry_price)
```

exceeds `u128::MAX` in `unclamped_long_pnl_sats`.
`SatsHedgeZero.Margin.acceptedInputOverflows` proves both the accepted numeric
guards and the overflowing product.

### SHZ-LEAN-07: liquidation numerator overflow

Set both quantity and entry price to `u64::MAX`. The product
`entry_price * quantity * 100_000_000` exceeds `u128::MAX` in the liquidation
arithmetic. The witness is
`SatsHedgeZero.Margin.acceptedLiquidationInputOverflows`.

### SHZ-LEAN-08: short-liquidation threshold truncation

Set quantity to `100` and entry price to `9_999_999_999`. The short is uncovered:
its liquidation denominator is `1`. The exact ceiling division yields
`99_999_999_990_000_000_000`, which exceeds `u64::MAX`. Intermediate multiplication
fits `u128`, so the final `as u64` is a separate narrowing defect. The witness is
`SatsHedgeZero.Margin.acceptedShortLiquidationResultExceedsU64`.

These witnesses establish accepted inputs and exact arithmetic failures in the
specified formulas. Runtime changes for these three findings are pending.
Repair needs an explicit choice about the public numeric domain or wider exact
arithmetic, including how an unrepresentable liquidation threshold is reported.

The smaller bounds already enforced by `payoff.rs::validate` suffice for the
individual numerator, denominator and collateral bounds proved in `Margin.lean`.
Each caller must establish those bounds before applying those theorems.

## Claims that require further work

| Claim | Current status |
| --- | --- |
| Full inverse-contract arithmetic is safe for every validated input | The three counterexamples above prevent this claim. |
| A complete PnL settlement conserves value through every Rust data structure | Account/list conservation is checked under explicit zero-sum and correspondence premises. Obligation traversal and vault allocation remain to be proved. |
| A confirmed snapshot is the original reserved snapshot | Rust compares its digest and epoch. The corresponding Lean claim states a digest-binding premise. |
| All recorded Lightning spends remain below the grant | The implementation records genuine observed overspending and freezes. The proved invariant applies to unfrozen states. |
| Lean has verified production cryptography, node behavior or disk persistence | Those components lie outside this tranche. |
