# SHZ-LEAN-10: temporal channel liquidity and exact repeated-block capital bounds

Stacked on SHZ-LEAN-09 at 8f75ac9476176ce3e604b3886ab0b9a12dbeeef9. Fresh CI required.

## Model

Each physical channel has two directional principal balances with a fixed sum.
The trace pins ordered settlement epochs and explicitly routed principal
payments and simple closed rebalance cycles. Every path is checked for known
channel IDs, contiguity, endpoint identity, domain isolation, distinct channels
and simple nodes. Epoch and move IDs are unique in the template block.
Repetitions replay the template mathematically, without resetting balances.

GrossReserved requires both gross directions to be funded at epoch opening.
AtomicNet cancels counterflows first; it describes a hypothetical atomic
netting mechanism and is not a claim about concurrent Lightning HTLCs.
Within either policy, channel balance update is a'=a-F+R, b'=b-R+F.
All fees, reserves, HTLC slots, commitment and chain state are external.
Cost ticks per sat of gross routed principal are counted separately, including
cycles; they are not deductions from the channel balances.

For a block, let s be net forward principal, L and R the minimum initial
left and right balances. Concatenating summaries a and b gives

    shift = a.shift + b.shift
    L = max(a.L, a.shift + b.L)
    R = max(a.R, b.R - a.shift)

The summary is a complete feasibility relation for the fixed ordered trace.
Minimum capacity is L+R; at fixed capacity K the allowed initial left balance
is the interval [L,K-R], provided K>=L+R. For existing balances a,b, minimum
additional collateral without relocating balances is max(0,L-a)+max(0,R-b).
If an arbitrary initial split is independently realizable, the minimum is
max(0,L+R-K). This latter case does not authorize a free physical rebalance.

For n>=1 exact repeated-block sizing is

    s_n = n*s
    L_n = L + max(0,(n-1)*s)
    R_n = R + max(0,-(n-1)*s)
    K_n = L+R+(n-1)*abs(s)

Thus balanced repeating blocks need constant capital, whereas directional
drift needs linearly growing capital. Sizing uses constant arithmetic in n.
Totals sum independent channel requirements for the specified path schedule.

## API and certificate

shz_ldk::temporal_liquidity::analyze_temporal_liquidity(trace, expected_hash)
shz_ldk::temporal_liquidity::verify_temporal_liquidity(trace, expected_hash, report)

The checker recomputes path aggregation, exact block summaries, repeated
requirements, totals and costs. A versioned hash binds the ordered input
encoding; authentication of the expected hash is external. No live LDK
channel operation is executed. Wide sizing outputs may exceed a u64 channel
capacity (flagged), and arithmetic exceeding i128/u128 is rejected.
The mathematical claims do not establish compiled Rust refinement or an
optimum over all possible payment paths, channel opens or rebalance schedules.

## Rebalancing example

Two A->B payments of 2 sats need 4 sats of initial A-side balance.
A 2-sat cycle B->A->C->B between the payments restores AB liquidity and
uses AC and CB liquidity. With 2 sats in the appropriate initial direction
of each channel, the example needs no additional capital in that block.
The cycle costs 6 hypothetical ticks at one tick per sat per hop. Repeating
the block can still drain the other channels; the exact drift sizing accounts
for this, so a local rebalance cannot be mistaken for system-wide replenishment.

## Evidence and replay

- 4,374 repeated three-epoch worlds (two policies, 1/2/3 copies, gross
  sends 0/1/2 in each direction), 844182 starting balance splits.
- Exact brute-force minimum capacity and final-balance checks.
- Path/domain/order/commitment mutations, multi-hop paths, closed cycles,
  zero drift, gross versus atomic netting, full-width and overflow cases.

```sh
python3 formal/verify.py --check-audit-rejections
cargo test --locked -p shz-ldk --lib temporal_liquidity -- --nocapture
cargo test --locked --release -p shz-ldk --lib temporal_liquidity -- --nocapture
```

Runtime verification requires current CI. No deployment, signing, channel
opening or merge. The prior topology solver remains unchanged.
