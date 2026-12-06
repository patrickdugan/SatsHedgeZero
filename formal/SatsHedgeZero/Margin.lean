import Std

/-!
# Margin arithmetic, scoped to the current Rust implementation

Source: `crates/shz-margin/src/lib.rs`, `payout_at_price` and the
representative payout in `compress_dyadic_node`.

`payoutAtPrice` takes the already-computed integer PnL as an argument. These
proofs establish the clamp and split arithmetic for every such integer. The original first-tranche model did not establish that `unclamped_long_pnl_sats` computes its intended rational
value for all inputs accepted by `validate_v0`. `acceptedInputOverflows`
exhibits the missing multiplication bound in the historical implementation.
SHZ-LEAN-02 replaces that arithmetic; see InverseArithmetic.lean.

The separate bounds in `crates/shz-margin/src/payoff.rs::validate` do suffice
for the individual inverse-PnL numerator and denominator products below.
Their presence must be established at each caller; `validate_v0` alone does
not supply them. The Rust source is related to this model by inspection.
-/

namespace SatsHedgeZero.Margin

def maxU64 : Nat := 18446744073709551615
def maxU128 : Nat := 340282366920938463463374607431768211455
def satsPerBtc : Nat := 100000000
def payoffPriceLimit : Nat := 1099511627776
def payoffMarginLimit : Nat := 9007199254740992

structure Payout where
  longSats : Nat
  shortSats : Nat
  protocolFeeSats : Nat
  deriving DecidableEq, Repr

def Payout.total (p : Payout) : Nat :=
  p.longSats + p.shortSats + p.protocolFeeSats

/-- The result of Rust's `raw.clamp(0, total as i128) as u64`, using
unbounded integers until the explicit representability theorem below. -/
def clampLong (total : Nat) (raw : Int) : Nat :=
  if raw < 0 then 0 else if (total : Int) < raw then total else raw.toNat

def split (total : Nat) (raw : Int) : Payout :=
  let long := clampLong total raw
  ⟨long, total - long, 0⟩

def payoutAtPrice (longMargin shortMargin price : Nat) (computedPnl : Int) : Payout :=
  let total := longMargin + shortMargin
  if price = 0 then ⟨0, total, 0⟩
  else split total ((longMargin : Int) + computedPnl)

theorem clampLong_le (total : Nat) (raw : Int) : clampLong total raw ≤ total := by
  unfold clampLong
  split
  · omega
  · split <;> omega

/-- This equality identifies the case-based executable definition with the
usual mathematical clamp, including negative and out-of-range inputs. -/
theorem clampLong_eq_max_min (total : Nat) (raw : Int) :
    (clampLong total raw : Int) = max 0 (min raw (total : Int)) := by
  unfold clampLong
  split
  · simp only [Int.ofNat_zero]
    omega
  · split <;> omega

theorem clampLong_monotone {total : Nat} {a b : Int} (ordered : a ≤ b) :
    clampLong total a ≤ clampLong total b := by
  have ha := clampLong_eq_max_min total a
  have hb := clampLong_eq_max_min total b
  omega

theorem split_conserves (total : Nat) (raw : Int) : (split total raw).total = total := by
  have bound := clampLong_le total raw
  simp only [split, Payout.total]
  omega

theorem split_bounded (total : Nat) (raw : Int) :
    (split total raw).longSats ≤ total ∧ (split total raw).shortSats ≤ total := by
  have bound := clampLong_le total raw
  simp only [split]
  omega

theorem payoutAtPrice_conserves (longMargin shortMargin price : Nat) (computedPnl : Int) :
    (payoutAtPrice longMargin shortMargin price computedPnl).total = longMargin + shortMargin := by
  unfold payoutAtPrice
  split
  · simp [Payout.total]
  · exact split_conserves _ _

theorem payoutAtPrice_zero (longMargin shortMargin : Nat) (computedPnl : Int) :
    payoutAtPrice longMargin shortMargin 0 computedPnl = ⟨0, longMargin + shortMargin, 0⟩ := by
  simp [payoutAtPrice]

theorem payoutAtPrice_fee_zero (longMargin shortMargin price : Nat) (computedPnl : Int) :
    (payoutAtPrice longMargin shortMargin price computedPnl).protocolFeeSats = 0 := by
  unfold payoutAtPrice
  split <;> rfl

/-- Once the sum passes Rust's checked-add guard, the cast after the clamp
cannot discard any high bits. This says nothing about earlier PnL products. -/
theorem clamped_cast_to_u64_exact {total : Nat} (bounded : total ≤ maxU64) (raw : Int) :
    clampLong total raw % (maxU64 + 1) = clampLong total raw := by
  apply Nat.mod_eq_of_lt
  have bound := clampLong_le total raw
  omega

/-- The CET compressor takes the floor of the two endpoint payouts' mean. -/
def midpoint (low high : Nat) : Nat := (low + high) / 2

def midpointSplit (total low high : Nat) : Payout :=
  let long := midpoint low high
  ⟨long, total - long, 0⟩

theorem midpoint_between {low high : Nat} (ordered : low ≤ high) :
    low ≤ midpoint low high ∧ midpoint low high ≤ high := by
  unfold midpoint
  omega

theorem midpoint_conserves {total low high : Nat}
    (lowBound : low ≤ total) (highBound : high ≤ total) :
    (midpointSplit total low high).total = total := by
  simp only [midpointSplit, midpoint, Payout.total]
  omega

/-- A satoshi error bound conditional on the true payout lying between the
endpoint payouts. Proving inverse-payoff monotonicity and complete interval
coverage is a separate obligation. `(high-low+1)/2` is Rust's ceil(spread/2). -/
theorem midpoint_error_bound {low high value : Nat}
    (lower : low ≤ value) (upper : value ≤ high) :
    (midpoint low high - value) + (value - midpoint low high) ≤ (high - low + 1) / 2 := by
  unfold midpoint
  omega

theorem midpoint_u128_sum_safe {low high : Nat}
    (lowBound : low ≤ maxU64) (highBound : high ≤ maxU64) :
    low + high ≤ maxU128 := by
  unfold maxU64 at lowBound highBound
  unfold maxU128
  omega

/-- Numeric conditions checked by `InverseContractSpec::validate_v0`, with
the Rust u64 field types made explicit. Fees and collateral are fixed to
their valid zero-fee/vanilla-BTC values when using the witness below. -/
def V0NumericValid (quantity entry longMargin shortMargin : Nat) : Prop :=
  0 < quantity ∧ quantity ≤ maxU64 ∧ 0 < entry ∧ entry ≤ maxU64 ∧
  0 < longMargin ∧ 0 < shortMargin ∧ longMargin + shortMargin ≤ maxU64

/-- Kernel-checked historical counterexample: all numeric validation guards pass, but
the upward-PnL numerator `Q * 1e8 * (PT-P0)` exceeds u128::MAX. -/
theorem acceptedInputOverflows :
    V0NumericValid maxU64 1 1 1 ∧
    maxU128 < maxU64 * satsPerBtc * (maxU64 - 1) := by
  unfold V0NumericValid
  decide

/-- The historical unchecked `P0 * Q * 1e8` liquidation numerator can also
overflow for a contract accepted by the same validator. -/
theorem acceptedLiquidationInputOverflows :
    V0NumericValid maxU64 maxU64 1 1 ∧
    maxU128 < maxU64 * (maxU64 * satsPerBtc) := by
  unfold V0NumericValid
  decide

/-- A second liquidation defect needs no overflowing multiplication: the
uncovered short has denominator one and a true threshold exceeding u64.
The former Rust `as u64` conversion discarded high bits on this accepted input. -/
theorem acceptedShortLiquidationResultExceedsU64 :
    V0NumericValid 100 9999999999 1 1 ∧
    9999999999 < 100 * satsPerBtc ∧
    100 * satsPerBtc - 9999999999 = 1 ∧
    9999999999 * (100 * satsPerBtc) ≤ maxU128 ∧
    maxU64 < 9999999999 * (100 * satsPerBtc) := by
  unfold V0NumericValid
  decide

theorem payoff_numerator_u128_safe {quantity priceDiff : Nat}
    (quantityBound : quantity < payoffPriceLimit)
    (differenceBound : priceDiff < payoffPriceLimit) :
    quantity * satsPerBtc * priceDiff ≤ maxU128 := by
  have hq : quantity ≤ payoffPriceLimit := Nat.le_of_lt quantityBound
  have hd : priceDiff ≤ payoffPriceLimit := Nat.le_of_lt differenceBound
  calc
    quantity * satsPerBtc * priceDiff ≤
        payoffPriceLimit * satsPerBtc * payoffPriceLimit :=
      Nat.mul_le_mul (Nat.mul_le_mul hq (Nat.le_refl _)) hd
    _ ≤ maxU128 := by decide

theorem payoff_denominator_u128_safe {entry price : Nat}
    (entryBound : entry < payoffPriceLimit) (priceBound : price < payoffPriceLimit) :
    entry * price ≤ maxU128 := by
  calc
    entry * price ≤ payoffPriceLimit * payoffPriceLimit :=
      Nat.mul_le_mul (Nat.le_of_lt entryBound) (Nat.le_of_lt priceBound)
    _ ≤ maxU128 := by decide

theorem payoff_collateral_u64_safe {longMargin shortMargin : Nat}
    (longBound : longMargin < payoffMarginLimit)
    (shortBound : shortMargin < payoffMarginLimit) :
    longMargin + shortMargin ≤ maxU64 := by
  unfold payoffMarginLimit at longBound shortBound
  unfold maxU64
  omega

end SatsHedgeZero.Margin
