import Std

/-!
# Checked PnL account conversion

This module models the account loop in
`crates/shz-utxoref/src/pnl_batch.rs::solve_and_verify_pnl_batch` after net deltas
have been accumulated. `Account` fields represent the values of the corresponding
Rust `u64` fields. `Int` models exact signed arithmetic, and `checkedStep` follows
the payout cap, locked-equity floor, and checked conversion to `u64`.

Theorems concern this arithmetic fragment. Rust source extraction, accumulation
of each `i128` delta, vault allocation, serialization and hash authentication are
outside the proof. With a bounded payout, a mathematically accepted step has a
nonnegative intermediate sum below the `i128` maximum; this is proved below.
The model does not establish total or panic-free Rust behavior for arbitrary
constructed deltas that it rejects. Batch conservation assumes zero-sum deltas
explicitly and counts every supplied row once.
-/

namespace SatsHedgeZero.PnlAccounting

def u64Modulus : Nat := 18446744073709551616
def u64Max : Nat := 18446744073709551615
def i128Max : Int := 170141183460469231731687303715884105727

structure Account where
  equity : Nat
  payout : Nat
  locked : Nat
  deriving DecidableEq

def rawEquity (a : Account) (delta : Int) : Int :=
  (a.equity : Int) + delta - (a.payout : Int)

/-- The locked floor implies nonnegativity before the unsigned conversion.
Error variants are collapsed to `none`; guard order matches the account loop. -/
def checkedStep (a : Account) (delta : Int) : Option Nat :=
  if (a.payout : Int) > max delta 0 then
    none
  else if rawEquity a delta < (a.locked : Int) then
    none
  else if rawEquity a delta ≤ (u64Max : Int) then
    some (rawEquity a delta).toNat
  else
    none

theorem checkedStep_success {a : Account} {delta : Int} {next : Nat}
    (accepted : checkedStep a delta = some next) :
    (a.payout : Int) ≤ max delta 0 ∧
      (a.locked : Int) ≤ rawEquity a delta ∧
      rawEquity a delta ≤ (u64Max : Int) ∧
      next = (rawEquity a delta).toNat := by
  unfold checkedStep at accepted
  split at accepted
  next => contradiction
  next hp =>
    split at accepted
    next => contradiction
    next hl =>
      split at accepted
      next hm =>
        exact ⟨by omega, by omega, hm, (Option.some.inj accepted).symm⟩
      next => contradiction

theorem checkedStep_exact_conversion {a : Account} {delta : Int} {next : Nat}
    (accepted : checkedStep a delta = some next) :
    (next : Int) = rawEquity a delta := by
  obtain ⟨_, floor, _, conversion⟩ := checkedStep_success accepted
  have nonnegative : 0 ≤ rawEquity a delta := by omega
  rw [conversion]
  exact Int.toNat_of_nonneg nonnegative

theorem checkedStep_conserves {a : Account} {delta : Int} {next : Nat}
    (accepted : checkedStep a delta = some next) :
    (a.equity : Int) + delta = (next : Int) + (a.payout : Int) := by
  have exactValue := checkedStep_exact_conversion accepted
  unfold rawEquity at exactValue
  omega

theorem checkedStep_preserves_floor_and_fits {a : Account} {delta : Int} {next : Nat}
    (accepted : checkedStep a delta = some next) :
    a.locked ≤ next ∧ next ≤ u64Max := by
  obtain ⟨_, floor, bound, _⟩ := checkedStep_success accepted
  have exactValue := checkedStep_exact_conversion accepted
  rw [← exactValue] at floor bound
  exact ⟨Int.ofNat_le.mp floor, Int.ofNat_le.mp bound⟩

theorem above_u64_max_rejected {a : Account} {delta : Int}
    (overflow : (u64Max : Int) < rawEquity a delta) :
    checkedStep a delta = none := by
  unfold checkedStep
  split
  · rfl
  · split
    · rfl
    · simp [Int.not_le.mpr overflow]

theorem below_locked_floor_rejected {a : Account} {delta : Int}
    (underfunded : rawEquity a delta < (a.locked : Int)) :
    checkedStep a delta = none := by
  simp [checkedStep, underfunded]

theorem excessive_payout_rejected {a : Account} {delta : Int}
    (excessive : max delta 0 < (a.payout : Int)) :
    checkedStep a delta = none := by
  simp [checkedStep, excessive]

/-- Accepted mathematical inputs have safe account-level addition/subtraction
when the payout is a Rust `u64`. Exact accumulation of `delta` remains external. -/
theorem accepted_intermediate_fits_i128 {a : Account} {delta : Int} {next : Nat}
    (accepted : checkedStep a delta = some next)
    (payoutFits : a.payout ≤ u64Max) :
    0 ≤ (a.equity : Int) + delta ∧
      (a.equity : Int) + delta ≤ i128Max := by
  have conserved := checkedStep_conserves accepted
  have bound := (checkedStep_preserves_floor_and_fits accepted).2
  have nextFits : (next : Int) ≤ (u64Max : Int) := Int.ofNat_le.mpr bound
  have payoutBound : (a.payout : Int) ≤ (u64Max : Int) := Int.ofNat_le.mpr payoutFits
  have width : (u64Max : Int) + (u64Max : Int) ≤ i128Max := by decide
  rw [conserved]
  exact ⟨Int.add_nonneg (Int.ofNat_nonneg _) (Int.ofNat_nonneg _),
    Int.le_trans (Int.add_le_add nextFits payoutBound) width⟩

structure Row where
  account : Account
  delta : Int
  next : Nat

def totalEquity (rows : List Row) : Int :=
  (rows.map (fun row => (row.account.equity : Int))).sum

def totalDelta (rows : List Row) : Int :=
  (rows.map (fun row => row.delta)).sum

def totalNext (rows : List Row) : Int :=
  (rows.map (fun row => (row.next : Int))).sum

def totalPayout (rows : List Row) : Int :=
  (rows.map (fun row => (row.account.payout : Int))).sum

theorem batch_conserves_with_deltas (rows : List Row)
    (accepted : ∀ row ∈ rows, checkedStep row.account row.delta = some row.next) :
    totalEquity rows + totalDelta rows = totalNext rows + totalPayout rows := by
  induction rows with
  | nil => simp [totalEquity, totalDelta, totalNext, totalPayout]
  | cons row rest ih =>
      have head := checkedStep_conserves (accepted row (by simp))
      have tail := ih (by
        intro r hr
        exact accepted r (by simp [hr]))
      simp only [totalEquity, totalDelta, totalNext, totalPayout,
        List.map_cons, List.sum_cons] at *
      omega

theorem balanced_batch_conserves (rows : List Row)
    (accepted : ∀ row ∈ rows, checkedStep row.account row.delta = some row.next)
    (balanced : totalDelta rows = 0) :
    totalEquity rows = totalNext rows + totalPayout rows := by
  have conserved := batch_conserves_with_deltas rows accepted
  omega

/-- For a nonnegative integer, the old Rust narrowing cast keeps its remainder
modulo 2^64. This is the concrete overflow witness exercised by the regression. -/
theorem old_cast_wraps_max_plus_one : (u64Max + 1) % u64Modulus = 0 := by decide

theorem new_check_rejects_max_plus_one :
    checkedStep { equity := u64Max, payout := 0, locked := 0 } 1 = none := by decide

/-- Comparing the payout in the signed wide domain permits this bounded result.
Narrowing the positive delta to u64 before comparison would turn its cap to zero.
This proves acceptance of the account fragment. Complete batches also pass vault
and sink checks; the corresponding multi-account Rust regression reaches the
later global sink-demand overflow rejection. -/
theorem wide_delta_comparison_accepts_bounded_result :
    checkedStep { equity := 0, payout := 1, locked := 0 }
      (u64Modulus : Int) = some u64Max := by decide

end SatsHedgeZero.PnlAccounting
