import Std

namespace ShzHashDlc

inductive SpendKind where
  | cet | refund | cooperative
  deriving DecidableEq

inductive Phase where
  | funded | closed (kind : SpendKind)
  deriving DecidableEq

structure Conditions where
  maturity : Nat
  refundHeight : Nat
  blockHeight : Nat
  matchingOpenings : Nat
  validPair : Bool
  correctTemplate : Bool

def Allowed (kind : SpendKind) (c : Conditions) : Prop :=
  c.validPair = true ∧ c.correctTemplate = true ∧
    match kind with
    | .cet => c.maturity < c.blockHeight ∧ 4 ≤ c.matchingOpenings
    | .refund => c.refundHeight < c.blockHeight
    | .cooperative => True

inductive Transition (c : Conditions) : Phase → Phase → Prop where
  | spend (kind : SpendKind) (authorization : Allowed kind c) :
      Transition c .funded (.closed kind)

theorem cannotSpendTwice {c : Conditions} {kind : SpendKind} {next : Phase} :
    ¬ Transition c (.closed kind) next := by
  intro step
  cases step

theorem cetRequiresMaturityAndFour {c : Conditions}
    (step : Transition c .funded (.closed .cet)) :
    c.maturity < c.blockHeight ∧ 4 ≤ c.matchingOpenings := by
  cases step with
  | spend kind authorization => exact authorization.2.2

theorem refundRequiresMaturity {c : Conditions}
    (step : Transition c .funded (.closed .refund)) :
    c.refundHeight < c.blockHeight := by
  cases step with
  | spend kind authorization => exact authorization.2.2

theorem betweenMaturitiesAllowsOnlyCetOrCooperative {c : Conditions} {kind : SpendKind}
    (beforeRefund : c.blockHeight ≤ c.refundHeight)
    (step : Transition c .funded (.closed kind)) :
    kind = .cet ∨ kind = .cooperative := by
  cases kind with
  | cet => exact Or.inl rfl
  | refund => exact False.elim (Nat.not_lt_of_ge beforeRefund (refundRequiresMaturity step))
  | cooperative => exact Or.inr rfl

theorem collateralConserved (collateral long fee : Nat) (within : long ≤ collateral) :
    long + (collateral - long) + fee = collateral + fee := by
  omega

end ShzHashDlc
