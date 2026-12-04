import Std

namespace ShzPqChannel

inductive Stage where
  | proposed
  | replacementDurable
  | openingDurable
  | acknowledged
  deriving DecidableEq

def rank : Stage → Nat
  | .proposed => 0
  | .replacementDurable => 1
  | .openingDurable => 2
  | .acknowledged => 3

inductive Step : Stage → Stage → Prop where
  | persistReplacement : Step .proposed .replacementDurable
  | persistOpening : Step .replacementDurable .openingDurable
  | acknowledge : Step .openingDurable .acknowledged
  | retry (stage : Stage) : Step stage stage

theorem persistedStageNeverDecreases {before after : Stage} (step : Step before after) :
    rank before ≤ rank after := by
  cases step <;> simp [rank]

theorem openingRequiresReplacement (before : Stage)
    (step : Step before .openingDurable) :
    before = .replacementDurable ∨ before = .openingDurable := by
  cases step <;> simp

theorem acknowledgeRequiresOpening (before : Stage)
    (step : Step before .acknowledged) :
    before = .openingDurable ∨ before = .acknowledged := by
  cases step <;> simp

theorem closeConservesFunding (funded holder peer fee : Nat)
    (allocation : holder + peer = funded - fee) (enough : fee ≤ funded) :
    holder + peer + fee = funded := by
  omega

end ShzPqChannel
