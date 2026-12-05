import Std

namespace Pqsb02

structure Plan where
  pool : Nat
  source : Nat
  destination : Nat
  input : Nat
  amount : Nat
  rollover : Nat
  fee : Nat
  deriving DecidableEq

def Conserved (p : Plan) : Prop := p.amount + p.rollover + p.fee = p.input

structure Artifact where
  plan : Plan
  identity : Nat
  scriptVerified : Bool
  deriving DecidableEq

structure State where
  claim : Option Plan := none
  artifact : Option Artifact := none
  exposed : Bool := false
  confirmed : Bool := false

inductive Step : State → State → Prop
  | reserve {s p} : s.claim = none → Conserved p → Step s { s with claim := some p }
  | cache {s a} : s.claim = some a.plan → s.artifact = none → a.scriptVerified = true →
      Step s { s with artifact := some a }
  | release {s a} : s.artifact = some a → Step s { s with exposed := true }
  | confirm {s} : s.exposed = true → Step s { s with confirmed := true }
  | reorg {s} : Step s { s with confirmed := false }
  | replay {s a} : s.exposed = true → s.artifact = some a → Step s s

inductive Trace : State → State → Prop
  | refl (s) : Trace s s
  | next {s t u} : Trace s t → Step t u → Trace s u

theorem claim_preserved {s t p} (step : Step s t) (claimed : s.claim = some p) :
    t.claim = some p := by
  cases step <;> simp_all

theorem artifact_preserved {s t a} (step : Step s t) (cached : s.artifact = some a) :
    t.artifact = some a := by
  cases step <;> simp_all

theorem trace_artifact {s t a} (history : Trace s t) (cached : s.artifact = some a) :
    t.artifact = some a := by
  induction history with
  | refl => exact cached
  | next _ step ih => exact artifact_preserved step ih

theorem at_most_one_distinct_artifact {s t a b}
    (history : Trace s t) (cached : s.artifact = some a) (later : t.artifact = some b) : a = b :=
  Option.some.inj ((trace_artifact history cached).symm.trans later)

theorem immutable_payment {s t : State} {a b : Artifact}
    (history : Trace s t) (cached : s.artifact = some a) (later : t.artifact = some b) :
    a.plan.destination = b.plan.destination ∧ a.plan.amount = b.plan.amount := by
  have same := at_most_one_distinct_artifact history cached later
  subst b
  exact ⟨rfl, rfl⟩

theorem identical_replay {s t : State} {a b : Artifact}
    (history : Trace s t) (cached : s.artifact = some a) (later : t.artifact = some b) :
    a.identity = b.identity :=
  congrArg Artifact.identity (at_most_one_distinct_artifact history cached later)

def Valid (s : State) : Prop :=
  (∀ p, s.claim = some p → Conserved p) ∧
  (∀ a, s.artifact = some a → s.claim = some a.plan ∧ a.scriptVerified = true) ∧
  (s.exposed = true → ∃ a, s.artifact = some a)

theorem initial_valid : Valid ({} : State) := by simp [Valid]

theorem valid_step {s t} (step : Step s t) (valid : Valid s) : Valid t := by
  obtain ⟨hc, ha, he⟩ := valid
  cases step <;> simp_all [Valid]

theorem valid_reachable {s t} (history : Trace s t) (h : Valid s) : Valid t := by
  induction history with
  | refl => exact h
  | next _ step ih => exact valid_step step ih

theorem release_is_verified_and_conserved {s a}
    (history : Trace ({} : State) s) (cached : s.artifact = some a) :
    s.claim = some a.plan ∧ a.scriptVerified = true ∧ Conserved a.plan := by
  obtain ⟨hc, ha, _⟩ := valid_reachable history initial_valid
  exact ⟨(ha a cached).1, (ha a cached).2, hc a.plan (ha a cached).1⟩

theorem reorg_keeps_fence (s : State) :
    ({ s with confirmed := false } : State).claim = s.claim ∧
    ({ s with confirmed := false } : State).artifact = s.artifact := ⟨rfl, rfl⟩

theorem exposed_has_witness {s} (history : Trace ({} : State) s) (released : s.exposed = true) :
    ∃ a, s.artifact = some a ∧ a.scriptVerified = true ∧ Conserved a.plan := by
  obtain ⟨a, ha⟩ := (valid_reachable history initial_valid).2.2 released
  have checked := release_is_verified_and_conserved history ha
  exact ⟨a, ha, checked.2.1, checked.2.2⟩

def unilateral (current height maturity : Nat) (requested : Nat) (independent oracle : Bool) : Bool :=
  decide (requested = current ∧ maturity ≤ height) && independent && oracle

theorem unilateral_under_existing_exit {current height maturity : Nat}
    (ready : maturity ≤ height) :
    unilateral current height maturity current true true = true := by
  simp [unilateral, ready]

theorem no_unilateral_without_independent_exit (current height maturity requested : Nat) :
    unilateral current height maturity requested false true = false := by
  simp [unilateral]

#print axioms at_most_one_distinct_artifact
#print axioms immutable_payment
#print axioms identical_replay
#print axioms reorg_keeps_fence
#print axioms exposed_has_witness
#print axioms unilateral_under_existing_exit

end Pqsb02
