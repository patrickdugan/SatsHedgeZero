import Std

/-!
# The durable Lightning payment gate's accounting projection

Source: `crates/shz-ldk/src/durable_capability.rs`, `State::active`,
`State::apply`, and the timeout behavior of `dispatch_once`.

Each event focuses on one stored attempt. `otherHeld` is the sum of the
reservations for all other pending attempts. The equality checked by the
projection makes this decomposition explicit. Status and hash-match inputs
must correspond to the selected map entry. The model omits identifier parsing,
payee checks, uniqueness sets, journal I/O, checkpoint trust and node authenticity.
Those remain obligations of the implementation-to-model relation.

Natural numbers model exact arithmetic. Relating the model to Rust's u128
operations also requires their representability. The invariant deliberately
permits recorded overspending when the gate freezes after observing settlement.
-/

namespace SatsHedgeZero.LightningBudget

structure Scope where
  agent : Nat
  expiresAt : Nat
  maxTotal : Nat
  deriving DecidableEq, Repr

structure State where
  spent : Nat := 0
  held : Nat := 0
  revoked : Bool := false
  frozen : Bool := false
  deriving DecidableEq, Repr

inductive Status where
  | reserved | claimed | settled | cancelled | confirmedFailed
  deriving DecidableEq, Repr

abbrev Active (scope : Scope) (s : State) (agent now : Nat) : Prop :=
  agent = scope.agent ∧ s.revoked = false ∧ s.frozen = false ∧ now < scope.expiresAt

def reserve (scope : Scope) (s : State) (agent now amount maxFee : Nat) : Option State :=
  if Active scope s agent now ∧ s.spent + s.held + (amount + maxFee) ≤ scope.maxTotal then
    some { s with held := s.held + (amount + maxFee) }
  else none

/-- Only the accounting projection is returned. The stored attempt's status
changes from Reserved to Claimed in the Rust map. -/
def claim (scope : Scope) (s : State) (status : Status) (agent now : Nat) : Option State :=
  if Active scope s agent now ∧ status = .reserved then some s else none

def cancel (s : State) (status : Status) (otherHeld amount maxFee : Nat) : Option State :=
  if status = .reserved ∧ s.held = otherHeld + (amount + maxFee) then
    some { s with held := otherHeld }
  else none

def confirmedFailure (s : State) (status : Status) (hashMatches : Bool)
    (otherHeld amount maxFee : Nat) : Option State :=
  if status = .claimed ∧ hashMatches = true ∧ s.held = otherHeld + (amount + maxFee) then
    some { s with held := otherHeld }
  else none

def settle (scope : Scope) (s : State) (status : Status) (hashMatches : Bool)
    (otherHeld expectedAmount maxFee actualAmount actualFee : Nat) : Option State :=
  if status = .claimed ∧ hashMatches = true ∧ s.held = otherHeld + (expectedAmount + maxFee) then
    let spent := s.spent + (actualAmount + actualFee)
    let breach := actualAmount ≠ expectedAmount ∨ maxFee < actualFee
    some { s with
      spent := spent
      held := otherHeld
      frozen := s.frozen || decide (breach ∨ scope.maxTotal < spent + otherHeld) }
  else none

def revoke (s : State) : State := { s with revoked := true }

/-- A timeout after dispatch supplies no terminal event to `State::apply`. -/
def unknownOutcome (s : State) : State := s

def Safe (scope : Scope) (s : State) : Prop :=
  s.frozen = false → s.spent + s.held ≤ scope.maxTotal

theorem reserve_requires_active {scope : Scope} {s t : State}
    {agent now amount maxFee : Nat}
    (accepted : reserve scope s agent now amount maxFee = some t) :
    Active scope s agent now := by
  unfold reserve at accepted
  split at accepted
  · rename_i guard
    exact guard.1
  · contradiction

theorem claim_requires_active {scope : Scope} {s t : State}
    {status : Status} {agent now : Nat}
    (accepted : claim scope s status agent now = some t) :
    Active scope s agent now ∧ status = .reserved := by
  unfold claim at accepted
  split at accepted
  · assumption
  · contradiction

theorem inactive_rejects_reserve_and_claim {scope : Scope} {s : State}
    {agent now : Nat} (inactive : ¬ Active scope s agent now)
    (status : Status) (amount maxFee : Nat) :
    reserve scope s agent now amount maxFee = none ∧
    claim scope s status agent now = none := by
  simp [reserve, claim, inactive]

theorem reserve_safe {scope : Scope} {s t : State} {agent now amount maxFee : Nat}
    (accepted : reserve scope s agent now amount maxFee = some t) : Safe scope t := by
  unfold reserve at accepted
  split at accepted
  · rename_i guard
    cases Option.some.inj accepted
    unfold Safe
    simp only
    omega
  · contradiction

theorem claim_preserves_hold {scope : Scope} {s t : State}
    {status : Status} {agent now : Nat}
    (accepted : claim scope s status agent now = some t) : t = s := by
  unfold claim at accepted
  split at accepted
  · exact (Option.some.inj accepted).symm
  · contradiction

theorem cancel_claimed_rejected (s : State) (otherHeld amount maxFee : Nat) :
    cancel s .claimed otherHeld amount maxFee = none := by
  simp [cancel]

theorem cancel_safe {scope : Scope} {s t : State} {status : Status}
    {otherHeld amount maxFee : Nat} (safe : Safe scope s)
    (accepted : cancel s status otherHeld amount maxFee = some t) : Safe scope t := by
  unfold cancel at accepted
  split at accepted
  · rename_i guard
    cases Option.some.inj accepted
    unfold Safe at *
    simp only
    intro unfrozen
    have budget := safe unfrozen
    omega
  · contradiction

theorem confirmedFailure_safe {scope : Scope} {s t : State}
    {status : Status} {hashMatches : Bool} {otherHeld amount maxFee : Nat}
    (safe : Safe scope s)
    (accepted : confirmedFailure s status hashMatches otherHeld amount maxFee = some t) :
    Safe scope t := by
  unfold confirmedFailure at accepted
  split at accepted
  · rename_i guard
    cases Option.some.inj accepted
    unfold Safe at *
    simp only
    intro unfrozen
    have budget := safe unfrozen
    omega
  · contradiction

theorem settle_safe {scope : Scope} {s t : State}
    {status : Status} {hashMatches : Bool}
    {otherHeld expectedAmount maxFee actualAmount actualFee : Nat}
    (accepted : settle scope s status hashMatches otherHeld expectedAmount maxFee actualAmount actualFee = some t) :
    Safe scope t := by
  unfold settle at accepted
  split at accepted
  · cases Option.some.inj accepted
    simp only [Safe, Bool.or_eq_false_iff, decide_eq_false_iff_not]
    omega
  · contradiction

theorem observed_breach_freezes {scope : Scope} {s t : State}
    {status : Status} {hashMatches : Bool}
    {otherHeld expectedAmount maxFee actualAmount actualFee : Nat}
    (accepted : settle scope s status hashMatches otherHeld expectedAmount maxFee actualAmount actualFee = some t)
    (breach : actualAmount ≠ expectedAmount ∨ maxFee < actualFee) : t.frozen = true := by
  unfold settle at accepted
  split at accepted
  · cases Option.some.inj accepted
    simp only
    simp [breach]
  · contradiction

theorem settlement_records_observed_spend {scope : Scope} {s t : State}
    {status : Status} {hashMatches : Bool}
    {otherHeld expectedAmount maxFee actualAmount actualFee : Nat}
    (accepted : settle scope s status hashMatches otherHeld expectedAmount maxFee actualAmount actualFee = some t) :
    t.spent = s.spent + (actualAmount + actualFee) ∧ t.held = otherHeld := by
  unfold settle at accepted
  split at accepted
  · cases Option.some.inj accepted
    exact ⟨rfl, rfl⟩
  · contradiction

theorem settlement_within_allowance_releases_surplus {scope : Scope} {s t : State}
    {status : Status} {hashMatches : Bool}
    {otherHeld expectedAmount maxFee actualAmount actualFee : Nat}
    (accepted : settle scope s status hashMatches otherHeld expectedAmount maxFee actualAmount actualFee = some t)
    (amountMatches : actualAmount = expectedAmount) (feeWithin : actualFee ≤ maxFee) :
    t.spent + t.held ≤ s.spent + s.held := by
  unfold settle at accepted
  split at accepted
  · rename_i guard
    cases Option.some.inj accepted
    simp only
    omega
  · contradiction

theorem unknown_keeps_full_hold (s : State) :
    (unknownOutcome s).held = s.held ∧ (unknownOutcome s).spent = s.spent := ⟨rfl, rfl⟩

inductive Step (scope : Scope) : State → State → Prop where
  | reserve {s t agent now amount maxFee} :
      reserve scope s agent now amount maxFee = some t → Step scope s t
  | claim {s t status agent now} : claim scope s status agent now = some t → Step scope s t
  | cancel {s t status otherHeld amount maxFee} :
      cancel s status otherHeld amount maxFee = some t → Step scope s t
  | failure {s t status hashMatches otherHeld amount maxFee} :
      confirmedFailure s status hashMatches otherHeld amount maxFee = some t → Step scope s t
  | settle {s t status hashMatches otherHeld expectedAmount maxFee actualAmount actualFee} :
      settle scope s status hashMatches otherHeld expectedAmount maxFee actualAmount actualFee = some t → Step scope s t
  | revoke {s} : Step scope s (revoke s)
  | unknown {s} : Step scope s (unknownOutcome s)

theorem safe_step {scope : Scope} {s t : State} (step : Step scope s t)
    (safe : Safe scope s) : Safe scope t := by
  cases step with
  | reserve accepted => exact reserve_safe accepted
  | claim accepted => rw [claim_preserves_hold accepted]; exact safe
  | cancel accepted => exact cancel_safe safe accepted
  | failure accepted => exact confirmedFailure_safe safe accepted
  | settle accepted => exact settle_safe accepted
  | revoke => exact safe
  | unknown => exact safe

inductive Trace (scope : Scope) : State → State → Prop where
  | refl (s) : Trace scope s s
  | next {s t u} : Trace scope s t → Step scope t u → Trace scope s u

theorem safe_trace {scope : Scope} {s t : State} (trace : Trace scope s t)
    (safe : Safe scope s) : Safe scope t := by
  induction trace with
  | refl => exact safe
  | next _ step ih => exact safe_step step ih

theorem reachable_unfrozen_budget {scope : Scope} {s : State}
    (trace : Trace scope ({} : State) s) (unfrozen : s.frozen = false) :
    s.spent + s.held ≤ scope.maxTotal := by
  have initial : Safe scope ({} : State) := by simp [Safe]
  exact safe_trace trace initial unfrozen

/-- A realizable projected trace records an observed over-budget payment and
freezes the gate. This rules out an unconditional reachable spending bound. -/
theorem reachable_frozen_overspend :
    let scope : Scope := ⟨1, 10, 1000⟩
    ∃ s, Trace scope ({} : State) s ∧ scope.maxTotal < s.spent ∧ s.frozen = true := by
  let scope : Scope := ⟨1, 10, 1000⟩
  let reserved : State := ⟨0, 110, false, false⟩
  let final : State := ⟨1200, 0, false, true⟩
  have hr : reserve scope ({} : State) 1 0 100 10 = some reserved := by decide
  have hc : claim scope reserved .reserved 1 0 = some reserved := by decide
  have hs : settle scope reserved .claimed true 0 100 10 1200 0 = some final := by decide
  have history : Trace scope ({} : State) final :=
    .next (.next (.next (.refl _) (.reserve hr)) (.claim hc)) (.settle hs)
  exact ⟨final, history, by decide, rfl⟩

end SatsHedgeZero.LightningBudget
