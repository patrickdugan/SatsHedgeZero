import Std

/-!
Abstract model of successful perpetual admissions on one allocation lane.
The two signature flags represent results from independent verifiers on the
same receiver-owned canonical intent. This model abstracts the matching rules,
wire codec, journal implementation, and external minimum tip.
-/
namespace Shz.PqOrders

structure State where
  keyEpoch : Option Nat
  lastSequence : Nat

structure Request where
  sequence : Nat
  keyEpoch : Option Nat
  classicalValid : Bool
  hashValid : Bool

def admissible (s : State) (r : Request) : Prop :=
  r.classicalValid = true ∧ s.lastSequence < r.sequence ∧
    r.keyEpoch = s.keyEpoch ∧ (s.keyEpoch.isSome = true → r.hashValid = true)

instance (s : State) (r : Request) : Decidable (admissible s r) := by
  unfold admissible
  infer_instance

def admit (s : State) (r : Request) : Option State :=
  if admissible s r then some { s with lastSequence := r.sequence }
  else none

def rotate (s : State) (next : Nat) : Option State :=
  if s.keyEpoch = none ∨ s.keyEpoch.getD 0 < next then
    some { s with keyEpoch := some next }
  else none

theorem admitted
    {s next : State} {r : Request} (h : admit s r = some next) :
    admissible s r ∧ next = { s with lastSequence := r.sequence } := by
  unfold admit at h
  split at h
  · rename_i allowed
    exact ⟨allowed, (Option.some.inj h).symm⟩
  · contradiction

theorem enrolled_requires_both
    {s next : State} {r : Request} {epoch : Nat}
    (enrolled : s.keyEpoch = some epoch) (h : admit s r = some next) :
    r.classicalValid = true ∧ r.hashValid = true ∧ r.keyEpoch = some epoch := by
  obtain ⟨facts, _⟩ := admitted h
  obtain ⟨btc, _, sameEpoch, pq⟩ := facts
  exact ⟨btc, pq (by simp [enrolled]), sameEpoch.trans enrolled⟩

theorem exact_replay_rejected
    {s next : State} {r : Request} (h : admit s r = some next) :
    admit next r = none := by
  obtain ⟨_, update⟩ := admitted h
  simp [update, admit, admissible]

theorem rotation_preserves_sequence
    {s next : State} {epoch : Nat} (h : rotate s epoch = some next) :
    next.keyEpoch = some epoch ∧ next.lastSequence = s.lastSequence := by
  unfold rotate at h
  split at h
  · cases h
    exact ⟨rfl, rfl⟩
  · contradiction

theorem rotation_increases_active_epoch
    {s next : State} {old epoch : Nat} (current : s.keyEpoch = some old)
    (h : rotate s epoch = some next) : old < epoch := by
  unfold rotate at h
  split at h
  · rename_i allowed
    simpa [current] using allowed
  · contradiction

theorem rotation_does_not_restore_consumed_sequence
    {s consumed rotated : State} {r retry : Request} {epoch : Nat}
    (h : admit s r = some consumed) (changeKey : rotate consumed epoch = some rotated)
    (sameSequence : retry.sequence = r.sequence) : admit rotated retry = none := by
  obtain ⟨_, write⟩ := admitted h
  have sequence := (rotation_preserves_sequence changeKey).2
  have last : rotated.lastSequence = r.sequence := by simpa [write] using sequence
  simp [admit, admissible, last, sameSequence]

theorem old_epoch_rejected_after_rotation
    {s next : State} {r : Request} {old epoch : Nat}
    (current : s.keyEpoch = some old) (changeKey : rotate s epoch = some next)
    (signedAt : r.keyEpoch = some old) : admit next r = none := by
  have changed := (rotation_preserves_sequence changeKey).1
  have different := Nat.ne_of_lt (rotation_increases_active_epoch current changeKey)
  simp [admit, admissible, signedAt, changed, different]

end Shz.PqOrders
