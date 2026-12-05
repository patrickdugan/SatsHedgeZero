import Std

/-!
# PnL reservation guards and replay history

This module models the successful state transitions in
`crates/shz-utxoref/src/pnl_batch.rs::DurablePnlBatchBook`. Identifiers are opaque
natural numbers. Lists model membership in the Rust replay collections; duplicate
list entries have no effect on the proved membership properties.

The snapshot carried by `Phase` is ghost data. Rust retains its digest, epoch,
and verified batch. A digest comparison alone does not establish equality of the
underlying replay entries. `confirmation_records_reserved_entries` therefore
requires a separate binding hypothesis for the two snapshots in that call.

`reserve` includes the checked-u64 epoch boundary. Other numerical account and
vault checks, hashes, signatures, compare-and-swap head checks, persistence,
active-chain observations, and concurrent callers lie outside this model.
Rust exposes mutable and deserializable book fields. The trace theorems assume
that these checked transitions govern state changes; external mutation, cloning
into an independent book, and cross-process exclusivity require separate rules.
The sign step trusts the signer's reported transaction identity and bytes, as the
Rust method does. It establishes no Bitcoin execution or signature claim.
`freeze` represents both explicit reorg handling and error paths that freeze the
Rust book. Rejection results from `reserve` and `confirm` describe their guarded
success path; they make no claim that every Rust error preserves the phase.
-/

namespace SatsHedgeZero.PnlReservation

def maxEpoch : Nat := 18446744073709551615

structure Snapshot where
  epoch : Nat
  digest : Nat
  obligations : List Nat
  outpoints : List Nat
  deriving DecidableEq

inductive Phase where
  | ready
  | reserved (snapshot : Snapshot)
  | signed (snapshot : Snapshot) (txid : Nat)
  | frozen
  deriving DecidableEq

structure Book where
  lastEpoch : Nat
  consumed : List Nat
  spent : List Nat
  phase : Phase
  deriving DecidableEq

def noReplay (b : Book) (s : Snapshot) : Bool :=
  s.obligations.all (fun key => !b.consumed.contains key) &&
    s.outpoints.all (fun key => !b.spent.contains key)

theorem noReplay_iff (b : Book) (s : Snapshot) :
    noReplay b s = true ↔
      (∀ key ∈ s.obligations, key ∉ b.consumed) ∧
      (∀ key ∈ s.outpoints, key ∉ b.spent) := by
  simp [noReplay, List.all_eq_true]

def reserve (b : Book) (s : Snapshot) : Option Book :=
  if b.phase = .ready ∧ b.lastEpoch < maxEpoch ∧
      s.epoch = b.lastEpoch + 1 ∧ noReplay b s = true then
    some { b with phase := .reserved s }
  else
    none

theorem reserve_success {b t : Book} {s : Snapshot}
    (accepted : reserve b s = some t) :
    b.phase = .ready ∧ b.lastEpoch < maxEpoch ∧
      s.epoch = b.lastEpoch + 1 ∧ noReplay b s = true ∧
      t = { b with phase := .reserved s } := by
  unfold reserve at accepted
  split at accepted
  next h =>
    exact ⟨h.1, h.2.1, h.2.2.1, h.2.2.2, (Option.some.inj accepted).symm⟩
  next => contradiction

theorem reserve_epoch_is_next_and_fits {b t : Book} {s : Snapshot}
    (accepted : reserve b s = some t) :
    b.lastEpoch < s.epoch ∧ s.epoch ≤ maxEpoch := by
  obtain ⟨_, bound, next, _, _⟩ := reserve_success accepted
  constructor
  · rw [next]
    exact Nat.lt_succ_self _
  · rw [next]
    exact Nat.succ_le_of_lt bound

theorem reserve_rejects_exhausted_epoch (b : Book) (s : Snapshot)
    (exhausted : maxEpoch ≤ b.lastEpoch) : reserve b s = none := by
  simp [reserve, Nat.not_lt.mpr exhausted]

theorem reserve_rejects_consumed_obligation {b : Book} {s : Snapshot} {key : Nat}
    (old : key ∈ b.consumed) (reused : key ∈ s.obligations) :
    reserve b s = none := by
  have notFresh : noReplay b s ≠ true := by
    intro fresh
    exact (noReplay_iff b s).mp fresh |>.1 key reused old
  simp [reserve, notFresh]

theorem reserve_rejects_spent_outpoint {b : Book} {s : Snapshot} {key : Nat}
    (old : key ∈ b.spent) (reused : key ∈ s.outpoints) :
    reserve b s = none := by
  have notFresh : noReplay b s ≠ true := by
    intro fresh
    exact (noReplay_iff b s).mp fresh |>.2 key reused old
  simp [reserve, notFresh]

def confirmedBook (b : Book) (reserved supplied : Snapshot) : Book :=
  { lastEpoch := reserved.epoch
    consumed := b.consumed ++ supplied.obligations
    spent := b.spent ++ supplied.outpoints
    phase := .ready }

def confirm (b : Book) (supplied : Snapshot) (txid : Nat) : Option Book :=
  match b.phase with
  | .signed reserved expectedTxid =>
      if txid = expectedTxid ∧ supplied.epoch = reserved.epoch ∧
          supplied.digest = reserved.digest then
        some (confirmedBook b reserved supplied)
      else
        none
  | _ => none

theorem confirm_success {b t : Book} {supplied : Snapshot} {txid : Nat}
    (accepted : confirm b supplied txid = some t) :
    ∃ reserved expectedTxid,
      b.phase = .signed reserved expectedTxid ∧ txid = expectedTxid ∧
      supplied.epoch = reserved.epoch ∧ supplied.digest = reserved.digest ∧
      t = confirmedBook b reserved supplied := by
  unfold confirm at accepted
  cases hp : b.phase with
  | ready => simp [hp] at accepted
  | reserved snap => simp [hp] at accepted
  | frozen => simp [hp] at accepted
  | signed reserved expectedTxid =>
      simp only [hp] at accepted
      split at accepted
      next h =>
        exact ⟨reserved, expectedTxid, rfl, h.1, h.2.1, h.2.2,
          (Option.some.inj accepted).symm⟩
      next => contradiction

theorem confirmation_checks_reserved_digest_and_epoch
    {b t : Book} {reserved supplied : Snapshot} {expectedTxid txid : Nat}
    (phase : b.phase = .signed reserved expectedTxid)
    (accepted : confirm b supplied txid = some t) :
    supplied.digest = reserved.digest ∧ supplied.epoch = reserved.epoch := by
  obtain ⟨saved, expected, hp, _, he, hd, _⟩ := confirm_success accepted
  rw [phase] at hp
  cases hp
  exact ⟨hd, he⟩

theorem confirmation_records_supplied_entries
    {b t : Book} {supplied : Snapshot} {txid : Nat}
    (accepted : confirm b supplied txid = some t) :
    t.consumed = b.consumed ++ supplied.obligations ∧
      t.spent = b.spent ++ supplied.outpoints := by
  obtain ⟨reserved, _, _, _, _, _, ht⟩ := confirm_success accepted
  subst t
  exact ⟨rfl, rfl⟩

/-- Membership is the correspondence used for Rust's `BTreeSet` of consumed IDs
and its vector of spent outpoints. List order and multiplicity are irrelevant. -/
theorem confirmation_history_membership
    {b t : Book} {supplied : Snapshot} {txid : Nat}
    (accepted : confirm b supplied txid = some t) (key : Nat) :
    (key ∈ t.consumed ↔ key ∈ b.consumed ∨ key ∈ supplied.obligations) ∧
      (key ∈ t.spent ↔ key ∈ b.spent ∨ key ∈ supplied.outpoints) := by
  obtain ⟨hc, hs⟩ := confirmation_records_supplied_entries accepted
  simp [hc, hs]

/-- The binding premise concerns this admitted snapshot pair. It is not a proof of
hash collision resistance, serialization correctness, or authenticated input. -/
theorem confirmation_records_reserved_entries
    {b t : Book} {reserved supplied : Snapshot} {expectedTxid txid : Nat}
    (phase : b.phase = .signed reserved expectedTxid)
    (accepted : confirm b supplied txid = some t)
    (binding : supplied.digest = reserved.digest →
      supplied.obligations = reserved.obligations ∧
      supplied.outpoints = reserved.outpoints) :
    t.consumed = b.consumed ++ reserved.obligations ∧
      t.spent = b.spent ++ reserved.outpoints := by
  have checked := confirmation_checks_reserved_digest_and_epoch phase accepted
  obtain ⟨hobligations, houtpoints⟩ := binding checked.1
  simpa [hobligations, houtpoints] using confirmation_records_supplied_entries accepted

theorem confirmation_reserved_history_membership
    {b t : Book} {reserved supplied : Snapshot} {expectedTxid txid : Nat}
    (phase : b.phase = .signed reserved expectedTxid)
    (accepted : confirm b supplied txid = some t)
    (binding : supplied.digest = reserved.digest →
      supplied.obligations = reserved.obligations ∧
      supplied.outpoints = reserved.outpoints) (key : Nat) :
    (key ∈ t.consumed ↔ key ∈ b.consumed ∨ key ∈ reserved.obligations) ∧
      (key ∈ t.spent ↔ key ∈ b.spent ∨ key ∈ reserved.outpoints) := by
  obtain ⟨hc, hs⟩ := confirmation_records_reserved_entries phase accepted binding
  simp [hc, hs]

theorem confirmation_cannot_repeat_without_a_new_reservation
    {b t : Book} {supplied nextSupplied : Snapshot} {txid nextTxid : Nat}
    (accepted : confirm b supplied txid = some t) :
    confirm t nextSupplied nextTxid = none := by
  obtain ⟨reserved, _, _, _, _, _, ht⟩ := confirm_success accepted
  subst t
  rfl

def HistoryExtends (before after : Book) : Prop :=
  (∀ key ∈ before.consumed, key ∈ after.consumed) ∧
    (∀ key ∈ before.spent, key ∈ after.spent)

inductive Step : Book → Book → Prop where
  | reserve {b t s} : reserve b s = some t → Step b t
  | sign {b s txid} : b.phase = .reserved s →
      Step b { b with phase := .signed s txid }
  | confirm {b t supplied txid} : confirm b supplied txid = some t → Step b t
  | freeze (b) : Step b { b with phase := .frozen }

theorem step_preserves_history {b t : Book} (step : Step b t) : HistoryExtends b t := by
  cases step with
  | reserve accepted =>
      obtain ⟨_, _, _, _, ht⟩ := reserve_success accepted
      subst t
      exact ⟨fun _ h => h, fun _ h => h⟩
  | sign => exact ⟨fun _ h => h, fun _ h => h⟩
  | confirm accepted =>
      obtain ⟨reserved, _, _, _, _, _, ht⟩ := confirm_success accepted
      subst t
      constructor
      · intro key h
        simp only [confirmedBook, List.mem_append]
        exact Or.inl h
      · intro key h
        simp only [confirmedBook, List.mem_append]
        exact Or.inl h
  | freeze => exact ⟨fun _ h => h, fun _ h => h⟩

inductive Trace : Book → Book → Prop where
  | refl (b) : Trace b b
  | next {b t u} : Trace b t → Step t u → Trace b u

theorem trace_preserves_history {b t : Book} (history : Trace b t) : HistoryExtends b t := by
  induction history with
  | refl => exact ⟨fun _ h => h, fun _ h => h⟩
  | next _ step ih =>
      have hs := step_preserves_history step
      exact ⟨fun key h => hs.1 key (ih.1 key h), fun key h => hs.2 key (ih.2 key h)⟩

theorem historical_obligation_reuse_rejected
    {b later : Book} {s : Snapshot} {key : Nat}
    (history : Trace b later) (old : key ∈ b.consumed)
    (reused : key ∈ s.obligations) : reserve later s = none :=
  reserve_rejects_consumed_obligation ((trace_preserves_history history).1 key old) reused

theorem historical_outpoint_reuse_rejected
    {b later : Book} {s : Snapshot} {key : Nat}
    (history : Trace b later) (old : key ∈ b.spent)
    (reused : key ∈ s.outpoints) : reserve later s = none :=
  reserve_rejects_spent_outpoint ((trace_preserves_history history).2 key old) reused

theorem confirmed_obligation_cannot_be_reserved_again
    {b confirmed later : Book} {reserved supplied attempted : Snapshot}
    {expectedTxid txid key : Nat}
    (phase : b.phase = .signed reserved expectedTxid)
    (accepted : confirm b supplied txid = some confirmed)
    (binding : supplied.digest = reserved.digest →
      supplied.obligations = reserved.obligations ∧
      supplied.outpoints = reserved.outpoints)
    (history : Trace confirmed later)
    (inReservation : key ∈ reserved.obligations)
    (reused : key ∈ attempted.obligations) : reserve later attempted = none := by
  have recorded := (confirmation_records_reserved_entries phase accepted binding).1
  have consumed : key ∈ confirmed.consumed := by
    rw [recorded]
    exact List.mem_append.mpr (Or.inr inReservation)
  exact historical_obligation_reuse_rejected history consumed reused

theorem confirmed_outpoint_cannot_be_reserved_again
    {b confirmed later : Book} {reserved supplied attempted : Snapshot}
    {expectedTxid txid key : Nat}
    (phase : b.phase = .signed reserved expectedTxid)
    (accepted : confirm b supplied txid = some confirmed)
    (binding : supplied.digest = reserved.digest →
      supplied.obligations = reserved.obligations ∧
      supplied.outpoints = reserved.outpoints)
    (history : Trace confirmed later)
    (inReservation : key ∈ reserved.outpoints)
    (reused : key ∈ attempted.outpoints) : reserve later attempted = none := by
  have recorded := (confirmation_records_reserved_entries phase accepted binding).2
  have spent : key ∈ confirmed.spent := by
    rw [recorded]
    exact List.mem_append.mpr (Or.inr inReservation)
  exact historical_outpoint_reuse_rejected history spent reused

end SatsHedgeZero.PnlReservation
