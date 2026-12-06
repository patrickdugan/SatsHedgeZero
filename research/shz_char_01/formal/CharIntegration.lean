import Std.Tactic

/-!
# SHZ-CHAR-01: abstract safety obligations

These theorems describe a fixed, authenticated electorate and an explicit exchange
state machine. Cryptographic verification, unique bond ownership, membership
authentication, canonical encoding, disk durability and Rust refinement are external
obligations. Natural-number weights model checked arithmetic; this is not a proof
that a particular machine-integer implementation cannot overflow.

The strict application quorum and inclusive Char snapshot quorum have separate
fault-budget assumptions. No theorem below assigns safety to the upstream legacy
`ImpossibleRoll` mechanism.
-/

namespace CharIntegration

structure Member where
  weight : Nat
  left : Bool
  right : Bool
  byzantine : Bool
  deriving DecidableEq, Repr

def selectedWeight (predicate : Member → Bool) : List Member → Nat
  | [] => 0
  | member :: rest => (if predicate member then member.weight else 0) + selectedWeight predicate rest

def totalWeight := selectedWeight (fun _ => true)
def leftWeight := selectedWeight Member.left
def rightWeight := selectedWeight Member.right
def intersectionWeight := selectedWeight (fun member => member.left && member.right)
def byzantineWeight := selectedWeight Member.byzantine

theorem overlap_bound (members : List Member) :
    leftWeight members + rightWeight members ≤ totalWeight members + intersectionWeight members := by
  induction members with
  | nil => simp [leftWeight, rightWeight, totalWeight, intersectionWeight, selectedWeight]
  | cons member rest ih =>
    cases member with
    | mk weight left right byzantine =>
      cases left <;> cases right <;>
        simp [leftWeight, rightWeight, totalWeight, intersectionWeight, selectedWeight] at * <;> omega

theorem strict_quorum_intersection (members : List Member)
    (leftQuorum : 2 * totalWeight members < 3 * leftWeight members)
    (rightQuorum : 2 * totalWeight members < 3 * rightWeight members) :
    totalWeight members < 3 * intersectionWeight members := by
  have overlap := overlap_bound members
  omega

theorem inclusive_quorum_intersection (members : List Member)
    (leftQuorum : 2 * totalWeight members ≤ 3 * leftWeight members)
    (rightQuorum : 2 * totalWeight members ≤ 3 * rightWeight members) :
    totalWeight members ≤ 3 * intersectionWeight members := by
  have overlap := overlap_bound members
  omega

def OnlyByzantineDoubleVote (members : List Member) : Prop :=
  ∀ member ∈ members, member.left = true → member.right = true → member.byzantine = true

theorem intersection_bounded_by_faults (members : List Member)
    (honest : OnlyByzantineDoubleVote members) :
    intersectionWeight members ≤ byzantineWeight members := by
  induction members with
  | nil => simp [intersectionWeight, byzantineWeight, selectedWeight]
  | cons member rest ih =>
    have head := honest member (by simp)
    have tail : OnlyByzantineDoubleVote rest := by
      intro candidate present
      exact honest candidate (by simp [present])
    have smaller := ih tail
    cases member with
    | mk weight left right byzantine =>
      cases left <;> cases right <;> cases byzantine <;>
        simp [intersectionWeight, byzantineWeight, selectedWeight] at * <;> omega

structure Context where
  network : Nat
  venue : Nat
  domain : Nat
  ballot : Nat
  anchor : Nat
  electorate : Nat
  parent : Nat
  configuration : Nat
  deriving DecidableEq, Repr

/- A verifier must establish both certificates use this exact context. -/
def HonestNonEquivocation (context : Context) (leftPayload rightPayload : Nat)
    (members : List Member) : Prop :=
  ∀ member ∈ members, member.byzantine = false → member.left = true → member.right = true →
    (context, leftPayload) = (context, rightPayload)

theorem distinct_payloads_imply_only_faulty_overlap (context : Context)
    (leftPayload rightPayload : Nat) (members : List Member)
    (different : leftPayload ≠ rightPayload)
    (honest : HonestNonEquivocation context leftPayload rightPayload members) :
    OnlyByzantineDoubleVote members := by
  intro member present votedLeft votedRight
  cases fault : member.byzantine with
  | true => rfl
  | false =>
    have same := honest member present fault votedLeft votedRight
    have samePayload : leftPayload = rightPayload := congrArg Prod.snd same
    exact False.elim (different samePayload)

theorem strict_same_context_uniqueness (context : Context)
    (leftPayload rightPayload : Nat) (members : List Member)
    (leftQuorum : 2 * totalWeight members < 3 * leftWeight members)
    (rightQuorum : 2 * totalWeight members < 3 * rightWeight members)
    (faultBudget : 3 * byzantineWeight members ≤ totalWeight members)
    (honest : HonestNonEquivocation context leftPayload rightPayload members) :
    leftPayload = rightPayload := by
  by_cases same : leftPayload = rightPayload
  · exact same
  · have bounded := intersection_bounded_by_faults members
      (distinct_payloads_imply_only_faulty_overlap context leftPayload rightPayload members same honest)
    have overlap := strict_quorum_intersection members leftQuorum rightQuorum
    omega

theorem inclusive_same_context_uniqueness (context : Context)
    (leftPayload rightPayload : Nat) (members : List Member)
    (leftQuorum : 2 * totalWeight members ≤ 3 * leftWeight members)
    (rightQuorum : 2 * totalWeight members ≤ 3 * rightWeight members)
    (faultBudget : 3 * byzantineWeight members < totalWeight members)
    (honest : HonestNonEquivocation context leftPayload rightPayload members) :
    leftPayload = rightPayload := by
  by_cases same : leftPayload = rightPayload
  · exact same
  · have bounded := intersection_bounded_by_faults members
      (distinct_payloads_imply_only_faulty_overlap context leftPayload rightPayload members same honest)
    have overlap := inclusive_quorum_intersection members leftQuorum rightQuorum
    omega

def boundaryExample : List Member :=
  [⟨1, true, false, false⟩, ⟨1, true, true, true⟩, ⟨1, false, true, false⟩]

theorem inclusive_boundary_has_faulty_only_overlap :
    3 * leftWeight boundaryExample = 2 * totalWeight boundaryExample ∧
    3 * rightWeight boundaryExample = 2 * totalWeight boundaryExample ∧
    3 * byzantineWeight boundaryExample = totalWeight boundaryExample ∧
    intersectionWeight boundaryExample = byzantineWeight boundaryExample := by decide

theorem strict_threshold_excludes_boundary_example :
    ¬ (2 * totalWeight boundaryExample < 3 * leftWeight boundaryExample) := by decide

structure Cursor where
  nextBallot : Nat
  parent : Nat
  frozen : Bool
  deriving DecidableEq, Repr

structure Record where
  ballot : Nat
  parent : Nat
  digest : Nat
  deriving DecidableEq, Repr

def consume (cursor : Cursor) (record : Record) : Option Cursor :=
  if cursor.frozen = false ∧ record.ballot = cursor.nextBallot ∧ record.parent = cursor.parent then
    some ⟨cursor.nextBallot + 1, record.digest, false⟩
  else none

theorem consume_exact_successor (before after : Cursor) (record : Record)
    (accepted : consume before record = some after) :
    after.nextBallot = before.nextBallot + 1 ∧ after.parent = record.digest := by
  unfold consume at accepted
  split at accepted
  · have equality := Option.some.inj accepted
    subst after
    exact ⟨rfl, rfl⟩
  · simp at accepted

theorem consume_requires_context (before after : Cursor) (record : Record)
    (accepted : consume before record = some after) :
    before.frozen = false ∧ record.ballot = before.nextBallot ∧ record.parent = before.parent := by
  unfold consume at accepted
  split at accepted <;> simp_all

theorem cursor_strictly_advances (before after : Cursor) (record : Record)
    (accepted : consume before record = some after) :
    before.nextBallot < after.nextBallot := by
  have successor := (consume_exact_successor before after record accepted).1
  omega

theorem gap_rejected (cursor : Cursor) (record : Record)
    (gap : record.ballot ≠ cursor.nextBallot) : consume cursor record = none := by
  simp [consume, gap]

theorem wrong_parent_rejected (cursor : Cursor) (record : Record)
    (different : record.parent ≠ cursor.parent) : consume cursor record = none := by
  simp [consume, different]

theorem frozen_cursor_rejected (cursor : Cursor) (record : Record)
    (frozen : cursor.frozen = true) : consume cursor record = none := by
  simp [consume, frozen]

theorem consumed_record_cannot_repeat (before after : Cursor) (record : Record)
    (accepted : consume before record = some after) : consume after record = none := by
  have successor := (consume_exact_successor before after record accepted).1
  have ballot := (consume_requires_context before after record accepted).2.1
  apply gap_rejected
  omega

def replay {State Command : Type} (step : State → Command → State)
    (initial : State) (commands : List Command) : State := commands.foldl step initial

theorem identical_inputs_replay_identically {State Command : Type}
    (step : State → Command → State) (first second : State) (left right : List Command)
    (sameState : first = second) (sameCommands : left = right) :
    replay step first left = replay step second right := by simp [sameState, sameCommands]

structure Authorization where
  ordered : Bool
  dataAvailable : Bool
  replayValid : Bool
  collateralReserved : Bool
  ownerApproved : Bool
  peerApproved : Bool
  monitorApproved : Bool
  deriving DecidableEq, Repr

def Authorized (authorization : Authorization) : Prop :=
  authorization.ordered = true ∧ authorization.dataAvailable = true ∧
  authorization.replayValid = true ∧ authorization.collateralReserved = true ∧
  authorization.ownerApproved = true ∧ authorization.peerApproved = true ∧
  authorization.monitorApproved = true

instance (authorization : Authorization) : Decidable (Authorized authorization) :=
  inferInstanceAs (Decidable (_ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _ ∧ _))

/- Stable operation identifiers exclude ballot/anchor so a reorg cannot create a
   fresh signing identity for the same authorized transfer. -/
structure DurableState where
  checkpoint : Nat
  cursor : Nat
  frozen : Bool
  claimedOperations : List Nat
  deriving DecidableEq, Repr

def claim (state : DurableState) (authorization : Authorization) (operation : Nat) :
    Option DurableState :=
  if Authorized authorization ∧ state.frozen = false ∧ operation ∉ state.claimedOperations then
    some { state with claimedOperations := operation :: state.claimedOperations }
  else none

theorem claim_requires_all_authorization (before after : DurableState)
    (authorization : Authorization) (operation : Nat)
    (accepted : claim before authorization operation = some after) : Authorized authorization := by
  unfold claim at accepted
  split at accepted <;> simp_all

theorem claim_requires_owner (before after : DurableState)
    (authorization : Authorization) (operation : Nat)
    (accepted : claim before authorization operation = some after) : authorization.ownerApproved = true := by
  exact (claim_requires_all_authorization before after authorization operation accepted).2.2.2.2.1

theorem claim_requires_ordering (before after : DurableState)
    (authorization : Authorization) (operation : Nat)
    (accepted : claim before authorization operation = some after) : authorization.ordered = true := by
  exact (claim_requires_all_authorization before after authorization operation accepted).1

theorem claim_records_operation (before after : DurableState)
    (authorization : Authorization) (operation : Nat)
    (accepted : claim before authorization operation = some after) : operation ∈ after.claimedOperations := by
  unfold claim at accepted
  split at accepted
  · have equality := Option.some.inj accepted
    subst after
    simp
  · simp at accepted

theorem claimed_operation_rejected (state : DurableState) (authorization : Authorization)
    (operation : Nat) (claimed : operation ∈ state.claimedOperations) :
    claim state authorization operation = none := by
  simp [claim, claimed]

theorem at_most_once_claim (before after : DurableState)
    (first second : Authorization) (operation : Nat)
    (accepted : claim before first operation = some after) : claim after second operation = none := by
  exact claimed_operation_rejected after second operation
    (claim_records_operation before after first operation accepted)

def reorg (state : DurableState) (checkpoint cursor : Nat) : DurableState :=
  { state with checkpoint := checkpoint, cursor := cursor, frozen := true }

theorem reorg_retains_fence (state : DurableState) (checkpoint cursor : Nat) :
    (reorg state checkpoint cursor).claimedOperations = state.claimedOperations := by rfl

theorem reorg_freezes_new_risk (state : DurableState) (checkpoint cursor : Nat)
    (authorization : Authorization) (operation : Nat) :
    claim (reorg state checkpoint cursor) authorization operation = none := by
  simp [claim, reorg]

def resume (state : DurableState) : DurableState := { state with frozen := false }

theorem reorg_and_resume_preserve_claim (state : DurableState) (checkpoint cursor : Nat)
    (authorization : Authorization) (operation : Nat)
    (claimed : operation ∈ state.claimedOperations) :
    claim (resume (reorg state checkpoint cursor)) authorization operation = none := by
  apply claimed_operation_rejected
  exact claimed

theorem accepted_operation_survives_reorg (before after : DurableState)
    (authorization retry : Authorization) (operation checkpoint cursor : Nat)
    (accepted : claim before authorization operation = some after) :
    claim (resume (reorg after checkpoint cursor)) retry operation = none := by
  exact reorg_and_resume_preserve_claim after checkpoint cursor retry operation
    (claim_records_operation before after authorization operation accepted)

structure Clearing where
  cash : Int
  claims : Int
  fund : Int
  carry : Int
  book : Int
  deriving DecidableEq, Repr

def Conserved (state : Clearing) : Prop :=
  state.cash - state.claims - state.fund + state.carry = state.book

def applyDelta (state delta : Clearing) : Clearing :=
  ⟨state.cash + delta.cash, state.claims + delta.claims, state.fund + delta.fund,
   state.carry + delta.carry, state.book + delta.book⟩

theorem clearing_identity_preserved (before delta : Clearing)
    (initial : Conserved before) (balancedDelta : Conserved delta) :
    Conserved (applyDelta before delta) := by
  unfold Conserved applyDelta at *
  simp only at *
  omega

def updateAsset (ledgers : Nat → Clearing) (asset : Nat) (delta : Clearing) : Nat → Clearing :=
  fun requested => if requested = asset then applyDelta (ledgers requested) delta else ledgers requested

theorem other_asset_unchanged (ledgers : Nat → Clearing) (asset other : Nat) (delta : Clearing)
    (distinct : other ≠ asset) : updateAsset ledgers asset delta other = ledgers other := by
  simp [updateAsset, distinct]

theorem all_asset_identities_preserved (ledgers : Nat → Clearing) (asset : Nat) (delta : Clearing)
    (initial : ∀ a, Conserved (ledgers a)) (balancedDelta : Conserved delta) :
    ∀ a, Conserved (updateAsset ledgers asset delta a) := by
  intro requested
  by_cases selected : requested = asset
  · simp [updateAsset, selected]
    exact clearing_identity_preserved (ledgers asset) delta (initial asset) balancedDelta
  · simp [updateAsset, selected]
    exact initial requested

end CharIntegration
