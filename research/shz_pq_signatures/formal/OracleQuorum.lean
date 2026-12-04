import Std

namespace ShzOracleQuorum

abbrev RosterMask := Fin 32

def member (mask : RosterMask) (idx : Fin 5) : Bool :=
  mask.val.testBit idx.val

def voteCount (mask : RosterMask) : Nat :=
  ([0, 1, 2, 3, 4] : List (Fin 5)).countP (member mask)

def quorum (mask : RosterMask) : Prop := voteCount mask = 3

instance (mask : RosterMask) : Decidable (quorum mask) :=
  inferInstanceAs (Decidable (voteCount mask = 3))

def common (left right : RosterMask) (i : Fin 5) : Prop :=
  member left i = true ∧ member right i = true

instance (left right : RosterMask) (i : Fin 5) : Decidable (common left right i) :=
  inferInstanceAs (Decidable (member left i = true ∧ member right i = true))

private def decForall : (n : Nat) → (p : Fin n → Prop) → [∀ i, Decidable (p i)] →
    Decidable (∀ i, p i)
  | 0, _, _ => isTrue (fun i => Fin.elim0 (α := _) i)
  | n + 1, p, d => by
    letI : Decidable (p 0) := d 0
    letI : Decidable (∀ i : Fin n, p i.succ) := decForall n (fun i => p i.succ)
    exact decidable_of_iff' _ Fin.forall_fin_succ

private def decExists : (n : Nat) → (p : Fin n → Prop) → [∀ i, Decidable (p i)] →
    Decidable (∃ i, p i)
  | 0, _, _ => isFalse (fun ⟨i, _⟩ => Fin.elim0 i)
  | n + 1, p, d => by
    letI : Decidable (p 0) := d 0
    letI : Decidable (∃ i : Fin n, p i.succ) := decExists n (fun i => p i.succ)
    exact decidable_of_iff' _ Fin.exists_fin_succ

local instance (n : Nat) (p : Fin n → Prop) [∀ i, Decidable (p i)] : Decidable (∀ i, p i) :=
  decForall n p

local instance (n : Nat) (p : Fin n → Prop) [∀ i, Decidable (p i)] : Decidable (∃ i, p i) :=
  decExists n p

theorem twoQuorumsIntersect :
    ∀ left right : RosterMask, quorum left → quorum right → ∃ i : Fin 5, common left right i := by
  native_decide

theorem aSingleDoubleSignerCanSuffice :
    ∃ left right : RosterMask, quorum left ∧ quorum right ∧
      common left right 0 ∧ (∀ i : Fin 5, common left right i → i = 0) := by
  native_decide

/-- One active roster and one event or stream position. Given that each
member signs at most one decision, two certificates agree. -/
theorem decisionsAgree {Decision : Type} (left right : RosterMask)
    (leftDecision rightDecision : Decision)
    (signed : Fin 5 → Decision → Prop)
    (oneDecision : ∀ i a b, signed i a → signed i b → a = b)
    (hl : quorum left) (hr : quorum right)
    (sl : ∀ i, member left i = true → signed i leftDecision)
    (sr : ∀ i, member right i = true → signed i rightDecision) :
    leftDecision = rightDecision := by
  obtain ⟨i, hleft, hright⟩ := twoQuorumsIntersect left right hl hr
  exact oneDecision i leftDecision rightDecision (sl i hleft) (sr i hright)

theorem slashConservesBond (bond challenger treasury other : Nat) :
    other + (challenger + bond / 2) + (treasury + (bond - bond / 2)) =
      (other + bond) + challenger + treasury := by
  have bound := Nat.div_le_self bond 2
  omega

theorem challengeAndRefundWindowsAreDisjoint (height cutoff : Nat) :
    (height < cutoff ∧ ¬ cutoff ≤ height) ∨ (cutoff ≤ height ∧ ¬ height < cutoff) := by
  omega

theorem retirementDoesNotExtendDisputes (signUntil rotation disputeBlocks : Nat) :
    min signUntil rotation + disputeBlocks ≤ signUntil + disputeBlocks := by
  exact Nat.add_le_add_right (Nat.min_le_left signUntil rotation) disputeBlocks

def commonCount (left right : RosterMask) : Nat :=
  ([0, 1, 2, 3, 4] : List (Fin 5)).countP (fun i => member left i && member right i)

theorem openingQuorumsIntersectInThree :
    ∀ left right : RosterMask, 4 ≤ voteCount left → 4 ≤ voteCount right → 3 ≤ commonCount left right := by
  native_decide

theorem openingQuorumsShareAnHonestMember :
    ∀ left right faulty : RosterMask, 4 ≤ voteCount left → 4 ≤ voteCount right →
      voteCount faulty ≤ 2 → ∃ i : Fin 5, common left right i ∧ member faulty i = false := by
  native_decide

theorem openingDecisionsAgree {Decision : Type} (left right faulty : RosterMask)
    (leftDecision rightDecision : Decision)
    (opened : Fin 5 → Decision → Prop)
    (oneHonestDecision : ∀ i a b, member faulty i = false → opened i a → opened i b → a = b)
    (hl : 4 ≤ voteCount left) (hr : 4 ≤ voteCount right) (hf : voteCount faulty ≤ 2)
    (ol : ∀ i, member left i = true → opened i leftDecision)
    (orr : ∀ i, member right i = true → opened i rightDecision) :
    leftDecision = rightDecision := by
  obtain ⟨i, ⟨il, ir⟩, honest⟩ := openingQuorumsShareAnHonestMember left right faulty hl hr hf
  exact oneHonestDecision i leftDecision rightDecision honest (ol i il) (orr i ir)

end ShzOracleQuorum
