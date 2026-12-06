import Lean

namespace WindowSafety

inductive Command where
  | closeCut
  | submit (id : Nat)
  | process
  | control
  deriving DecidableEq

def trading (orders : List Nat) (steps : Nat) : List Command :=
  [.closeCut] ++ orders.map Command.submit ++ List.replicate (max 1 steps) .process

def acceptsTrading (orders : List Nat) (steps : Nat) (batch : List Command) : Bool :=
  decide (batch = trading orders steps)

theorem accepted_window_is_exact
    (orders : List Nat) (steps : Nat) (batch : List Command)
    (h : acceptsTrading orders steps batch = true) :
    batch = trading orders steps := by
  simpa [acceptsTrading] using h

theorem control_cannot_interleave
    (orders : List Nat) (steps : Nat) (batch : List Command)
    (h : acceptsTrading orders steps batch = true) :
    Command.control ∉ batch := by
  rw [accepted_window_is_exact orders steps batch h]
  simp [trading]

theorem command_budget
    (orders : List Nat) (incoming due maxCut cap : Nat)
    (cutLimit : orders.length ≤ maxCut)
    (perpsInCut : incoming ≤ orders.length)
    (dueLimit : due ≤ cap)
    (positiveCapacity : 0 < cap) :
    (trading orders (incoming + due)).length ≤ 1 + 2 * maxCut + cap := by
  simp only [trading, List.length_append, List.length_map, List.length_cons,
    List.length_nil, List.length_replicate]
  omega

def nonceAdvance (old signed : Nat) : Option Nat :=
  if old < signed then some signed else none

theorem preserved_nonce
    (old signed computed : Nat) (h : nonceAdvance old signed = some computed) :
    old < computed ∧ computed = signed := by
  simp only [nonceAdvance] at h
  split at h <;> simp_all

def mayCancelPending (postOwner cancelOwner postLane cancelLane postSeq cancelSeq : Nat) : Prop :=
  postOwner = cancelOwner ∧ postLane = cancelLane ∧ postSeq < cancelSeq

theorem no_future_or_cross_account_cancel
    (po co pl cl pn cn : Nat)
    (h : mayCancelPending po co pl cl pn cn) :
    po = co ∧ pl = cl ∧ ¬ cn ≤ pn := by
  exact ⟨h.1, h.2.1, Nat.not_le_of_gt h.2.2⟩

structure Cursor where
  ballot : Nat
  parent : Nat
  frozen : Bool

inductive Result where
  | unresolved
  | impossible
  | null
  | committed (proposal : Nat)

def advance (s : Cursor) (r : Result) : Cursor :=
  if s.frozen then s else
    match r with
    | .unresolved => s
    | .impossible | .null => { s with frozen := true }
    | .committed id => ⟨s.ballot + 1, id, false⟩

theorem no_skip (s : Cursor) :
    (advance s .unresolved).ballot = s.ballot ∧
    (advance s .impossible).ballot = s.ballot ∧
    (advance s .null).ballot = s.ballot := by
  cases h : s.frozen <;> simp [advance, h]

theorem termination_fences_further_commits (s : Cursor) (id : Nat) :
    advance (advance s .impossible) (.committed id) = advance s .impossible ∧
    advance (advance s .null) (.committed id) = advance s .null := by
  cases h : s.frozen <;> simp [advance, h]

theorem cursor_monotone (s : Cursor) (r : Result) :
    s.ballot ≤ (advance s r).ballot := by
  cases r <;> cases h : s.frozen <;> simp [advance, h]

def ready (localJournal pinnedJournal childBallot childParent : Nat) (s : Cursor) : Prop :=
  s.frozen = false ∧ localJournal = pinnedJournal ∧
    s.ballot = childBallot ∧ s.parent = childParent

theorem prefetched_child_requires_accepted_parent
    (journal pin next parent : Nat) (s : Cursor) (h : ready journal pin next parent s) :
    s.ballot = next ∧ s.parent = parent := h.2.2

def reorg (s : Cursor) : Cursor :=
  { s with frozen := true }

theorem reorg_preserves_finalized_cursor_and_blocks_extension (s : Cursor) (id : Nat) :
    (reorg s).ballot = s.ballot ∧ (reorg s).parent = s.parent ∧
      advance (reorg s) (.committed id) = reorg s := by
  simp [reorg, advance]

def canDispatch (s : Cursor) (signed reserved sent : Bool) : Prop :=
  s.frozen = false ∧ signed = true ∧ reserved = true ∧ sent = false

theorem no_reorg_dispatch_or_repeat (s : Cursor) (signed reserved sent : Bool) :
    ¬ canDispatch (reorg s) signed reserved sent ∧ ¬ canDispatch s signed reserved true := by
  simp [canDispatch, reorg]

-- Distinct, non-equivocating stake on an identical snapshot is essential.
theorem impossible_excludes_decision_without_reuse
    (total observed largest finalWeight : Nat)
    (validSnapshot : observed ≤ total)
    (largestObserved : largest ≤ observed)
    (blocks : total < 3 * (observed - largest))
    (noReuse : finalWeight ≤ largest + (total - observed)) :
    3 * finalWeight < 2 * total := by
  omega

theorem equivocation_defeats_those_weight_checks :
    let total := 5
    let observed := 4
    let largest := 2
    let reused := 1
    let finalWeight := largest + (total - observed) + reused
    total < 3 * (observed - largest) ∧ 2 * total < 3 * finalWeight := by
  decide

end WindowSafety
