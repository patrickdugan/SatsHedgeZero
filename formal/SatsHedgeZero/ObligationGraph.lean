import SatsHedgeZero.PnlAccounting

/-! The incidence vector of a directed obligation graph. Account keys are
unique; the functional update is the exact arithmetic projection of the
validated BTreeMap debit/credit loop. The same proof applies to any closed
domain, even with self edges, repeated endpoint pairs or empty graphs. -/
namespace SatsHedgeZero.ObligationGraph

open SatsHedgeZero.PnlAccounting

noncomputable def sumOn (ids : List α) (f : α → Int) : Int := (ids.map f).sum

theorem sumOn_nil (f : α → Int) : sumOn [] f = 0 := rfl

theorem sumOn_cons (x : α) (xs : List α) (f : α → Int) :
    sumOn (x :: xs) f = f x + sumOn xs f := rfl

theorem sumOn_append (xs ys : List α) (f : α → Int) :
    sumOn (xs ++ ys) f = sumOn xs f + sumOn ys f := by
  induction xs with
  | nil => simp [sumOn]
  | cons x xs ih =>
    simp only [List.cons_append, sumOn_cons, ih]
    omega

theorem sumOn_zero (xs : List α) : sumOn xs (fun _ => 0) = 0 := by
  induction xs with
  | nil => rfl
  | cons x xs ih => simp [sumOn_cons, ih]

theorem sumOn_add (xs : List α) (f g : α → Int) :
    sumOn xs (fun x => f x + g x) = sumOn xs f + sumOn xs g := by
  induction xs with
  | nil => simp [sumOn]
  | cons x xs ih =>
    simp only [sumOn_cons, ih]
    omega

theorem sumOn_sub (xs : List α) (f g : α → Int) :
    sumOn xs (fun x => f x - g x) = sumOn xs f - sumOn xs g := by
  induction xs with
  | nil => simp [sumOn]
  | cons x xs ih =>
    simp only [sumOn_cons, ih]
    omega

theorem sumOn_congr (xs : List α) (f g : α → Int)
    (h : ∀ x ∈ xs, f x = g x) : sumOn xs f = sumOn xs g := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    rw [sumOn_cons, sumOn_cons, h x (by simp)]
    exact congrArg (fun n : Int => g x + n) (ih (fun y hy => h y (by simp [hy])))

theorem sumOn_swap (xs : List α) (ys : List β) (f : α → β → Int) :
    sumOn xs (fun x => sumOn ys (f x)) =
      sumOn ys (fun y => sumOn xs (fun x => f x y)) := by
  induction xs with
  | nil =>
    simp only [sumOn_nil]
    rw [sumOn_zero]
  | cons x xs ih =>
    simp only [sumOn_cons, ih]
    rw [sumOn_add]

noncomputable def indicator [DecidableEq α] (key x : α) (n : Int) : Int :=
  if key = x then n else 0

theorem sumOn_indicator [DecidableEq α] (xs : List α) (key : α) (n : Int)
    (unique : xs.Nodup) :
    sumOn xs (fun x => indicator key x n) = if key ∈ xs then n else 0 := by
  induction xs with
  | nil => simp [sumOn, indicator]
  | cons x xs ih =>
    obtain ⟨fresh, tail⟩ := List.nodup_cons.mp unique
    rw [sumOn_cons, ih tail]
    by_cases eq : key = x
    · subst key
      simp [indicator, fresh]
    · simp [indicator, eq, List.mem_cons]

structure Obligation where
  debtor : Nat
  creditor : Nat
  amount : Nat
  deriving DecidableEq

noncomputable def edgeDelta (ob : Obligation) (key : Nat) : Int :=
  indicator ob.creditor key ob.amount - indicator ob.debtor key ob.amount

noncomputable def applyEdge (d : Nat → Int) (ob : Obligation) : Nat → Int :=
  fun key => d key + edgeDelta ob key

noncomputable def applyEdges (d : Nat → Int) (obs : List Obligation) : Nat → Int :=
  obs.foldl applyEdge d

noncomputable def deltas (obs : List Obligation) : Nat → Int := applyEdges (fun _ => 0) obs

theorem self_edge_zero (key amount : Nat) :
    edgeDelta ⟨key, key, amount⟩ x = 0 := by simp [edgeDelta]

theorem edge_closed_zero (ids : List Nat) (ob : Obligation)
    (unique : ids.Nodup) (closed : ob.debtor ∈ ids ↔ ob.creditor ∈ ids) :
    sumOn ids (edgeDelta ob) = 0 := by
  unfold edgeDelta
  rw [sumOn_sub, sumOn_indicator _ _ _ unique, sumOn_indicator _ _ _ unique]
  by_cases h : ob.debtor ∈ ids
  · simp [h, closed.mp h]
  · have hc : ob.creditor ∉ ids := fun mem => h (closed.mpr mem)
    simp [h, hc]

theorem applyEdge_preserves (ids : List Nat) (d : Nat → Int) (ob : Obligation)
    (unique : ids.Nodup) (closed : ob.debtor ∈ ids ↔ ob.creditor ∈ ids) :
    sumOn ids (applyEdge d ob) = sumOn ids d := by
  unfold applyEdge
  rw [sumOn_add, edge_closed_zero ids ob unique closed]
  omega

theorem applyEdges_preserves (ids : List Nat) (obs : List Obligation) (d : Nat → Int)
    (unique : ids.Nodup)
    (closed : ∀ ob ∈ obs, ob.debtor ∈ ids ↔ ob.creditor ∈ ids) :
    sumOn ids (applyEdges d obs) = sumOn ids d := by
  induction obs generalizing d with
  | nil => rfl
  | cons ob rest ih =>
    change sumOn ids (applyEdges (applyEdge d ob) rest) = sumOn ids d
    rw [ih (applyEdge d ob) (fun o h => closed o (by simp [h]))]
    exact applyEdge_preserves ids d ob unique (closed ob (by simp))

theorem closed_graph_zero_sum (ids : List Nat) (obs : List Obligation)
    (unique : ids.Nodup)
    (closed : ∀ ob ∈ obs, ob.debtor ∈ ids ↔ ob.creditor ∈ ids) :
    sumOn ids (deltas obs) = 0 := by
  unfold deltas
  rw [applyEdges_preserves ids obs _ unique closed, sumOn_zero]

theorem global_zero_sum (ids : List Nat) (obs : List Obligation)
    (unique : ids.Nodup) (known : ∀ ob ∈ obs, ob.debtor ∈ ids ∧ ob.creditor ∈ ids) :
    sumOn ids (deltas obs) = 0 := by
  apply closed_graph_zero_sum ids obs unique
  intro ob h
  obtain ⟨hd, hc⟩ := known ob h
  simp [hd, hc]

theorem domain_closed (ids members : List Nat) (domain : Nat → Nat) (tag : Nat)
    (ob : Obligation) (known : ob.debtor ∈ ids ∧ ob.creditor ∈ ids)
    (same : domain ob.debtor = domain ob.creditor)
    (exactMembers : ∀ k, k ∈ members ↔ k ∈ ids ∧ domain k = tag) :
    ob.debtor ∈ members ↔ ob.creditor ∈ members := by
  rw [exactMembers, exactMembers, same]
  simp [known.1, known.2]

theorem domain_zero_sum (ids members : List Nat) (domain : Nat → Nat) (tag : Nat)
    (obs : List Obligation) (unique : members.Nodup)
    (known : ∀ ob ∈ obs, ob.debtor ∈ ids ∧ ob.creditor ∈ ids)
    (same : ∀ ob ∈ obs, domain ob.debtor = domain ob.creditor)
    (exactMembers : ∀ k, k ∈ members ↔ k ∈ ids ∧ domain k = tag) :
    sumOn members (deltas obs) = 0 := by
  apply closed_graph_zero_sum members obs unique
  intro ob h
  exact domain_closed ids members domain tag ob (known ob h) (same ob h) exactMembers

theorem applyEdges_pointwise (obs : List Obligation) (d : Nat → Int) (key : Nat) :
    applyEdges d obs key = d key + sumOn obs (fun ob => edgeDelta ob key) := by
  induction obs generalizing d with
  | nil => simp [applyEdges, sumOn]
  | cons ob rest ih =>
    change applyEdges (applyEdge d ob) rest key = _
    rw [ih, sumOn_cons]
    unfold applyEdge
    omega

theorem delta_is_incidence (obs : List Obligation) (key : Nat) :
    deltas obs key = sumOn obs (fun ob => edgeDelta ob key) := by
  unfold deltas
  rw [applyEdges_pointwise]
  omega

noncomputable def rowsFor (ids : List Nat) (obs : List Obligation)
    (account : Nat → Account) (next : Nat → Nat) : List Row :=
  ids.map (fun key => ⟨account key, deltas obs key, next key⟩)

theorem rows_delta_sum (ids : List Nat) (obs : List Obligation)
    (account : Nat → Account) (next : Nat → Nat) :
    totalDelta (rowsFor ids obs account next) = sumOn ids (deltas obs) := by
  simp [totalDelta, rowsFor, sumOn, List.map_map, Function.comp_def]

/-- This removes the zero-sum premise from the first-tranche accounting theorem.
The caller supplies unique complete account keys and checked account updates. -/
theorem graph_account_conservation (ids : List Nat) (obs : List Obligation)
    (account : Nat → Account) (next : Nat → Nat) (unique : ids.Nodup)
    (closed : ∀ ob ∈ obs, ob.debtor ∈ ids ↔ ob.creditor ∈ ids)
    (accepted : ∀ key ∈ ids, checkedStep (account key) (deltas obs key) = some (next key)) :
    let rows := rowsFor ids obs account next
    totalEquity rows = totalNext rows + totalPayout rows := by
  apply balanced_batch_conserves
  · intro row member
    obtain ⟨key, hkey, eq⟩ := List.mem_map.mp member
    rw [← eq]
    exact accepted key hkey
  · rw [rows_delta_sum]
    exact closed_graph_zero_sum ids obs unique closed

theorem graph_domain_account_conservation (ids members : List Nat)
    (domain : Nat → Nat) (tag : Nat) (obs : List Obligation)
    (account : Nat → Account) (next : Nat → Nat) (unique : members.Nodup)
    (known : ∀ ob ∈ obs, ob.debtor ∈ ids ∧ ob.creditor ∈ ids)
    (same : ∀ ob ∈ obs, domain ob.debtor = domain ob.creditor)
    (exactMembers : ∀ k, k ∈ members ↔ k ∈ ids ∧ domain k = tag)
    (accepted : ∀ key ∈ members, checkedStep (account key) (deltas obs key) = some (next key)) :
    let rows := rowsFor members obs account next
    totalEquity rows = totalNext rows + totalPayout rows := by
  apply graph_account_conservation members obs account next unique
  · intro ob h
    exact domain_closed ids members domain tag ob (known ob h) (same ob h) exactMembers
  · exact accepted

end SatsHedgeZero.ObligationGraph
