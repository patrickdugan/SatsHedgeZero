import SatsHedgeZero.VaultAllocation

/-! Weak duality, generalized capacitated Hall bounds and tight funding
certificates over finite lists of source/destination keys. Int sums model
exact arithmetic. A blocked destination predicate describes the sink side
of a cut. Residual closure conditions are stated explicitly; no algorithmic
termination or compiled Rust refinement is assumed. -/
namespace SatsHedgeZero.CapitalBounds

open SatsHedgeZero.ObligationGraph

theorem sumOn_mono (xs : List α) (f g : α → Int)
    (h : ∀ x ∈ xs, f x ≤ g x) : sumOn xs f ≤ sumOn xs g := by
  induction xs with
  | nil => simp [sumOn_nil]
  | cons x xs ih =>
    have hx := h x (by simp)
    have ht := ih (fun y hy => h y (by simp [hy]))
    rw [sumOn_cons, sumOn_cons]
    omega

noncomputable def part (xs : List α) (selected : α → Bool) (f : α → Int) : Int :=
  sumOn xs (fun x => if selected x = true then f x else 0)

noncomputable def complement (xs : List α) (selected : α → Bool) (f : α → Int) : Int :=
  sumOn xs (fun x => if selected x = true then 0 else f x)

theorem partition (xs : List α) (selected : α → Bool) (f : α → Int) :
    part xs selected f + complement xs selected f = sumOn xs f := by
  unfold part complement
  rw [← sumOn_add]
  apply sumOn_congr
  intro x _
  cases h : selected x <;> simp [h]

theorem part_mono (xs : List α) (selected : α → Bool) (f g : α → Int)
    (h : ∀ x ∈ xs, f x ≤ g x) :
    part xs selected f ≤ part xs selected g := by
  unfold part
  apply sumOn_mono
  intro x hx
  cases hb : selected x <;> simp [hb, h x hx]

theorem complement_mono (xs : List α) (selected : α → Bool) (f g : α → Int)
    (h : ∀ x ∈ xs, f x ≤ g x) :
    complement xs selected f ≤ complement xs selected g := by
  unfold complement
  apply sumOn_mono
  intro x hx
  cases hb : selected x <;> simp [hb, h x hx]

theorem part_le_total (xs : List α) (selected : α → Bool) (f : α → Int)
    (nonneg : ∀ x ∈ xs, 0 ≤ f x) :
    part xs selected f ≤ sumOn xs f := by
  unfold part
  apply sumOn_mono
  intro x hx
  cases hb : selected x <;> simp [hb, nonneg x hx]

theorem complement_zero (xs : List α) (selected : α → Bool) (f : α → Int)
    (h : ∀ x ∈ xs, selected x = false → f x = 0) :
    complement xs selected f = 0 := by
  calc
    complement xs selected f = sumOn xs (fun _ => 0) := by
      unfold complement
      apply sumOn_congr
      intro x hx
      cases hb : selected x <;> simp [hb, h x hx]
    _ = 0 := sumOn_zero xs

theorem part_congr (xs : List α) (selected : α → Bool) (f g : α → Int)
    (h : ∀ x ∈ xs, selected x = true → f x = g x) :
    part xs selected f = part xs selected g := by
  unfold part
  apply sumOn_congr
  intro x hx
  cases hb : selected x <;> simp [hb, h x hx]

theorem complement_congr (xs : List α) (selected : α → Bool) (f g : α → Int)
    (h : ∀ x ∈ xs, selected x = false → f x = g x) :
    complement xs selected f = complement xs selected g := by
  unfold complement
  apply sumOn_congr
  intro x hx
  cases hb : selected x <;> simp [hb, h x hx]

noncomputable def received (sources : List α) (flow : α → β → Int) (j : β) : Int :=
  sumOn sources (fun i => flow i j)

noncomputable def sent (targets : List β) (flow : α → β → Int) (i : α) : Int :=
  sumOn targets (flow i)

noncomputable def value (sources : List α) (targets : List β)
    (flow : α → β → Int) : Int := sumOn targets (received sources flow)

structure Feasible (sources : List α) (targets : List β)
    (supply : α → Int) (demand : β → Int) (capacity flow : α → β → Int) : Prop where
  nonneg : ∀ i ∈ sources, ∀ j ∈ targets, 0 ≤ flow i j
  route : ∀ i ∈ sources, ∀ j ∈ targets, flow i j ≤ capacity i j
  source : ∀ i ∈ sources, sent targets flow i ≤ supply i
  target : ∀ j ∈ targets, received sources flow j ≤ demand j

noncomputable def available (targets : List β) (blocked : β → Bool)
    (supply : α → Int) (capacity : α → β → Int) (i : α) : Int :=
  min (supply i) (part targets blocked (capacity i))

noncomputable def blockedCapacity (sources : List α) (targets : List β)
    (blocked : β → Bool) (supply : α → Int) (capacity : α → β → Int) : Int :=
  sumOn sources (available targets blocked supply capacity)

noncomputable def cut (sources : List α) (targets : List β)
    (blocked : β → Bool) (supply : α → Int) (demand : β → Int)
    (capacity : α → β → Int) : Int :=
  complement targets blocked demand + blockedCapacity sources targets blocked supply capacity

noncomputable def hallDeficit (sources : List α) (targets : List β)
    (blocked : β → Bool) (supply : α → Int) (demand : β → Int)
    (capacity : α → β → Int) : Int :=
  part targets blocked demand - blockedCapacity sources targets blocked supply capacity

theorem part_received_swap (sources : List α) (targets : List β)
    (blocked : β → Bool) (flow : α → β → Int) :
    part targets blocked (received sources flow) =
      sumOn sources (fun i => part targets blocked (flow i)) := by
  unfold part received
  calc
    _ = sumOn targets (fun j => sumOn sources
        (fun i => if blocked j = true then flow i j else 0)) := by
      apply sumOn_congr
      intro j _
      cases hb : blocked j <;> simp [hb, sumOn_zero]
    _ = _ := sumOn_swap targets sources _

theorem row_hall_bound {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow : α → β → Int}
    (feasible : Feasible sources targets supply demand capacity flow)
    (blocked : β → Bool) (i : α) (hi : i ∈ sources) :
    part targets blocked (flow i) ≤ available targets blocked supply capacity i := by
  have htotal := part_le_total targets blocked (flow i) (feasible.nonneg i hi)
  have hs := feasible.source i hi
  have hc := part_mono targets blocked (flow i) (capacity i) (feasible.route i hi)
  unfold available sent at *
  omega

theorem hall_bound {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow : α → β → Int}
    (feasible : Feasible sources targets supply demand capacity flow)
    (blocked : β → Bool) :
    part targets blocked (received sources flow) ≤
      blockedCapacity sources targets blocked supply capacity := by
  rw [part_received_swap]
  exact sumOn_mono sources _ _ (row_hall_bound feasible blocked)

theorem weak_duality {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow : α → β → Int}
    (feasible : Feasible sources targets supply demand capacity flow)
    (blocked : β → Bool) :
    value sources targets flow ≤ cut sources targets blocked supply demand capacity := by
  have hin := hall_bound feasible blocked
  have hout := complement_mono targets blocked (received sources flow) demand feasible.target
  have hpart := partition targets blocked (received sources flow)
  unfold value cut
  omega

theorem cut_deficit_identity (sources : List α) (targets : List β)
    (blocked : β → Bool) (supply : α → Int) (demand : β → Int)
    (capacity : α → β → Int) :
    sumOn targets demand - cut sources targets blocked supply demand capacity =
      hallDeficit sources targets blocked supply demand capacity := by
  have hp := partition targets blocked demand
  unfold cut hallDeficit
  omega

theorem deficit_lower_bound {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow : α → β → Int}
    (feasible : Feasible sources targets supply demand capacity flow)
    (blocked : β → Bool) :
    hallDeficit sources targets blocked supply demand capacity ≤
      sumOn targets demand - value sources targets flow := by
  have h := weak_duality feasible blocked
  have he := cut_deficit_identity sources targets blocked supply demand capacity
  omega

theorem hall_necessary {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow : α → β → Int}
    (feasible : Feasible sources targets supply demand capacity flow)
    (full : ∀ j ∈ targets, received sources flow j = demand j)
    (blocked : β → Bool) :
    part targets blocked demand ≤ blockedCapacity sources targets blocked supply capacity := by
  have h := hall_bound feasible blocked
  rw [part_congr targets blocked (received sources flow) demand (fun j hj _ => full j hj)] at h
  exact h

theorem full_of_value {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow : α → β → Int}
    (feasible : Feasible sources targets supply demand capacity flow)
    (full : value sources targets flow = sumOn targets demand) :
    ∀ j ∈ targets, received sources flow j = demand j := by
  exact SatsHedgeZero.VaultAllocation.saturation_forces_each targets
    (received sources flow) demand feasible.target full

/-- A tight feasible primal and cut prove optimality against every feasible
competitor, without trusting the algorithm that found either witness. -/
theorem tight_maximal {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow other : α → β → Int}
    (otherFeasible : Feasible sources targets supply demand capacity other)
    (blocked : β → Bool)
    (tight : value sources targets flow = cut sources targets blocked supply demand capacity) :
    value sources targets other ≤ value sources targets flow := by
  rw [tight]
  exact weak_duality otherFeasible blocked

theorem tight_exact_deficit {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow : α → β → Int}
    (blocked : β → Bool)
    (tight : value sources targets flow = cut sources targets blocked supply demand capacity) :
    sumOn targets demand - value sources targets flow =
      hallDeficit sources targets blocked supply demand capacity := by
  rw [tight]
  exact cut_deficit_identity sources targets blocked supply demand capacity

theorem tight_max_hall_deficit {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow : α → β → Int}
    (feasible : Feasible sources targets supply demand capacity flow)
    (blocked other : β → Bool)
    (tight : value sources targets flow = cut sources targets blocked supply demand capacity) :
    hallDeficit sources targets other supply demand capacity ≤
      hallDeficit sources targets blocked supply demand capacity := by
  rw [← tight_exact_deficit blocked tight]
  exact deficit_lower_bound feasible other

/-- Hall sufficiency for a problem accompanied by a tight feasible witness.
Existence of such a witness for every network is a separate max-flow theorem. -/
theorem hall_sufficient_with_certificate {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow : α → β → Int}
    (feasible : Feasible sources targets supply demand capacity flow)
    (blocked : β → Bool)
    (tight : value sources targets flow = cut sources targets blocked supply demand capacity)
    (hall : ∀ select : β → Bool,
      part targets select demand ≤ blockedCapacity sources targets select supply capacity) :
    ∀ j ∈ targets, received sources flow j = demand j := by
  have h := hall blocked
  have hd := tight_exact_deficit blocked tight
  unfold hallDeficit at hd
  have hv := sumOn_mono targets _ _ feasible.target
  unfold value at *
  apply full_of_value feasible
  unfold value
  omega

/-- Residual reachability closure facts at termination. Source-side rows
saturate arcs to blocked destinations; sink-side rows have saturated supply
and no flow to source-side destinations. Unblocked destinations are full. -/
structure ResidualFacts (sources : List α) (targets : List β)
    (reachable : α → Bool) (blocked : β → Bool)
    (supply : α → Int) (demand : β → Int) (capacity flow : α → β → Int) : Prop where
  forward : ∀ i ∈ sources, reachable i = true → ∀ j ∈ targets,
    blocked j = true → flow i j = capacity i j
  reverse : ∀ i ∈ sources, reachable i = false → ∀ j ∈ targets,
    blocked j = false → flow i j = 0
  supplyFull : ∀ i ∈ sources, reachable i = false → sent targets flow i = supply i
  demandFull : ∀ j ∈ targets, blocked j = false → received sources flow j = demand j

theorem residual_row_tight {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow : α → β → Int}
    {reachable : α → Bool} {blocked : β → Bool}
    (feasible : Feasible sources targets supply demand capacity flow)
    (facts : ResidualFacts sources targets reachable blocked supply demand capacity flow)
    (i : α) (hi : i ∈ sources) :
    part targets blocked (flow i) = available targets blocked supply capacity i := by
  have hcap := part_mono targets blocked (flow i) (capacity i) (feasible.route i hi)
  have htotal := part_le_total targets blocked (flow i) (feasible.nonneg i hi)
  have hs := feasible.source i hi
  unfold available sent at *
  cases hr : reachable i with
  | true =>
    have eq := part_congr targets blocked (flow i) (capacity i) (facts.forward i hi hr)
    omega
  | false =>
    have hz := complement_zero targets blocked (flow i) (facts.reverse i hi hr)
    have hp := partition targets blocked (flow i)
    have eq := facts.supplyFull i hi hr
    unfold sent at eq
    omega

theorem residual_cut_tight {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow : α → β → Int}
    {reachable : α → Bool} {blocked : β → Bool}
    (feasible : Feasible sources targets supply demand capacity flow)
    (facts : ResidualFacts sources targets reachable blocked supply demand capacity flow) :
    value sources targets flow = cut sources targets blocked supply demand capacity := by
  have hrow := sumOn_congr sources
    (fun i => part targets blocked (flow i)) (available targets blocked supply capacity)
    (residual_row_tight feasible facts)
  have hin := part_received_swap sources targets blocked flow
  have hout := complement_congr targets blocked (received sources flow) demand facts.demandFull
  have hp := partition targets blocked (received sources flow)
  unfold value cut blockedCapacity
  omega

/-- Direct, unrestricted destination top-ups close exactly the residual demand
of the primal witness. This does not assert that adding capital behind the
original restricted routes can repair the deficit. -/
noncomputable def topUp (sources : List α) (demand : β → Int)
    (flow : α → β → Int) (j : β) : Int := demand j - received sources flow j

theorem topUp_exact {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow : α → β → Int}
    (feasible : Feasible sources targets supply demand capacity flow) :
    (∀ j ∈ targets, 0 ≤ topUp sources demand flow j ∧
      received sources flow j + topUp sources demand flow j = demand j) ∧
    sumOn targets (topUp sources demand flow) =
      sumOn targets demand - value sources targets flow := by
  constructor
  · intro j hj
    have h := feasible.target j hj
    unfold topUp
    omega
  · unfold topUp value
    exact sumOn_sub targets _ _

theorem topUp_minimal {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int} {capacity flow other : α → β → Int}
    (otherFeasible : Feasible sources targets supply demand capacity other)
    (blocked : β → Bool)
    (tight : value sources targets flow = cut sources targets blocked supply demand capacity)
    (extra : β → Int)
    (covers : ∀ j ∈ targets, demand j ≤ received sources other j + extra j) :
    sumOn targets demand - value sources targets flow ≤ sumOn targets extra := by
  have hm := tight_maximal (flow := flow) otherFeasible blocked tight
  have h := sumOn_mono targets _ _ covers
  rw [sumOn_add] at h
  unfold value at *
  omega

end SatsHedgeZero.CapitalBounds
