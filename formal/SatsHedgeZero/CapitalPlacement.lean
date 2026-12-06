import SatsHedgeZero.CapitalBounds

/-! Capital placement optimality via a primal and a tight base cut.
The new supplies may grow, and capacities may grow by at most the added
supply in each selected row (e.g. elastic self retention). The route ceiling
is a separate upper bound for a fixed matrix of effective route limits.
All arithmetic is exact. No algorithmic termination or Rust refinement. -/
namespace SatsHedgeZero.CapitalPlacement

open SatsHedgeZero.ObligationGraph
open SatsHedgeZero.CapitalBounds

theorem min_growth (s c z w : Int) (hw : w ≤ z) :
    min (s + z) (c + w) ≤ min s c + z := by omega

theorem available_growth (targets : List β) (blocked : β → Bool)
    (supply extra : α → Int) (capacity expanded : α → β → Int)
    (i : α)
    (growth : part targets blocked (expanded i) ≤
      part targets blocked (capacity i) + extra i) :
    available targets blocked (fun k => supply k + extra k) expanded i ≤
      available targets blocked supply capacity i + extra i := by
  unfold available
  simp only at *
  omega

theorem cut_growth (sources : List α) (targets : List β)
    (blocked : β → Bool) (supply extra : α → Int) (demand : β → Int)
    (capacity expanded : α → β → Int)
    (growth : ∀ i ∈ sources, part targets blocked (expanded i) ≤
      part targets blocked (capacity i) + extra i) :
    cut sources targets blocked (fun i => supply i + extra i) demand expanded ≤
      cut sources targets blocked supply demand capacity + sumOn sources extra := by
  have h := sumOn_mono sources
    (available targets blocked (fun i => supply i + extra i) expanded)
    (fun i => available targets blocked supply capacity i + extra i)
    (fun i hi => available_growth targets blocked supply extra capacity expanded i (growth i hi))
  rw [sumOn_add] at h
  unfold cut blockedCapacity
  omega

theorem fixed_growth (targets : List β) (blocked : β → Bool)
    (capacity : α → β → Int) (extra : α → Int) (i : α)
    (nonneg : 0 ≤ extra i) :
    part targets blocked (capacity i) ≤ part targets blocked (capacity i) + extra i := by omega

/-- One distinguished self route receives the same increment as the source.
The list's unique-key condition prevents counting that increment twice. -/
theorem elastic_self_growth [DecidableEq β] (targets : List β) (blocked : β → Bool)
    (self : β) (cap : β → Int) (extra : Int) (hn : 0 ≤ extra)
    (unique : targets.Nodup) :
    part targets blocked (fun j => cap j + indicator self j extra) ≤
      part targets blocked cap + extra := by
  have eq : part targets blocked (fun j => cap j + indicator self j extra) =
      part targets blocked cap + part targets blocked (fun j => indicator self j extra) := by
    unfold part
    rw [← sumOn_add]
    apply sumOn_congr
    intro j _
    cases h : blocked j <;> simp [h]
  have hnon : ∀ j ∈ targets, 0 ≤ indicator self j extra := by
    intro j _
    unfold indicator
    split <;> omega
  have hle := part_le_total targets blocked (fun j => indicator self j extra) hnon
  rw [sumOn_indicator _ _ _ unique] at hle
  rw [eq]
  split at hle <;> omega

theorem placement_lower_bound {sources : List α} {targets : List β}
    {supply extra : α → Int} {demand : β → Int}
    {capacity expanded base proposed : α → β → Int}
    (blocked : β → Bool)
    (tight : value sources targets base = cut sources targets blocked supply demand capacity)
    (growth : ∀ i ∈ sources, part targets blocked (expanded i) ≤
      part targets blocked (capacity i) + extra i)
    (feasible : Feasible sources targets (fun i => supply i + extra i) demand expanded proposed) :
    value sources targets proposed - value sources targets base ≤ sumOn sources extra := by
  have hu := weak_duality feasible blocked
  have hg := cut_growth sources targets blocked supply extra demand capacity expanded growth
  omega

noncomputable def routeCeiling (sources : List α) (targets : List β)
    (demand : β → Int) (limits : α → β → Int) : Int :=
  sumOn targets (fun j => min (demand j) (sumOn sources (fun i => limits i j)))

theorem route_ceiling_bound {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int}
    {capacity flow limits : α → β → Int}
    (feasible : Feasible sources targets supply demand capacity flow)
    (bounded : ∀ i ∈ sources, ∀ j ∈ targets, flow i j ≤ limits i j) :
    value sources targets flow ≤ routeCeiling sources targets demand limits := by
  unfold value routeCeiling
  apply sumOn_mono
  intro j hj
  have hd := feasible.target j hj
  have hc : received sources flow j ≤ sumOn sources (fun i => limits i j) :=
    sumOn_mono sources _ _ (fun i hi => bounded i hi j hj)
  omega

theorem route_ceiling_deficit (sources : List α) (targets : List β)
    (demand : β → Int) (limits : α → β → Int) :
    sumOn targets demand - routeCeiling sources targets demand limits =
      sumOn targets (fun j => max 0 (demand j - sumOn sources (fun i => limits i j))) := by
  unfold routeCeiling
  rw [← sumOn_sub]
  apply sumOn_congr
  intro j _
  omega

theorem irreducible_deficit {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int}
    {capacity flow limits : α → β → Int}
    (feasible : Feasible sources targets supply demand capacity flow)
    (bounded : ∀ i ∈ sources, ∀ j ∈ targets, flow i j ≤ limits i j) :
    sumOn targets demand - value sources targets flow ≥
      sumOn targets (fun j => max 0 (demand j - sumOn sources (fun i => limits i j))) := by
  have h := route_ceiling_bound feasible bounded
  have he := route_ceiling_deficit sources targets demand limits
  omega

/-- Any feasible flow attaining the route ceiling is maximal against every
competitor with the same effective route limits, regardless of its supply. -/
theorem ceiling_maximal {sources : List α} {targets : List β}
    {supply : α → Int} {demand : β → Int}
    {capacity flow other limits : α → β → Int}
    (otherFeasible : Feasible sources targets supply demand capacity other)
    (bounded : ∀ i ∈ sources, ∀ j ∈ targets, other i j ≤ limits i j)
    (tight : value sources targets flow = routeCeiling sources targets demand limits) :
    value sources targets other ≤ value sources targets flow := by
  rw [tight]
  exact route_ceiling_bound otherFeasible bounded

/-- The difference between the attainable ceiling and the base optimum is a
lower bound on capital for every competitor that attains the ceiling. -/
theorem minimum_capital_for_ceiling {sources : List α} {targets : List β}
    {supply extra : α → Int} {demand : β → Int}
    {capacity expanded base proposed limits : α → β → Int}
    (blocked : β → Bool)
    (baseTight : value sources targets base = cut sources targets blocked supply demand capacity)
    (growth : ∀ i ∈ sources, part targets blocked (expanded i) ≤
      part targets blocked (capacity i) + extra i)
    (feasible : Feasible sources targets (fun i => supply i + extra i) demand expanded proposed)
    (reaches : value sources targets proposed = routeCeiling sources targets demand limits) :
    routeCeiling sources targets demand limits - value sources targets base ≤ sumOn sources extra := by
  have h := placement_lower_bound blocked baseTight growth feasible
  omega

theorem optimal_placement {sources : List α} {targets : List β}
    {supply extra otherExtra : α → Int} {demand : β → Int}
    {capacity expanded base proposed limits : α → β → Int}
    (blocked : β → Bool)
    (baseTight : value sources targets base = cut sources targets blocked supply demand capacity)
    (growth : ∀ i ∈ sources, part targets blocked (expanded i) ≤
      part targets blocked (capacity i) + otherExtra i)
    (otherFeasible : Feasible sources targets (fun i => supply i + otherExtra i) demand expanded proposed)
    (reaches : value sources targets proposed = routeCeiling sources targets demand limits)
    (cost : sumOn sources extra = routeCeiling sources targets demand limits - value sources targets base) :
    sumOn sources extra ≤ sumOn sources otherExtra := by
  rw [cost]
  exact minimum_capital_for_ceiling blocked baseTight growth otherFeasible reaches

/-- A row's canonical top-up is exactly the amount beyond original supply. -/
theorem canonical_topup (s used z : Int) (hn : 0 ≤ z) (funded : used ≤ s + z) :
    max 0 (used - s) ≤ z := by omega

theorem canonical_funds (s used : Int) :
    used ≤ s + max 0 (used - s) := by omega

theorem canonical_topup_growth (s before after : Int)
    (hbase : before ≤ s) (monotone : before ≤ after) :
    max 0 (after - s) ≤ after - before := by omega

theorem total_canonical_topup_growth (sources : List α)
    (supply before after : α → Int)
    (base : ∀ i ∈ sources, before i ≤ supply i)
    (monotone : ∀ i ∈ sources, before i ≤ after i) :
    sumOn sources (fun i => max 0 (after i - supply i)) ≤
      sumOn sources after - sumOn sources before := by
  rw [← sumOn_sub]
  apply sumOn_mono
  intro i hi
  exact canonical_topup_growth (supply i) (before i) (after i) (base i hi) (monotone i hi)

theorem row_value_identity (sources : List α) (targets : List β)
    (flow : α → β → Int) :
    sumOn sources (sent targets flow) = value sources targets flow := by
  unfold sent value received
  exact sumOn_swap sources targets flow

/-- Preserving old source usage during augmentation upper-bounds the actual
top-ups by the added flow. Together with weak duality this certifies optimality
when the new witness attains the route ceiling. -/
theorem augmentation_topup_bound (sources : List α) (targets : List β)
    (supply : α → Int) (before after : α → β → Int)
    (base : ∀ i ∈ sources, sent targets before i ≤ supply i)
    (monotone : ∀ i ∈ sources, sent targets before i ≤ sent targets after i) :
    sumOn sources (fun i => max 0 (sent targets after i - supply i)) ≤
      value sources targets after - value sources targets before := by
  have h := total_canonical_topup_growth sources supply
    (sent targets before) (sent targets after) base monotone
  rw [row_value_identity sources targets after, row_value_identity sources targets before] at h
  exact h

end SatsHedgeZero.CapitalPlacement
