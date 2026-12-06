import SatsHedgeZero.CapitalBounds

/-! Finite directed network certificate for lexicographic max-flow/min-cost.
Arc keys distinguish parallel free and paid arcs. All sums are exact Int.
The proof is independent of shortest-path search; the runtime checks bounds,
node conservation, a tight cut and both residual reduced-cost inequalities. -/
namespace SatsHedgeZero.JointExpansion

open SatsHedgeZero.ObligationGraph
open SatsHedgeZero.CapitalBounds

structure Arc where
  tail : Nat
  head : Nat
  cap : Int
  cost : Int

noncomputable def incidence (a : Arc) (node : Nat) (amount : Int) : Int :=
  indicator a.tail node amount - indicator a.head node amount

noncomputable def net (edges : List Nat) (arc : Nat → Arc)
    (flow : Nat → Int) (node : Nat) : Int :=
  sumOn edges (fun e => incidence (arc e) node (flow e))

noncomputable def totalCost (edges : List Nat) (arc : Nat → Arc)
    (flow : Nat → Int) : Int :=
  sumOn edges (fun e => (arc e).cost * flow e)

structure FlowValid (nodes edges : List Nat) (arc : Nat → Arc)
    (source sink : Nat) (value : Int) (flow : Nat → Int) : Prop where
  bounds : ∀ e ∈ edges, 0 ≤ flow e ∧ flow e ≤ (arc e).cap
  balance : ∀ n ∈ nodes, net edges arc flow n =
    if n = source then value else if n = sink then -value else 0

theorem mul_sumOn (xs : List α) (f : α → Int) (w : Int) :
    w * sumOn xs f = sumOn xs (fun x => w * f x) := by
  induction xs with
  | nil => simp [sumOn_nil]
  | cons x xs ih =>
    rw [sumOn_cons, Int.mul_add, ih, sumOn_cons]

theorem weighted_indicator (nodes : List Nat) (key : Nat) (w : Nat → Int)
    (amount : Int) (unique : nodes.Nodup) (member : key ∈ nodes) :
    sumOn nodes (fun n => w n * indicator key n amount) = w key * amount := by
  calc
    _ = sumOn nodes (fun n => indicator key n (w key * amount)) := by
      apply sumOn_congr
      intro n _
      by_cases h : key = n
      · subst n
        simp [indicator]
      · simp [indicator, h]
    _ = _ := by rw [sumOn_indicator _ _ _ unique, if_pos member]

theorem weighted_incidence (nodes : List Nat) (a : Arc) (w : Nat → Int)
    (amount : Int) (unique : nodes.Nodup)
    (tailKnown : a.tail ∈ nodes) (headKnown : a.head ∈ nodes) :
    sumOn nodes (fun n => w n * incidence a n amount) =
      (w a.tail - w a.head) * amount := by
  unfold incidence
  simp only [Int.mul_sub]
  rw [sumOn_sub, weighted_indicator nodes a.tail w amount unique tailKnown,
    weighted_indicator nodes a.head w amount unique headKnown, Int.sub_mul]

theorem weighted_net (nodes edges : List Nat) (arc : Nat → Arc)
    (flow w : Nat → Int) (unique : nodes.Nodup)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes) :
    sumOn nodes (fun n => w n * net edges arc flow n) =
      sumOn edges (fun e => (w (arc e).tail - w (arc e).head) * flow e) := by
  unfold net
  calc
    _ = sumOn nodes (fun n => sumOn edges
        (fun e => w n * incidence (arc e) n (flow e))) := by
      apply sumOn_congr
      intro n _
      exact mul_sumOn edges _ (w n)
    _ = sumOn edges (fun e => sumOn nodes
        (fun n => w n * incidence (arc e) n (flow e))) := sumOn_swap nodes edges _
    _ = _ := by
      apply sumOn_congr
      intro e he
      exact weighted_incidence nodes (arc e) w (flow e) unique (known e he).1 (known e he).2

noncomputable def cutWeight (side : Nat → Bool) (node : Nat) : Int :=
  if side node = true then 1 else 0

noncomputable def cutCapacity (edges : List Nat) (arc : Nat → Arc)
    (side : Nat → Bool) : Int :=
  sumOn edges (fun e =>
    if side (arc e).tail = true ∧ side (arc e).head = false then (arc e).cap else 0)

theorem cut_row_bound (a : Arc) (side : Nat → Bool) (f : Int)
    (nonneg : 0 ≤ f) (bounded : f ≤ a.cap) :
    (cutWeight side a.tail - cutWeight side a.head) * f ≤
      if side a.tail = true ∧ side a.head = false then a.cap else 0 := by
  cases ht : side a.tail <;> cases hh : side a.head <;>
    simp [cutWeight, ht, hh] <;> omega

theorem cut_net_value {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {value : Int} {flow : Nat → Int}
    (valid : FlowValid nodes edges arc source sink value flow)
    (side : Nat → Bool) (unique : nodes.Nodup) (sourceKnown : source ∈ nodes)
    (hs : side source = true) (ht : side sink = false) :
    sumOn nodes (fun n => cutWeight side n * net edges arc flow n) = value := by
  calc
    _ = sumOn nodes (fun n => indicator source n value) := by
      apply sumOn_congr
      intro n hn
      rw [valid.balance n hn]
      by_cases h : n = source
      · subst n
        simp [cutWeight, indicator, hs]
      · have hrev : source ≠ n := Ne.symm h
        by_cases h2 : n = sink
        · subst n
          simp [cutWeight, indicator, h, hrev, ht]
        · simp [indicator, h, hrev, h2]
    _ = _ := by rw [sumOn_indicator _ _ _ unique, if_pos sourceKnown]

theorem every_cut_upper_bound {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {value : Int} {flow : Nat → Int}
    (valid : FlowValid nodes edges arc source sink value flow)
    (side : Nat → Bool) (unique : nodes.Nodup) (sourceKnown : source ∈ nodes)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes)
    (hs : side source = true) (ht : side sink = false) :
    value ≤ cutCapacity edges arc side := by
  have h := cut_net_value valid side unique sourceKnown hs ht
  rw [weighted_net nodes edges arc flow (cutWeight side) unique known] at h
  rw [← h]
  unfold cutCapacity
  apply sumOn_mono
  intro e he
  exact cut_row_bound (arc e) side (flow e) (valid.bounds e he).1 (valid.bounds e he).2

theorem tight_cut_maximum {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {value otherValue : Int} {other : Nat → Int}
    (otherValid : FlowValid nodes edges arc source sink otherValue other)
    (side : Nat → Bool) (unique : nodes.Nodup) (sourceKnown : source ∈ nodes)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes)
    (hs : side source = true) (ht : side sink = false)
    (tight : cutCapacity edges arc side = value) :
    otherValue ≤ value := by
  rw [← tight]
  exact every_cut_upper_bound otherValid side unique sourceKnown known hs ht

noncomputable def reduced (arc : Nat → Arc) (potential : Nat → Int) (e : Nat) : Int :=
  (arc e).cost + (potential (arc e).tail - potential (arc e).head)

noncomputable def ResidualCosts (edges : List Nat) (arc : Nat → Arc)
    (flow potential : Nat → Int) : Prop :=
  ∀ e ∈ edges,
    (flow e < (arc e).cap → 0 ≤ reduced arc potential e) ∧
    (0 < flow e → reduced arc potential e ≤ 0)

theorem residual_arc_minimizes (f g cap r : Int)
    (bf : 0 ≤ f ∧ f ≤ cap) (bg : 0 ≤ g ∧ g ≤ cap)
    (forward : f < cap → 0 ≤ r) (reverse : 0 < f → r ≤ 0) :
    r * f ≤ r * g := by
  by_cases he : f = g
  · rw [he]
    exact Int.le_refl _
  · by_cases h : f < g
    · have hr := forward (by omega)
      have hp := Int.mul_nonneg hr (show 0 ≤ g - f by omega)
      rw [Int.mul_sub] at hp
      omega
    · have hr := reverse (by omega)
      have hp := Int.mul_nonneg (show 0 ≤ -r by omega) (show 0 ≤ f - g by omega)
      rw [Int.neg_mul, Int.mul_sub] at hp
      omega

theorem reduced_cost_identity (nodes edges : List Nat) (arc : Nat → Arc)
    (flow potential : Nat → Int) (unique : nodes.Nodup)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes) :
    sumOn edges (fun e => reduced arc potential e * flow e) =
      totalCost edges arc flow + sumOn nodes (fun n => potential n * net edges arc flow n) := by
  rw [weighted_net nodes edges arc flow potential unique known]
  unfold reduced totalCost
  simp only [Int.add_mul]
  rw [sumOn_add]

theorem same_value_weighted_balance {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {value : Int} {flow other : Nat → Int}
    (valid : FlowValid nodes edges arc source sink value flow)
    (otherValid : FlowValid nodes edges arc source sink value other)
    (potential : Nat → Int) :
    sumOn nodes (fun n => potential n * net edges arc flow n) =
      sumOn nodes (fun n => potential n * net edges arc other n) := by
  apply sumOn_congr
  intro n hn
  rw [valid.balance n hn, otherValid.balance n hn]

/-- Reduced-cost inequalities are a global optimality certificate among all
feasible flows with the same balances, including parallel paid/free arcs. -/
theorem residual_cost_minimum {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {value : Int} {flow other potential : Nat → Int}
    (valid : FlowValid nodes edges arc source sink value flow)
    (otherValid : FlowValid nodes edges arc source sink value other)
    (residual : ResidualCosts edges arc flow potential)
    (unique : nodes.Nodup)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes) :
    totalCost edges arc flow ≤ totalCost edges arc other := by
  have h := sumOn_mono edges
    (fun e => reduced arc potential e * flow e)
    (fun e => reduced arc potential e * other e) (by
      intro e he
      exact residual_arc_minimizes (flow e) (other e) (arc e).cap (reduced arc potential e)
        (valid.bounds e he) (otherValid.bounds e he) (residual e he).1 (residual e he).2)
  rw [reduced_cost_identity nodes edges arc flow potential unique known,
    reduced_cost_identity nodes edges arc other potential unique known,
    same_value_weighted_balance valid otherValid potential] at h
  omega

/-- The certificate proves maximum serviced demand and minimum weighted
cost at that value. No assumption about how the witness was found. -/
theorem joint_certificate_optimal {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {value otherValue : Int} {flow other potential : Nat → Int}
    (valid : FlowValid nodes edges arc source sink value flow)
    (otherValid : FlowValid nodes edges arc source sink otherValue other)
    (residual : ResidualCosts edges arc flow potential)
    (side : Nat → Bool) (unique : nodes.Nodup) (sourceKnown : source ∈ nodes)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes)
    (hs : side source = true) (ht : side sink = false)
    (tight : cutCapacity edges arc side = value) :
    otherValue ≤ value ∧
      (otherValue = value → totalCost edges arc flow ≤ totalCost edges arc other) := by
  constructor
  · exact tight_cut_maximum otherValid side unique sourceKnown known hs ht tight
  · intro h
    subst otherValue
    exact residual_cost_minimum valid otherValid residual unique known

theorem paid_capacity_lower_bound (base limit used paid : Int)
    (hbase : 0 ≤ base) (hpaid : 0 ≤ paid) (limitBound : paid ≤ limit)
    (usedBound : used ≤ base + paid) :
    max 0 (used - base) ≤ paid ∧ max 0 (used - base) ≤ limit := by omega

theorem elastic_self_sound (base paid selfUse rowUse : Int)
    (rowBound : rowUse ≤ base + paid) (selfBound : selfUse ≤ rowUse) :
    selfUse ≤ base + paid := by omega

theorem paid_cost_monotone (used base paid price : Int)
    (paidNonneg : 0 ≤ paid) (usedBound : used ≤ base + paid) (priceNonneg : 0 ≤ price) :
    price * max 0 (used - base) ≤ price * paid := by
  have h : 0 ≤ paid - max 0 (used - base) := by omega
  have hp := Int.mul_nonneg priceNonneg h
  rw [Int.mul_sub] at hp
  omega

end SatsHedgeZero.JointExpansion
