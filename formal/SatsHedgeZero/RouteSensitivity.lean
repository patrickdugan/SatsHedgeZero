import SatsHedgeZero.JointExpansion

/-! Capacity sensitivity of a certified integral flow. The same arc list,
costs and endpoints are used at both capacity levels. Flow values can change;
cost comparisons only apply to equal balances. The runtime specializes to
one appended zero-cost arc, with every point independently certified. -/
namespace SatsHedgeZero.RouteSensitivity

open SatsHedgeZero.ObligationGraph
open SatsHedgeZero.CapitalBounds
open SatsHedgeZero.JointExpansion

noncomputable def expand (arc : Nat → Arc) (increment : Nat → Int) (e : Nat) : Arc :=
  { arc e with cap := (arc e).cap + increment e }

theorem net_expand (edges : List Nat) (arc : Nat → Arc) (increment flow : Nat → Int) (n : Nat) :
    net edges (expand arc increment) flow n = net edges arc flow n := rfl

theorem cost_expand (edges : List Nat) (arc : Nat → Arc) (increment flow : Nat → Int) :
    totalCost edges (expand arc increment) flow = totalCost edges arc flow := rfl

theorem reduced_expand (arc : Nat → Arc) (increment potential : Nat → Int) (e : Nat) :
    reduced (expand arc increment) potential e = reduced arc potential e := rfl

noncomputable def shadow (arc : Nat → Arc) (potential : Nat → Int) (e : Nat) : Int :=
  max 0 (-reduced arc potential e)

noncomputable def dualBill (edges : List Nat) (arc : Nat → Arc)
    (increment potential : Nat → Int) : Int :=
  sumOn edges (fun e => shadow arc potential e * increment e)

theorem arc_savings_upper (f g cap delta r : Int)
    (bf : 0 ≤ f ∧ f ≤ cap) (bg : 0 ≤ g ∧ g ≤ cap + delta)
    (_nonneg : 0 ≤ delta)
    (forward : f < cap → 0 ≤ r) (reverse : 0 < f → r ≤ 0) :
    r * f - r * g ≤ max 0 (-r) * delta := by
  by_cases hr : 0 ≤ r
  · have hz : max 0 (-r) = 0 := by omega
    rw [hz, Int.zero_mul]
    by_cases h : f ≤ g
    · have hp := Int.mul_nonneg hr (show 0 ≤ g - f by omega)
      rw [Int.mul_sub] at hp
      omega
    · have he : r = 0 := by have := reverse (by omega); omega
      simp [he]
  · have hf : f = cap := by
      by_cases h : f < cap
      · have := forward h
        omega
      · omega
    have hm : max 0 (-r) = -r := by omega
    rw [hm, Int.neg_mul]
    have hp := Int.mul_nonneg (show 0 ≤ -r by omega) (show 0 ≤ f + delta - g by omega)
    rw [Int.mul_sub, Int.mul_add, Int.neg_mul, Int.neg_mul, Int.neg_mul] at hp
    omega

theorem arc_savings_lower (f g cap delta r : Int)
    (bf : 0 ≤ f ∧ f ≤ cap) (bg : 0 ≤ g ∧ g ≤ cap + delta)
    (nonneg : 0 ≤ delta)
    (forward : g < cap + delta → 0 ≤ r) (reverse : 0 < g → r ≤ 0) :
    max 0 (-r) * delta ≤ r * f - r * g := by
  by_cases hr : 0 ≤ r
  · have hz : max 0 (-r) = 0 := by omega
    rw [hz, Int.zero_mul]
    have h := residual_arc_minimizes g f (cap + delta) r bg
      ⟨bf.1, by omega⟩ forward reverse
    omega
  · have hg : g = cap + delta := by
      by_cases h : g < cap + delta
      · have := forward h
        omega
      · omega
    have hm : max 0 (-r) = -r := by omega
    rw [hm, Int.neg_mul]
    have hp := Int.mul_nonneg (show 0 ≤ -r by omega) (show 0 ≤ g - f - delta by omega)
    rw [Int.mul_sub, Int.mul_sub, Int.neg_mul, Int.neg_mul, Int.neg_mul] at hp
    omega

theorem expanded_balances_equal {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {value : Int} {f g increment : Nat → Int}
    (base : FlowValid nodes edges arc source sink value f)
    (next : FlowValid nodes edges (expand arc increment) source sink value g)
    (potential : Nat → Int) :
    sumOn nodes (fun n => potential n * net edges arc f n) =
      sumOn nodes (fun n => potential n * net edges arc g n) := by
  apply sumOn_congr
  intro n hn
  have h := next.balance n hn
  rw [net_expand] at h
  rw [base.balance n hn, h]

theorem total_savings_upper {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {value : Int} {f g increment potential : Nat → Int}
    (base : FlowValid nodes edges arc source sink value f)
    (next : FlowValid nodes edges (expand arc increment) source sink value g)
    (residual : ResidualCosts edges arc f potential)
    (nonneg : ∀ e ∈ edges, 0 ≤ increment e)
    (unique : nodes.Nodup)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes) :
    totalCost edges arc f - totalCost edges arc g ≤ dualBill edges arc increment potential := by
  have h := sumOn_mono edges
    (fun e => reduced arc potential e * f e - reduced arc potential e * g e)
    (fun e => shadow arc potential e * increment e) (by
      intro e he
      exact arc_savings_upper (f e) (g e) (arc e).cap (increment e) (reduced arc potential e)
        (base.bounds e he) (next.bounds e he) (nonneg e he) (residual e he).1 (residual e he).2)
  rw [sumOn_sub, reduced_cost_identity nodes edges arc f potential unique known,
    reduced_cost_identity nodes edges arc g potential unique known,
    expanded_balances_equal base next potential] at h
  unfold dualBill
  omega

theorem total_savings_lower {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {value : Int} {f g increment potential : Nat → Int}
    (base : FlowValid nodes edges arc source sink value f)
    (next : FlowValid nodes edges (expand arc increment) source sink value g)
    (residual : ResidualCosts edges (expand arc increment) g potential)
    (nonneg : ∀ e ∈ edges, 0 ≤ increment e)
    (unique : nodes.Nodup)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes) :
    dualBill edges arc increment potential ≤ totalCost edges arc f - totalCost edges arc g := by
  have h := sumOn_mono edges
    (fun e => shadow arc potential e * increment e)
    (fun e => reduced arc potential e * f e - reduced arc potential e * g e) (by
      intro e he
      exact arc_savings_lower (f e) (g e) (arc e).cap (increment e) (reduced arc potential e)
        (base.bounds e he) (next.bounds e he) (nonneg e he) (residual e he).1 (residual e he).2)
  rw [sumOn_sub, reduced_cost_identity nodes edges arc f potential unique known,
    reduced_cost_identity nodes edges arc g potential unique known,
    expanded_balances_equal base next potential] at h
  unfold dualBill
  omega

theorem single_edge_bill (edges : List Nat) (arc : Nat → Arc)
    (potential : Nat → Int) (key : Nat) (delta : Int)
    (unique : edges.Nodup) (member : key ∈ edges) :
    dualBill edges arc (fun e => indicator key e delta) potential =
      shadow arc potential key * delta := by
  unfold dualBill
  exact weighted_indicator edges key (shadow arc potential) delta unique member

theorem single_increment_nonneg (key e : Nat) (delta : Int) (nonneg : 0 ≤ delta) :
    0 ≤ indicator key e delta := by
  unfold indicator
  split <;> omega

theorem certified_savings_interval {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {value : Int} {f g beforePotential afterPotential : Nat → Int}
    (key : Nat) (delta : Int) (nonneg : 0 ≤ delta)
    (base : FlowValid nodes edges arc source sink value f)
    (next : FlowValid nodes edges (expand arc (fun e => indicator key e delta)) source sink value g)
    (beforeResidual : ResidualCosts edges arc f beforePotential)
    (afterResidual : ResidualCosts edges (expand arc (fun e => indicator key e delta)) g afterPotential)
    (uniqueNodes : nodes.Nodup) (uniqueEdges : edges.Nodup) (member : key ∈ edges)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes) :
    shadow arc afterPotential key * delta ≤ totalCost edges arc f - totalCost edges arc g ∧
      totalCost edges arc f - totalCost edges arc g ≤ shadow arc beforePotential key * delta := by
  have hnon : ∀ e ∈ edges, 0 ≤ indicator key e delta :=
    fun e _ => single_increment_nonneg key e delta nonneg
  have lo := total_savings_lower base next afterResidual hnon uniqueNodes known
  have hi := total_savings_upper base next beforeResidual hnon uniqueNodes known
  rw [single_edge_bill edges arc afterPotential key delta uniqueEdges member] at lo
  rw [single_edge_bill edges arc beforePotential key delta uniqueEdges member] at hi
  exact ⟨lo, hi⟩

theorem cut_increase (edges : List Nat) (arc : Nat → Arc)
    (increment : Nat → Int) (side : Nat → Bool)
    (nonneg : ∀ e ∈ edges, 0 ≤ increment e) :
    cutCapacity edges (expand arc increment) side ≤
      cutCapacity edges arc side + sumOn edges increment := by
  unfold cutCapacity
  rw [← sumOn_add]
  apply sumOn_mono
  intro e he
  have h := nonneg e he
  by_cases crosses : side (arc e).tail = true ∧ side (arc e).head = false
  · simp [expand, crosses]
  · simp [expand, crosses, h]

theorem expanded_flow_valid {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {value : Int} {f increment : Nat → Int}
    (base : FlowValid nodes edges arc source sink value f)
    (nonneg : ∀ e ∈ edges, 0 ≤ increment e) :
    FlowValid nodes edges (expand arc increment) source sink value f := by
  constructor
  · intro e he
    have b := base.bounds e he
    have h := nonneg e he
    change 0 ≤ f e ∧ f e ≤ (arc e).cap + increment e
    omega
  · intro n hn
    rw [net_expand]
    exact base.balance n hn

theorem service_growth_bound {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {beforeValue afterValue : Int} {f g increment : Nat → Int}
    (base : FlowValid nodes edges arc source sink beforeValue f)
    (next : FlowValid nodes edges (expand arc increment) source sink afterValue g)
    (beforeSide afterSide : Nat → Bool)
    (nonneg : ∀ e ∈ edges, 0 ≤ increment e)
    (uniqueNodes : nodes.Nodup) (sourceKnown : source ∈ nodes)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes)
    (bs : beforeSide source = true) (bt : beforeSide sink = false)
    (asrc : afterSide source = true) (atgt : afterSide sink = false)
    (baseTight : cutCapacity edges arc beforeSide = beforeValue)
    (afterTight : cutCapacity edges (expand arc increment) afterSide = afterValue) :
    0 ≤ afterValue - beforeValue ∧ afterValue - beforeValue ≤ sumOn edges increment := by
  have expandedKnown : ∀ e ∈ edges, (expand arc increment e).tail ∈ nodes ∧
      (expand arc increment e).head ∈ nodes := known
  have hmono := tight_cut_maximum (expanded_flow_valid base nonneg) afterSide
    uniqueNodes sourceKnown expandedKnown asrc atgt afterTight
  have hnext := every_cut_upper_bound next beforeSide uniqueNodes sourceKnown expandedKnown bs bt
  have hcut := cut_increase edges arc increment beforeSide nonneg
  omega

theorem single_capacity_service_bound {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {beforeValue afterValue : Int} {f g : Nat → Int}
    (key : Nat) (delta : Int) (nonneg : 0 ≤ delta)
    (base : FlowValid nodes edges arc source sink beforeValue f)
    (next : FlowValid nodes edges (expand arc (fun e => indicator key e delta)) source sink afterValue g)
    (beforeSide afterSide : Nat → Bool)
    (uniqueNodes : nodes.Nodup) (uniqueEdges : edges.Nodup) (member : key ∈ edges)
    (sourceKnown : source ∈ nodes)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes)
    (bs : beforeSide source = true) (bt : beforeSide sink = false)
    (asrc : afterSide source = true) (atgt : afterSide sink = false)
    (baseTight : cutCapacity edges arc beforeSide = beforeValue)
    (afterTight : cutCapacity edges (expand arc (fun e => indicator key e delta)) afterSide = afterValue) :
    0 ≤ afterValue - beforeValue ∧ afterValue - beforeValue ≤ delta := by
  have h := service_growth_bound base next beforeSide afterSide
    (fun e _ => single_increment_nonneg key e delta nonneg) uniqueNodes sourceKnown known
    bs bt asrc atgt baseTight afterTight
  rw [sumOn_indicator _ _ _ uniqueEdges, if_pos member] at h
  exact h

/-- Consecutive stable-service intervals share the middle dual potential.
Their average savings are nonincreasing (cross-multiplied, no division). -/
theorem diminishing_average_savings (first second d1 d2 middleShadow : Int)
    (h1 : 0 ≤ d1) (h2 : 0 ≤ d2)
    (left : middleShadow * d1 ≤ first) (right : second ≤ middleShadow * d2) :
    second * d1 ≤ first * d2 := by
  have a := Int.mul_nonneg (show 0 ≤ first - middleShadow * d1 by omega) h2
  have b := Int.mul_nonneg (show 0 ≤ middleShadow * d2 - second by omega) h1
  rw [Int.sub_mul] at a b
  have c : middleShadow * d1 * d2 = middleShadow * d2 * d1 := by ac_rfl
  omega

theorem free_route_shadow (arc : Nat → Arc) (potential : Nat → Int) (key : Nat)
    (free : (arc key).cost = 0) :
    shadow arc potential key =
      max 0 (potential (arc key).head - potential (arc key).tail) := by
  unfold shadow reduced
  rw [free]
  omega

end SatsHedgeZero.RouteSensitivity
