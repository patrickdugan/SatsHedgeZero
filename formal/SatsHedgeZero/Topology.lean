import SatsHedgeZero.RouteSensitivity

/-! Fixed-charge topology certificates. A finite prefix cover excludes
budget-infeasible choices or bounds them by a relaxed min-cost flow. The
cover theorem is independent of the search order and incumbent updates.
All sums and objective comparisons are exact Int arithmetic. -/
namespace SatsHedgeZero.Topology

open SatsHedgeZero.ObligationGraph
open SatsHedgeZero.CapitalBounds
open SatsHedgeZero.JointExpansion
open SatsHedgeZero.RouteSensitivity

def Dominates (value cost otherValue otherCost : Int) : Prop :=
  otherValue ≤ value ∧ (otherValue = value → cost ≤ otherCost)

theorem dominates_iff (v c w d : Int) :
    Dominates v c w d ↔ w < v ∨ (w = v ∧ c ≤ d) := by
  unfold Dominates
  constructor
  · intro h
    by_cases he : w = v
    · exact Or.inr ⟨he, h.2 he⟩
    · exact Or.inl (by omega)
  · intro h
    rcases h with h | ⟨he, hc⟩
    · exact ⟨by omega, fun eq => by omega⟩
    · exact ⟨by omega, fun _ => hc⟩

theorem dominates_trans {v c w d x y : Int}
    (h : Dominates v c w d) (k : Dominates w d x y) :
    Dominates v c x y := by
  unfold Dominates at *
  constructor
  · omega
  · intro e
    have e1 : w = v := by omega
    have e2 : x = w := by omega
    have h1 := h.2 e1
    have h2 := k.2 e2
    omega

theorem dominates_refl (v c : Int) : Dominates v c v c :=
  ⟨Int.le_refl _, fun _ => Int.le_refl _⟩

theorem selected_monotone (ids : List α) (forced chosen : α → Bool)
    (weight : α → Int)
    (nonneg : ∀ i ∈ ids, 0 ≤ weight i)
    (included : ∀ i ∈ ids, forced i = true → chosen i = true) :
    part ids forced weight ≤ part ids chosen weight := by
  unfold part
  apply sumOn_mono
  intro i hi
  cases hf : forced i with
  | false =>
    cases hc : chosen i <;> simp [hf, hc, nonneg i hi]
  | true =>
    simp [hf, included i hi hf]

theorem forced_budget_impossible (ids : List α) (forced chosen : α → Bool)
    (reserve : α → Int) (budget : Int)
    (nonneg : ∀ i ∈ ids, 0 ≤ reserve i)
    (included : ∀ i ∈ ids, forced i = true → chosen i = true)
    (excess : budget < part ids forced reserve) :
    budget < part ids chosen reserve := by
  have h := selected_monotone ids forced chosen reserve nonneg included
  omega

/-- A disabled expansion arc has capacity zero; enabled arcs keep the offered
capacity. Allowing further candidates is a nonnegative capacity expansion. -/
theorem enabled_capacity_mono (cap : Int) (selected relaxed : Bool)
    (nonneg : 0 ≤ cap) (included : selected = true → relaxed = true) :
    (if selected then cap else 0) ≤ (if relaxed then cap else 0) := by
  cases hs : selected with
  | false => cases hr : relaxed <;> simp [hs, hr, nonneg]
  | true => simp [hs, included hs]

/-- The common source-side funding gate equals total paid funding by
conservation at its node. The gate bound therefore imposes a shared budget. -/
theorem shared_budget_gate (gateFlow paidTotal budget : Int)
    (balanced : paidTotal - gateFlow = 0) (capacity : gateFlow ≤ budget) :
    paidTotal ≤ budget := by omega

/-- A tight relaxed cut and residual potential give a lexicographic bound
for every feasible completion. The forced fee is a lower bound on its fixed
fee; undecided activation charges and reservation limits may be relaxed. -/
theorem relaxation_dominates {nodes edges : List Nat} {arc : Nat → Arc}
    {source sink : Nat} {relaxedValue otherValue forcedFee otherFee : Int}
    {relaxed other increment potential : Nat → Int}
    (validRelaxed : FlowValid nodes edges (expand arc increment) source sink relaxedValue relaxed)
    (validOther : FlowValid nodes edges arc source sink otherValue other)
    (growth : ∀ e ∈ edges, 0 ≤ increment e)
    (residual : ResidualCosts edges (expand arc increment) relaxed potential)
    (side : Nat → Bool) (unique : nodes.Nodup) (sourceKnown : source ∈ nodes)
    (known : ∀ e ∈ edges, (arc e).tail ∈ nodes ∧ (arc e).head ∈ nodes)
    (hs : side source = true) (ht : side sink = false)
    (tight : cutCapacity edges (expand arc increment) side = relaxedValue)
    (fees : forcedFee ≤ otherFee) :
    Dominates relaxedValue (totalCost edges arc relaxed + forcedFee)
      otherValue (totalCost edges arc other + otherFee) := by
  have expandedKnown : ∀ e ∈ edges, (expand arc increment e).tail ∈ nodes ∧
      (expand arc increment e).head ∈ nodes := known
  have bound := joint_certificate_optimal validRelaxed
    (expanded_flow_valid validOther growth) residual side unique sourceKnown expandedKnown hs ht tight
  unfold Dominates
  refine ⟨bound.1, ?_⟩
  intro eq
  have cost := bound.2 eq
  rw [cost_expand, cost_expand] at cost
  omega

theorem prune_with_incumbent {incValue incCost relaxValue relaxCost otherValue otherCost : Int}
    (inc : Dominates incValue incCost relaxValue relaxCost)
    (bound : Dominates relaxValue relaxCost otherValue otherCost) :
    Dominates incValue incCost otherValue otherCost :=
  dominates_trans inc bound

structure Block where
  lo : Nat
  hi : Nat
  deriving DecidableEq

def Contains (b : Block) (mask : Nat) : Prop := b.lo ≤ mask ∧ mask < b.hi

/-- A gap-free ordered interval cover. Runtime checks the exact start of each
prefix interval, positive width and final endpoint 2^n. -/
inductive Cover : Nat → Nat → List Block → Prop where
  | empty (a : Nat) : Cover a a []
  | cons {a b c : Nat} {rest : List Block} :
      a < b → Cover b c rest → Cover a c (⟨a,b⟩ :: rest)

theorem cover_complete {lo hi : Nat} {blocks : List Block}
    (cover : Cover lo hi blocks) (mask : Nat)
    (inside : lo ≤ mask ∧ mask < hi) :
    ∃ b ∈ blocks, Contains b mask := by
  induction cover with
  | empty a => omega
  | @cons a b c rest width tail ih =>
    by_cases hm : mask < b
    · exact ⟨⟨a,b⟩, by simp, inside.1, hm⟩
    · obtain ⟨r, hr, hit⟩ := ih ⟨by omega, inside.2⟩
      exact ⟨r, by simp [hr], hit⟩

theorem cover_nonempty_width {lo hi : Nat} {blocks : List Block}
    (cover : Cover lo hi blocks) :
    ∀ b ∈ blocks, b.lo < b.hi := by
  induction cover with
  | empty a => simp
  | @cons a b c rest width tail ih =>
    intro r hr
    rcases List.mem_cons.mp hr with eq | mem
    · subst r
      exact width
    · exact ih r mem

theorem cover_inside {lo hi : Nat} {blocks : List Block}
    (cover : Cover lo hi blocks) :
    lo ≤ hi ∧ ∀ b ∈ blocks, lo ≤ b.lo ∧ b.hi ≤ hi := by
  induction cover with
  | empty a => simp
  | @cons a b c rest width tail ih =>
    refine ⟨by omega, ?_⟩
    intro r hr
    rcases List.mem_cons.mp hr with eq | mem
    · subst r
      exact ⟨Nat.le_refl _, ih.1⟩
    · obtain ⟨h1,h2⟩ := ih.2 r mem
      exact ⟨by omega, h2⟩

theorem cover_unique_hit {lo hi : Nat} {blocks : List Block}
    (cover : Cover lo hi blocks) (mask : Nat)
    (r s : Block) (hr : r ∈ blocks) (hs : s ∈ blocks)
    (cr : Contains r mask) (cs : Contains s mask) : r = s := by
  induction cover with
  | empty a => simp at hr
  | @cons a b c rest width tail ih =>
    have bounds := (cover_inside tail).2
    rcases List.mem_cons.mp hr with er | mr
    · rcases List.mem_cons.mp hs with es | ms
      · exact er.trans es.symm
      · subst r
        have h := (bounds s ms).1
        unfold Contains at cr cs
        change a ≤ mask ∧ mask < b at cr
        omega
    · rcases List.mem_cons.mp hs with es | ms
      · subst s
        have h := (bounds r mr).1
        unfold Contains at cr cs
        change a ≤ mask ∧ mask < b at cs
        omega
      · exact ih mr ms

def prefixBlock (p width : Nat) : Block :=
  ⟨p * width, p * width + width⟩

theorem prefix_positive (p w : Nat) (positive : 0 < w) :
    (prefixBlock p w).lo < (prefixBlock p w).hi := by
  change p*w < p*w+w
  omega

theorem prefix_children (p w : Nat) :
    (prefixBlock p (2*w)).lo = (prefixBlock (2*p) w).lo ∧
    (prefixBlock (2*p) w).hi = (prefixBlock (2*p+1) w).lo ∧
    (prefixBlock (2*p+1) w).hi = (prefixBlock p (2*w)).hi := by
  change p*(2*w) = (2*p)*w ∧
    (2*p)*w+w = (2*p+1)*w ∧
    (2*p+1)*w+w = p*(2*w)+2*w
  have h : p*(2*w) = (2*p)*w := by ac_rfl
  have h2 : (2*p+1)*w = (2*p)*w+w := by rw [Nat.add_mul, Nat.one_mul]
  rw [h, h2]
  omega

/-- Every mask in the finite search domain is in a checked block. A budget
prune makes that mask inadmissible, or its relaxation is dominated by the
winner. This theorem composes with relaxation_dominates. -/
theorem cover_certifies_optimum {blocks : List Block} (limit : Nat)
    (cover : Cover 0 limit blocks)
    (admissible : Nat → Prop) (value cost : Nat → Int)
    (winnerValue winnerCost : Int)
    (checked : ∀ b ∈ blocks, ∀ mask, Contains b mask → admissible mask →
      Dominates winnerValue winnerCost (value mask) (cost mask)) :
    ∀ mask, mask < limit → admissible mask →
      Dominates winnerValue winnerCost (value mask) (cost mask) := by
  intro mask inside valid
  obtain ⟨b, member, hit⟩ := cover_complete cover mask ⟨Nat.zero_le _, inside⟩
  exact checked b member mask hit valid

end SatsHedgeZero.Topology
