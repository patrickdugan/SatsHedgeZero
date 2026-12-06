import SatsHedgeZero.TemporalLiquidity
import SatsHedgeZero.Topology

/-! Periodic sizing and finite rebalancing search. Closed principal walks
preserve net node positions. Directional interval bounds and nonnegative
costs justify pruning; the prefix cover certifies the optimum in a supplied
finite choice grid. No assertion about actual channel execution. -/
namespace SatsHedgeZero.PeriodicRebalancing

open SatsHedgeZero.TemporalLiquidity
open SatsHedgeZero.ObligationGraph
open SatsHedgeZero.CapitalBounds
open SatsHedgeZero.Topology

theorem periodic_iff (s : Summary) (a b : Int) :
    (a-s.shift=a ∧ b+s.shift=b) ↔ s.shift=0 := by omega

theorem periodic_reuse (s : Summary) (n : Nat) (a b : Int)
    (valid : Valid s) (zero : s.shift=0) :
    runs (List.replicate (n+1) s) a b ↔ Allows s a b := by
  rw [repeated_trace_exact s n a b valid, repeated_zero_drift s n zero]

theorem periodic_capacity (s : Summary) (n : Nat) (zero : s.shift=0) :
    (repeated s n).left+(repeated s n).right=s.left+s.right := by
  rw [repeated_zero_drift s n zero]

theorem nonzero_drift_unbounded (s : Summary) (K : Int) (h : s.shift ≠ 0) :
    ∃ n : Nat, K < (repeated s n).left + (repeated s n).right := by
  let n := (K-s.left-s.right).toNat+1
  have hn : K-s.left-s.right < (n : Int) := by
    dsimp [n]
    omega
  have nn : 0 ≤ (n : Int) := Int.ofNat_nonneg n
  refine ⟨n, ?_⟩
  by_cases hp : 0 ≤ s.shift
  · rw [positive_drift_growth s n hp]
    have hmul := Int.mul_nonneg nn (show 0 ≤ s.shift-1 by omega)
    rw [Int.mul_sub, Int.mul_one] at hmul
    omega
  · rw [negative_drift_growth s n (by omega)]
    have hmul := Int.mul_nonneg nn (show 0 ≤ -s.shift-1 by omega)
    rw [Int.mul_sub, Int.mul_neg, Int.mul_one] at hmul
    omega

/-- Each hop contributes equal and opposite principal at its endpoints.
The accumulator includes the current endpoint and outward node balance. -/
noncomputable def walkFold (start : Nat) (hops : List Nat) (amount : Int)
    (key : Nat) (initial : Int) : Nat × Int :=
  hops.foldl (fun (st : Nat × Int) next =>
    (next, st.2 + indicator st.1 key amount - indicator next key amount))
    (start,initial)

theorem walkFold_telescopes (start : Nat) (hops : List Nat) (amount : Int)
    (key : Nat) (initial : Int) :
    (walkFold start hops amount key initial).2 =
      initial + indicator start key amount -
        indicator (walkFold start hops amount key initial).1 key amount := by
  induction hops generalizing start initial with
  | nil => simp [walkFold]
  | cons next rest ih =>
    change (walkFold next rest amount key
      (initial + indicator start key amount - indicator next key amount)).2 =
      initial + indicator start key amount -
      indicator (walkFold next rest amount key
        (initial + indicator start key amount - indicator next key amount)).1 key amount
    rw [ih]
    omega

theorem closed_walk_zero (start : Nat) (hops : List Nat) (amount : Int) (key : Nat)
    (closed : (walkFold start hops amount key 0).1=start) :
    (walkFold start hops amount key 0).2=0 := by
  rw [walkFold_telescopes, closed]
  omega

noncomputable def walkDelta (start : Nat) (hops : List Nat) (amount : Int) (key : Nat) : Int :=
  (walkFold start hops amount key 0).2

theorem all_cycles_zero (ids : List α) (start : α → Nat) (hops : α → List Nat)
    (amount : α → Int) (key : Nat)
    (closed : ∀ i ∈ ids, (walkFold (start i) (hops i) (amount i) key 0).1=start i) :
    sumOn ids (fun i => walkDelta (start i) (hops i) (amount i) key)=0 := by
  calc
    _ = sumOn ids (fun _ => 0) := by
      apply sumOn_congr
      intro i hi
      exact closed_walk_zero (start i) (hops i) (amount i) key (closed i hi)
    _ = _ := sumOn_zero ids

theorem cycles_preserve_node (ids : List α) (start : α → Nat) (hops : α → List Nat)
    (amount : α → Int) (key : Nat) (baseNet : Int)
    (closed : ∀ i ∈ ids, (walkFold (start i) (hops i) (amount i) key 0).1=start i) :
    baseNet+sumOn ids (fun i => walkDelta (start i) (hops i) (amount i) key)=baseNet := by
  rw [all_cycles_zero ids start hops amount key closed]
  omega

theorem node_net_of_zero_drift (edges : List Nat)
    (arc : Nat → SatsHedgeZero.JointExpansion.Arc) (shift : Nat → Int) (node : Nat)
    (zero : ∀ e ∈ edges, shift e=0) :
    SatsHedgeZero.JointExpansion.net edges arc shift node=0 := by
  unfold SatsHedgeZero.JointExpansion.net
  calc
    _ = sumOn edges (fun _ => 0) := by
      apply sumOn_congr
      intro e he
      rw [zero e he]
      unfold SatsHedgeZero.JointExpansion.incidence indicator
      split <;> split <;> omega
    _ = _ := sumOn_zero edges

theorem node_imbalance_excludes_periodic (edges : List Nat)
    (arc : Nat → SatsHedgeZero.JointExpansion.Arc) (shift : Nat → Int) (node : Nat)
    (baseNet : Int) (preserved : SatsHedgeZero.JointExpansion.net edges arc shift node=baseNet)
    (nonzero : baseNet ≠ 0) :
    ¬ (∀ e ∈ edges, shift e=0) := by
  intro zero
  have hz := node_net_of_zero_drift edges arc shift node zero
  exact nonzero (by omega)

/-- A unit signed cycle contribution with a choice in [0, limit] has
this interval bound. The discrete offered choices can only narrow it. -/
theorem signed_amount_range (sign amount limit : Int)
    (hs : sign = -1 ∨ sign=0 ∨ sign=1)
    (ha : 0 ≤ amount) (hb : amount ≤ limit) :
    min 0 (sign*limit) ≤ sign*amount ∧ sign*amount ≤ max 0 (sign*limit) := by
  rcases hs with h | h | h <;> subst sign <;> simp <;> omega

theorem interval_sum (ids : List α) (lo actual hi : α → Int)
    (bounds : ∀ i ∈ ids, lo i ≤ actual i ∧ actual i ≤ hi i) :
    sumOn ids lo ≤ sumOn ids actual ∧ sumOn ids actual ≤ sumOn ids hi :=
  ⟨sumOn_mono ids lo actual (fun i h => (bounds i h).1),
   sumOn_mono ids actual hi (fun i h => (bounds i h).2)⟩

theorem drift_prune (ids : List α) (lo actual hi : α → Int) (base : Int)
    (bounds : ∀ i ∈ ids, lo i ≤ actual i ∧ actual i ≤ hi i)
    (excluded : 0 < base + sumOn ids lo ∨ base + sumOn ids hi < 0) :
    base + sumOn ids actual ≠ 0 := by
  have h := interval_sum ids lo actual hi bounds
  omega

theorem paid_resource_lower_bound (ids : List α) (forced chosen : α → Int)
    (bounds : ∀ i ∈ ids, forced i ≤ chosen i) :
    sumOn ids forced ≤ sumOn ids chosen :=
  sumOn_mono ids forced chosen bounds

theorem weighted_cost_bound (capital capWeight rebalance rebWeight forced : Int)
    (hc : 0 ≤ capital) (hw : 0 ≤ capWeight) (hr : 0 ≤ rebWeight)
    (h : forced ≤ rebalance) :
    rebWeight*forced ≤ capWeight*capital + rebWeight*rebalance := by
  have h1 := Int.mul_nonneg hw hc
  have h2 := Int.mul_nonneg hr (show 0 ≤ rebalance-forced by omega)
  rw [Int.mul_sub] at h2
  omega

theorem fixed_split_objective_nonneg (s : Summary) (a b : Int) :
    0 ≤ leftTopup s a+rightTopup s b := by
  unfold leftTopup rightTopup
  omega

theorem free_split_objective_nonneg (s : Summary) (K : Int) :
    0 ≤ max 0 (s.left+s.right-K) := by omega

theorem capacity_objective_nonneg (s : Summary) (valid : Valid s) :
    0 ≤ s.left+s.right := by unfold Valid at valid; omega

/-- A prefix of a mixed-radix choice grid is a half-open contiguous interval.
Adjacent children have equal suffix width and meet at the same boundary. -/
theorem radix_child_boundary (start digit width : Nat) :
    start+digit*width+width = start+(digit+1)*width := by
  rw [Nat.add_mul, Nat.one_mul]
  omega

theorem radix_last_boundary (start radix width : Nat) :
    start+radix*width = start+(radix*width) := rfl

theorem radix_child_inside (start radix width digit : Nat) (h : digit < radix) :
    start+digit*width ≤ start+radix*width ∧
      start+(digit+1)*width ≤ start+radix*width := by
  have h1 := Nat.mul_le_mul_right width (show digit ≤ radix by omega)
  have h2 := Nat.mul_le_mul_right width (show digit+1 ≤ radix by omega)
  omega

/-- Every admissible world in a gap-free cover is dominated by a feasible
winner. Local bounds can come from impossibility or a cost lower bound. -/
theorem periodic_cover_optimal {blocks : List Block} (limit winner : Nat)
    (cover : Cover 0 limit blocks) (periodic : Nat → Prop) (cost : Nat → Int)
    (winnerInside : winner < limit) (winnerValid : periodic winner)
    (checked : ∀ b ∈ blocks, ∀ world, Contains b world → periodic world → cost winner ≤ cost world) :
    winner < limit ∧ periodic winner ∧
      ∀ world, world < limit → periodic world → cost winner ≤ cost world := by
  refine ⟨winnerInside,winnerValid,?_⟩
  intro world h hw
  obtain ⟨b,hb,hit⟩ := cover_complete cover world ⟨Nat.zero_le _,h⟩
  exact checked b hb world hit hw

theorem periodic_cover_impossible {blocks : List Block} (limit : Nat)
    (cover : Cover 0 limit blocks) (periodic : Nat → Prop)
    (checked : ∀ b ∈ blocks, ∀ world, Contains b world → ¬ periodic world) :
    ¬ ∃ world, world < limit ∧ periodic world := by
  rintro ⟨world,inside,h⟩
  obtain ⟨b,hb,hit⟩ := cover_complete cover world ⟨Nat.zero_le _,inside⟩
  exact checked b hb world hit h

end SatsHedgeZero.PeriodicRebalancing
