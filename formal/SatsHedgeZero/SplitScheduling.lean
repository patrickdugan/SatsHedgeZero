import SatsHedgeZero.CycleDecomposition

/-! Exact split scheduling for a fixed corrective decomposition. Conservation
of each cycle's amount preserves drift and directional resource cost. The
time-prefix and gross mandatory epoch bounds justify pruning. The complete
finite prefix-cover theorem certifies the minimum over the chosen grid. -/
namespace SatsHedgeZero.SplitScheduling

open SatsHedgeZero.TemporalLiquidity
open SatsHedgeZero.ObligationGraph
open SatsHedgeZero.CapitalBounds
open SatsHedgeZero.JointExpansion
open SatsHedgeZero.Topology

theorem split_shift (cycles epochs : List Nat) (amount : Nat → Nat → Int)
    (total sign : Nat → Int)
    (conserved : ∀ k ∈ cycles, sumOn epochs (amount k) = total k) :
    sumOn epochs (fun t => sumOn cycles (fun k => sign k * amount k t)) =
      sumOn cycles (fun k => sign k * total k) := by
  rw [sumOn_swap epochs cycles (fun t k => sign k * amount k t)]
  apply sumOn_congr
  intro k hk
  rw [← mul_sumOn epochs (amount k) (sign k),conserved k hk]

theorem split_cost (cycles epochs : List Nat) (amount : Nat → Nat → Int)
    (total price : Nat → Int)
    (conserved : ∀ k ∈ cycles, sumOn epochs (amount k) = total k) :
    sumOn epochs (fun t => sumOn cycles (fun k => price k * amount k t)) =
      sumOn cycles (fun k => price k * total k) :=
  split_shift cycles epochs amount total price conserved

theorem split_cancels (cycles epochs : List Nat) (amount : Nat → Nat → Int)
    (total sign : Nat → Int) (drift : Int)
    (conserved : ∀ k ∈ cycles, sumOn epochs (amount k) = total k)
    (correction : drift + sumOn cycles (fun k => sign k * total k) = 0) :
    drift + sumOn epochs (fun t => sumOn cycles (fun k => sign k * amount k t)) = 0 := by
  rw [split_shift cycles epochs amount total sign conserved]
  exact correction

theorem merge_prefix_bounds (a b : Summary) :
    a.left ≤ (merge a b).left ∧ a.right ≤ (merge a b).right := by
  unfold merge
  simp only
  omega

theorem prefix_bounds (xs ys : List Summary) (valid : ∀ s ∈ ys, Valid s) :
    (summarize xs).left ≤ (summarize (xs++ys)).left ∧
      (summarize xs).right ≤ (summarize (xs++ys)).right := by
  rw [summarize_append xs ys valid]
  exact merge_prefix_bounds _ _

theorem prefix_feasible (a b : Summary) (l r : Int)
    (funded : Allows (merge a b) l r) : Allows a l r :=
  ((merge_allows a b l r).mp funded).1

/-- At a gross-reserved epoch, both outgoing amounts must fit the
opening channel capacity, regardless of the preceding signed shift. -/
theorem gross_epoch_floor (before after : Summary) (f r : Nat) :
    (f : Int)+r ≤ (merge (merge before (gross f r)) after).left+
      (merge (merge before (gross f r)) after).right := by
  unfold merge gross
  simp only
  omega

theorem mandatory_gross_floor (before after : Summary) (baseF baseR f r : Nat)
    (hf : baseF ≤ f) (hr : baseR ≤ r) :
    (baseF : Int)+baseR ≤ (merge (merge before (gross f r)) after).left+
      (merge (merge before (gross f r)) after).right := by
  have h := gross_epoch_floor before after f r
  omega

theorem capacity_bound (prefix full : Summary) (floor : Int)
    (left : prefix.left ≤ full.left) (right : prefix.right ≤ full.right)
    (grossBound : floor ≤ full.left+full.right) :
    max (prefix.left+prefix.right) floor ≤ full.left+full.right := by omega

theorem fixed_split_bound (prefix full : Summary) (floor a b : Int)
    (left : prefix.left ≤ full.left) (right : prefix.right ≤ full.right)
    (grossBound : floor ≤ full.left+full.right) :
    max (leftTopup prefix a+rightTopup prefix b) (max 0 (floor-(a+b))) ≤
      leftTopup full a+rightTopup full b := by
  unfold leftTopup rightTopup
  omega

theorem free_split_bound (prefix full : Summary) (floor capacity : Int)
    (left : prefix.left ≤ full.left) (right : prefix.right ≤ full.right)
    (grossBound : floor ≤ full.left+full.right) :
    max 0 (max (prefix.left+prefix.right) floor-capacity) ≤
      max 0 (full.left+full.right-capacity) := by omega

theorem aggregate_capital_bound (edges : List Nat) (lower objective : Nat → Int)
    (localBound : ∀ e ∈ edges, lower e ≤ objective e) :
    sumOn edges lower ≤ sumOn edges objective :=
  sumOn_mono edges _ _ localBound

/-- All nonnegative integer compositions are described by a bounded head
choice and a remainder. The final slot is forced. -/
inductive Composition : Nat → Nat → List Nat → Prop where
  | zero : Composition 0 0 []
  | next {slots total x : Nat} {rest : List Nat} :
      x ≤ total → Composition slots (total-x) rest →
      Composition (slots+1) total (x::rest)

theorem composition_sound {slots total : Nat} {xs : List Nat}
    (c : Composition slots total xs) : xs.length=slots ∧ xs.sum=total := by
  induction c with
  | zero => simp
  | @next slots total x rest le tail ih =>
    simp only [List.length_cons,List.sum_cons]
    omega

theorem composition_complete (xs : List Nat) (slots total : Nat)
    (len : xs.length=slots) (sum : xs.sum=total) :
    Composition slots total xs := by
  induction xs generalizing slots total with
  | nil =>
    simp at len sum
    subst slots
    subst total
    exact Composition.zero
  | cons x rest ih =>
    simp only [List.length_cons,List.sum_cons] at len sum
    subst slots
    apply Composition.next (by omega)
    exact ih rest.length (total-x) rfl (by omega)

theorem composition_iff (xs : List Nat) (slots total : Nat) :
    Composition slots total xs ↔ xs.length=slots ∧ xs.sum=total :=
  ⟨composition_sound,fun h => composition_complete xs slots total h.1 h.2⟩

theorem final_slot_forced (total x : Nat) (c : Composition 1 total [x]) :
    x=total := by
  have h := (composition_sound c).2
  simpa using h

theorem empty_slots_forced (total : Nat) (c : Composition 0 total []) :
    total=0 := by
  have h := (composition_sound c).2
  simpa using h.symm

theorem quantum_total (units : List Nat) (total quantum : Nat)
    (h : units.sum=total) :
    (units.map (fun u => u*quantum)).sum=total*quantum := by
  subst total
  induction units with
  | nil => simp
  | cons u rest ih =>
    simp only [List.map_cons,List.sum_cons,ih,Nat.add_mul]

theorem child_interval_adjacent (start before width : Nat) :
    (start+before)+width=start+(before+width) := by omega

theorem pruned_schedule_bound (lower winner actual : Int)
    (dominates : winner ≤ lower) (bound : lower ≤ actual) : winner ≤ actual := by omega

/-- Exact ranked prefix intervals need only cover the finite schedule domain.
The caller supplies validated local prefix bounds, proved above for temporal
capital. This composes with the previous tranche's interval cover theorem. -/
theorem split_cover_optimal {blocks : List Block} (limit winner : Nat)
    (cover : Cover 0 limit blocks) (cost : Nat → Int)
    (winnerInside : winner < limit)
    (bound : Block → Int)
    (checked : ∀ b ∈ blocks, cost winner ≤ bound b)
    (sound : ∀ b ∈ blocks, ∀ world, Contains b world → bound b ≤ cost world) :
    winner < limit ∧ ∀ world, world < limit → cost winner ≤ cost world := by
  refine ⟨winnerInside,?_⟩
  intro world h
  obtain ⟨b,hb,hit⟩ := cover_complete cover world ⟨Nat.zero_le _,h⟩
  exact pruned_schedule_bound (bound b) (cost winner) (cost world) (checked b hb) (sound b hb world hit)

end SatsHedgeZero.SplitScheduling
