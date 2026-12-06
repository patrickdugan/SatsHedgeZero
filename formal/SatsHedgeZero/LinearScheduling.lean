import SatsHedgeZero.SplitScheduling

/-! Exact integer linear optimization certificates for fixed cycle scheduling.
All rows are lower bounds, variables are nonnegative, and dual multipliers
are nonnegative integers scaled by a positive common denominator. Integer
branching partitions the admissible set, and Farkas leaves exclude empty
branches. No external optimizer is trusted by the mathematical checker. -/
namespace SatsHedgeZero.LinearScheduling

open SatsHedgeZero.ObligationGraph
open SatsHedgeZero.CapitalBounds
open SatsHedgeZero.JointExpansion

theorem gross_left_linear (l baseShift f prevF prevR nowF : Int) :
    baseShift + prevF - prevR + f + (nowF-prevF) ≤ l ↔
      baseShift + f + nowF - prevR ≤ l := by omega

theorem gross_right_linear (r baseShift back prevF prevR nowR : Int) :
    back+(nowR-prevR)-(baseShift+prevF-prevR) ≤ r ↔
      back-baseShift+nowR-prevF ≤ r := by omega

theorem atomic_endpoints (l r g shift : Int) :
    (max 0 shift ≤ l-g ∧ max 0 (-shift) ≤ r+g) ↔
      (0 ≤ l-g ∧ 0 ≤ r+g ∧ 0 ≤ l-g-shift ∧ 0 ≤ r+g+shift) := by omega

theorem cumulative_increment_nonneg (before after : Int) (mono : before ≤ after) :
    0 ≤ after-before := by omega

theorem cumulative_telescopes (start : Int) (xs : List Int) :
    (xs.foldl (fun (p : Int × Int) x => (x,p.2+x-p.1)) (start,0)).2 =
      (xs.foldl (fun (_ : Int) x => x) start)-start := by
  have gen : ∀ (ys : List Int) (a b : Int),
      (ys.foldl (fun (p : Int × Int) x => (x,p.2+x-p.1)) (a,b)).2 =
        b+(ys.foldl (fun (_ : Int) x => x) a)-a := by
    intro ys
    induction ys with
    | nil => intro a b; simp
    | cons x rest ih =>
      intro a b
      simp only [List.foldl_cons]
      rw [ih x (b+x-a)]
      omega
  rw [gen xs start 0]
  omega

theorem fixed_aux_lower (l r a b x y : Int)
    (hx : 0 ≤ x) (hy : 0 ≤ y) (hl : l-a ≤ x) (hr : r-b ≤ y) :
    max 0 (l-a)+max 0 (r-b) ≤ x+y := by omega

theorem fixed_aux_attained (l r a b : Int) :
    0 ≤ max 0 (l-a) ∧ l-a ≤ max 0 (l-a) ∧
      0 ≤ max 0 (r-b) ∧ r-b ≤ max 0 (r-b) := by omega

theorem free_aux_lower (l r cap x : Int)
    (hx : 0 ≤ x) (h : l+r-cap ≤ x) :
    max 0 (l+r-cap) ≤ x := by omega

theorem free_aux_attained (l r cap : Int) :
    0 ≤ max 0 (l+r-cap) ∧ l+r-cap ≤ max 0 (l+r-cap) := by omega

theorem mul_le_of_nonneg (x y w : Int) (h : x ≤ y) (hw : 0 ≤ w) :
    w*x ≤ w*y := by
  have hp := Int.mul_nonneg hw (show 0 ≤ y-x by omega)
  rw [Int.mul_sub] at hp
  omega

theorem weighted_rows_columns (rows vars : List Nat)
    (matrix : Nat → Nat → Int) (x y : Nat → Int) :
    sumOn rows (fun i => y i * sumOn vars (fun j => matrix i j*x j)) =
      sumOn vars (fun j => x j * sumOn rows (fun i => matrix i j*y i)) := by
  calc
    _ = sumOn rows (fun i => sumOn vars (fun j => y i*(matrix i j*x j))) := by
      apply sumOn_congr
      intro i _
      exact mul_sumOn vars _ _
    _ = sumOn vars (fun j => sumOn rows (fun i => y i*(matrix i j*x j))) :=
      sumOn_swap rows vars _
    _ = _ := by
      apply sumOn_congr
      intro j _
      rw [mul_sumOn rows _ _]
      apply sumOn_congr
      intro i _
      ac_rfl

theorem dual_weak {rows vars : List Nat} {matrix : Nat → Nat → Int}
    {rhs objective x y : Nat → Int} {scale : Int}
    (nonnegX : ∀ j ∈ vars, 0 ≤ x j)
    (nonnegY : ∀ i ∈ rows, 0 ≤ y i)
    (primal : ∀ i ∈ rows, rhs i ≤ sumOn vars (fun j => matrix i j*x j))
    (dual : ∀ j ∈ vars, sumOn rows (fun i => matrix i j*y i) ≤ scale*objective j) :
    sumOn rows (fun i => y i*rhs i) ≤ scale*sumOn vars (fun j => objective j*x j) := by
  have h1 := sumOn_mono rows (fun i => y i*rhs i)
    (fun i => y i*sumOn vars (fun j => matrix i j*x j))
    (fun i hi => mul_le_of_nonneg _ _ _ (primal i hi) (nonnegY i hi))
  rw [weighted_rows_columns rows vars matrix x y] at h1
  have h2 := sumOn_mono vars
    (fun j => x j*sumOn rows (fun i => matrix i j*y i))
    (fun j => x j*(scale*objective j))
    (fun j hj => mul_le_of_nonneg _ _ _ (dual j hj) (nonnegX j hj))
  have eq : sumOn vars (fun j => x j*(scale*objective j)) =
      scale*sumOn vars (fun j => objective j*x j) := by
    rw [mul_sumOn vars _ scale]
    apply sumOn_congr
    intro j _
    ac_rfl
  rw [eq] at h2
  omega

/-- For an integer objective, a strict lower bound above incumbent-1
proves the incumbent is optimal. This avoids rational division in Lean. -/
theorem integer_rounding_bound (rhs scale incumbent candidate : Int)
    (positive : 0 < scale) (weak : rhs ≤ scale*candidate)
    (strict : scale*(incumbent-1) < rhs) :
    incumbent ≤ candidate := by
  by_cases h : incumbent ≤ candidate
  · exact h
  · have h1 := mul_le_of_nonneg candidate (incumbent-1) scale (by omega) (by omega)
    omega

theorem rational_dual_optimal {rows vars : List Nat} {matrix : Nat → Nat → Int}
    {rhs objective x y : Nat → Int} {scale incumbent : Int}
    (positive : 0 < scale)
    (nonnegX : ∀ j ∈ vars, 0 ≤ x j)
    (nonnegY : ∀ i ∈ rows, 0 ≤ y i)
    (primal : ∀ i ∈ rows, rhs i ≤ sumOn vars (fun j => matrix i j*x j))
    (dual : ∀ j ∈ vars, sumOn rows (fun i => matrix i j*y i) ≤ scale*objective j)
    (strict : scale*(incumbent-1) < sumOn rows (fun i => y i*rhs i)) :
    incumbent ≤ sumOn vars (fun j => objective j*x j) := by
  exact integer_rounding_bound _ _ _ _ positive (dual_weak nonnegX nonnegY primal dual) strict

theorem farkas_infeasible {rows vars : List Nat} {matrix : Nat → Nat → Int}
    {rhs y : Nat → Int}
    (nonnegY : ∀ i ∈ rows, 0 ≤ y i)
    (dual : ∀ j ∈ vars, sumOn rows (fun i => matrix i j*y i) ≤ 0)
    (positive : 0 < sumOn rows (fun i => y i*rhs i)) :
    ¬ ∃ x : Nat → Int, (∀ j ∈ vars, 0 ≤ x j) ∧
      ∀ i ∈ rows, rhs i ≤ sumOn vars (fun j => matrix i j*x j) := by
  rintro ⟨x,hx,hp⟩
  have hd : ∀ j ∈ vars, sumOn rows (fun i => matrix i j*y i) ≤ (0 : Int)*(fun _ => (0 : Int)) j := by
    intro j hj
    simpa using dual j hj
  have h := dual_weak hx nonnegY hp hd
  simp at h
  omega

theorem branch_exhaustive (x k : Int) : x ≤ k ∨ k+1 ≤ x := by omega

/-- A complete branch proof is a finite tree whose local leaves prove
a cost bound or impossibility. Its split is exhaustive for integers. -/
inductive BranchProof (cost : α → Int) (incumbent : Int) : (α → Prop) → Prop where
  | bound {p : α → Prop} :
      (∀ x, p x → incumbent ≤ cost x) → BranchProof cost incumbent p
  | impossible {p : α → Prop} :
      (∀ x, ¬ p x) → BranchProof cost incumbent p
  | split {p : α → Prop} (coord : α → Int) (k : Int) :
      BranchProof cost incumbent (fun x => p x ∧ coord x ≤ k) →
      BranchProof cost incumbent (fun x => p x ∧ k+1 ≤ coord x) →
      BranchProof cost incumbent p

theorem branch_sound {cost : α → Int} {incumbent : Int} {p : α → Prop}
    (proof : BranchProof cost incumbent p) :
    ∀ x, p x → incumbent ≤ cost x := by
  induction proof with
  | bound h => exact h
  | impossible h =>
    intro x hx
    exact False.elim (h x hx)
  | split coord k left right ihL ihR =>
    intro x hx
    rcases branch_exhaustive (coord x) k with h | h
    · exact ihL x ⟨hx,h⟩
    · exact ihR x ⟨hx,h⟩

theorem feasible_winner_optimal {cost : α → Int} {p : α → Prop}
    (winner : α) (valid : p winner)
    (proof : BranchProof cost (cost winner) p) :
    p winner ∧ ∀ x, p x → cost winner ≤ cost x :=
  ⟨valid,branch_sound proof⟩

end SatsHedgeZero.LinearScheduling
