import Std

/-! Exact directional principal requirements of a fixed ordered channel
trace. A summary is a signed net forward shift and two minimum initial
balances. Gross reservation is conservative; atomic netting is a separate
execution assumption. Costs, path selection and LDK state are external. -/
namespace SatsHedgeZero.TemporalLiquidity

structure Summary where
  shift : Int
  left : Int
  right : Int
  deriving DecidableEq

def empty : Summary := ⟨0, 0, 0⟩

noncomputable def merge (a b : Summary) : Summary :=
  ⟨a.shift + b.shift, max a.left (a.shift + b.left),
    max a.right (b.right - a.shift)⟩

def Valid (s : Summary) : Prop :=
  0 ≤ s.left ∧ 0 ≤ s.right ∧ s.shift ≤ s.left ∧ -s.shift ≤ s.right

def Allows (s : Summary) (left right : Int) : Prop :=
  s.left ≤ left ∧ s.right ≤ right

def gross (f r : Nat) : Summary := ⟨(f : Int) - r, f, r⟩

noncomputable def atomicNet (f r : Nat) : Summary :=
  ⟨(f : Int) - r, max 0 ((f : Int) - r), max 0 ((r : Int) - f)⟩

theorem gross_valid (f r : Nat) : Valid (gross f r) := by
  unfold Valid gross
  simp only
  omega

theorem atomic_valid (f r : Nat) : Valid (atomicNet f r) := by
  unfold Valid atomicNet
  simp only
  omega

theorem empty_valid : Valid empty := by
  unfold Valid empty
  decide

theorem gross_implies_atomic (f r : Nat) (a b : Int)
    (h : Allows (gross f r) a b) : Allows (atomicNet f r) a b := by
  unfold Allows gross at h
  unfold Allows atomicNet
  simp only at *
  omega

theorem merge_allows (s t : Summary) (a b : Int) :
    Allows (merge s t) a b ↔
      Allows s a b ∧ Allows t (a - s.shift) (b + s.shift) := by
  unfold Allows merge
  simp only
  omega

theorem merge_valid {s t : Summary} (hs : Valid s) (ht : Valid t) :
    Valid (merge s t) := by
  unfold Valid merge at *
  simp only at *
  omega

theorem merge_left_empty (s : Summary) (h : Valid s) : merge empty s = s := by
  cases s with
  | mk shift left right =>
    unfold Valid at h
    simp only at h
    unfold merge empty
    simp only [Int.zero_add, Int.sub_zero]
    have hl : max 0 left = left := by omega
    have hr : max 0 right = right := by omega
    rw [hl, hr]

theorem merge_right_empty (s : Summary) (h : Valid s) : merge s empty = s := by
  cases s with
  | mk shift left right =>
    unfold Valid at h
    simp only at h
    unfold merge empty
    simp only [Int.add_zero]
    have hl : max left shift = left := by omega
    have hr : max right (0-shift) = right := by omega
    rw [hl, hr]

theorem merge_assoc (a b c : Summary) :
    merge (merge a b) c = merge a (merge b c) := by
  cases a; cases b; cases c
  unfold merge
  simp only
  congr 1 <;> omega

noncomputable def summarize (xs : List Summary) : Summary :=
  xs.foldr merge empty

noncomputable def runs (xs : List Summary) (a b : Int) : Prop :=
  xs.foldr (fun s rest l r => Allows s l r ∧ rest (l-s.shift) (r+s.shift))
    (fun l r => 0 ≤ l ∧ 0 ≤ r) a b

theorem summarize_nil : summarize [] = empty := rfl

theorem summarize_cons (s : Summary) (xs : List Summary) :
    summarize (s::xs) = merge s (summarize xs) := rfl

theorem runs_nil (a b : Int) : runs [] a b ↔ 0 ≤ a ∧ 0 ≤ b := Iff.rfl

theorem runs_cons (s : Summary) (xs : List Summary) (a b : Int) :
    runs (s::xs) a b ↔ Allows s a b ∧ runs xs (a-s.shift) (b+s.shift) := Iff.rfl

theorem summarize_valid (xs : List Summary) (h : ∀ s ∈ xs, Valid s) :
    Valid (summarize xs) := by
  induction xs with
  | nil => exact empty_valid
  | cons s xs ih =>
    rw [summarize_cons]
    exact merge_valid (h s (by simp)) (ih (fun t ht => h t (by simp [ht])))

theorem trace_exact (xs : List Summary) (a b : Int) :
    runs xs a b ↔ Allows (summarize xs) a b := by
  induction xs generalizing a b with
  | nil => rfl
  | cons s xs ih =>
    rw [runs_cons, ih, summarize_cons, merge_allows]

theorem summarize_append (xs ys : List Summary)
    (validY : ∀ s ∈ ys, Valid s) :
    summarize (xs++ys) = merge (summarize xs) (summarize ys) := by
  induction xs with
  | nil =>
    simp only [List.nil_append, summarize_nil]
    exact (merge_left_empty _ (summarize_valid ys validY)).symm
  | cons s xs ih =>
    simp only [List.cons_append, summarize_cons, ih]
    exact (merge_assoc _ _ _).symm

theorem final_nonnegative (s : Summary) (a b : Int)
    (valid : Valid s) (funded : Allows s a b) :
    0 ≤ a - s.shift ∧ 0 ≤ b + s.shift := by
  unfold Valid at valid
  unfold Allows at funded
  omega

theorem final_conservation (s : Summary) (a b : Int) :
    (a-s.shift)+(b+s.shift) = a+b := by omega

theorem feasible_split_iff (s : Summary) (capacity : Int) :
    (∃ a b : Int, a+b=capacity ∧ Allows s a b) ↔
      s.left+s.right ≤ capacity := by
  constructor
  · rintro ⟨a,b,h,ha,hb⟩
    omega
  · intro h
    exact ⟨s.left,capacity-s.left,by omega,by unfold Allows; omega⟩

theorem feasible_interval (s : Summary) (capacity a : Int) :
    Allows s a (capacity-a) ↔ s.left ≤ a ∧ a ≤ capacity-s.right := by
  unfold Allows
  omega

theorem minimum_capacity (s : Summary) :
    Allows s s.left s.right ∧
      (∀ a b : Int, Allows s a b → s.left+s.right ≤ a+b) := by
  unfold Allows
  constructor
  · exact ⟨Int.le_refl _,Int.le_refl _⟩
  · intro a b h
    omega

noncomputable def leftTopup (s : Summary) (a : Int) : Int := max 0 (s.left-a)
noncomputable def rightTopup (s : Summary) (b : Int) : Int := max 0 (s.right-b)

theorem fixed_split_minimum (s : Summary) (a b : Int) :
    Allows s (a+leftTopup s a) (b+rightTopup s b) ∧
    (∀ x y : Int, 0 ≤ x → 0 ≤ y → Allows s (a+x) (b+y) →
      leftTopup s a + rightTopup s b ≤ x+y) := by
  unfold Allows leftTopup rightTopup
  constructor
  · omega
  · intro x y hx hy h
    omega

theorem freely_split_minimum (s : Summary) (capacity : Int) :
    (∃ a b : Int, a+b=capacity+max 0 (s.left+s.right-capacity) ∧ Allows s a b) ∧
      (∀ z : Int, 0 ≤ z → (∃ a b : Int, a+b=capacity+z ∧ Allows s a b) →
        max 0 (s.left+s.right-capacity) ≤ z) := by
  constructor
  · apply (feasible_split_iff s _).mpr
    omega
  · intro z hz h
    have h1 := (feasible_split_iff s (capacity+z)).mp h
    omega

theorem redistribution_cannot_cost_more (s : Summary) (a b : Int) :
    max 0 (s.left+s.right-(a+b)) ≤ leftTopup s a+rightTopup s b := by
  unfold leftTopup rightTopup
  omega

/-- n counts the number of additional copies beyond the initial block. -/
noncomputable def repeated (s : Summary) (n : Nat) : Summary :=
  ⟨((n : Int)+1)*s.shift, s.left+max 0 ((n : Int)*s.shift),
    s.right+max 0 (-((n : Int)*s.shift))⟩

theorem repeated_zero (s : Summary) : repeated s 0 = s := by
  cases s
  simp [repeated]

theorem repeated_succ (s : Summary) (n : Nat) :
    repeated s (n+1) = merge s (repeated s n) := by
  cases s with
  | mk shift left right =>
    have hn : 0 ≤ (n : Int) := Int.ofNat_nonneg n
    by_cases h : 0 ≤ shift
    · have hp := Int.mul_nonneg hn h
      simp only [repeated, merge, Int.ofNat_succ, Int.add_mul, Int.one_mul]
      congr 1 <;> omega
    · have hp := Int.mul_nonneg hn (show 0 ≤ -shift by omega)
      rw [Int.mul_neg] at hp
      simp only [repeated, merge, Int.ofNat_succ, Int.add_mul, Int.one_mul]
      congr 1 <;> omega

theorem repeat_summary (s : Summary) (n : Nat) (valid : Valid s) :
    summarize (List.replicate (n+1) s) = repeated s n := by
  induction n with
  | zero =>
    change merge s empty = repeated s 0
    rw [repeated_zero]
    exact merge_right_empty s valid
  | succ n ih =>
    change merge s (summarize (List.replicate (n+1) s)) = repeated s (n+1)
    rw [ih, repeated_succ]

theorem repeated_trace_exact (s : Summary) (n : Nat) (a b : Int)
    (valid : Valid s) :
    runs (List.replicate (n+1) s) a b ↔ Allows (repeated s n) a b := by
  rw [trace_exact, repeat_summary s n valid]

theorem repeated_zero_drift (s : Summary) (n : Nat) (zero : s.shift = 0) :
    repeated s n = s := by
  cases s with
  | mk shift left right =>
    change shift = 0 at zero
    subst shift
    simp [repeated]

theorem repeated_capacity_formula (s : Summary) (n : Nat) :
    (repeated s n).left + (repeated s n).right =
      s.left+s.right + max ((n : Int)*s.shift) (-((n : Int)*s.shift)) := by
  unfold repeated
  simp only
  omega

theorem positive_drift_growth (s : Summary) (n : Nat) (h : 0 ≤ s.shift) :
    (repeated s n).left + (repeated s n).right =
      s.left+s.right+(n : Int)*s.shift := by
  have hp := Int.mul_nonneg (Int.ofNat_nonneg n) h
  rw [repeated_capacity_formula]
  omega

theorem negative_drift_growth (s : Summary) (n : Nat) (h : s.shift ≤ 0) :
    (repeated s n).left + (repeated s n).right =
      s.left+s.right-(n : Int)*s.shift := by
  have hp := Int.mul_nonneg (Int.ofNat_nonneg n) (show 0 ≤ -s.shift by omega)
  rw [Int.mul_neg] at hp
  rw [repeated_capacity_formula]
  omega

end SatsHedgeZero.TemporalLiquidity
