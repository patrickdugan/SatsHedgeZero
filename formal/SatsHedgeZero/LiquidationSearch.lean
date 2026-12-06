import SatsHedgeZero.PayoffMonotonicity

/-! Binary search over an integer price bracket, using one recursive call per
iteration and at most 64 iterations for a u64 bracket. The search predicates
refer to continuous (unrounded) liquidation thresholds. -/
namespace SatsHedgeZero.LiquidationSearch

open SatsHedgeZero.InverseArithmetic
open SatsHedgeZero.PayoffMonotonicity

def midLow (lo hi : Nat) : Nat := lo + (hi - lo) / 2
def midHigh (lo hi : Nat) : Nat := lo + (hi - lo + 1) / 2

-- The mathematical model uses explicit structural recursion in the kernel.
noncomputable def firstTrue (p : Nat → Bool) (fuel lo hi : Nat) : Nat :=
  Nat.rec (motive := fun _ => Nat → Nat → Nat)
    (fun l _ => l)
    (fun _ rec l h =>
      if l < h then
        if p (midLow l h) = true then rec l (midLow l h)
        else rec (midLow l h + 1) h
      else l)
    fuel lo hi

noncomputable def lastTrue (p : Nat → Bool) (fuel lo hi : Nat) : Nat :=
  Nat.rec (motive := fun _ => Nat → Nat → Nat)
    (fun l _ => l)
    (fun _ rec l h =>
      if l < h then
        if p (midHigh l h) = true then rec (midHigh l h) h
        else rec l (midHigh l h - 1)
      else l)
    fuel lo hi

theorem firstTrue_zero (p : Nat → Bool) (lo hi : Nat) :
    firstTrue p 0 lo hi = lo := rfl

theorem firstTrue_succ (p : Nat → Bool) (fuel lo hi : Nat) :
    firstTrue p (fuel + 1) lo hi =
      if lo < hi then
        if p (midLow lo hi) = true then firstTrue p fuel lo (midLow lo hi)
        else firstTrue p fuel (midLow lo hi + 1) hi
      else lo := rfl

theorem lastTrue_zero (p : Nat → Bool) (lo hi : Nat) :
    lastTrue p 0 lo hi = lo := rfl

theorem lastTrue_succ (p : Nat → Bool) (fuel lo hi : Nat) :
    lastTrue p (fuel + 1) lo hi =
      if lo < hi then
        if p (midHigh lo hi) = true then lastTrue p fuel (midHigh lo hi) hi
        else lastTrue p fuel lo (midHigh lo hi - 1)
      else lo := rfl

theorem low_mid_bounds {lo hi : Nat} (hlt : lo < hi) :
    lo ≤ midLow lo hi ∧ midLow lo hi < hi := by
  unfold midLow
  omega

theorem high_mid_bounds {lo hi : Nat} (hlt : lo < hi) :
    lo < midHigh lo hi ∧ midHigh lo hi ≤ hi := by
  unfold midHigh
  omega

theorem firstTrue_correct (p : Nat → Bool)
    (mono : ∀ x y, x ≤ y → p x = true → p y = true)
    (fuel lo hi : Nat) (ordered : lo ≤ hi) (enough : hi - lo < 2 ^ fuel)
    (yes : p hi = true) :
    let r := firstTrue p fuel lo hi
    lo ≤ r ∧ r ≤ hi ∧ p r = true ∧
      ∀ k, lo ≤ k → k < r → p k = false := by
  induction fuel generalizing lo hi with
  | zero =>
    have heq : lo = hi := by simp at enough; omega
    subst hi
    simp only [firstTrue_zero, firstTrue_succ]
    exact ⟨Nat.le_refl _, Nat.le_refl _, yes, fun _ h1 h2 => by omega⟩
  | succ fuel ih =>
    simp only [firstTrue_zero, firstTrue_succ]
    split
    next hlt =>
      obtain ⟨hm1, hm2⟩ := low_mid_bounds hlt
      simp only [Nat.pow_succ] at enough
      split
      next test =>
        have hf : midLow lo hi - lo < 2 ^ fuel := by unfold midLow; omega
        obtain ⟨h1, h2, h3, h4⟩ := ih lo (midLow lo hi) hm1 hf test
        exact ⟨h1, by omega, h3, h4⟩
      next test =>
        have hf : hi - (midLow lo hi + 1) < 2 ^ fuel := by unfold midLow; omega
        obtain ⟨h1, h2, h3, h4⟩ := ih (midLow lo hi + 1) hi (by omega) hf yes
        refine ⟨by omega, h2, h3, ?_⟩
        intro k hk hr
        by_cases km : midLow lo hi + 1 ≤ k
        · exact h4 k km hr
        · cases hpk : p k with
          | false => rfl
          | true => exact False.elim (test (mono k (midLow lo hi) (by omega) hpk))
    next hlt =>
      have heq : lo = hi := by omega
      subst hi
      exact ⟨Nat.le_refl _, Nat.le_refl _, yes, fun _ h1 h2 => by omega⟩

theorem lastTrue_correct (p : Nat → Bool)
    (mono : ∀ x y, x ≤ y → p y = true → p x = true)
    (fuel lo hi : Nat) (ordered : lo ≤ hi) (enough : hi - lo < 2 ^ fuel)
    (yes : p lo = true) :
    let r := lastTrue p fuel lo hi
    lo ≤ r ∧ r ≤ hi ∧ p r = true ∧
      ∀ k, r < k → k ≤ hi → p k = false := by
  induction fuel generalizing lo hi with
  | zero =>
    have heq : lo = hi := by simp at enough; omega
    subst hi
    simp only [lastTrue_zero, lastTrue_succ]
    exact ⟨Nat.le_refl _, Nat.le_refl _, yes, fun _ h1 h2 => by omega⟩
  | succ fuel ih =>
    simp only [lastTrue_zero, lastTrue_succ]
    split
    next hlt =>
      obtain ⟨hm1, hm2⟩ := high_mid_bounds hlt
      simp only [Nat.pow_succ] at enough
      split
      next test =>
        have hf : hi - midHigh lo hi < 2 ^ fuel := by unfold midHigh; omega
        obtain ⟨h1, h2, h3, h4⟩ := ih (midHigh lo hi) hi hm2 hf test
        exact ⟨by omega, h2, h3, h4⟩
      next test =>
        have hf : midHigh lo hi - 1 - lo < 2 ^ fuel := by unfold midHigh; omega
        obtain ⟨h1, h2, h3, h4⟩ := ih lo (midHigh lo hi - 1) (by omega) hf yes
        refine ⟨h1, by omega, h3, ?_⟩
        intro k hk hr
        by_cases km : k ≤ midHigh lo hi - 1
        · exact h4 k hk km
        · cases hpk : p k with
          | false => rfl
          | true => exact False.elim (test (mono (midHigh lo hi) k (by omega) hpk))
    next hlt =>
      have heq : lo = hi := by omega
      subst hi
      exact ⟨Nat.le_refl _, Nat.le_refl _, yes, fun _ h1 h2 => by omega⟩

def upPredicate (q entry margin p : Nat) : Bool :=
  decide (entry ≤ p ∧ margin ≤ (parts q entry p).1)

def downPredicate (q entry margin p : Nat) : Bool :=
  decide (p = 0 ∨ (p ≤ entry ∧ margin ≤ (parts q p entry).1))

theorem upPredicate_mono (q entry margin : Nat) (positive : 0 < entry) :
    ∀ p t, p ≤ t → upPredicate q entry margin p = true →
      upPredicate q entry margin t = true := by
  intro p t ordered hp
  simp only [upPredicate, decide_eq_true_eq] at *
  exact ⟨by omega, Nat.le_trans hp.2 (up_floor_mono q entry p t positive hp.1 ordered)⟩

theorem downPredicate_mono (q entry margin : Nat) :
    ∀ p t, p ≤ t → downPredicate q entry margin t = true →
      downPredicate q entry margin p = true := by
  intro p t ordered ht
  simp only [downPredicate, decide_eq_true_eq] at *
  by_cases hp : p = 0
  · exact Or.inl hp
  · rcases ht with ht | ⟨ht1, ht2⟩
    · omega
    · exact Or.inr ⟨by omega, Nat.le_trans ht2
        (down_floor_mono q entry p t (by omega) ordered ht1)⟩

theorem upPredicate_exact (q entry margin p : Nat) (pos : 0 < entry)
    (hep : entry ≤ p) :
    upPredicate q entry margin p = true ↔ margin * (entry * p) ≤ q * (p - entry) := by
  simp only [upPredicate, decide_eq_true_eq, hep, true_and]
  exact parts_threshold q entry p margin pos hep

theorem downPredicate_exact (q entry margin p : Nat) (pos : 0 < p)
    (hpe : p ≤ entry) :
    downPredicate q entry margin p = true ↔ margin * (p * entry) ≤ q * (entry - p) := by
  have hn : p ≠ 0 := by omega
  simp only [downPredicate, decide_eq_true_eq, hn, false_or, hpe, true_and]
  exact parts_threshold q p entry margin pos hpe

theorem u64_bracket_fuel {lo hi : Nat} (bound : hi ≤ max64) :
    hi - lo < 2 ^ (64 : Nat) := by
  unfold max64 at bound
  omega

theorem short_search_correct (q entry margin : Nat) (pos : 0 < entry)
    (entryBound : entry ≤ max64) (reachable : upPredicate q entry margin max64 = true) :
    let r := firstTrue (upPredicate q entry margin) 64 entry max64
    entry ≤ r ∧ r ≤ max64 ∧ upPredicate q entry margin r = true ∧
      ∀ k, entry ≤ k → k < r → upPredicate q entry margin k = false :=
  firstTrue_correct _ (upPredicate_mono q entry margin pos) 64 entry max64
    entryBound (u64_bracket_fuel (Nat.le_refl _)) reachable

theorem long_search_correct (q entry margin : Nat) (entryBound : entry ≤ max64) :
    let r := lastTrue (downPredicate q entry margin) 64 0 entry
    0 ≤ r ∧ r ≤ entry ∧ downPredicate q entry margin r = true ∧
      ∀ k, r < k → k ≤ entry → downPredicate q entry margin k = false := by
  apply lastTrue_correct _ (downPredicate_mono q entry margin) 64 0 entry
    (Nat.zero_le _) (u64_bracket_fuel entryBound)
  simp [downPredicate]

end SatsHedgeZero.LiquidationSearch
