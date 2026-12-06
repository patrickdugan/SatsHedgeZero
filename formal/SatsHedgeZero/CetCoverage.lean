import SatsHedgeZero.PayoffMonotonicity

/-! Dyadic CET partition. The Rust interval has inclusive maximum price; this
model uses an exclusive end. A full domain has width 2^depth. A root with
positive depth cannot stop early. Range-list order matches depth-first Rust
recursion; the theorems below establish membership, exactly one matching
range, and error for an arbitrary monotone payoff and then the inverse payoff. -/
namespace SatsHedgeZero.CetCoverage

open SatsHedgeZero.PayoffMonotonicity
open SatsHedgeZero.Margin

structure Range where
  lo : Nat
  stop : Nat
  payout : Nat
  deriving DecidableEq

abbrev Covers (r : Range) (price : Nat) : Prop := r.lo ≤ price ∧ price < r.stop

def representative (f : Nat → Nat) (lo stop : Nat) : Nat :=
  midpoint (f lo) (f (stop - 1))

def spreadError (f : Nat → Nat) (lo stop : Nat) : Nat :=
  (f (stop - 1) - f lo + 1) / 2

-- Explicit kernel recursor avoids compiler-generated partial recursion copies.
noncomputable def ranges (f : Nat → Nat) (tol depth lo : Nat) (allow : Bool) : List Range :=
  Nat.rec (motive := fun _ => Nat → Bool → List Range)
    (fun l _ => [⟨l, l + 1, f l⟩])
    (fun d rec l ok =>
      if ok = true ∧ spreadError f l (l + 2 ^ (d + 1)) ≤ tol then
        [⟨l, l + 2 ^ (d + 1), representative f l (l + 2 ^ (d + 1))⟩]
      else rec l true ++ rec (l + 2 ^ d) true)
    depth lo allow

theorem ranges_zero (f : Nat → Nat) (tol lo : Nat) (allow : Bool) :
    ranges f tol 0 lo allow = [⟨lo, lo + 1, f lo⟩] := rfl

theorem ranges_succ (f : Nat → Nat) (tol depth lo : Nat) (allow : Bool) :
    ranges f tol (depth + 1) lo allow =
      if allow = true ∧ spreadError f lo (lo + 2 ^ (depth + 1)) ≤ tol then
        [⟨lo, lo + 2 ^ (depth + 1), representative f lo (lo + 2 ^ (depth + 1))⟩]
      else ranges f tol depth lo true ++ ranges f tol depth (lo + 2 ^ depth) true := rfl

def hits (price : Nat) (xs : List Range) : Nat :=
  xs.foldr (fun r n => (if Covers r price then 1 else 0) + n) 0

theorem hits_nil (price : Nat) : hits price [] = 0 := rfl

theorem hits_cons (price : Nat) (r : Range) (rs : List Range) :
    hits price (r :: rs) = (if Covers r price then 1 else 0) + hits price rs := rfl

theorem hits_append (price : Nat) (xs ys : List Range) :
    hits price (xs ++ ys) = hits price xs + hits price ys := by
  induction xs with
  | nil => simp [hits_nil, hits_cons]
  | cons r rs ih => simp [hits_nil, hits_cons, ih, Nat.add_assoc]

theorem cover_count (f : Nat → Nat) (tol depth lo price : Nat) (allow : Bool) :
    hits price (ranges f tol depth lo allow) =
      if lo ≤ price ∧ price < lo + 2 ^ depth then 1 else 0 := by
  induction depth generalizing lo allow with
  | zero => simp [ranges_zero, ranges_succ, hits_nil, hits_cons, Covers]
  | succ depth ih =>
    simp only [ranges_zero, ranges_succ]
    split
    · simp [hits_nil, hits_cons, Covers]
    · simp only [hits_append, ih, Nat.pow_succ]
      split <;> split <;> split <;> omega

theorem range_inside (f : Nat → Nat) (tol depth lo : Nat) (allow : Bool)
    (r : Range) (member : r ∈ ranges f tol depth lo allow) :
    lo ≤ r.lo ∧ r.lo < r.stop ∧ r.stop ≤ lo + 2 ^ depth := by
  induction depth generalizing lo allow with
  | zero =>
    simp [ranges_zero, ranges_succ] at member
    subst r
    simp
  | succ depth ih =>
    simp only [ranges_zero, ranges_succ] at member
    split at member
    · have h := List.mem_singleton.mp member
      subst r
      have hpos : 0 < 2 ^ (depth + 1) := Nat.pow_pos (by decide)
      change lo ≤ lo ∧ lo < lo + 2 ^ (depth + 1) ∧ lo + 2 ^ (depth + 1) ≤ lo + 2 ^ (depth + 1)
      exact ⟨Nat.le_refl _, by omega, Nat.le_refl _⟩
    · rcases List.mem_append.mp member with left | right
      · obtain ⟨h1, h2, h3⟩ := ih lo true left
        simp only [Nat.pow_succ]
        omega
      · obtain ⟨h1, h2, h3⟩ := ih (lo + 2 ^ depth) true right
        simp only [Nat.pow_succ]
        omega

theorem ranges_error (f : Nat → Nat) (mono : ∀ x y, x ≤ y → f x ≤ f y)
    (tol depth lo price : Nat) (allow : Bool)
    (r : Range) (member : r ∈ ranges f tol depth lo allow)
    (hit : Covers r price) :
    (r.payout - f price) + (f price - r.payout) ≤ tol := by
  induction depth generalizing lo allow with
  | zero =>
    simp [ranges_zero, ranges_succ] at member
    subst r
    have heq : price = lo := by change lo ≤ price ∧ price < lo + 1 at hit; omega
    subst price
    simp
  | succ depth ih =>
    simp only [ranges_zero, ranges_succ] at member
    split at member
    next guard =>
      have h := List.mem_singleton.mp member
      subst r
      change lo ≤ price ∧ price < lo + 2 ^ (depth + 1) at hit
      have hlow := mono lo price hit.1
      have hhigh := mono price (lo + 2 ^ (depth + 1) - 1) (by omega)
      have he := midpoint_error_bound hlow hhigh
      exact Nat.le_trans he guard.2
    next _ =>
      rcases List.mem_append.mp member with left | right
      · exact ih lo true left
      · exact ih (lo + 2 ^ depth) true right

theorem root_split (f : Nat → Nat) (tol depth : Nat) :
    ranges f tol (depth + 1) 0 false =
      ranges f tol depth 0 true ++ ranges f tol depth (2 ^ depth) true := by
  simp [ranges_zero, ranges_succ]

theorem unique_domain_hit (f : Nat → Nat) (tol depth price : Nat)
    (inside : price < 2 ^ depth) :
    hits price (ranges f tol depth 0 false) = 1 := by
  rw [cover_count]
  simp [inside]

theorem no_outside_hit (f : Nat → Nat) (tol depth price : Nat)
    (outside : 2 ^ depth ≤ price) :
    hits price (ranges f tol depth 0 false) = 0 := by
  rw [cover_count]
  simp [show ¬ price < 2 ^ depth by omega]

theorem hit_exists (price : Nat) (xs : List Range) (positive : 0 < hits price xs) :
    ∃ r ∈ xs, Covers r price := by
  induction xs with
  | nil => simp [hits_nil, hits_cons] at positive
  | cons r rs ih =>
    by_cases h : Covers r price
    · exact ⟨r, by simp, h⟩
    · have hpos : 0 < hits price rs := by simpa [hits_nil, hits_cons, h] using positive
      obtain ⟨t, hm, hc⟩ := ih hpos
      exact ⟨t, by simp [hm], hc⟩

theorem member_hit_positive (price : Nat) (xs : List Range)
    (r : Range) (member : r ∈ xs) (hit : Covers r price) :
    0 < hits price xs := by
  induction xs with
  | nil => simp at member
  | cons t ts ih =>
    rcases List.mem_cons.mp member with eq | mem
    · subst t
      rw [hits_nil, hits_cons, if_pos hit]
      omega
    · have hp := ih mem
      simp only [hits_nil, hits_cons]
      omega

theorem hit_member_unique (price : Nat) (xs : List Range) (one : hits price xs = 1)
    (r s : Range) (hr : r ∈ xs) (hs : s ∈ xs)
    (hcr : Covers r price) (hcs : Covers s price) : r = s := by
  induction xs with
  | nil => simp at hr
  | cons t ts ih =>
    by_cases ht : Covers t price
    · have hz : hits price ts = 0 := by
        rw [hits_nil, hits_cons, if_pos ht] at one
        omega
      have er : r = t := by
        rcases List.mem_cons.mp hr with eq | mem
        · exact eq
        · have hp := member_hit_positive price ts r mem hcr
          omega
      have es : s = t := by
        rcases List.mem_cons.mp hs with eq | mem
        · exact eq
        · have hp := member_hit_positive price ts s mem hcs
          omega
      exact er.trans es.symm
    · have hone : hits price ts = 1 := by simpa [hits_nil, hits_cons, ht] using one
      have hrt : r ∈ ts := by
        rcases List.mem_cons.mp hr with eq | mem
        · subst r
          contradiction
        · exact mem
      have hst : s ∈ ts := by
        rcases List.mem_cons.mp hs with eq | mem
        · subst s
          contradiction
        · exact mem
      exact ih hone hrt hst

theorem range_payout_bounded (f : Nat → Nat) (total tol depth lo : Nat)
    (bounded : ∀ p, f p ≤ total) (allow : Bool)
    (r : Range) (member : r ∈ ranges f tol depth lo allow) :
    r.payout ≤ total := by
  induction depth generalizing lo allow with
  | zero =>
    simp [ranges_zero, ranges_succ] at member
    subst r
    exact bounded lo
  | succ depth ih =>
    simp only [ranges_zero, ranges_succ] at member
    split at member
    · have h := List.mem_singleton.mp member
      subst r
      change representative f lo (lo + 2 ^ (depth + 1)) ≤ total
      unfold representative midpoint
      have hl := bounded lo
      have hh := bounded (lo + 2 ^ (depth + 1) - 1)
      omega
    · rcases List.mem_append.mp member with left | right
      · exact ih lo true left
      · exact ih (lo + 2 ^ depth) true right

theorem complementary_error (total a b : Nat)
    (ha : a ≤ total) (hb : b ≤ total) :
    ((total - a) - (total - b)) + ((total - b) - (total - a)) =
      (a - b) + (b - a) := by omega

/-- Every in-domain integer oracle price has exactly one matching range by
occurrence count, and the representative payout error is bounded. -/
theorem inverse_cet_correct (q entry total longMargin tol depth price : Nat)
    (entryPos : 0 < entry) (inside : price < 2 ^ depth) :
    let f := longPayoff q entry total longMargin
    let rs := ranges f tol depth 0 false
    hits price rs = 1 ∧
    ∃ r ∈ rs, Covers r price ∧
      (r.payout - f price) + (f price - r.payout) ≤ tol := by
  let f := longPayoff q entry total longMargin
  let rs := ranges f tol depth 0 false
  have hc : hits price rs = 1 := unique_domain_hit f tol depth price inside
  obtain ⟨r, hm, hp⟩ := hit_exists price rs (by omega)
  exact ⟨hc, r, hm, hp, ranges_error f
    (fun x y h => longPayoff_mono q entry total longMargin x y entryPos h)
    tol depth 0 price false r hm hp⟩

/-- The same tolerance holds for the complementary short payout, and the
representative long and short payouts conserve the total collateral. -/
theorem inverse_cet_both_payouts (q entry total longMargin tol depth price : Nat)
    (entryPos : 0 < entry) (inside : price < 2 ^ depth) :
    let f := longPayoff q entry total longMargin
    let rs := ranges f tol depth 0 false
    hits price rs = 1 ∧
    ∃ r ∈ rs, Covers r price ∧ r.payout + (total - r.payout) = total ∧
      (r.payout - f price) + (f price - r.payout) ≤ tol ∧
      ((total - r.payout) - (total - f price)) +
        ((total - f price) - (total - r.payout)) ≤ tol := by
  let f := longPayoff q entry total longMargin
  let rs := ranges f tol depth 0 false
  obtain ⟨hc, r, hm, hp, he⟩ :=
    inverse_cet_correct q entry total longMargin tol depth price entryPos inside
  have hb : ∀ p, f p ≤ total := fun p => longPayoff_bounded q entry total longMargin p
  have hr := range_payout_bounded f total tol depth 0 hb false r hm
  have hf := hb price
  refine ⟨hc, r, hm, hp, by omega, he, ?_⟩
  rw [complementary_error total r.payout (f price) hr hf]
  exact he

end SatsHedgeZero.CetCoverage
