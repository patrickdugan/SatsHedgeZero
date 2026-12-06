import Std

/-! Exact arithmetic model of inverse_arithmetic.rs. Naturals model unbounded
values; explicit bounds justify the cross-products and rounded cast.
The binary-search loop itself and Rust refinement remain separate obligations. -/

namespace SatsHedgeZero.InverseArithmetic

def max64 : Nat := 18446744073709551615
def max128 : Nat := 340282366920938463463374607431768211455
def maxSigned128 : Nat := 170141183460469231731687303715884105727

def normalize (a b x y d : Nat) : Nat × Nat :=
  if y ≤ x then (a - b, x - y) else (a - b - 1, d - (y - x))

def parts (q lo hi : Nat) : Nat × Nat :=
  normalize (q / lo) (q / hi) (q % lo * hi) (q % hi * lo) (lo * hi)

def roundParts (a r d : Nat) : Nat :=
  if d - r < r ∨ (r = d - r ∧ a % 2 = 1) then a + 1 else a

theorem normalize_exact {a b x y d n : Nat}
    (_hd : 0 < d) (hx : x < d) (hy : y < d)
    (h : n + b * d + y = a * d + x) :
    (normalize a b x y d).1 * d + (normalize a b x y d).2 = n ∧
    (normalize a b x y d).2 < d := by
  have hab : b ≤ a := by
    by_cases hle : b ≤ a
    · exact hle
    · have hm := Nat.mul_le_mul_right d (show a + 1 ≤ b by omega)
      simp only [Nat.add_mul, Nat.one_mul] at hm
      omega
  unfold normalize
  split
  next hxy =>
    have hm : (a - b) * d + b * d = a * d := by
      rw [← Nat.add_mul, Nat.sub_add_cancel hab]
    simp only
    omega
  next hxy =>
    have hs : b + 1 ≤ a := by
      by_cases hb : b + 1 ≤ a
      · exact hb
      · have he : a = b := by omega
        rw [he] at h
        omega
    have hi : a - b - 1 + b + 1 = a := by omega
    have hm := congrArg (fun k : Nat => k * d) hi
    simp only [Nat.add_mul, Nat.one_mul] at hm
    simp only
    omega

theorem reciprocal_cross (q lo hi : Nat) (ordered : lo ≤ hi) :
    q * (hi - lo) + (q / hi) * (lo * hi) + q % hi * lo =
    (q / lo) * (lo * hi) + q % lo * hi := by
  have h0 : lo * (q / lo) + q % lo = q := by
    simpa only [Nat.mul_comm] using Nat.div_add_mod q lo
  have h1 : hi * (q / hi) + q % hi = q := by
    simpa only [Nat.mul_comm] using Nat.div_add_mod q hi
  have ha : (q / lo) * (lo * hi) + q % lo * hi = q * hi := by
    calc
      _ = (lo * (q / lo) + q % lo) * hi := by rw [Nat.add_mul]; ac_rfl
      _ = _ := by rw [h0]
  have hb : (q / hi) * (lo * hi) + q % hi * lo = q * lo := by
    calc
      _ = (hi * (q / hi) + q % hi) * lo := by rw [Nat.add_mul]; ac_rfl
      _ = _ := by rw [h1]
  have hc : q * (hi - lo) + q * lo = q * hi := by
    rw [← Nat.mul_add, Nat.sub_add_cancel ordered]
  omega

theorem parts_exact (q lo hi : Nat) (positive : 0 < lo) (ordered : lo ≤ hi) :
    (parts q lo hi).1 * (lo * hi) + (parts q lo hi).2 = q * (hi - lo) ∧
    (parts q lo hi).2 < lo * hi := by
  have hhi : 0 < hi := by omega
  have hd := Nat.mul_pos positive hhi
  have hx := Nat.mul_lt_mul_of_pos_right (Nat.mod_lt q positive) hhi
  have hy0 := Nat.mul_lt_mul_of_pos_right (Nat.mod_lt q hhi) positive
  have hy : q % hi * lo < lo * hi := by simpa [Nat.mul_comm] using hy0
  exact normalize_exact hd hx hy (reciprocal_cross q lo hi ordered)

theorem floor_ge_iff {a r d n m : Nat}
    (exact : a * d + r = n) (rem : r < d) :
    m ≤ a ↔ m * d ≤ n := by
  constructor
  · intro h
    have hm := Nat.mul_le_mul_right d h
    omega
  · intro h
    by_cases hle : m ≤ a
    · exact hle
    · have hm := Nat.mul_le_mul_right d (show a + 1 ≤ m by omega)
      simp only [Nat.add_mul, Nat.one_mul] at hm
      omega

theorem parts_threshold (q lo hi m : Nat) (positive : 0 < lo) (ordered : lo ≤ hi) :
    m ≤ (parts q lo hi).1 ↔ m * (lo * hi) ≤ q * (hi - lo) := by
  obtain ⟨he, hr⟩ := parts_exact q lo hi positive ordered
  exact floor_ge_iff he hr

theorem round_complement_iff (r d : Nat) (h : r < d) :
    (d - r < r ↔ d < 2 * r) ∧ (r = d - r ↔ 2 * r = d) := by omega

theorem half_even_rule (a r d : Nat) (h : r < d) :
    roundParts a r d =
      (if d < 2 * r ∨ (2 * r = d ∧ a % 2 = 1) then a + 1 else a) := by
  obtain ⟨hgt, heq⟩ := round_complement_iff r d h
  simp [roundParts, hgt, heq]

theorem round_bounded {a r d cap : Nat}
    (rem : r < d) (bound : a * d + r ≤ cap * d) :
    roundParts a r d ≤ cap := by
  have ha : a ≤ cap := by
    by_cases h : a ≤ cap
    · exact h
    · have hm := Nat.mul_le_mul_right d (show cap + 1 ≤ a by omega)
      simp only [Nat.add_mul, Nat.one_mul] at hm
      omega
  by_cases hlt : a < cap
  · unfold roundParts
    split <;> omega
  · have he : a = cap := by omega
    rw [← he] at bound
    have hr : r = 0 := by omega
    have hd : (0 : Nat) ≠ d := by omega
    simp [roundParts, hr, hd, ha]

theorem rounded_magnitude_le_q (q lo hi : Nat) (positive : 0 < lo) (ordered : lo ≤ hi) :
    roundParts (parts q lo hi).1 (parts q lo hi).2 (lo * hi) ≤ q := by
  obtain ⟨he, hr⟩ := parts_exact q lo hi positive ordered
  have hh : hi ≤ lo * hi := by
    simpa only [Nat.one_mul] using Nat.mul_le_mul_right hi (show 1 ≤ lo by omega)
  have hdiff : hi - lo ≤ lo * hi := by omega
  have hb := Nat.mul_le_mul_left q hdiff
  have hc : q * (hi - lo) ≤ q * (lo * hi) := hb
  apply round_bounded hr
  rw [he]
  exact hc

theorem cross_product_fits {lo hi : Nat} (hl : lo ≤ max64) (hh : hi ≤ max64) :
    lo * hi ≤ max128 := by
  calc
    lo * hi ≤ max64 * max64 := Nat.mul_le_mul hl hh
    _ ≤ max128 := by decide

theorem q_and_margin_fit_signed {qty margin : Nat}
    (hq : qty ≤ max64) (hm : margin ≤ max64) :
    qty * 100000000 + margin ≤ maxSigned128 := by
  calc
    qty * 100000000 + margin ≤ max64 * 100000000 + max64 :=
      Nat.add_le_add (Nat.mul_le_mul_right 100000000 hq) hm
    _ ≤ maxSigned128 := by decide

theorem overflow_witness_repaired :
    parts (max64 * 100000000) 1 max64 =
      (max64 * 100000000 - 100000000, 0) := by decide

theorem half_even_examples :
    roundParts 0 1 2 = 0 ∧ roundParts 1 1 2 = 2 ∧ roundParts 2 1 2 = 2 := by decide

end SatsHedgeZero.InverseArithmetic
