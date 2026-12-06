import SatsHedgeZero.InverseArithmetic
import SatsHedgeZero.Margin

/-! Ordering of exact rational inverse PnL, including round-half-even and
collateral clamping. Natural-number arithmetic is exact; the prior module
supplies the quotient/remainder identity and representation bounds. -/
namespace SatsHedgeZero.PayoffMonotonicity

open SatsHedgeZero.InverseArithmetic

theorem floor_cross_mono {a b r s d e : Nat}
    (hd : 0 < d) (hs : s < e)
    (h : (a * d + r) * e ≤ (b * e + s) * d) : a ≤ b := by
  by_cases hab : a ≤ b
  · exact hab
  · have hstep : b + 1 ≤ a := by omega
    have hm := Nat.mul_le_mul_right d hstep
    have hlow : ((b + 1) * d) * e ≤ (a * d + r) * e :=
      Nat.mul_le_mul_right e (by omega)
    have hhigh : (b * e + s) * d < ((b + 1) * d) * e := by
      calc
        _ < ((b + 1) * e) * d := Nat.mul_lt_mul_of_pos_right (by
          simp only [Nat.add_mul, Nat.one_mul]
          omega) hd
        _ = _ := by ac_rfl
    omega

theorem round_cross_mono {a b r s d e : Nat}
    (hr : r < d) (hs : s < e)
    (h : (a * d + r) * e ≤ (b * e + s) * d) :
    roundParts a r d ≤ roundParts b s e := by
  have hd : 0 < d := by omega
  have he : 0 < e := by omega
  have hab := floor_cross_mono hd hs h
  by_cases hlt : a < b
  · unfold roundParts
    split <;> split <;> omega
  · have eq : a = b := by omega
    subst b
    have hcross : r * e ≤ s * d := by
      simp only [Nat.add_mul] at h
      have hc : a * d * e = a * e * d := by ac_rfl
      omega
    have h2 : (2 * r) * e ≤ (2 * s) * d := by
      calc
        _ = 2 * (r * e) := by ac_rfl
        _ ≤ 2 * (s * d) := Nat.mul_le_mul_left 2 hcross
        _ = _ := by ac_rfl
    have hcomm : d * e = e * d := Nat.mul_comm d e
    have weak : d ≤ 2 * r → e ≤ 2 * s := by
      intro hx
      by_cases hy : e ≤ 2 * s
      · exact hy
      · have hleft := Nat.mul_le_mul_right e hx
        have hright := Nat.mul_lt_mul_of_pos_right (show 2 * s < e by omega) hd
        omega
    have strict : d < 2 * r → e < 2 * s := by
      intro hx
      by_cases hy : e < 2 * s
      · exact hy
      · have hleft := Nat.mul_lt_mul_of_pos_right hx he
        have hright := Nat.mul_le_mul_right d (show 2 * s ≤ e by omega)
        omega
    rw [half_even_rule a r d hr, half_even_rule a s e hs]
    split
    next hround =>
      split
      · omega
      next hn =>
        rcases hround with hgt | ⟨htie, hodd⟩
        · have := strict hgt
          omega
        · have := weak (show d ≤ 2 * r by omega)
          omega
    · split <;> omega

def rounded (q lo hi : Nat) : Nat :=
  roundParts (parts q lo hi).1 (parts q lo hi).2 (lo * hi)

theorem up_cross (q entry p t : Nat) (hep : entry ≤ p) (hpt : p ≤ t) :
    (q * (p - entry)) * (entry * t) ≤
    (q * (t - entry)) * (entry * p) := by
  have het : entry ≤ t := by omega
  have ha : (p - entry) * t + entry * t = p * t := by
    rw [← Nat.add_mul, Nat.sub_add_cancel hep]
  have hb : (t - entry) * p + entry * p = t * p := by
    rw [← Nat.add_mul, Nat.sub_add_cancel het]
  have hc : entry * p ≤ entry * t := Nat.mul_le_mul_left entry hpt
  have hd : p * t = t * p := Nat.mul_comm p t
  have h : (p - entry) * t ≤ (t - entry) * p := by omega
  calc
    _ = (q * entry) * ((p - entry) * t) := by ac_rfl
    _ ≤ (q * entry) * ((t - entry) * p) := Nat.mul_le_mul_left _ h
    _ = _ := by ac_rfl

theorem down_cross (q entry p t : Nat) (hpt : p ≤ t) (hte : t ≤ entry) :
    (q * (entry - t)) * (p * entry) ≤
    (q * (entry - p)) * (t * entry) := by
  have hpe : p ≤ entry := by omega
  have ha : (entry - t) * p + t * p = entry * p := by
    rw [← Nat.add_mul, Nat.sub_add_cancel hte]
  have hb : (entry - p) * t + p * t = entry * t := by
    rw [← Nat.add_mul, Nat.sub_add_cancel hpe]
  have hc : entry * p ≤ entry * t := Nat.mul_le_mul_left entry hpt
  have hd : p * t = t * p := Nat.mul_comm p t
  have h : (entry - t) * p ≤ (entry - p) * t := by omega
  calc
    _ = (q * entry) * ((entry - t) * p) := by ac_rfl
    _ ≤ (q * entry) * ((entry - p) * t) := Nat.mul_le_mul_left _ h
    _ = _ := by ac_rfl

theorem up_floor_mono (q entry p t : Nat) (pos : 0 < entry)
    (hep : entry ≤ p) (hpt : p ≤ t) :
    (parts q entry p).1 ≤ (parts q entry t).1 := by
  obtain ⟨hp, _⟩ := parts_exact q entry p pos hep
  obtain ⟨ht, hr⟩ := parts_exact q entry t pos (by omega)
  have hd : 0 < entry * p := Nat.mul_pos pos (by omega)
  apply floor_cross_mono (r := (parts q entry p).2) hd hr
  rw [hp, ht]
  exact up_cross q entry p t hep hpt

theorem down_floor_mono (q entry p t : Nat) (pos : 0 < p)
    (hpt : p ≤ t) (hte : t ≤ entry) :
    (parts q t entry).1 ≤ (parts q p entry).1 := by
  obtain ⟨ht, _⟩ := parts_exact q t entry (by omega) hte
  obtain ⟨hp, hr⟩ := parts_exact q p entry pos (by omega)
  have hd : 0 < t * entry := Nat.mul_pos (by omega) (by omega)
  apply floor_cross_mono (r := (parts q t entry).2) hd hr
  rw [ht, hp]
  exact down_cross q entry p t hpt hte

theorem up_round_mono (q entry p t : Nat) (pos : 0 < entry)
    (hep : entry ≤ p) (hpt : p ≤ t) :
    rounded q entry p ≤ rounded q entry t := by
  obtain ⟨hp, hrp⟩ := parts_exact q entry p pos hep
  obtain ⟨ht, hrt⟩ := parts_exact q entry t pos (by omega)
  unfold rounded
  apply round_cross_mono hrp hrt
  rw [hp, ht]
  exact up_cross q entry p t hep hpt

theorem down_round_mono (q entry p t : Nat) (pos : 0 < p)
    (hpt : p ≤ t) (hte : t ≤ entry) :
    rounded q t entry ≤ rounded q p entry := by
  obtain ⟨ht, hrt⟩ := parts_exact q t entry (by omega) hte
  obtain ⟨hp, hrp⟩ := parts_exact q p entry pos (by omega)
  unfold rounded
  apply round_cross_mono hrt hrp
  rw [ht, hp]
  exact down_cross q entry p t hpt hte

def signedPnl (q entry price : Nat) : Int :=
  if price < entry then -(rounded q price entry : Int)
  else (rounded q entry price : Int)

theorem signedPnl_mono (q entry p t : Nat)
    (entryPos : 0 < entry) (pricePos : 0 < p) (hpt : p ≤ t) :
    signedPnl q entry p ≤ signedPnl q entry t := by
  by_cases hp : p < entry
  · by_cases ht : t < entry
    · have h := down_round_mono q entry p t pricePos hpt (by omega)
      simp only [signedPnl, if_pos hp, if_pos ht]
      omega
    · simp only [signedPnl, if_pos hp, if_neg ht]
      omega
  · have ht : ¬ t < entry := by omega
    have h := up_round_mono q entry p t entryPos (by omega) hpt
    simp only [signedPnl, if_neg hp, if_neg ht]
    omega

def longPayoff (q entry total longMargin price : Nat) : Nat :=
  if price = 0 then 0 else
    SatsHedgeZero.Margin.clampLong total ((longMargin : Int) + signedPnl q entry price)

theorem longPayoff_mono (q entry total longMargin p t : Nat)
    (entryPos : 0 < entry) (hpt : p ≤ t) :
    longPayoff q entry total longMargin p ≤ longPayoff q entry total longMargin t := by
  by_cases hp : p = 0
  · simp [longPayoff, hp]
  · have ht : t ≠ 0 := by omega
    simp only [longPayoff, if_neg hp, if_neg ht]
    apply SatsHedgeZero.Margin.clampLong_monotone
    have h := signedPnl_mono q entry p t entryPos (by omega) hpt
    omega

theorem longPayoff_bounded (q entry total longMargin price : Nat) :
    longPayoff q entry total longMargin price ≤ total := by
  unfold longPayoff
  split
  · omega
  · exact SatsHedgeZero.Margin.clampLong_le _ _

end SatsHedgeZero.PayoffMonotonicity
