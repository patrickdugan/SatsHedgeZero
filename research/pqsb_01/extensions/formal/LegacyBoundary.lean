/-
PQSB-01D: arithmetic of the retained-signature boundary in Appendix D.3.

This file proves consequences of the boundary recurrence. It does not model
Bitcoin Script or prove that arbitrary script traces satisfy the recurrence.
The byte-level extraction theorem remains a separate obligation.
-/
import Init

namespace PQSB01

/-- Number of witness items extracted by the first `j` selectors. -/
def extracted (delta : Nat → Bool) : Nat → Nat
  | 0 => 0
  | j + 1 => extracted delta j + if delta j then 1 else 0

theorem extracted_step_mono (delta : Nat → Bool) (j : Nat) :
    extracted delta j ≤ extracted delta (j + 1) := by
  simp only [extracted]
  split <;> omega

theorem extracted_mono (delta : Nat → Bool) {j k : Nat} (hjk : j ≤ k) :
    extracted delta j ≤ extracted delta k := by
  induction k with
  | zero =>
    have : j = 0 := by omega
    subst j
    exact Nat.le_refl _
  | succ k ih =>
    by_cases h : j ≤ k
    · exact Nat.le_trans (ih h) (extracted_step_mono delta k)
    · have : j = k + 1 := by omega
      subst j
      exact Nat.le_refl _

theorem extraction_persists (delta : Nat → Bool) {j k : Nat}
    (hjk : j < k) (hj : delta j = true) : 0 < extracted delta k := by
  have hm := extracted_mono delta (j := j + 1) (k := k) (by omega)
  have hs : extracted delta (j + 1) = extracted delta j + 1 := by
    simp [extracted, hj]
  omega

/-- If every fixed index fetch stays below the retained signature, every
    extraction before the final selector is impossible. -/
theorem no_early_extraction (delta : Nat → Bool) (t : Nat)
    (ht : 0 < t)
    (index_guard : ∀ j, j < t → j + extracted delta j < t) :
    ∀ j, j + 1 < t → delta j = false := by
  intro j hj
  have hlast := index_guard (t - 1) (by omega)
  by_cases h : delta j = true
  · have hp := extraction_persists delta (k := t - 1) (by omega) h
    omega
  · cases hd : delta j with
    | false => rfl
    | true => exact False.elim (h hd)

/-- A positive distance can first cross zero only at zero or minus one:
    each selector decreases it by either one or two. -/
theorem first_crossing (d delta : Int) (hd : 0 < d)
    (hb : delta = 0 ∨ delta = 1) (hnext : d - 1 - delta ≤ 0) :
    d - 1 - delta = 0 ∨ d - 1 - delta = -1 := by
  omega

/-- The opening fetch stays below the retained boundary while the index
    fetch does, for every remaining selector count. -/
theorem opening_fetch_below (t j r : Int)
    (hremaining : j < t) (hindex : 0 < t - j - r) :
    0 < 2 * t - 1 - 2 * j - r := by
  omega

/-- The final fixed key fetch hits the retained signature if exactly one
    witness item was extracted. Offsets are measured below that signature. -/
theorem last_key_hits_boundary (t r : Int) (hr : r = 1) :
    (t - r) - (t - 1) = 0 := by omega

/-- The recurrence plus the two byte-level guard obligations exclude all
    witness extractions. The guards must be obtained from Script semantics:
    index_guard rejects overlong numeric fields; last_key_guard rejects a DER
    signature supplied as a public key. -/
theorem accepted_boundary_has_no_extraction (delta : Nat → Bool) (t : Nat)
    (index_guard : ∀ j, j < t → j + extracted delta j < t)
    (last_key_guard : extracted delta t ≠ 1) :
    ∀ j, j < t → delta j = false := by
  intro j hj
  have ht : 0 < t := by omega
  have hlast := index_guard (t - 1) (by omega)
  have hzero : extracted delta (t - 1) = 0 := by omega
  have heq : t = (t - 1) + 1 := by omega
  have hfinal : extracted delta t ≤ 1 := by
    rw [heq, extracted, hzero]
    split <;> omega
  by_cases h : delta j = true
  · have hp := extraction_persists delta hj h
    omega
  · cases hd : delta j with
    | false => rfl
    | true => exact False.elim (h hd)

-- Audit the theorem's logical dependencies separately from imported modules.
#print axioms no_early_extraction
#print axioms first_crossing
#print axioms opening_fetch_below
#print axioms accepted_boundary_has_no_extraction

end PQSB01
