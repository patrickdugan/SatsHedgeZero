import Std

/-!
One cryptographic key's device operations. The model assumes each issued
slot appears once and its authenticated local reservation cannot roll back.
These are the provisioning and storage assumptions of the implementation.
-/
namespace Shz.ShrimpsBudgets

structure Use where
  compact : Nat
  fallback : Nat

theorem sum_le_slots_mul
    (uses : List Use) (ops : Use → Nat) (perDevice : Nat)
    (each : ∀ u ∈ uses, ops u ≤ perDevice) :
    (uses.map ops).sum ≤ uses.length * perDevice := by
  induction uses with
  | nil => simp
  | cons first rest ih =>
    have front : ops first ≤ perDevice := each first (by simp)
    have tail : (rest.map ops).sum ≤ rest.length * perDevice :=
      ih (by intro u h; apply each u; simp [h])
    simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.add_mul, Nat.one_mul]
    omega

theorem compact_total
    (uses : List Use) (issued : uses.length ≤ 2^10)
    (each : ∀ u ∈ uses, u.compact ≤ 1) :
    (uses.map Use.compact).sum ≤ 2^10 := by
  have slots := sum_le_slots_mul uses Use.compact 1 each
  simpa using Nat.le_trans slots (Nat.mul_le_mul_right 1 issued)

theorem fallback_total
    (uses : List Use) (issued : uses.length ≤ 2^10)
    (each : ∀ u ∈ uses, u.fallback ≤ 2^30) :
    (uses.map Use.fallback).sum ≤ 2^40 := by
  have slots := sum_le_slots_mul uses Use.fallback (2^30) each
  exact Nat.le_trans slots (Nat.mul_le_mul_right (2^30) issued)

end Shz.ShrimpsBudgets
