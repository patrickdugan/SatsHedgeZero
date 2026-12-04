import Std

/-!
An abstract model for one raw SHRINCS key and two authenticated replicas.
The watermark is the number of consumed positions, including reservations
interrupted before signing. The model assumes that at least one replica
retains each completed reservation and abstracts authentication and I/O.
-/
namespace Shz.ShrincsReservations

structure Replicas where
  primary : Nat
  secondary : Nat

def recover (state : Replicas) : Nat :=
  max state.primary state.secondary

def writePrimary (state : Replicas) : Replicas :=
  { state with primary := recover state + 1 }

def writeBoth (state : Replicas) : Replicas :=
  let next := recover state + 1
  ⟨next, next⟩

def nextSlot (state : Replicas) (budget : Nat) : Option Nat :=
  if recover state < budget then some (recover state) else none

theorem interrupted_reservation_consumes_slot (state : Replicas) :
    recover (writePrimary state) = recover state + 1 := by
  change max (recover state + 1) state.secondary = recover state + 1
  apply Nat.max_eq_left
  have h : state.secondary ≤ recover state := Nat.le_max_right _ _
  omega

theorem one_retained_replica_prevents_reuse (state recovered : Replicas)
    (retained :
      (writeBoth state).primary ≤ recovered.primary ∨
      (writeBoth state).secondary ≤ recovered.secondary) :
    recover state < recover recovered := by
  have left : recovered.primary ≤ recover recovered := Nat.le_max_left _ _
  have right : recovered.secondary ≤ recover recovered := Nat.le_max_right _ _
  rcases retained with h | h
  · change recover state + 1 ≤ recovered.primary at h
    omega
  · change recover state + 1 ≤ recovered.secondary at h
    omega

theorem exhausted_never_returns_a_slot (state : Replicas) (budget : Nat)
    (exhausted : budget ≤ recover state) :
    nextSlot state budget = none := by
  unfold nextSlot
  simp [Nat.not_lt_of_ge exhausted]

end Shz.ShrincsReservations
