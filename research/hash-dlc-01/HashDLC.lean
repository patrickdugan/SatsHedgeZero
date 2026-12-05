import Mathlib

/-! HASH-DLC-01. Draft theorem source. No claim of checked compilation.
    Abstract ledger semantics; cryptographic authenticity and honest sign-once
    behavior are explicit hypotheses. -/
namespace HashDLC

structure Contract where
  a : Nat
  b : Nat
  strike : Nat
  slope : Nat
  maxPrice : Nat
  start : Nat
  expiry : Nat

def total (c : Contract) : Nat := c.a + c.b

def payoutA (c : Contract) (p : Nat) : Nat :=
  min (total c) (c.a + c.slope * (p - c.strike) - c.slope * (c.strike - p))

def payoutB (c : Contract) (p : Nat) : Nat := total c - payoutA c p

theorem payoutA_bounded (c : Contract) (p : Nat) : payoutA c p ≤ total c := by
  unfold payoutA
  exact min_le_left _ _

theorem conservation (c : Contract) (p : Nat) : payoutA c p + payoutB c p = total c := by
  have h := payoutA_bounded c p
  unfold payoutB
  omega

def settlement (c : Contract) (height price a b : Nat) (auth : Prop) : Prop :=
  c.start ≤ height ∧ height < c.expiry ∧ price ≤ c.maxPrice ∧ auth ∧
  a = payoutA c price ∧ b = payoutB c price

def refund (c : Contract) (height a b : Nat) : Prop :=
  c.expiry ≤ height ∧ a = c.a ∧ b = c.b

theorem settlement_conservation {c : Contract} {height price a b : Nat} {auth : Prop}
    (h : settlement c height price a b auth) : a + b = total c := by
  obtain ⟨_, _, _, _, ha, hb⟩ := h
  rw [ha, hb]
  exact conservation c price

theorem settlement_unique {c : Contract} {height price a b a' b' : Nat} {auth : Prop}
    (h₁ : settlement c height price a b auth)
    (h₂ : settlement c height price a' b' auth) : a = a' ∧ b = b' := by
  obtain ⟨_, _, _, _, ha, hb⟩ := h₁
  obtain ⟨_, _, _, _, ha', hb'⟩ := h₂
  exact ⟨ha.trans ha'.symm, hb.trans hb'.symm⟩

theorem settlement_refund_disjoint {c : Contract} {height price a b ra rb : Nat} {auth : Prop}
    (hs : settlement c height price a b auth) (hr : refund c height ra rb) : False := by
  have h₁ := hs.2.1
  have h₂ := hr.1
  omega

theorem refund_conservation {c : Contract} {height a b : Nat}
    (h : refund c height a b) : a + b = total c := by
  obtain ⟨_, ha, hb⟩ := h
  rw [ha, hb]
  rfl

theorem refund_available (c : Contract) (height : Nat) (h : c.expiry ≤ height) :
    refund c height c.a c.b := ⟨h, rfl, rfl⟩

-- Certificate intersection: a shared signer outside the corruption set.
theorem honest_intersection {n q f : Nat} (A B corrupt : Finset (Fin n))
    (ha : q ≤ A.card) (hb : q ≤ B.card) (hc : corrupt.card ≤ f)
    (hthreshold : n + f < 2 * q) : ∃ i, i ∈ A ∧ i ∈ B ∧ i ∉ corrupt := by
  classical
  by_contra h
  have hs : A ∩ B ⊆ corrupt := by
    intro i hi
    obtain ⟨hia, hib⟩ := Finset.mem_inter.mp hi
    by_contra hn
    exact h ⟨i, hia, hib, hn⟩
  have hi := Finset.card_le_card hs
  have hu : (A ∪ B).card ≤ n := by
    simpa using (Finset.card_le_card (Finset.subset_univ (A ∪ B)))
  have heq := Finset.card_union_add_card_inter A B
  omega

-- Authenticated certificates are represented by signer sets. Honest signers
-- attest at most one outcome per contract. The crypto-to-set reduction is external.
theorem certificate_agreement {n q f : Nat} {x y : Nat} (A B corrupt : Finset (Fin n))
    (ha : q ≤ A.card) (hb : q ≤ B.card) (hc : corrupt.card ≤ f)
    (hthreshold : n + f < 2 * q)
    (honest : ∀ i, i ∈ A → i ∈ B → i ∉ corrupt → x = y) : x = y := by
  obtain ⟨i, hia, hib, hic⟩ := honest_intersection A B corrupt ha hb hc hthreshold
  exact honest i hia hib hic

theorem quorum_feasible {n q f : Nat} (hSafe : n + f < 2*q) (hLive : q + f ≤ n) :
    3*f + 1 ≤ n := by omega

theorem canonical_quorum (f : Nat) :
    (3*f + 1) + f < 2*(2*f + 1) ∧ (2*f + 1) + f ≤ 3*f + 1 := by omega

inductive State where
  | funded | settled | refunded
  deriving DecidableEq

inductive Step : State → State → Prop where
  | settle : Step .funded .settled
  | refund : Step .funded .refunded

theorem terminal_no_step {s t : State} (h : s = .settled ∨ s = .refunded) : ¬ Step s t := by
  intro hs
  cases hs <;> simp_all

end HashDLC
