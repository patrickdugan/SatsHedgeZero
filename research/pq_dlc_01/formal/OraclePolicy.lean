import Std

/-!
PQ-DLC-01 formal checks: quorum intersection, immutable settlement choice, and value conservation.

Scope: finite state-machine and combinatorial model conditional on a trusted Bitcoin Core adapter,
trusted SLH-DSA signature verifier, trusted script/template validator, and an independently retained
monotone custody fence. This file makes NO cryptographic proof claim for SLH-DSA, HASH160, ECDSA,
or PQSB puzzle security.
-/

namespace PqDlc01

/-! ## Part 1: 3-of-4 Oracle Quorum Intersection and 1-Fault Availability -/

abbrev OracleSet := Fin 4 → Bool

def card (S : OracleSet) : Nat :=
  (List.finRange 4).countP S

def IsQuorum (Q : OracleSet) : Prop :=
  3 ≤ card Q

def Inter (Q₁ Q₂ : OracleSet) : OracleSet :=
  fun i => Q₁ i && Q₂ i

def Union (Q₁ Q₂ : OracleSet) : OracleSet :=
  fun i => Q₁ i || Q₂ i

private theorem countP_add_inter_union (p q : Fin 4 → Bool) :
    ∀ l : List (Fin 4),
      l.countP p + l.countP q =
        l.countP (fun i => p i && q i) + l.countP (fun i => p i || q i)
  | [] => rfl
  | x :: xs => by
      have ih := countP_add_inter_union p q xs
      cases hp : p x <;> cases hq : q x <;> simp [List.countP_cons, hp, hq] <;> omega

private theorem countP_le_length (p : Fin 4 → Bool) (l : List (Fin 4)) :
    l.countP p ≤ l.length :=
  List.countP_le_length

theorem card_inter_add_union (Q₁ Q₂ : OracleSet) :
    card Q₁ + card Q₂ = card (Inter Q₁ Q₂) + card (Union Q₁ Q₂) :=
  countP_add_inter_union Q₁ Q₂ (List.finRange 4)

theorem card_le_four (S : OracleSet) : card S ≤ 4 := by
  have h := countP_le_length S (List.finRange 4)
  simpa [card] using h

theorem quorum_intersection_ge_two {Q₁ Q₂ : OracleSet}
    (h₁ : IsQuorum Q₁) (h₂ : IsQuorum Q₂) :
    2 ≤ card (Inter Q₁ Q₂) := by
  have hsum := card_inter_add_union Q₁ Q₂
  have hu := card_le_four (Union Q₁ Q₂)
  unfold IsQuorum at h₁ h₂
  omega

private theorem exists_ne_of_countP_ge_two (p : Fin 4 → Bool) (bad : Fin 4)
    (l : List (Fin 4)) (hnodup : l.Nodup) (hge : 2 ≤ l.countP p) :
    ∃ i ∈ l, i ≠ bad ∧ p i = true := by
  induction l with
  | nil => simp at hge
  | cons x xs ih =>
      rw [List.nodup_cons] at hnodup
      obtain ⟨hx_not_mem, hxs_nodup⟩ := hnodup
      cases hp : p x with
      | false =>
          simp [List.countP_cons, hp] at hge
          obtain ⟨i, hi_mem, hi_ne, hi_p⟩ := ih hxs_nodup hge
          exact ⟨i, List.mem_cons_of_mem x hi_mem, hi_ne, hi_p⟩
      | true =>
          by_cases hxb : x = bad
          · subst hxb
            rw [List.countP_cons, if_pos hp] at hge
            have hpos : 0 < xs.countP p := by omega
            obtain ⟨i, hi_mem, hi_p⟩ := List.countP_pos_iff.mp hpos
            have hi_ne : i ≠ x := fun h => hx_not_mem (h ▸ hi_mem)
            exact ⟨i, List.mem_cons_of_mem x hi_mem, hi_ne, hi_p⟩
          · exact ⟨x, List.mem_cons_self .., hxb, hp⟩

private theorem finRange_four_nodup : (List.finRange 4).Nodup := by
  decide

theorem quorum_intersection_has_honest {Q₁ Q₂ : OracleSet}
    (h₁ : IsQuorum Q₁) (h₂ : IsQuorum Q₂) (faulty : Fin 4) :
    ∃ i : Fin 4, i ≠ faulty ∧ Q₁ i = true ∧ Q₂ i = true := by
  have hge := quorum_intersection_ge_two h₁ h₂
  obtain ⟨i, _, hne, hinter⟩ :=
    exists_ne_of_countP_ge_two (Inter Q₁ Q₂) faulty (List.finRange 4) finRange_four_nodup hge
  simp [Inter, Bool.and_eq_true] at hinter
  exact ⟨i, hne, hinter.1, hinter.2⟩

theorem quorum_available_with_one_offline (offline : Fin 4) :
    ∃ Q : OracleSet, IsQuorum Q ∧ Q offline = false := by
  refine ⟨fun i => decide (i ≠ offline), ?_, by simp⟩
  rcases offline with ⟨v, hv⟩
  match v with
  | 0 | 1 | 2 | 3 => simp [IsQuorum, card]; clear hv; decide
  | _ + 4 => omega

/-! ## Part 2: Contract Terms, Outcome Distinctness, Windows, and Conservation -/

inductive Outcome where
  | A
  | B
  | refund
  deriving DecidableEq, Repr

structure PayoutRow where
  payoutA : Nat
  payoutB : Nat
  deriving DecidableEq, Repr

structure Contract where
  pool : Nat
  input : Nat
  fee : Nat
  maturity : Nat
  expiry : Nat
  scriptA : Nat
  scriptB : Nat
  payout : Outcome → PayoutRow

def ConservedRow (c : Contract) (o : Outcome) : Prop :=
  (c.payout o).payoutA + (c.payout o).payoutB + c.fee = c.input

def ValidContract (c : Contract) : Prop :=
  0 < c.fee ∧ c.fee < c.input ∧
  0 < c.maturity ∧ c.maturity < c.expiry ∧
  c.scriptA ≠ c.scriptB ∧
  (∀ o : Outcome, 1000 ≤ (c.payout o).payoutA ∧ 1000 ≤ (c.payout o).payoutB ∧ ConservedRow c o) ∧
  (∀ o₁ o₂ : Outcome, c.payout o₁ = c.payout o₂ → o₁ = o₂)

def exampleContract : Contract where
  pool := 1
  input := 100000
  fee := 2500
  maturity := 200
  expiry := 220
  scriptA := 6
  scriptB := 7
  payout
    | .A => ⟨90000, 7500⟩
    | .B => ⟨7500, 90000⟩
    | .refund => ⟨48750, 48750⟩

theorem example_contract_valid : ValidContract exampleContract := by
  refine ⟨by decide, by decide, by decide, by decide, by decide, ?_, ?_⟩
  · intro o
    cases o <;> simp [exampleContract, ConservedRow]
  · intro o₁ o₂ h
    cases o₁ <;> cases o₂ <;> simp [exampleContract] at h <;> rfl

def AdmissibleHeight (c : Contract) (o : Outcome) (h : Nat) : Prop :=
  match o with
  | .refund => c.expiry ≤ h
  | .A | .B => c.maturity ≤ h ∧ h < c.expiry

def templateLocktime (c : Contract) (o : Outcome) : Nat :=
  match o with
  | .refund => c.expiry
  | .A | .B => c.maturity

theorem settlement_refund_windows_disjoint (c : Contract) (o : Outcome) (h : Nat)
    (hne : o ≠ .refund) (hs : AdmissibleHeight c o h) :
    ¬ AdmissibleHeight c .refund h := by
  cases o with
  | refund => exact (hne rfl).elim
  | A =>
      simp [AdmissibleHeight] at hs ⊢
      omega
  | B =>
      simp [AdmissibleHeight] at hs ⊢
      omega

theorem admissible_height_satisfies_locktime (c : Contract) (o : Outcome) (h : Nat)
    (ha : AdmissibleHeight c o h) :
    templateLocktime c o ≤ h := by
  cases o <;> simp [AdmissibleHeight, templateLocktime] at ha ⊢ <;> omega

/-! ### Oracle Certificate Agreement Under At Most One Equivocator -/

def ValidCert (signed : Fin 4 → Outcome → Prop) (Q : OracleSet) (o : Outcome) : Prop :=
  o ≠ .refund ∧ IsQuorum Q ∧ ∀ i : Fin 4, Q i = true → signed i o

theorem no_conflicting_valid_certificates
    (signed : Fin 4 → Outcome → Prop)
    (faulty : Fin 4)
    (honest_unique : ∀ i : Fin 4, i ≠ faulty → ∀ o₁ o₂ : Outcome, signed i o₁ → signed i o₂ → o₁ = o₂)
    {Q₁ Q₂ : OracleSet} {o₁ o₂ : Outcome}
    (hc₁ : ValidCert signed Q₁ o₁) (hc₂ : ValidCert signed Q₂ o₂) :
    o₁ = o₂ := by
  obtain ⟨_, hq₁, hs₁⟩ := hc₁
  obtain ⟨_, hq₂, hs₂⟩ := hc₂
  obtain ⟨i, hne, hi₁, hi₂⟩ := quorum_intersection_has_honest hq₁ hq₂ faulty
  exact honest_unique i hne o₁ o₂ (hs₁ i hi₁) (hs₂ i hi₂)

/-! ## Part 3: Custody Fence State Machine, Immutable Choice, Reorg Replay, Crash Burn & Conservation -/

structure Decision where
  outcome : Outcome
  templateId : Nat
  payoutA : Nat
  payoutB : Nat
  fee : Nat
  input : Nat
  deriving DecidableEq, Repr

def DecisionConserved (d : Decision) : Prop :=
  d.payoutA + d.payoutB + d.fee = d.input

def MatchesContract (c : Contract) (d : Decision) : Prop :=
  d.payoutA = (c.payout d.outcome).payoutA ∧
  d.payoutB = (c.payout d.outcome).payoutB ∧
  d.fee = c.fee ∧
  d.input = c.input

theorem matches_contract_conserved {c : Contract} {d : Decision}
    (hv : ValidContract c) (hm : MatchesContract c d) :
    DecisionConserved d := by
  obtain ⟨_, _, _, _, _, hrows, _⟩ := hv
  obtain ⟨_, _, hcons⟩ := hrows d.outcome
  obtain ⟨ha, hb, hf, hi⟩ := hm
  unfold DecisionConserved ConservedRow at *
  omega

structure Artifact where
  decision : Decision
  txBytesId : Nat
  adapterVerified : Bool
  deriving DecidableEq, Repr

structure State where
  claim : Option Decision := none
  artifact : Option Artifact := none
  exposed : Bool := false
  confirmed : Bool := false

inductive Step (c : Contract) (signed : Fin 4 → Outcome → Prop) : State → State → Prop
  | claimSettlement {s d Q h} :
      s.claim = none →
      ValidContract c →
      AdmissibleHeight c d.outcome h →
      ValidCert signed Q d.outcome →
      MatchesContract c d →
      Step c signed s { s with claim := some d }
  | claimRefund {s d h} :
      s.claim = none →
      ValidContract c →
      d.outcome = .refund →
      AdmissibleHeight c .refund h →
      MatchesContract c d →
      Step c signed s { s with claim := some d }
  | cache {s a} :
      s.claim = some a.decision →
      s.artifact = none →
      a.adapterVerified = true →
      Step c signed s { s with artifact := some a }
  | release {s a} :
      s.artifact = some a →
      Step c signed s { s with exposed := true }
  | confirm {s} :
      s.exposed = true →
      Step c signed s { s with confirmed := true }
  | reorg {s} :
      Step c signed s { s with confirmed := false }
  | replay {s a} :
      s.exposed = true →
      s.artifact = some a →
      Step c signed s s

inductive Trace (c : Contract) (signed : Fin 4 → Outcome → Prop) : State → State → Prop
  | refl (s) : Trace c signed s s
  | next {s t u} : Trace c signed s t → Step c signed t u → Trace c signed s u

theorem claim_preserved {c signed s t d}
    (step : Step c signed s t) (claimed : s.claim = some d) :
    t.claim = some d := by
  cases step <;> simp_all

theorem trace_claim {c signed s t d}
    (history : Trace c signed s t) (claimed : s.claim = some d) :
    t.claim = some d := by
  induction history with
  | refl => exact claimed
  | next _ step ih => exact claim_preserved step ih

theorem immutable_settlement_choice {c signed s t d₁ d₂}
    (history : Trace c signed s t) (first : s.claim = some d₁) (later : t.claim = some d₂) :
    d₁ = d₂ :=
  Option.some.inj ((trace_claim history first).symm.trans later)

theorem immutable_outcome_and_payouts {c signed s t d₁ d₂}
    (history : Trace c signed s t) (first : s.claim = some d₁) (later : t.claim = some d₂) :
    d₁.outcome = d₂.outcome ∧ d₁.payoutA = d₂.payoutA ∧ d₁.payoutB = d₂.payoutB ∧ d₁.fee = d₂.fee := by
  have h := immutable_settlement_choice history first later
  subst h
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem artifact_preserved {c signed s t a}
    (step : Step c signed s t) (cached : s.artifact = some a) :
    t.artifact = some a := by
  cases step <;> simp_all

theorem trace_artifact {c signed s t a}
    (history : Trace c signed s t) (cached : s.artifact = some a) :
    t.artifact = some a := by
  induction history with
  | refl => exact cached
  | next _ step ih => exact artifact_preserved step ih

theorem at_most_one_distinct_artifact {c signed s t a b}
    (history : Trace c signed s t) (cached : s.artifact = some a) (later : t.artifact = some b) :
    a = b :=
  Option.some.inj ((trace_artifact history cached).symm.trans later)

theorem identical_replay_bytes {c signed s t a b}
    (history : Trace c signed s t) (cached : s.artifact = some a) (later : t.artifact = some b) :
    a.txBytesId = b.txBytesId :=
  congrArg Artifact.txBytesId (at_most_one_distinct_artifact history cached later)

theorem reorg_keeps_fence (s : State) :
    ({ s with confirmed := false } : State).claim = s.claim ∧
    ({ s with confirmed := false } : State).artifact = s.artifact :=
  ⟨rfl, rfl⟩

theorem crash_after_claim_blocks_alternative_decision {c signed s t d d'}
    (history : Trace c signed s t)
    (claimed : s.claim = some d)
    (hne : d' ≠ d) :
    t.claim ≠ some d' := by
  have h := trace_claim history claimed
  intro heq
  rw [h] at heq
  exact hne (Option.some.inj heq).symm

theorem crash_without_artifact_cannot_release {c signed s t}
    (no_art : s.artifact = none)
    (not_exposed : s.exposed = false)
    (step : Step c signed s t) :
    t.exposed = false := by
  cases step <;> simp_all

def Invariant (c : Contract) (s : State) : Prop :=
  (∀ d, s.claim = some d → MatchesContract c d ∧ DecisionConserved d) ∧
  (∀ a, s.artifact = some a → s.claim = some a.decision ∧ a.adapterVerified = true) ∧
  (s.exposed = true → ∃ a, s.artifact = some a)

theorem initial_invariant (c : Contract) : Invariant c ({} : State) := by
  simp [Invariant]

theorem invariant_step {c signed s t} (step : Step c signed s t) (inv : Invariant c s) :
    Invariant c t := by
  obtain ⟨hc, ha, he⟩ := inv
  cases step with
  | claimSettlement hnone hv _ _ hm =>
      refine ⟨?_, ?_, ?_⟩
      · intro d hd
        cases Option.some.inj hd
        exact ⟨hm, matches_contract_conserved hv hm⟩
      · intro a ha'
        have ⟨hcl, _⟩ := ha a ha'
        rw [hnone] at hcl
        cases hcl
      · exact he
  | claimRefund hnone hv _ _ hm =>
      refine ⟨?_, ?_, ?_⟩
      · intro d hd
        cases Option.some.inj hd
        exact ⟨hm, matches_contract_conserved hv hm⟩
      · intro a ha'
        have ⟨hcl, _⟩ := ha a ha'
        rw [hnone] at hcl
        cases hcl
      · exact he
  | cache hcl hnone hva =>
      refine ⟨hc, ?_, ?_⟩
      · intro a ha'
        cases Option.some.inj ha'
        exact ⟨hcl, hva⟩
      · intro hexp
        obtain ⟨a', ha'⟩ := he hexp
        rw [hnone] at ha'
        cases ha'
  | release ha' =>
      refine ⟨hc, ha, ?_⟩
      intro _
      exact ⟨_, ha'⟩
  | confirm _ => exact ⟨hc, ha, he⟩
  | reorg => exact ⟨hc, ha, he⟩
  | replay _ _ => exact ⟨hc, ha, he⟩

theorem invariant_reachable {c signed s t}
    (history : Trace c signed s t) (inv : Invariant c s) :
    Invariant c t := by
  induction history with
  | refl => exact inv
  | next _ step ih => exact invariant_step step ih

theorem cached_artifact_verified_and_conserved {c signed s a}
    (history : Trace c signed ({} : State) s)
    (cached : s.artifact = some a) :
    s.claim = some a.decision ∧ a.adapterVerified = true ∧
    MatchesContract c a.decision ∧ DecisionConserved a.decision := by
  obtain ⟨hc, ha, _⟩ := invariant_reachable history (initial_invariant c)
  have ⟨hcl, hva⟩ := ha a cached
  have ⟨hm, hcons⟩ := hc a.decision hcl
  exact ⟨hcl, hva, hm, hcons⟩

theorem exposed_artifact_verified_and_conserved {c signed s}
    (history : Trace c signed ({} : State) s)
    (released : s.exposed = true) :
    ∃ a, s.artifact = some a ∧ a.adapterVerified = true ∧
      MatchesContract c a.decision ∧ DecisionConserved a.decision := by
  obtain ⟨_, _, he⟩ := invariant_reachable history (initial_invariant c)
  obtain ⟨a, ha⟩ := he released
  have ⟨_, hva, hm, hcons⟩ := cached_artifact_verified_and_conserved history ha
  exact ⟨a, ha, hva, hm, hcons⟩

#print axioms quorum_intersection_ge_two
#print axioms quorum_intersection_has_honest
#print axioms quorum_available_with_one_offline
#print axioms no_conflicting_valid_certificates
#print axioms example_contract_valid
#print axioms settlement_refund_windows_disjoint
#print axioms admissible_height_satisfies_locktime
#print axioms immutable_settlement_choice
#print axioms immutable_outcome_and_payouts
#print axioms at_most_one_distinct_artifact
#print axioms identical_replay_bytes
#print axioms reorg_keeps_fence
#print axioms crash_after_claim_blocks_alternative_decision
#print axioms crash_without_artifact_cannot_release
#print axioms cached_artifact_verified_and_conserved
#print axioms exposed_artifact_verified_and_conserved

end PqDlc01
