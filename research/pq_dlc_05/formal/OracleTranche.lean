/-
  PQ-DLC-05: Formal Verification of Binary Oracle-Tranche Conservation,
  3-of-4 Quorum Intersection & Anti-Equivocation, and Phase 3 Immediate Recovery
  One-Disclosure Lifecycle Invariants.

  Toolchain: leanprover/lean4:v4.19.0 (zero sorryAx, standard Lean kernel axioms only).

  Explicit Assumptions & Scope:
    - Part 1 proves exact natural-number conservation for binary beneficiary-held risk tranches.
    - Part 2 proves 3-of-4 quorum intersection (>= 2), mutual exclusion of opposing outcome
      quorums under <= 1 equivocator (assuming honest independent oracle anti-equivocation),
      availability under 1 offline oracle, and a negative counterexample for 2 equivocators.
    - Part 3 proves conditional lifecycle invariants assuming exclusive per-trader PQSB pool
      custody (no trusted settlement service) and durable local one-disclosure fences.
    - Cryptographic security (PQSB, SHA-256 preimage resistance, ECDSA) and real-world
      mempool/chain liveness are NOT proved here and remain separate assumptions.
-/

namespace PqDlc05

-- ============================================================================
-- Part 1: Binary Tranche Conservation
-- ============================================================================

structure TrancheTerms where
  a : Nat
  b : Nat
  feeA : Nat
  feeB : Nat
  gainA : Nat
  gainB : Nat
  deriving DecidableEq, Repr

def TrancheTerms.Valid (t : TrancheTerms) : Prop :=
  0 < t.feeA ∧ t.feeA < t.a ∧
  0 < t.feeB ∧ t.feeB < t.b ∧
  0 < t.gainA ∧ t.gainA ≤ t.b - t.feeB ∧
  0 < t.gainB ∧ t.gainB ≤ t.a - t.feeA

def TrancheTerms.riskA (t : TrancheTerms) : Nat := t.gainB + t.feeA
def TrancheTerms.riskB (t : TrancheTerms) : Nat := t.gainA + t.feeB
def TrancheTerms.retainedA (t : TrancheTerms) : Nat := t.a - t.riskA
def TrancheTerms.retainedB (t : TrancheTerms) : Nat := t.b - t.riskB

/-- Outcome A: A keeps retainedA + refunds riskA (net gainB) + claims riskB (net gainA); B keeps retainedB. -/
def TrancheTerms.outcomeA_A (t : TrancheTerms) : Nat := t.retainedA + t.gainB + t.gainA
def TrancheTerms.outcomeA_B (t : TrancheTerms) : Nat := t.retainedB

/-- Outcome B: B keeps retainedB + refunds riskB (net gainA) + claims riskA (net gainB); A keeps retainedA. -/
def TrancheTerms.outcomeB_A (t : TrancheTerms) : Nat := t.retainedA
def TrancheTerms.outcomeB_B (t : TrancheTerms) : Nat := t.retainedB + t.gainA + t.gainB

/-- Neutral / Oracle outage: each owner independently refunds their own risk tranche. -/
def TrancheTerms.neutral_A (t : TrancheTerms) : Nat := t.retainedA + t.gainB
def TrancheTerms.neutral_B (t : TrancheTerms) : Nat := t.retainedB + t.gainA

theorem tranche_risk_plus_retained_a (t : TrancheTerms) (hv : t.Valid) :
    t.riskA + t.retainedA = t.a := by
  unfold TrancheTerms.Valid TrancheTerms.retainedA TrancheTerms.riskA at *
  omega

theorem tranche_risk_plus_retained_b (t : TrancheTerms) (hv : t.Valid) :
    t.riskB + t.retainedB = t.b := by
  unfold TrancheTerms.Valid TrancheTerms.retainedB TrancheTerms.riskB at *
  omega

theorem tranche_outcome_a_conservation (t : TrancheTerms) (hv : t.Valid) :
    t.outcomeA_A + t.outcomeA_B + t.feeA + t.feeB = t.a + t.b ∧
    t.outcomeA_A = (t.a - t.feeA) + t.gainA := by
  unfold TrancheTerms.Valid TrancheTerms.outcomeA_A TrancheTerms.outcomeA_B
         TrancheTerms.retainedA TrancheTerms.retainedB TrancheTerms.riskA TrancheTerms.riskB at *
  omega

theorem tranche_outcome_b_conservation (t : TrancheTerms) (hv : t.Valid) :
    t.outcomeB_A + t.outcomeB_B + t.feeA + t.feeB = t.a + t.b ∧
    t.outcomeB_B = (t.b - t.feeB) + t.gainB := by
  unfold TrancheTerms.Valid TrancheTerms.outcomeB_A TrancheTerms.outcomeB_B
         TrancheTerms.retainedA TrancheTerms.retainedB TrancheTerms.riskA TrancheTerms.riskB at *
  omega

theorem tranche_neutral_conservation (t : TrancheTerms) (hv : t.Valid) :
    t.neutral_A + t.neutral_B + t.feeA + t.feeB = t.a + t.b ∧
    t.neutral_A = t.a - t.feeA ∧
    t.neutral_B = t.b - t.feeB := by
  unfold TrancheTerms.Valid TrancheTerms.neutral_A TrancheTerms.neutral_B
         TrancheTerms.retainedA TrancheTerms.retainedB TrancheTerms.riskA TrancheTerms.riskB at *
  omega

def exampleTranche : TrancheTerms := ⟨50000, 50000, 1250, 1250, 41250, 41250⟩

theorem example_50k_tranche_verified :
    exampleTranche.Valid ∧
    exampleTranche.riskA = 42500 ∧
    exampleTranche.riskB = 42500 ∧
    exampleTranche.retainedA = 7500 ∧
    exampleTranche.retainedB = 7500 ∧
    exampleTranche.outcomeA_A = 90000 ∧
    exampleTranche.outcomeA_B = 7500 ∧
    exampleTranche.outcomeB_A = 7500 ∧
    exampleTranche.outcomeB_B = 90000 ∧
    exampleTranche.neutral_A = 48750 ∧
    exampleTranche.neutral_B = 48750 := by
  refine ⟨?_, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  simp [TrancheTerms.Valid, exampleTranche]

-- ============================================================================
-- Part 2: 3-of-4 Oracle Quorum Intersection & Anti-Equivocation
-- ============================================================================

structure OracleMask where
  o0 : Bool
  o1 : Bool
  o2 : Bool
  o3 : Bool
  deriving DecidableEq, Repr

def b2n (b : Bool) : Nat := if b then 1 else 0

def OracleMask.count (m : OracleMask) : Nat :=
  b2n m.o0 + b2n m.o1 + b2n m.o2 + b2n m.o3

def OracleMask.inter (m1 m2 : OracleMask) : OracleMask :=
  ⟨m1.o0 && m2.o0, m1.o1 && m2.o1, m1.o2 && m2.o2, m1.o3 && m2.o3⟩

def OracleMask.get (m : OracleMask) (i : Fin 4) : Bool :=
  match i with
  | ⟨0, _⟩ => m.o0
  | ⟨1, _⟩ => m.o1
  | ⟨2, _⟩ => m.o2
  | ⟨3, _⟩ => m.o3

/-- Theorem 7: Any two 3-of-4 oracle quorums intersect in at least 2 oracles. -/
theorem quorum_intersection_ge_two (q1 q2 : OracleMask)
    (h1 : q1.count ≥ 3) (h2 : q2.count ≥ 3) :
    (q1.inter q2).count ≥ 2 := by
  rcases q1 with ⟨a0, a1, a2, a3⟩
  rcases q2 with ⟨b0, b1, b2, b3⟩
  cases a0 <;> cases a1 <;> cases a2 <;> cases a3 <;>
  cases b0 <;> cases b1 <;> cases b2 <;> cases b3 <;>
  simp_all [OracleMask.count, OracleMask.inter, b2n]

/-- Theorem 8: Assuming honest independent oracle anti-equivocation on all oracles except at most
    one faulty oracle `f`, two opposing 3-of-4 outcome quorums CANNOT both be released. -/
theorem honest_quorum_excludes_conflicting_release (relA relB : OracleMask) (faulty : Fin 4)
    (hHonest : ∀ i : Fin 4, i ≠ faulty → ¬ (relA.get i = true ∧ relB.get i = true)) :
    ¬ (relA.count ≥ 3 ∧ relB.count ≥ 3) := by
  rintro ⟨hA, hB⟩
  have hInter := quorum_intersection_ge_two relA relB hA hB
  rcases relA with ⟨a0, a1, a2, a3⟩
  rcases relB with ⟨b0, b1, b2, b3⟩
  have h0 := hHonest ⟨0, by decide⟩
  have h1 := hHonest ⟨1, by decide⟩
  have h2 := hHonest ⟨2, by decide⟩
  have h3 := hHonest ⟨3, by decide⟩
  rcases faulty with ⟨fv, hfv⟩
  match fv, hfv with
  | 0, _ =>
    cases a0 <;> cases a1 <;> cases a2 <;> cases a3 <;>
    cases b0 <;> cases b1 <;> cases b2 <;> cases b3 <;>
    simp_all [OracleMask.count, OracleMask.inter, OracleMask.get, b2n]
  | 1, _ =>
    cases a0 <;> cases a1 <;> cases a2 <;> cases a3 <;>
    cases b0 <;> cases b1 <;> cases b2 <;> cases b3 <;>
    simp_all [OracleMask.count, OracleMask.inter, OracleMask.get, b2n]
  | 2, _ =>
    cases a0 <;> cases a1 <;> cases a2 <;> cases a3 <;>
    cases b0 <;> cases b1 <;> cases b2 <;> cases b3 <;>
    simp_all [OracleMask.count, OracleMask.inter, OracleMask.get, b2n]
  | 3, _ =>
    cases a0 <;> cases a1 <;> cases a2 <;> cases a3 <;>
    cases b0 <;> cases b1 <;> cases b2 <;> cases b3 <;>
    simp_all [OracleMask.count, OracleMask.inter, OracleMask.get, b2n]

/-- Theorem 9: Liveness under 1 offline oracle — the remaining 3 honest oracles still form a 3-of-4 quorum. -/
theorem quorum_available_with_one_offline (offline : Fin 4) :
    ∃ q : OracleMask, q.count = 3 ∧ q.get offline = false := by
  rcases offline with ⟨ov, hov⟩
  match ov, hov with
  | 0, _ => exact ⟨⟨false, true, true, true⟩, rfl, rfl⟩
  | 1, _ => exact ⟨⟨true, false, true, true⟩, rfl, rfl⟩
  | 2, _ => exact ⟨⟨true, true, false, true⟩, rfl, rfl⟩
  | 3, _ => exact ⟨⟨true, true, true, false⟩, rfl, rfl⟩

/-- Theorem 10 (Negative Counterexample): With 2 faulty equivocating oracles (indices 1 & 2),
    opposing 3-of-4 outcome quorums CAN both be released even though oracles 0 and 3 remain honest. -/
theorem two_equivocators_break_exclusivity :
    ∃ relA relB : OracleMask,
      (∀ i : Fin 4, i ≠ ⟨1, by decide⟩ → i ≠ ⟨2, by decide⟩ → ¬ (relA.get i = true ∧ relB.get i = true)) ∧
      relA.count ≥ 3 ∧ relB.count ≥ 3 := by
  refine ⟨⟨true, true, true, false⟩, ⟨false, true, true, true⟩, ?_, by decide, by decide⟩
  intro i h1 h2
  rcases i with ⟨iv, hiv⟩
  match iv, hiv with
  | 0, _ => simp [OracleMask.get]
  | 1, _ => exact absurd rfl h1
  | 2, _ => exact absurd rfl h2
  | 3, _ => simp [OracleMask.get]

-- ============================================================================
-- Part 3: Conditional Beneficiary-Held + Phase 3 Immediate Recovery Lifecycle
-- ============================================================================

inductive TrancheUtxo where
  | open_
  | beneficiaryClaimed
  | ownerRecovered
  | ownerRefunded
  deriving DecidableEq, Repr

inductive OwnerSpendKind where
  | immediateRecovery
  | timelockedRefund
  deriving DecidableEq, Repr

structure OwnerPoolArtifact where
  kind : OwnerSpendKind
  txId : Nat
  deriving DecidableEq, Repr

structure SettlePoolArtifact where
  txId : Nat
  deriving DecidableEq, Repr

/-- Conditional state machine assuming exclusive per-trader pool ownership (NO central service)
    and honest oracle release (`¬ (quorumA = true ∧ quorumB = true)`). -/
structure TrancheState where
  expired : Bool := false
  quorumA : Bool := false  -- 3-of-4 H_A released
  quorumB : Bool := false  -- 3-of-4 H_B released
  -- Trader A's two local independent fences (A owns Vault A owner pool + Vault B settle pool)
  fenceOwnA : Option OwnerPoolArtifact := none
  fenceSettleA_on_RB : Option SettlePoolArtifact := none
  -- Trader B's two local independent fences (B owns Vault B owner pool + Vault A settle pool)
  fenceOwnB : Option OwnerPoolArtifact := none
  fenceSettleB_on_RA : Option SettlePoolArtifact := none
  utxoA : TrancheUtxo := .open_
  utxoB : TrancheUtxo := .open_
  deriving DecidableEq, Repr

inductive TStep : TrancheState → TrancheState → Prop where
  | expire {s : TrancheState} :
      s.expired = false →
      TStep s { s with expired := true }
  | releaseQuorumA {s : TrancheState} :
      s.quorumA = false → s.quorumB = false →
      TStep s { s with quorumA := true }
  | releaseQuorumB {s : TrancheState} :
      s.quorumA = false → s.quorumB = false →
      TStep s { s with quorumB := true }
  -- Beneficiary A claims R_B using H_A + A's opposing settlement pool
  | settleA_claims_RB {s : TrancheState} (txId : Nat) :
      s.quorumA = true →
      s.utxoB = .open_ →
      (s.fenceSettleA_on_RB = none ∨ s.fenceSettleA_on_RB = some ⟨txId⟩) →
      TStep s { s with fenceSettleA_on_RB := some ⟨txId⟩, utxoB := .beneficiaryClaimed }
  -- Beneficiary B claims R_A using H_B + B's opposing settlement pool
  | settleB_claims_RA {s : TrancheState} (txId : Nat) :
      s.quorumB = true →
      s.utxoA = .open_ →
      (s.fenceSettleB_on_RA = none ∨ s.fenceSettleB_on_RA = some ⟨txId⟩) →
      TStep s { s with fenceSettleB_on_RA := some ⟨txId⟩, utxoA := .beneficiaryClaimed }
  -- Phase 3 Immediate Recovery: Owner A recovers R_A immediately upon H_A using shared own_owner_pool!
  | immediateRecoverA {s : TrancheState} (txId : Nat) :
      s.quorumA = true →
      s.utxoA = .open_ →
      (s.fenceOwnA = none ∨ s.fenceOwnA = some ⟨.immediateRecovery, txId⟩) →
      TStep s { s with fenceOwnA := some ⟨.immediateRecovery, txId⟩, utxoA := .ownerRecovered }
  -- Phase 3 Immediate Recovery: Owner B recovers R_B immediately upon H_B using shared own_owner_pool!
  | immediateRecoverB {s : TrancheState} (txId : Nat) :
      s.quorumB = true →
      s.utxoB = .open_ →
      (s.fenceOwnB = none ∨ s.fenceOwnB = some ⟨.immediateRecovery, txId⟩) →
      TStep s { s with fenceOwnB := some ⟨.immediateRecovery, txId⟩, utxoB := .ownerRecovered }
  -- Timelocked owner refund after expiry (uses the SAME local own_owner_pool fence as immediate recovery!)
  | refundA {s : TrancheState} (txId : Nat) :
      s.expired = true →
      s.utxoA = .open_ →
      (s.fenceOwnA = none ∨ s.fenceOwnA = some ⟨.timelockedRefund, txId⟩) →
      TStep s { s with fenceOwnA := some ⟨.timelockedRefund, txId⟩, utxoA := .ownerRefunded }
  | refundB {s : TrancheState} (txId : Nat) :
      s.expired = true →
      s.utxoB = .open_ →
      (s.fenceOwnB = none ∨ s.fenceOwnB = some ⟨.timelockedRefund, txId⟩) →
      TStep s { s with fenceOwnB := some ⟨.timelockedRefund, txId⟩, utxoB := .ownerRefunded }
  -- Chain reorg reopens UTXOs without altering any local trader fence or oracle release
  | reorg {s : TrancheState} (reopenA reopenB : Bool) :
      TStep s { s with
        utxoA := if reopenA then .open_ else s.utxoA
        utxoB := if reopenB then .open_ else s.utxoB }

inductive TReachable : TrancheState → TrancheState → Prop where
  | refl (s : TrancheState) : TReachable s s
  | tail {s t u : TrancheState} : TReachable s t → TStep t u → TReachable s u

def TInv (s : TrancheState) : Prop :=
  ¬ (s.quorumA = true ∧ s.quorumB = true) ∧
  (s.utxoA = .beneficiaryClaimed → s.quorumB = true) ∧
  (s.utxoB = .beneficiaryClaimed → s.quorumA = true)

private theorem tInv_init : TInv ({} : TrancheState) := by
  refine ⟨by simp, by simp, by simp⟩

private theorem tInv_step {s t : TrancheState} (hi : TInv s) (hs : TStep s t) : TInv t := by
  rcases hi with ⟨hExcl, hA, hB⟩
  cases hs with
  | expire _ => exact ⟨hExcl, hA, hB⟩
  | releaseQuorumA _ hqB =>
    refine ⟨by simp [hqB], ?_, ?_⟩
    · intro ha; exact hA ha
    · intro _; rfl
  | releaseQuorumB hqA _ =>
    refine ⟨by simp [hqA], ?_, ?_⟩
    · intro _; rfl
    · intro hb; exact hB hb
  | settleA_claims_RB _ hqA _ _ =>
    exact ⟨hExcl, hA, fun _ => hqA⟩
  | settleB_claims_RA _ hqB _ _ =>
    exact ⟨hExcl, fun _ => hqB, hB⟩
  | immediateRecoverA _ _ _ _ =>
    exact ⟨hExcl, (fun h => by cases h), hB⟩
  | immediateRecoverB _ _ _ _ =>
    exact ⟨hExcl, hA, (fun h => by cases h)⟩
  | refundA _ _ _ _ =>
    exact ⟨hExcl, (fun h => by cases h), hB⟩
  | refundB _ _ _ _ =>
    exact ⟨hExcl, hA, (fun h => by cases h)⟩
  | reorg ra rb =>
    refine ⟨hExcl, ?_, ?_⟩
    · intro h; cases ra <;> simp at h; exact hA h
    · intro h; cases rb <;> simp at h; exact hB h

private theorem tInv_reachable {s : TrancheState} (hr : TReachable ({} : TrancheState) s) : TInv s := by
  induction hr with
  | refl => exact tInv_init
  | tail _ hs ih => exact tInv_step ih hs

/-- Theorem 11: Under honest independent oracle release (`<= 1` equivocator), opposing beneficiary
    claims on BOTH R_A and R_B can NEVER both occur. -/
theorem no_dual_beneficiary_spend_under_honest_quorum {s : TrancheState}
    (hr : TReachable ({} : TrancheState) s) :
    ¬ (s.utxoA = .beneficiaryClaimed ∧ s.utxoB = .beneficiaryClaimed) := by
  rcases tInv_reachable hr with ⟨hExcl, hA, hB⟩
  rintro ⟨ha, hb⟩
  exact hExcl ⟨hB hb, hA ha⟩

/-- Theorem 12 (Phase 3 One-Disclosure Invariant): Sharing `own_owner_pool` across immediate recovery
    and timelocked refund under one local monotone fence preserves strict one-disclosure — once
    `fenceOwnA = some art`, no reachable state (even after reorgs) can ever disclose a different
    spend kind or txId from `own_owner_pool`! -/
theorem phase3_owner_pool_single_disclosure {s t : TrancheState} {art : OwnerPoolArtifact}
    (hs : s.fenceOwnA = some art) (hr : TReachable s t) :
    t.fenceOwnA = some art := by
  induction hr with
  | refl => exact hs
  | tail _ step ih =>
    cases step with
    | immediateRecoverA txId _ _ hf =>
      rcases hf with hnone | hsame
      · rw [ih] at hnone; cases hnone
      · rw [ih] at hsame; injection hsame with heq; rw [heq]
    | refundA txId _ _ hf =>
      rcases hf with hnone | hsame
      · rw [ih] at hnone; cases hnone
      · rw [ih] at hsame; injection hsame with heq; rw [heq]
    | _ => exact ih

/-- Theorem 13 (Local Settle-Pool One-Disclosure & Byte-Identical Replay): Once Trader A caches a
    settlement tx on R_B, its artifact remains immutable across arbitrary reorgs and replays. -/
theorem settle_pool_identical_byte_replay {s t : TrancheState} {art : SettlePoolArtifact}
    (hs : s.fenceSettleA_on_RB = some art) (hr : TReachable s t) :
    t.fenceSettleA_on_RB = some art := by
  induction hr with
  | refl => exact hs
  | tail _ step ih =>
    cases step with
    | settleA_claims_RB txId _ _ hf =>
      rcases hf with hnone | hsame
      · rw [ih] at hnone; cases hnone
      · rw [ih] at hsame; injection hsame with heq; rw [heq]
    | _ => exact ih

/-- Theorem 14 (Phase 3 Immediate Recovery Before Expiry): When H_A is released while `expired = false`,
    Winner A can recover her own R_A AND claim opposing R_B immediately with ZERO wait for expiry. -/
theorem phase3_immediate_recovery_before_expiry (recId winId : Nat) :
    ∃ s : TrancheState,
      TReachable ({} : TrancheState) s ∧
      s.expired = false ∧
      s.utxoA = .ownerRecovered ∧
      s.utxoB = .beneficiaryClaimed := by
  let s1 : TrancheState := { quorumA := true }
  let s2 : TrancheState := { s1 with fenceOwnA := some ⟨.immediateRecovery, recId⟩, utxoA := .ownerRecovered }
  let s3 : TrancheState := { s2 with fenceSettleA_on_RB := some ⟨winId⟩, utxoB := .beneficiaryClaimed }
  refine ⟨s3, ?_, rfl, rfl, rfl⟩
  exact TReachable.tail
    (TReachable.tail
      (TReachable.tail (TReachable.refl _) (TStep.releaseQuorumA rfl rfl))
      (TStep.immediateRecoverA recId rfl rfl (Or.inl rfl)))
    (TStep.settleA_claims_RB winId rfl rfl (Or.inl rfl))

/-- Theorem 15 (Oracle Outage Independent Refunds): With zero oracle releases (`quorumA = false,
    quorumB = false`), after expiry both owners independently refund their own risk tranches. -/
theorem oracle_outage_both_owners_refund (refAId refBId : Nat) :
    ∃ s : TrancheState,
      TReachable ({} : TrancheState) s ∧
      s.quorumA = false ∧
      s.quorumB = false ∧
      s.utxoA = .ownerRefunded ∧
      s.utxoB = .ownerRefunded := by
  let s1 : TrancheState := { expired := true }
  let s2 : TrancheState := { s1 with fenceOwnA := some ⟨.timelockedRefund, refAId⟩, utxoA := .ownerRefunded }
  let s3 : TrancheState := { s2 with fenceOwnB := some ⟨.timelockedRefund, refBId⟩, utxoB := .ownerRefunded }
  refine ⟨s3, ?_, rfl, rfl, rfl, rfl⟩
  exact TReachable.tail
    (TReachable.tail
      (TReachable.tail (TReachable.refl _) (TStep.expire rfl))
      (TStep.refundA refAId rfl rfl (Or.inl rfl)))
    (TStep.refundB refBId rfl rfl (Or.inl rfl))

/-- Theorem 16: Chain reorgs reopen UTXOs without clearing any local per-trader fence. -/
theorem reorg_preserves_local_fences (s : TrancheState) (ra rb : Bool) :
    let t := { s with utxoA := if ra then .open_ else s.utxoA, utxoB := if rb then .open_ else s.utxoB }
    TStep s t ∧
    t.fenceOwnA = s.fenceOwnA ∧ t.fenceSettleA_on_RB = s.fenceSettleA_on_RB ∧
    t.fenceOwnB = s.fenceOwnB ∧ t.fenceSettleB_on_RA = s.fenceSettleB_on_RA := by
  exact ⟨TStep.reorg ra rb, rfl, rfl, rfl, rfl⟩

#print axioms tranche_risk_plus_retained_a
#print axioms tranche_risk_plus_retained_b
#print axioms tranche_outcome_a_conservation
#print axioms tranche_outcome_b_conservation
#print axioms tranche_neutral_conservation
#print axioms example_50k_tranche_verified
#print axioms quorum_intersection_ge_two
#print axioms honest_quorum_excludes_conflicting_release
#print axioms quorum_available_with_one_offline
#print axioms two_equivocators_break_exclusivity
#print axioms no_dual_beneficiary_spend_under_honest_quorum
#print axioms phase3_owner_pool_single_disclosure
#print axioms settle_pool_identical_byte_replay
#print axioms phase3_immediate_recovery_before_expiry
#print axioms oracle_outage_both_owners_refund
#print axioms reorg_preserves_local_fences

end PqDlc05
