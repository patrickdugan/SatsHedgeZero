/-
  PQ-DLC-04: Formal Verification of Single-Input Net-Transfer Payout Decomposition
  and Conditional Lifecycle Invariants.

  Toolchain: leanprover/lean4:v4.19.0 (zero sorryAx, standard Lean kernel axioms only).

  Explicit Scope & Assumptions:
    - Part 1 proves exact integer/natural arithmetic properties of the two-party net-transfer
      decomposition: nonnegativity over Int, per-vault fee conservation, global payout
      conservation, single cross-owner transfer invariant, neutral zero-CET property, and
      endpoint zero-output omission.
    - Part 2 proves conditional state-machine invariants under the assumption of an honest
      contract-wide monotone decision fence and independent owner refund fences.
    - These theorems do NOT prove quantum resistance, hash/ECDSA/SLH-DSA cryptographic
      security, or real-world signer/mempool/chain liveness.
-/

namespace PqDlc04

-- ============================================================================
-- Part 1: Exact Integer Payout Decomposition, Conservation & Single Transfer
-- ============================================================================

structure EconomicTerms where
  a : Nat
  b : Nat
  feeA : Nat
  feeB : Nat
  deriving DecidableEq, Repr

def EconomicTerms.Valid (t : EconomicTerms) : Prop :=
  0 < t.feeA ∧ t.feeA < t.a ∧ 0 < t.feeB ∧ t.feeB < t.b

def EconomicTerms.baseA (t : EconomicTerms) : Nat := t.a - t.feeA
def EconomicTerms.baseB (t : EconomicTerms) : Nat := t.b - t.feeB

def ValidPayout (t : EconomicTerms) (pA pB : Nat) : Prop :=
  pA + pB = t.baseA + t.baseB

/-- Decomposed per-vault outputs `(owner A sats, owner B sats)`. Zero means output omitted. -/
structure VaultPlan where
  vA_to_A : Nat
  vA_to_B : Nat
  vB_to_A : Nat
  vB_to_B : Nat
  deriving DecidableEq, Repr

def decompose (t : EconomicTerms) (pA _pB : Nat) : VaultPlan :=
  if t.baseA ≤ pA then
    let delta := pA - t.baseA
    { vA_to_A := t.baseA
      vA_to_B := 0
      vB_to_A := delta
      vB_to_B := t.baseB - delta }
  else
    let delta := t.baseA - pA
    { vA_to_A := pA
      vA_to_B := delta
      vB_to_A := 0
      vB_to_B := t.baseB }

/-- Integer-level signed decomposition `d = pA - A0` matching `EXECUTION_BUNDLE.md` directly. -/
structure IntVaultPlan where
  vA_to_A : Int
  vA_to_B : Int
  vB_to_A : Int
  vB_to_B : Int
  deriving DecidableEq, Repr

def decomposeInt (t : EconomicTerms) (pA _pB : Nat) : IntVaultPlan :=
  let a0 : Int := (t.baseA : Int)
  let b0 : Int := (t.baseB : Int)
  let d : Int := (pA : Int) - a0
  if 0 ≤ d then
    { vA_to_A := a0, vA_to_B := 0, vB_to_A := d, vB_to_B := b0 - d }
  else
    { vA_to_A := a0 + d, vA_to_B := -d, vB_to_A := 0, vB_to_B := b0 }

/-- Theorem 1: Over `Int`, every decomposed output is strictly nonnegative for any valid conserved payout. -/
theorem decompose_int_nonneg (t : EconomicTerms) (pA pB : Nat)
    (_hv : t.Valid) (hp : ValidPayout t pA pB) :
    let pl := decomposeInt t pA pB
    0 ≤ pl.vA_to_A ∧ 0 ≤ pl.vA_to_B ∧ 0 ≤ pl.vB_to_A ∧ 0 ≤ pl.vB_to_B := by
  unfold decomposeInt ValidPayout EconomicTerms.baseA EconomicTerms.baseB at *
  dsimp only
  split <;> dsimp only <;> omega

/-- Theorem 2: Per-vault A conservation (`vA_to_A + vA_to_B + feeA = a`). -/
theorem decompose_vault_a_conservation (t : EconomicTerms) (pA pB : Nat)
    (hv : t.Valid) (hp : ValidPayout t pA pB) :
    let pl := decompose t pA pB
    pl.vA_to_A + pl.vA_to_B + t.feeA = t.a := by
  unfold decompose EconomicTerms.Valid ValidPayout EconomicTerms.baseA EconomicTerms.baseB at *
  dsimp only
  split <;> dsimp only <;> omega

/-- Theorem 3: Per-vault B conservation (`vB_to_A + vB_to_B + feeB = b`). -/
theorem decompose_vault_b_conservation (t : EconomicTerms) (pA pB : Nat)
    (hv : t.Valid) (hp : ValidPayout t pA pB) :
    let pl := decompose t pA pB
    pl.vB_to_A + pl.vB_to_B + t.feeB = t.b := by
  unfold decompose EconomicTerms.Valid ValidPayout EconomicTerms.baseA EconomicTerms.baseB at *
  dsimp only
  split <;> dsimp only <;> omega

/-- Theorem 4: Global payout conservation for A (`vA_to_A + vB_to_A = pA`). -/
theorem decompose_global_payout_a (t : EconomicTerms) (pA pB : Nat)
    (_hv : t.Valid) (hp : ValidPayout t pA pB) :
    let pl := decompose t pA pB
    pl.vA_to_A + pl.vB_to_A = pA := by
  unfold decompose ValidPayout EconomicTerms.baseA EconomicTerms.baseB at *
  dsimp only
  split <;> dsimp only <;> omega

/-- Theorem 5: Global payout conservation for B (`vA_to_B + vB_to_B = pB`). -/
theorem decompose_global_payout_b (t : EconomicTerms) (pA pB : Nat)
    (_hv : t.Valid) (hp : ValidPayout t pA pB) :
    let pl := decompose t pA pB
    pl.vA_to_B + pl.vB_to_B = pB := by
  unfold decompose ValidPayout EconomicTerms.baseA EconomicTerms.baseB at *
  dsimp only
  split <;> dsimp only <;> omega

/-- Theorem 6: Global value + fee conservation (`sum(outputs) + feeA + feeB = a + b`). -/
theorem decompose_global_fee_conservation (t : EconomicTerms) (pA pB : Nat)
    (hv : t.Valid) (hp : ValidPayout t pA pB) :
    let pl := decompose t pA pB
    pl.vA_to_A + pl.vA_to_B + pl.vB_to_A + pl.vB_to_B + t.feeA + t.feeB = t.a + t.b := by
  have hA := decompose_vault_a_conservation t pA pB hv hp
  have hB := decompose_vault_b_conservation t pA pB hv hp
  omega

/-- Theorem 7: Single cross-owner transfer invariant (at most one vault transfers to the counterparty). -/
theorem decompose_single_cross_owner_transfer (t : EconomicTerms) (pA pB : Nat) :
    let pl := decompose t pA pB
    ¬ (pl.vA_to_B > 0 ∧ pl.vB_to_A > 0) := by
  unfold decompose
  dsimp only
  split <;> dsimp only <;> omega

/-- Theorem 8: Neutral outcome (`pA = baseA`) requires ZERO cross-owner transfers (zero CETs). -/
theorem decompose_neutral_zero_transfers (t : EconomicTerms) :
    let pl := decompose t t.baseA t.baseB
    pl.vA_to_A = t.baseA ∧ pl.vA_to_B = 0 ∧ pl.vB_to_A = 0 ∧ pl.vB_to_B = t.baseB := by
  unfold decompose
  simp

/-- Theorem 9: Endpoint payout `(baseA + baseB, 0)` omits B's zero-valued change output cleanly. -/
theorem decompose_endpoint_zero_omitted (t : EconomicTerms) :
    let pl := decompose t (t.baseA + t.baseB) 0
    pl.vA_to_A = t.baseA ∧ pl.vA_to_B = 0 ∧ pl.vB_to_A = t.baseB ∧ pl.vB_to_B = 0 := by
  unfold decompose
  dsimp only
  split <;> dsimp only <;> omega

/-- Theorem 10: Concrete 50,000 + 50,000 sat / 1,250 + 1,250 fee example from EXECUTION_BUNDLE.md. -/
def exampleTerms : EconomicTerms := ⟨50000, 50000, 1250, 1250⟩

theorem example_50k_contract_verified :
    exampleTerms.Valid ∧
    decompose exampleTerms 90000 7500 = ⟨48750, 0, 41250, 7500⟩ ∧
    decompose exampleTerms 7500 90000 = ⟨7500, 41250, 0, 48750⟩ ∧
    decompose exampleTerms 48750 48750 = ⟨48750, 0, 0, 48750⟩ := by
  refine ⟨?_, rfl, rfl, rfl⟩
  simp [EconomicTerms.Valid, exampleTerms]

-- ============================================================================
-- Part 2: Conditional Net-Transfer Lifecycle State Machine (46-State Model + Reorgs)
-- ============================================================================

inductive Decision where
  | transferA  -- Outcome B (d < 0): Vault A transfers to B
  | transferB  -- Outcome A (d > 0): Vault B transfers to A
  | neutral    -- Neutral (d = 0): zero CETs; both owners independently refund
  deriving DecidableEq, Repr

inductive UtxoStatus where
  | open_
  | refunded
  | transferred
  deriving DecidableEq, Repr

structure CetArtifact where
  decision : Decision
  txId : Nat
  deriving DecidableEq, Repr

structure RefundArtifact where
  txId : Nat
  deriving DecidableEq, Repr

/-- State combining contract-wide monotone decision fence, independent owner refund fences,
    and on-chain status of Vault A and Vault B. -/
structure NtState where
  expired : Bool := false
  decision : Option Decision := none
  cached : Option CetArtifact := none
  burned : Bool := false
  refundFenceA : Option RefundArtifact := none
  refundFenceB : Option RefundArtifact := none
  utxoA : UtxoStatus := .open_
  utxoB : UtxoStatus := .open_
  deriving DecidableEq, Repr

inductive Step : NtState → NtState → Prop where
  | expire {s : NtState} :
      s.expired = false →
      Step s { s with expired := true }
  | claimDecision {s : NtState} (d : Decision) :
      s.expired = false →
      s.decision = none →
      s.cached = none →
      s.burned = false →
      s.utxoA = .open_ →
      s.utxoB = .open_ →
      Step s { s with decision := some d }
  | cacheCet {s : NtState} (d : Decision) (txId : Nat) :
      (d = .transferA ∨ d = .transferB) →
      s.decision = some d →
      s.cached = none →
      s.burned = false →
      Step s { s with cached := some ⟨d, txId⟩ }
  | crashBurn {s : NtState} (d : Decision) :
      s.decision = some d →
      s.cached = none →
      s.burned = false →
      Step s { s with burned := true }
  | confirmTransferA {s : NtState} (txId : Nat) :
      s.decision = some .transferA →
      s.cached = some ⟨.transferA, txId⟩ →
      s.utxoA = .open_ →
      Step s { s with utxoA := .transferred }
  | confirmTransferB {s : NtState} (txId : Nat) :
      s.decision = some .transferB →
      s.cached = some ⟨.transferB, txId⟩ →
      s.utxoB = .open_ →
      Step s { s with utxoB := .transferred }
  | refundA {s : NtState} (refId : Nat) :
      s.expired = true →
      s.utxoA = .open_ →
      (s.refundFenceA = none ∨ s.refundFenceA = some ⟨refId⟩) →
      Step s { s with refundFenceA := some ⟨refId⟩, utxoA := .refunded }
  | refundB {s : NtState} (refId : Nat) :
      s.expired = true →
      s.utxoB = .open_ →
      (s.refundFenceB = none ∨ s.refundFenceB = some ⟨refId⟩) →
      Step s { s with refundFenceB := some ⟨refId⟩, utxoB := .refunded }
  | reorg {s : NtState} (reopenA reopenB : Bool) :
      Step s { s with
        utxoA := if reopenA then .open_ else s.utxoA
        utxoB := if reopenB then .open_ else s.utxoB }

inductive Reachable : NtState → NtState → Prop where
  | refl (s : NtState) : Reachable s s
  | tail {s t u : NtState} : Reachable s t → Step t u → Reachable s u

/-- Core structural invariant preserved across ALL reachable states (including reorgs). -/
def SafeInv (s : NtState) : Prop :=
  (∀ a, s.cached = some a →
    s.decision = some a.decision ∧
    (a.decision = .transferA ∨ a.decision = .transferB) ∧
    s.burned = false) ∧
  (s.utxoA = .transferred →
    s.decision = some .transferA ∧ ∃ id, s.cached = some ⟨.transferA, id⟩) ∧
  (s.utxoB = .transferred →
    s.decision = some .transferB ∧ ∃ id, s.cached = some ⟨.transferB, id⟩)

private theorem safeInv_init : SafeInv ({} : NtState) := by
  refine ⟨?_, ?_, ?_⟩ <;> simp

private theorem safeInv_step {s t : NtState} (hi : SafeInv s) (hs : Step s t) : SafeInv t := by
  rcases hi with ⟨hC, hA, hB⟩
  cases hs with
  | expire _ => exact ⟨hC, hA, hB⟩
  | claimDecision d _ hd hc _ _ _ =>
    refine ⟨?_, ?_, ?_⟩
    · intro a ha; rw [hc] at ha; cases ha
    · intro h; rcases hA h with ⟨hd', _⟩; rw [hd] at hd'; cases hd'
    · intro h; rcases hB h with ⟨hd', _⟩; rw [hd] at hd'; cases hd'
  | cacheCet d txId hd_ne hd hc hb =>
    refine ⟨?_, ?_, ?_⟩
    · intro a ha
      injection ha with ha'
      subst ha'
      exact ⟨hd, hd_ne, hb⟩
    · intro h; rcases hA h with ⟨_, id, hcid⟩; rw [hc] at hcid; cases hcid
    · intro h; rcases hB h with ⟨_, id, hcid⟩; rw [hc] at hcid; cases hcid
  | crashBurn d hd hc hb =>
    refine ⟨?_, ?_, ?_⟩
    · intro a ha; rw [hc] at ha; cases ha
    · intro h; rcases hA h with ⟨_, id, hcid⟩; rw [hc] at hcid; cases hcid
    · intro h; rcases hB h with ⟨_, id, hcid⟩; rw [hc] at hcid; cases hcid
  | confirmTransferA txId hd hc _ =>
    refine ⟨hC, ?_, hB⟩
    intro _; exact ⟨hd, txId, hc⟩
  | confirmTransferB txId hd hc _ =>
    refine ⟨hC, hA, ?_⟩
    intro _; exact ⟨hd, txId, hc⟩
  | refundA _ _ _ _ =>
    refine ⟨hC, ?_, hB⟩
    intro h; cases h
  | refundB _ _ _ _ =>
    refine ⟨hC, hA, ?_⟩
    intro h; cases h
  | reorg reopenA reopenB =>
    refine ⟨hC, ?_, ?_⟩
    · intro h; cases reopenA <;> simp at h; exact hA h
    · intro h; cases reopenB <;> simp at h; exact hB h

private theorem safeInv_reachable {s : NtState} (hr : Reachable ({} : NtState) s) : SafeInv s := by
  induction hr with
  | refl => exact safeInv_init
  | tail _ hs ih => exact safeInv_step ih hs

/-- Theorem 11: Single-transfer invariant — across ALL reachable states (even with arbitrary reorgs),
    at most ONE vault is ever transferred, any transfer matches the contract-wide decision & cached CET,
    and a neutral decision never caches or transfers either vault. -/
theorem single_transfer_invariant {s : NtState} (hr : Reachable ({} : NtState) s) :
    ¬ (s.utxoA = .transferred ∧ s.utxoB = .transferred) ∧
    (s.decision = some .neutral → s.cached = none ∧ s.utxoA ≠ .transferred ∧ s.utxoB ≠ .transferred) := by
  rcases safeInv_reachable hr with ⟨hC, hA, hB⟩
  refine ⟨?_, ?_⟩
  · rintro ⟨ha, hb⟩
    rcases hA ha with ⟨hda, _⟩
    rcases hB hb with ⟨hdb, _⟩
    rw [hda] at hdb
    cases hdb
  · intro hn
    refine ⟨?_, ?_, ?_⟩
    · cases hc : s.cached with
      | none => rfl
      | some a =>
        rcases hC a hc with ⟨hd, hne, _⟩
        rw [hn] at hd
        injection hd with hdeq
        rcases hne with h1 | h1 <;> rw [← hdeq] at h1 <;> cases h1
    · intro ha; rcases hA ha with ⟨hda, _⟩; rw [hn] at hda; cases hda
    · intro hb; rcases hB hb with ⟨hdb, _⟩; rw [hn] at hdb; cases hdb

/-- Theorem 12: Contract-wide decision fence immutability — once claimed (`transferA`, `transferB`,
    or `neutral`), no sequence of steps can ever switch to a conflicting outcome across either pool. -/
theorem decision_fence_immutable {s t : NtState} {d : Decision}
    (hs : s.decision = some d) (hr : Reachable s t) :
    t.decision = some d := by
  induction hr with
  | refl => exact hs
  | tail _ step ih =>
    cases step with
    | claimDecision _ _ hd _ _ _ _ => rw [ih] at hd; cases hd
    | _ => exact ih

/-- Theorem 13: Identical-byte replay — once a losing-vault CET is cached, its exact bytes remain
    immutable across all subsequent transitions and reorgs. -/
theorem identical_byte_replay {s t : NtState} {a : CetArtifact}
    (hs : s.cached = some a) (hr : Reachable s t) :
    t.cached = some a := by
  induction hr with
  | refl => exact hs
  | tail _ step ih =>
    cases step with
    | cacheCet _ _ _ _ hc _ => rw [ih] at hc; cases hc
    | _ => exact ih

/-- Theorem 14: Chain reorgs reopen UTXOs without altering any fence (contract decision, cached CET,
    burned flag, or either owner refund fence). -/
theorem reorg_preserves_all_fences (s : NtState) (ra rb : Bool) :
    let t := { s with utxoA := if ra then .open_ else s.utxoA, utxoB := if rb then .open_ else s.utxoB }
    Step s t ∧
    t.decision = s.decision ∧ t.cached = s.cached ∧ t.burned = s.burned ∧
    t.refundFenceA = s.refundFenceA ∧ t.refundFenceB = s.refundFenceB := by
  exact ⟨Step.reorg ra rb, rfl, rfl, rfl, rfl, rfl⟩

/-- Theorem 15: Settlement crash burns the contract fence while leaving BOTH owner refund fences
    unclaimed, allowing both owners to independently refund post-expiry in EITHER order (`A→B` or `B→A`). -/
theorem settlement_crash_leaves_refunds_unclaimed_and_available
    (d : Decision) (refAId refBId : Nat) :
    let sCrash : NtState := { expired := true, decision := some d, burned := true }
    let sFinal : NtState := {
      sCrash with
      refundFenceA := some ⟨refAId⟩
      refundFenceB := some ⟨refBId⟩
      utxoA := .refunded
      utxoB := .refunded
    }
    Reachable ({} : NtState) sCrash ∧
    sCrash.refundFenceA = none ∧
    sCrash.refundFenceB = none ∧
    Reachable sCrash sFinal := by
  let s1 : NtState := { decision := some d }
  let s2 : NtState := { s1 with burned := true }
  let sCrash : NtState := { s2 with expired := true }
  let sA : NtState := { sCrash with refundFenceA := some ⟨refAId⟩, utxoA := .refunded }
  let sFinal : NtState := { sA with refundFenceB := some ⟨refBId⟩, utxoB := .refunded }
  refine ⟨?_, rfl, rfl, ?_⟩
  · exact Reachable.tail
      (Reachable.tail
        (Reachable.tail (Reachable.refl _) (Step.claimDecision d rfl rfl rfl rfl rfl rfl))
        (Step.crashBurn d rfl rfl rfl))
      (Step.expire rfl)
  · exact Reachable.tail
      (Reachable.tail (Reachable.refl _) (Step.refundA refAId rfl rfl (Or.inl rfl)))
      (Step.refundB refBId rfl rfl (Or.inl rfl))

/-- Theorem 16: Intentional semantic difference vs PQ-DLC-03 — Winner A confirming Refund A after
    expiry does NOT cancel the authorized Losing-Vault B CET, which can still confirm cleanly. -/
theorem winner_refund_preserves_loser_transfer (cetId refAId : Nat) :
    ∃ s : NtState,
      Reachable ({} : NtState) s ∧
      s.decision = some .transferB ∧
      s.utxoA = .refunded ∧
      s.utxoB = .transferred := by
  let s1 : NtState := { decision := some .transferB }
  let s2 : NtState := { s1 with cached := some ⟨.transferB, cetId⟩ }
  let s3 : NtState := { s2 with expired := true }
  let s4 : NtState := { s3 with refundFenceA := some ⟨refAId⟩, utxoA := .refunded }
  let s5 : NtState := { s4 with utxoB := .transferred }
  refine ⟨s5, ?_, rfl, rfl, rfl⟩
  exact Reachable.tail
    (Reachable.tail
      (Reachable.tail
        (Reachable.tail
          (Reachable.tail (Reachable.refl _) (Step.claimDecision .transferB rfl rfl rfl rfl rfl rfl))
          (Step.cacheCet .transferB cetId (Or.inr rfl) rfl rfl rfl))
        (Step.expire rfl))
      (Step.refundA refAId rfl rfl (Or.inl rfl)))
    (Step.confirmTransferB cetId rfl rfl rfl)

/-- Theorem 17: Once Loser B confirms Refund B, no `confirmTransferB` step can confirm Vault B's transfer
    (while Vault B remains refunded). -/
theorem loser_refund_blocks_transfer {s : NtState} (hb : s.utxoB = .refunded) :
    ¬ Step s { s with utxoB := .transferred } := by
  intro hstep
  generalize ht : ({ s with utxoB := .transferred } : NtState) = t at hstep
  cases hstep with
  | confirmTransferB _ _ _ hopen => rw [hb] at hopen; cases hopen
  | reorg _ rb =>
    have hb_eq : (if rb then UtxoStatus.open_ else s.utxoB) = UtxoStatus.transferred := by
      have := congrArg NtState.utxoB ht
      simpa using this.symm
    cases rb <;> simp [hb] at hb_eq
  | _ =>
    have hb_eq : s.utxoB = UtxoStatus.transferred := by
      have := congrArg NtState.utxoB ht
      simpa using this.symm
    rw [hb] at hb_eq
    cases hb_eq

/-- Theorem 18: Post-expiry transfer race — CLTV does NOT upper-bound settlement validity; a cached
    losing-vault CET can still confirm after `expired = true`. -/
theorem post_expiry_transfer_race_possible (cetId : Nat) :
    ∃ s : NtState,
      Reachable ({} : NtState) s ∧
      s.expired = true ∧
      s.utxoB = .transferred := by
  let s1 : NtState := { decision := some .transferB }
  let s2 : NtState := { s1 with cached := some ⟨.transferB, cetId⟩ }
  let s3 : NtState := { s2 with expired := true }
  let s4 : NtState := { s3 with utxoB := .transferred }
  refine ⟨s4, ?_, rfl, rfl⟩
  exact Reachable.tail
    (Reachable.tail
      (Reachable.tail
        (Reachable.tail (Reachable.refl _) (Step.claimDecision .transferB rfl rfl rfl rfl rfl rfl))
        (Step.cacheCet .transferB cetId (Or.inr rfl) rfl rfl rfl))
      (Step.expire rfl))
    (Step.confirmTransferB cetId rfl rfl rfl)

-- ============================================================================
-- Part 3: Negative Counterexample — Separate Per-Pool Fences Break Single-Transfer
-- ============================================================================

/-- If settlement pools A and B only have separate per-pool fences without a contract-wide decision
    fence, contradictory oracle outcomes can transfer BOTH vaults simultaneously. -/
structure SplitPoolState where
  poolAClaimed : Bool := false
  poolBClaimed : Bool := false
  utxoA : UtxoStatus := .open_
  utxoB : UtxoStatus := .open_
  deriving DecidableEq, Repr

inductive StepSeparatePools : SplitPoolState → SplitPoolState → Prop where
  | claimAndTransferA {s : SplitPoolState} :
      s.poolAClaimed = false → s.utxoA = .open_ →
      StepSeparatePools s { s with poolAClaimed := true, utxoA := .transferred }
  | claimAndTransferB {s : SplitPoolState} :
      s.poolBClaimed = false → s.utxoB = .open_ →
      StepSeparatePools s { s with poolBClaimed := true, utxoB := .transferred }

inductive ReachableSeparatePools : SplitPoolState → SplitPoolState → Prop where
  | refl (s : SplitPoolState) : ReachableSeparatePools s s
  | tail {s t u : SplitPoolState} : ReachableSeparatePools s t → StepSeparatePools t u → ReachableSeparatePools s u

/-- Theorem 19 (Negative Counterexample): Separate per-pool fences alone fail to prevent
    contradictory outcomes transferring BOTH Vault A and Vault B simultaneously. -/
theorem separate_pool_fences_allow_double_transfer :
    ∃ s : SplitPoolState,
      ReachableSeparatePools ({} : SplitPoolState) s ∧
      s.utxoA = .transferred ∧
      s.utxoB = .transferred := by
  let s1 : SplitPoolState := { poolAClaimed := true, utxoA := .transferred }
  let s2 : SplitPoolState := { s1 with poolBClaimed := true, utxoB := .transferred }
  refine ⟨s2, ?_, rfl, rfl⟩
  exact ReachableSeparatePools.tail
    (ReachableSeparatePools.tail (ReachableSeparatePools.refl _) (StepSeparatePools.claimAndTransferA rfl rfl))
    (StepSeparatePools.claimAndTransferB rfl rfl)

#print axioms decompose_int_nonneg
#print axioms decompose_vault_a_conservation
#print axioms decompose_vault_b_conservation
#print axioms decompose_global_payout_a
#print axioms decompose_global_payout_b
#print axioms decompose_global_fee_conservation
#print axioms decompose_single_cross_owner_transfer
#print axioms decompose_neutral_zero_transfers
#print axioms decompose_endpoint_zero_omitted
#print axioms example_50k_contract_verified
#print axioms single_transfer_invariant
#print axioms decision_fence_immutable
#print axioms identical_byte_replay
#print axioms reorg_preserves_all_fences
#print axioms settlement_crash_leaves_refunds_unclaimed_and_available
#print axioms winner_refund_preserves_loser_transfer
#print axioms loser_refund_blocks_transfer
#print axioms post_expiry_transfer_race_possible
#print axioms separate_pool_fences_allow_double_transfer

end PqDlc04
