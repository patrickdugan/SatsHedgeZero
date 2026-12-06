/-
  PQSB-03 / JB-PQVM-05: Formal Reserve & Hybrid Custody Model
  Extends `research/pqsb_02/formal/Reserve.lean` to the two-stage hybrid
  custody architecture (UTXORef accounting -> Stage 1 urgent standard-relay
  safe holding -> Stage 2 asynchronous miner-direct terminal vault).

  Kernel-checked under Lean 4.19.0 (zero `sorryAx`, zero `Classical.choice`).
  HONESTY BOUNDARY:
  - This is a finite-state accounting, conservation, custody-classification,
    one-time-fence, and assumption-separation model.
  - It does NOT reduce SHA-256, ECDSA, Nova/Groth16 soundness, or PQSB
    forgery probabilities from cryptographic primitives.
  - Operational assumptions (setup deletion, challenger liveness, opt-in miner
    inclusion, trusted active-chain view) are explicit premises, never hidden.
-/

namespace Pqsb03

-- ============================================================================
-- 1. Two-Stage Hybrid Conservation (UTXORef Accounting + Stage 1 + Stage 2)
-- ============================================================================

structure HybridPlan where
  pool : Nat
  reserveInput : Nat
  -- Stage 0: UTXORef PnL settlement allocation
  directPayout : Nat
  settlementFee : Nat
  postSettlementResidual : Nat
  -- Stage 1: Urgent standard-relay dispute recovery (Assert + Disprove + P2A anchor)
  assertFee : Nat
  disproveFee : Nat
  anchorSats : Nat
  safeHolding : Nat
  -- Stage 2: Asynchronous miner-direct terminal vault sweep
  sweepFee : Nat
  terminalCustody : Nat
  -- Accounting & graph identity pins
  priorStateRoot : Nat
  snapshotHash : Nat
  nextStateRoot : Nat
  graphManifest : Nat
  safeOutpoint : Nat
  terminalOutpoint : Nat
  deriving DecidableEq

/-- Stage 0 UTXORef conservation. -/
def Stage0Conserved (p : HybridPlan) : Prop :=
  p.directPayout + p.settlementFee + p.postSettlementResidual = p.reserveInput

/-- Stage 1 standard-relay recovery conservation (including P2A anchor & dispute fees). -/
def Stage1Conserved (p : HybridPlan) : Prop :=
  p.safeHolding + p.anchorSats + p.assertFee + p.disproveFee = p.postSettlementResidual

/-- Stage 2 asynchronous terminal sweep conservation. -/
def Stage2Conserved (p : HybridPlan) : Prop :=
  p.terminalCustody + p.sweepFee = p.safeHolding

/-- All three stages conserve satoshis cleanly. -/
def FullHybridConserved (p : HybridPlan) : Prop :=
  Stage0Conserved p ∧ Stage1Conserved p ∧ Stage2Conserved p

/-- Theorem 1a (End-to-End Two-Stage Conservation):
    Stage 0, Stage 1, and Stage 2 conservation together imply exact satoshi
    conservation from the initial reserve input through all authorized payouts,
    fees, P2A anchor outputs, and terminal custody. -/
theorem two_stage_conservation (p : HybridPlan) (h : FullHybridConserved p) :
    p.directPayout + p.settlementFee + p.terminalCustody + p.sweepFee +
      p.anchorSats + p.assertFee + p.disproveFee = p.reserveInput := by
  obtain ⟨h0, h1, h2⟩ := h
  unfold Stage0Conserved at h0
  unfold Stage1Conserved at h1
  unfold Stage2Conserved at h2
  rw [← h0, ← h1, ← h2]
  simp only [Nat.add_assoc]

/-- Theorem 1b (Monotonic Custody Value Bounds):
    Terminal custody never exceeds safe holding, which never exceeds
    the post-settlement residual or initial reserve input. -/
theorem hybrid_monotonic_value_bounds (p : HybridPlan) (h : FullHybridConserved p) :
    p.terminalCustody ≤ p.safeHolding ∧
    p.safeHolding ≤ p.postSettlementResidual ∧
    p.postSettlementResidual ≤ p.reserveInput := by
  obtain ⟨h0, h1, h2⟩ := h
  unfold Stage0Conserved at h0
  unfold Stage1Conserved at h1
  unfold Stage2Conserved at h2
  refine ⟨?_, ?_, ?_⟩
  · rw [← h2]; exact Nat.le_add_right _ _
  · rw [← h1]
    have hA : p.safeHolding ≤ p.safeHolding + p.anchorSats := Nat.le_add_right _ _
    have hB : p.safeHolding + p.anchorSats ≤ p.safeHolding + p.anchorSats + p.assertFee := Nat.le_add_right _ _
    have hC : p.safeHolding + p.anchorSats + p.assertFee ≤
        p.safeHolding + p.anchorSats + p.assertFee + p.disproveFee := Nat.le_add_right _ _
    exact Nat.le_trans hA (Nat.le_trans hB hC)
  · rw [← h0]; exact Nat.le_add_left _ _

-- ============================================================================
-- 2. Reorg-Safe Custody Classification & Profile Integrity
-- ============================================================================

inductive TerminalProfile where
  | reducedCpuFixture
  | level124Research
  deriving DecidableEq

inductive CustodyPhase where
  | reservedCapital
  | pendingSettlement
  | safeAwaitingConf
  | confirmedSafeHolding
  | pendingTerminalSweep
  | confirmedTerminal (profile : TerminalProfile)
  | terminalSpent
  | reorgFrozen
  deriving DecidableEq

/-- Pure active-chain custody classifier (mirrors `HybridAudit::inspect` and
    `AuthenticatedHybridCoordinator::reconcile_raw`). -/
def classifyCustody
    (fenceFrozen : Bool)
    (safePresent terminalPresent : Bool)
    (confirmations minConfirmations : Nat)
    (profile : TerminalProfile) : CustodyPhase :=
  if fenceFrozen then
    CustodyPhase.reorgFrozen
  else if safePresent && terminalPresent then
    CustodyPhase.reorgFrozen
  else if terminalPresent then
    if minConfirmations ≤ confirmations then
      CustodyPhase.confirmedTerminal profile
    else
      CustodyPhase.pendingTerminalSweep
  else if safePresent then
    if minConfirmations ≤ confirmations then
      CustodyPhase.confirmedSafeHolding
    else
      CustodyPhase.safeAwaitingConf
  else
    CustodyPhase.terminalSpent

/-- Theorem 2a (Reduced Fixture Never Reports Level-124):
    A reduced-difficulty CPU fixture (`reducedCpuFixture`) can NEVER classify
    as `confirmedTerminal level124Research` regardless of confirmation depth. -/
theorem reduced_fixture_never_reports_level124
    (frozen safeP termP : Bool) (conf minConf : Nat) :
    classifyCustody frozen safeP termP conf minConf TerminalProfile.reducedCpuFixture ≠
      CustodyPhase.confirmedTerminal TerminalProfile.level124Research := by
  unfold classifyCustody
  cases frozen <;> cases safeP <;> cases termP <;> simp
  · split <;> simp
  · split <;> simp

/-- Theorem 2b (Insufficient Confirmations Never Report Confirmed Terminal):
    When `confirmations < minConfirmations`, custody NEVER classifies as
    confirmed terminal custody (preventing premature promotion before finality). -/
theorem insufficient_confirmations_never_terminal
    (frozen safeP termP : Bool) (conf minConf : Nat) (prof : TerminalProfile)
    (hLt : conf < minConf) :
    classifyCustody frozen safeP termP conf minConf prof ≠
      CustodyPhase.confirmedTerminal prof := by
  have hNotLe : ¬ (minConf ≤ conf) := Nat.not_le.mpr hLt
  unfold classifyCustody
  cases frozen <;> cases safeP <;> cases termP <;> simp [hNotLe]

/-- Theorem 2c (Reorg-Frozen Book Never Reports Terminal Custody):
    Once a reorg freezes the custody coordinator (`fenceFrozen = true`), it
    ALWAYS reports `reorgFrozen` and NEVER reports confirmed terminal custody. -/
theorem reorg_frozen_never_reports_terminal
    (safeP termP : Bool) (conf minConf : Nat) (prof : TerminalProfile) :
    classifyCustody true safeP termP conf minConf prof = CustodyPhase.reorgFrozen ∧
    classifyCustody true safeP termP conf minConf prof ≠
      CustodyPhase.confirmedTerminal prof := by
  unfold classifyCustody
  simp

-- ============================================================================
-- 3. Authoritative One-Time Custody Fence & Accounting/Graph Consistency
-- ============================================================================

structure HybridArtifact where
  plan : HybridPlan
  statementDigest : Nat
  artifactTxid : Nat
  scriptVerified : Bool
  deriving DecidableEq

structure HybridState where
  claim : Option HybridPlan := none
  artifact : Option HybridArtifact := none
  exposed : Bool := false
  phase : CustodyPhase := CustodyPhase.reservedCapital
  fenceFrozen : Bool := false
  observedGraphManifest : Option Nat := none
  observedAccountingNextRoot : Option Nat := none
  deriving DecidableEq

inductive HybridStep : HybridState → HybridState → Prop
  | reserve {s p} :
      s.claim = none →
      s.fenceFrozen = false →
      FullHybridConserved p →
      HybridStep s { s with
        claim := some p,
        phase := CustodyPhase.pendingSettlement }
  | cacheArtifact {s a} :
      s.claim = some a.plan →
      s.artifact = none →
      s.fenceFrozen = false →
      a.scriptVerified = true →
      HybridStep s { s with artifact := some a }
  | release {s a} :
      s.artifact = some a →
      s.fenceFrozen = false →
      HybridStep s { s with exposed := true }
  | confirmSafe {s a} :
      s.exposed = true →
      s.artifact = some a →
      s.fenceFrozen = false →
      HybridStep s { s with
        phase := CustodyPhase.confirmedSafeHolding,
        observedGraphManifest := some a.plan.graphManifest,
        observedAccountingNextRoot := some a.plan.nextStateRoot }
  | startTerminalSweep {s a} :
      s.phase = CustodyPhase.confirmedSafeHolding →
      s.artifact = some a →
      s.fenceFrozen = false →
      HybridStep s { s with phase := CustodyPhase.pendingTerminalSweep }
  | confirmTerminal {s a} {prof : TerminalProfile} {conf minConf : Nat} :
      s.artifact = some a →
      s.fenceFrozen = false →
      minConf ≤ conf →
      HybridStep s { s with
        phase := CustodyPhase.confirmedTerminal prof,
        observedGraphManifest := some a.plan.graphManifest,
        observedAccountingNextRoot := some a.plan.nextStateRoot }
  | spendTerminal {s a} :
      s.artifact = some a →
      s.fenceFrozen = false →
      HybridStep s { s with phase := CustodyPhase.terminalSpent }
  | reorgDetected {s} :
      HybridStep s { s with
        phase := CustodyPhase.reorgFrozen,
        fenceFrozen := true }
  | exactReplay {s a} :
      s.exposed = true →
      s.artifact = some a →
      HybridStep s s

inductive HybridTrace : HybridState → HybridState → Prop
  | refl (s) : HybridTrace s s
  | next {s t u} : HybridTrace s t → HybridStep t u → HybridTrace s u

/-- Theorem 3a (One-Time Claim Preserved Across All Transitions Including Reorg): -/
theorem hybrid_claim_preserved {s t : HybridState} {p : HybridPlan}
    (step : HybridStep s t) (h : s.claim = some p) :
    t.claim = some p := by
  cases step <;> simp_all

/-- Theorem 3b (One-Time Cached Artifact Preserved Across All Transitions Including Reorg): -/
theorem hybrid_artifact_preserved {s t : HybridState} {a : HybridArtifact}
    (step : HybridStep s t) (h : s.artifact = some a) :
    t.artifact = some a := by
  cases step <;> simp_all

theorem hybrid_trace_artifact {s t : HybridState} {a : HybridArtifact}
    (tr : HybridTrace s t) (h : s.artifact = some a) :
    t.artifact = some a := by
  induction tr with
  | refl => exact h
  | next _ step ih => exact hybrid_artifact_preserved step ih

/-- Theorem 3c (At Most One Distinct Authorized Artifact Across Entire Hybrid Lifecycle):
    Even across safe holding, terminal sweep, spend, and reorg freeze, the one-time
    custody fence NEVER replaces an authorized artifact with a second distinct artifact. -/
theorem at_most_one_distinct_hybrid_artifact {s t : HybridState} {a b : HybridArtifact}
    (tr : HybridTrace s t) (ha : s.artifact = some a) (hb : t.artifact = some b) :
    a = b :=
  Option.some.inj ((hybrid_trace_artifact tr ha).symm.trans hb)

/-- Invariant linking accounting conservation, script verification, and exact
    accounting-state / graph-manifest identity consistency. -/
def HybridValid (s : HybridState) : Prop :=
  (∀ p, s.claim = some p → FullHybridConserved p) ∧
  (∀ a, s.artifact = some a → s.claim = some a.plan ∧ a.scriptVerified = true) ∧
  (s.exposed = true → ∃ a, s.artifact = some a) ∧
  (∀ m, s.observedGraphManifest = some m →
    ∃ a, s.artifact = some a ∧ a.plan.graphManifest = m) ∧
  (∀ r, s.observedAccountingNextRoot = some r →
    ∃ a, s.artifact = some a ∧ a.plan.nextStateRoot = r)

theorem hybrid_initial_valid : HybridValid ({} : HybridState) := by
  simp [HybridValid]

theorem hybrid_valid_step {s t : HybridState} (step : HybridStep s t) (hv : HybridValid s) :
    HybridValid t := by
  obtain ⟨hc, ha, he, hgm, har⟩ := hv
  cases step with
  | reserve hNone _ hCons =>
    refine ⟨?_, ?_, ?_, ?_, ?_⟩
    · intro p hp; injection hp with hpEq; subst hpEq; exact hCons
    · intro a ha'; have := ha a ha'; rw [hNone] at this; cases this.1
    · intro hExp; exact he hExp
    · intro m hm; exact hgm m hm
    · intro r hr; exact har r hr
  | cacheArtifact hCl hArtNone _ hVer =>
    refine ⟨hc, ?_, ?_, ?_, ?_⟩
    · intro a' ha'; injection ha' with hEq; subst hEq; exact ⟨hCl, hVer⟩
    · intro hExp; obtain ⟨a0, ha0⟩ := he hExp; rw [hArtNone] at ha0; cases ha0
    · intro m hm; obtain ⟨a0, ha0, _⟩ := hgm m hm; rw [hArtNone] at ha0; cases ha0
    · intro r hr; obtain ⟨a0, ha0, _⟩ := har r hr; rw [hArtNone] at ha0; cases ha0
  | release hArt _ =>
    refine ⟨hc, ha, ?_, hgm, har⟩
    intro _; exact ⟨_, hArt⟩
  | confirmSafe _ hArt _ =>
    refine ⟨hc, ha, he, ?_, ?_⟩
    · intro m hm; injection hm with hEq; subst hEq; exact ⟨_, hArt, rfl⟩
    · intro r hr; injection hr with hEq; subst hEq; exact ⟨_, hArt, rfl⟩
  | startTerminalSweep _ _ _ => exact ⟨hc, ha, he, hgm, har⟩
  | confirmTerminal hArt _ _ =>
    refine ⟨hc, ha, he, ?_, ?_⟩
    · intro m hm; injection hm with hEq; subst hEq; exact ⟨_, hArt, rfl⟩
    · intro r hr; injection hr with hEq; subst hEq; exact ⟨_, hArt, rfl⟩
  | spendTerminal _ _ => exact ⟨hc, ha, he, hgm, har⟩
  | reorgDetected => exact ⟨hc, ha, he, hgm, har⟩
  | exactReplay _ _ => exact ⟨hc, ha, he, hgm, har⟩

theorem hybrid_valid_reachable {s t : HybridState} (tr : HybridTrace s t) (hv : HybridValid s) :
    HybridValid t := by
  induction tr with
  | refl => exact hv
  | next _ step ih => exact hybrid_valid_step step ih

/-- Theorem 4 (Accounting-State & Graph-Identity Consistency + Conservation):
    In any reachable hybrid state where a graph manifest `m` and successor
    accounting root `r` are observed, BOTH belong to the exact same unique
    authorized, script-verified, two-stage-conserved artifact `a`. -/
theorem accounting_graph_consistency {s : HybridState} {m r : Nat}
    (tr : HybridTrace ({} : HybridState) s)
    (hm : s.observedGraphManifest = some m)
    (hr : s.observedAccountingNextRoot = some r) :
    ∃ a, s.artifact = some a ∧
      a.scriptVerified = true ∧
      FullHybridConserved a.plan ∧
      a.plan.graphManifest = m ∧
      a.plan.nextStateRoot = r := by
  obtain ⟨hc, ha, _, hgm, har⟩ := hybrid_valid_reachable tr hybrid_initial_valid
  obtain ⟨a1, ha1, hgm1⟩ := hgm m hm
  obtain ⟨a2, ha2, har2⟩ := har r hr
  have hSame : a1 = a2 := Option.some.inj (ha1.symm.trans ha2)
  subst hSame
  obtain ⟨hCl, hVer⟩ := ha a1 ha1
  exact ⟨a1, ha1, hVer, hc a1.plan hCl, hgm1, har2⟩

/-- Theorem 5 (Reorg Preserves Fence & Demotes Phase Out of Terminal): -/
theorem reorg_preserves_fence_and_demotes (s : HybridState) (prof : TerminalProfile) :
    let t := { s with phase := CustodyPhase.reorgFrozen, fenceFrozen := true }
    t.claim = s.claim ∧
    t.artifact = s.artifact ∧
    t.phase ≠ CustodyPhase.confirmedTerminal prof := by
  simp

-- ============================================================================
-- 4. Separation of Proof Validity, Transaction Binding, Chain Inclusion,
--    and Operational Assumptions (Explicit Countermodels — No Smuggled Security!)
-- ============================================================================

structure SecurityPillars where
  applicationProofValid : Bool
  txOutputBound : Bool
  chainInclusionLive : Bool
  setupSecretsDeleted : Bool
  deriving DecidableEq

/-- An attacker can redirect funds if transaction output binding fails
    (even when the off-chain application proof is 100% valid!). -/
def redirectPrevented (p : SecurityPillars) : Bool :=
  p.txOutputBound && p.setupSecretsDeleted

/-- An invalid claim is prevented from timing out ONLY if transaction binding,
    setup deletion, AND chain inclusion / challenger liveness all hold. -/
def invalidClaimTimeoutPrevented (p : SecurityPillars) : Bool :=
  p.applicationProofValid && p.txOutputBound && p.chainInclusionLive && p.setupSecretsDeleted

/-- Theorem 6a (Proof Validity Alone Does NOT Prevent Redirect):
    Concrete countermodel separating off-chain Nova/UTXORef proof verification
    from Bitcoin-enforced transaction binding. -/
theorem separation_proof_without_binding_allows_redirect :
    ∃ p : SecurityPillars,
      p.applicationProofValid = true ∧
      p.chainInclusionLive = true ∧
      p.setupSecretsDeleted = true ∧
      redirectPrevented p = false :=
  ⟨{ applicationProofValid := true, txOutputBound := false,
     chainInclusionLive := true, setupSecretsDeleted := true }, rfl, rfl, rfl, rfl⟩

/-- Theorem 6b (Transaction Binding Without Chain Inclusion/Liveness Allows Timeout):
    Concrete countermodel separating Bitcoin transaction binding from challenger
    liveness / active-chain inclusion during the CSV window. -/
theorem separation_binding_without_liveness_allows_timeout :
    ∃ p : SecurityPillars,
      p.applicationProofValid = true ∧
      p.txOutputBound = true ∧
      p.setupSecretsDeleted = true ∧
      invalidClaimTimeoutPrevented p = false :=
  ⟨{ applicationProofValid := true, txOutputBound := true,
     chainInclusionLive := false, setupSecretsDeleted := true }, rfl, rfl, rfl, rfl⟩

/-- Theorem 6c (Setup Non-Deletion Breaks Binding Even With Valid Proof & Liveness): -/
theorem separation_retained_setup_breaks_safety :
    ∃ p : SecurityPillars,
      p.applicationProofValid = true ∧
      p.txOutputBound = true ∧
      p.chainInclusionLive = true ∧
      redirectPrevented p = false ∧
      invalidClaimTimeoutPrevented p = false :=
  ⟨{ applicationProofValid := true, txOutputBound := true,
     chainInclusionLive := true, setupSecretsDeleted := false }, rfl, rfl, rfl, rfl, rfl⟩

/-- Theorem 6d (Weakest-Link Security Profile Bound):
    End-to-end effective security across Stage 1 (`stage1Bits`, e.g. 63) and
    Stage 2 (`stage2Bits`, e.g. 124) is bounded above by `min stage1Bits stage2Bits`,
    never elevated to `stage2Bits` merely because the terminal output is stronger. -/
theorem terminal_profile_does_not_elevate_stage1_bound
    (stage1Bits stage2Bits : Nat) (hWeaker : stage1Bits < stage2Bits) :
    Nat.min stage1Bits stage2Bits = stage1Bits ∧
    Nat.min stage1Bits stage2Bits < stage2Bits := by
  have hLe : stage1Bits ≤ stage2Bits := Nat.le_of_lt hWeaker
  have hMin : Nat.min stage1Bits stage2Bits = stage1Bits := Nat.min_eq_left hLe
  exact ⟨hMin, by rw [hMin]; exact hWeaker⟩

end Pqsb03

-- Axiom audit (ZERO sorryAx, ZERO Classical.choice!)
#print axioms Pqsb03.two_stage_conservation
#print axioms Pqsb03.hybrid_monotonic_value_bounds
#print axioms Pqsb03.reduced_fixture_never_reports_level124
#print axioms Pqsb03.insufficient_confirmations_never_terminal
#print axioms Pqsb03.reorg_frozen_never_reports_terminal
#print axioms Pqsb03.at_most_one_distinct_hybrid_artifact
#print axioms Pqsb03.accounting_graph_consistency
#print axioms Pqsb03.reorg_preserves_fence_and_demotes
#print axioms Pqsb03.separation_proof_without_binding_allows_redirect
#print axioms Pqsb03.separation_binding_without_liveness_allows_timeout
#print axioms Pqsb03.separation_retained_setup_breaks_safety
#print axioms Pqsb03.terminal_profile_does_not_elevate_stage1_bound
