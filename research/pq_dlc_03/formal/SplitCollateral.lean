import Std

/-!
PQ-DLC-03 formal state-machine invariants:
  1. Exact-CET atomic input consumption (`exact_cet_atomic`)
  2. Separate refund authority & crash-resilient independent refunds (`separate_refund_authority_A/B`,
     `crash_leaves_refund_fences_unclaimed`, both refund orders `A -> B` and `B -> A`)
  3. Monotone contract-level settlement fence, reorg fence preservation, and byte-identical replay
     (`settlement_decision_immutable`, `identical_byte_replay`, `reorg_preserves_fences`)
  4. Prior confirmed refund invalidates exact two-input CET (`prior_refund_blocks_exact_cet`)
  5. Post-expiry CET vs refund race witness (`post_expiry_cet_race_possible`)
  6. Value conservation for split collateral CET and individual owner refunds
  7. Explicit negative counterexample for SIGHASH_ALL|ANYONECANPAY (0x81) input substitution
     breaking strict exact-CET atomicity (`acp_input_substitution_breaks_atomicity`)

Scope & disclaimer:
  These are CONDITIONAL finite state-machine invariants assuming faithful enforcement of Bitcoin
  consensus rules for SIGHASH_ALL exact-input spending, durable independent SQLite custody fences,
  and a verified contract template. They do NOT prove quantum resistance, hash/ECDSA/PQSB puzzle
  security, or liveness of an offline signer or miner inclusion.
-/

namespace PqDlc03

/-! ## Part 1: Split-Collateral Contract Terms and Value Conservation -/

inductive Outcome where
  | A
  | B
  deriving DecidableEq, Repr

structure SplitContract where
  collateralA : Nat
  collateralB : Nat
  cetFee : Nat
  refundFee : Nat
  expiryHeight : Nat
  recipientA : Nat
  recipientB : Nat
  payoutA : Outcome → Nat
  payoutB : Outcome → Nat

def ValidSplitContract (c : SplitContract) : Prop :=
  0 < c.expiryHeight ∧
  0 < c.cetFee ∧
  0 < c.refundFee ∧
  c.recipientA ≠ c.recipientB ∧
  1000 + c.refundFee ≤ c.collateralA ∧
  1000 + c.refundFee ≤ c.collateralB ∧
  ∀ o : Outcome,
    1000 ≤ c.payoutA o ∧
    1000 ≤ c.payoutB o ∧
    c.payoutA o + c.payoutB o + c.cetFee = c.collateralA + c.collateralB

theorem cet_value_conservation {c : SplitContract} (hv : ValidSplitContract c) (o : Outcome) :
    c.payoutA o + c.payoutB o + c.cetFee = c.collateralA + c.collateralB :=
  (hv.2.2.2.2.2.2 o).2.2

theorem refund_a_conservation {c : SplitContract} (hv : ValidSplitContract c) :
    (c.collateralA - c.refundFee) + c.refundFee = c.collateralA ∧
    1000 ≤ c.collateralA - c.refundFee := by
  have h := hv.2.2.2.2.1
  omega

theorem refund_b_conservation {c : SplitContract} (hv : ValidSplitContract c) :
    (c.collateralB - c.refundFee) + c.refundFee = c.collateralB ∧
    1000 ≤ c.collateralB - c.refundFee := by
  have h := hv.2.2.2.2.2.1
  omega

def smokeContract : SplitContract :=
  { collateralA := 50000
    collateralB := 50000
    cetFee := 2500
    refundFee := 2000
    expiryHeight := 120
    recipientA := 1
    recipientB := 2
    payoutA := fun o => match o with | .A => 90000 | .B => 7500
    payoutB := fun o => match o with | .A => 7500 | .B => 90000 }

theorem smoke_contract_valid : ValidSplitContract smokeContract := by
  simp [ValidSplitContract, smokeContract]
  intro o
  cases o <;> simp

/-! ## Part 2: Exact-CET Split-Collateral State Machine (with Separate Fences & Reorgs) -/

inductive UtxoState where
  | open_
  | settled
  | refunded
  deriving DecidableEq, Repr

structure CetArtifact where
  outcome : Outcome
  txBytesId : Nat
  deriving DecidableEq, Repr

structure RefundArtifact where
  txBytesId : Nat
  deriving DecidableEq, Repr

structure SplitState where
  expired : Bool := false
  -- Contract-level monotone settlement fence (coordinates Pool_S_A and Pool_S_B atomically)
  settleClaim : Option Outcome := none
  settleCached : Option CetArtifact := none
  settleBurned : Bool := false
  -- Independent owner refund fences (never claimed or burned by settlement)
  refundFenceA : Option RefundArtifact := none
  refundFenceB : Option RefundArtifact := none
  -- On-chain UTXO states for Vault A and Vault B
  utxoA : UtxoState := .open_
  utxoB : UtxoState := .open_
  deriving DecidableEq, Repr

/-- Exact-CET transitions (strict SIGHASH_ALL two-input settlement + independent owner CLTV refunds + reorgs). -/
inductive Step : SplitState → SplitState → Prop where
  | expire {s : SplitState} :
      s.expired = false →
      Step s { s with expired := true }

  | claimSettle {s : SplitState} (o : Outcome) :
      s.expired = false →
      s.settleClaim = none →
      s.utxoA = .open_ →
      s.utxoB = .open_ →
      Step s { s with settleClaim := some o }

  | cacheCet {s : SplitState} (o : Outcome) (txId : Nat) :
      s.settleClaim = some o →
      s.settleCached = none →
      s.settleBurned = false →
      Step s { s with settleCached := some ⟨o, txId⟩ }

  | crashSettle {s : SplitState} (o : Outcome) :
      s.settleClaim = some o →
      s.settleCached = none →
      s.settleBurned = false →
      Step s { s with settleBurned := true }

  /-- Atomic two-input SIGHASH_ALL CET mining: requires BOTH UTXOs open and transitions BOTH to settled. -/
  | mineCet {s : SplitState} (a : CetArtifact) :
      s.settleCached = some a →
      s.utxoA = .open_ →
      s.utxoB = .open_ →
      Step s { s with utxoA := .settled, utxoB := .settled }

  /-- Independent Owner A refund: requires only expiry and Vault A open; completely independent of settlement & B. -/
  | refundA {s : SplitState} (txId : Nat) :
      s.expired = true →
      s.utxoA = .open_ →
      (s.refundFenceA = none ∨ s.refundFenceA = some ⟨txId⟩) →
      Step s { s with refundFenceA := some ⟨txId⟩, utxoA := .refunded }

  /-- Independent Owner B refund: requires only expiry and Vault B open; completely independent of settlement & A. -/
  | refundB {s : SplitState} (txId : Nat) :
      s.expired = true →
      s.utxoB = .open_ →
      (s.refundFenceB = none ∨ s.refundFenceB = some ⟨txId⟩) →
      Step s { s with refundFenceB := some ⟨txId⟩, utxoB := .refunded }

  /-- Chain reorg unconfirming a mined exact CET: reopens BOTH UTXOs together while preserving all fences. -/
  | reorgCet {s : SplitState} :
      s.utxoA = .settled →
      s.utxoB = .settled →
      Step s { s with utxoA := .open_, utxoB := .open_ }

  /-- Chain reorg unconfirming Owner A's refund: reopens UTXO A while preserving all fences. -/
  | reorgRefundA {s : SplitState} :
      s.utxoA = .refunded →
      Step s { s with utxoA := .open_ }

  /-- Chain reorg unconfirming Owner B's refund: reopens UTXO B while preserving all fences. -/
  | reorgRefundB {s : SplitState} :
      s.utxoB = .refunded →
      Step s { s with utxoB := .open_ }

  /-- Identical-byte replay of cached CET (no state change, emits exact cached txBytesId). -/
  | replayCet {s : SplitState} (a : CetArtifact) :
      s.settleCached = some a →
      Step s s

inductive Reachable : SplitState → SplitState → Prop where
  | refl (s : SplitState) : Reachable s s
  | tail {s t u : SplitState} : Reachable s t → Step t u → Reachable s u

/-! ## Part 3: Core Exact-CET Lifecycle Invariants -/

def Inv (s : SplitState) : Prop :=
  -- 1. Strict atomic input consumption: Vault A is settled iff Vault B is settled
  (s.utxoA = .settled ↔ s.utxoB = .settled) ∧
  -- 2. Never both cached and burned
  (¬ (s.settleCached.isSome ∧ s.settleBurned = true)) ∧
  -- 3. Any cached CET matches the unique claimed settlement outcome
  (∀ a, s.settleCached = some a → s.settleClaim = some a.outcome) ∧
  -- 4. Settled UTXOs require a cached CET
  (s.utxoA = .settled → s.settleCached.isSome) ∧
  -- 5. Refunded UTXOs require expiry and corresponding owner refund fence
  (s.utxoA = .refunded → s.expired = true ∧ s.refundFenceA.isSome) ∧
  (s.utxoB = .refunded → s.expired = true ∧ s.refundFenceB.isSome)

theorem init_inv : Inv ({} : SplitState) := by
  simp [Inv]

theorem step_inv {s t : SplitState} (h : Step s t) (hi : Inv s) : Inv t := by
  obtain ⟨hatom, hcb, hmatch, hset, hrefA, hrefB⟩ := hi
  cases h with
  | expire hexp =>
      refine ⟨hatom, hcb, hmatch, hset, ?_, ?_⟩
      · intro hA; exact ⟨rfl, (hrefA hA).2⟩
      · intro hB; exact ⟨rfl, (hrefB hB).2⟩
  | claimSettle o hexp hnone hA hB =>
      refine ⟨hatom, hcb, ?_, hset, hrefA, hrefB⟩
      intro a ha
      have hc := hmatch a ha
      rw [hnone] at hc
      cases hc
  | cacheCet o txId hcl hnone hnb =>
      refine ⟨hatom, ?_, ?_, ?_, hrefA, hrefB⟩
      · simp [hnb]
      · intro a ha
        cases Option.some.inj ha
        exact hcl
      · intro _; simp
  | crashSettle o hcl hnone hnb =>
      refine ⟨hatom, ?_, hmatch, hset, hrefA, hrefB⟩
      simp [hnone]
  | mineCet a hcached hA hB =>
      refine ⟨by simp, hcb, hmatch, ?_, by simp, by simp⟩
      intro _; simp [hcached]
  | refundA txId hexp hA hf =>
      refine ⟨?_, hcb, hmatch, ?_, ?_, ?_⟩
      · constructor
        · intro h; cases h
        · intro hB
          have hAs := hatom.mpr hB
          rw [hA] at hAs
          cases hAs
      · intro h; cases h
      · intro _; exact ⟨hexp, by simp⟩
      · exact hrefB
  | refundB txId hexp hB hf =>
      refine ⟨?_, hcb, hmatch, hset, hrefA, ?_⟩
      · constructor
        · intro hA
          have hBs := hatom.mp hA
          rw [hB] at hBs
          cases hBs
        · intro h; cases h
      · intro _; exact ⟨hexp, by simp⟩
  | reorgCet hA hB =>
      refine ⟨by simp, hcb, hmatch, by simp, by simp, by simp⟩
  | reorgRefundA hA =>
      refine ⟨?_, hcb, hmatch, by simp, by simp, hrefB⟩
      constructor
      · intro h; cases h
      · intro hB
        have hAs := hatom.mpr hB
        rw [hA] at hAs
        cases hAs
  | reorgRefundB hB =>
      refine ⟨?_, hcb, hmatch, hset, hrefA, by simp⟩
      constructor
      · intro hA
        have hBs := hatom.mp hA
        rw [hB] at hBs
        cases hBs
      · intro h; cases h
  | replayCet a hcached =>
      exact ⟨hatom, hcb, hmatch, hset, hrefA, hrefB⟩

theorem reachable_inv {s t : SplitState} (hr : Reachable s t) (hi : Inv s) : Inv t := by
  induction hr with
  | refl => exact hi
  | tail _ hstep ih => exact step_inv hstep ih

/-- Main safety theorem 1: Exact-CET atomic input consumption across every reachable state (including reorgs). -/
theorem exact_cet_atomic {s : SplitState} (hr : Reachable ({} : SplitState) s) :
    s.utxoA = .settled ↔ s.utxoB = .settled :=
  (reachable_inv hr init_inv).1

/-! ## Part 4: Monotone Fences, Identical-Byte Replay, and Reorg Preservation -/

theorem settleClaim_monotone {s t : SplitState} {o : Outcome}
    (h : Step s t) (hc : s.settleClaim = some o) : t.settleClaim = some o := by
  cases h <;> simp_all

theorem settleCached_monotone {s t : SplitState} {a : CetArtifact}
    (h : Step s t) (hc : s.settleCached = some a) : t.settleCached = some a := by
  cases h <;> simp_all

theorem refundFenceA_monotone {s t : SplitState} {r : RefundArtifact}
    (h : Step s t) (hf : s.refundFenceA = some r) : t.refundFenceA = some r := by
  cases h with
  | refundA txId _ _ hopt =>
      rcases hopt with hnone | hsame
      · rw [hf] at hnone; cases hnone
      · simp_all
  | _ => exact hf

theorem refundFenceB_monotone {s t : SplitState} {r : RefundArtifact}
    (h : Step s t) (hf : s.refundFenceB = some r) : t.refundFenceB = some r := by
  cases h with
  | refundB txId _ _ hopt =>
      rcases hopt with hnone | hsame
      · rw [hf] at hnone; cases hnone
      · simp_all
  | _ => exact hf

theorem reachable_settleClaim {s t : SplitState} {o : Outcome}
    (hr : Reachable s t) (hc : s.settleClaim = some o) : t.settleClaim = some o := by
  induction hr with
  | refl => exact hc
  | tail _ hstep ih => exact settleClaim_monotone hstep ih

theorem reachable_settleCached {s t : SplitState} {a : CetArtifact}
    (hr : Reachable s t) (ha : s.settleCached = some a) : t.settleCached = some a := by
  induction hr with
  | refl => exact ha
  | tail _ hstep ih => exact settleCached_monotone hstep ih

theorem settlement_decision_immutable {s t : SplitState} {o o' : Outcome}
    (hr : Reachable s t) (hc : s.settleClaim = some o) (hc' : t.settleClaim = some o') :
    o = o' := by
  have h := reachable_settleClaim hr hc
  rw [h] at hc'
  exact Option.some.inj hc'

theorem identical_byte_replay {s t : SplitState} {a b : CetArtifact}
    (hr : Reachable s t) (ha : s.settleCached = some a) (hb : t.settleCached = some b) :
    a.txBytesId = b.txBytesId := by
  have h := reachable_settleCached hr ha
  rw [h] at hb
  exact congrArg CetArtifact.txBytesId (Option.some.inj hb)

theorem reorg_preserves_fences {s t : SplitState}
    (h : Step s t)
    (hreorg : (s.utxoA = .settled ∧ s.utxoB = .settled ∧ t = { s with utxoA := .open_, utxoB := .open_ }) ∨
              (s.utxoA = .refunded ∧ t = { s with utxoA := .open_ }) ∨
              (s.utxoB = .refunded ∧ t = { s with utxoB := .open_ })) :
    t.settleClaim = s.settleClaim ∧
    t.settleCached = s.settleCached ∧
    t.settleBurned = s.settleBurned ∧
    t.refundFenceA = s.refundFenceA ∧
    t.refundFenceB = s.refundFenceB := by
  rcases hreorg with ⟨_, _, rfl⟩ | ⟨_, rfl⟩ | ⟨_, rfl⟩ <;> exact ⟨rfl, rfl, rfl, rfl, rfl⟩

/-! ## Part 5: Separate Refund Authority, Crash Resilience, Refund Orders, and Race Semantics -/

/-- Settlement claim, cache, or crash NEVER modifies either owner's refund fence. -/
theorem settlement_ops_leave_refund_fences_untouched {s t : SplitState}
    (h : Step s t)
    (hnotref : (∀ txId, t ≠ { s with refundFenceA := some ⟨txId⟩, utxoA := .refunded }) ∧
               (∀ txId, t ≠ { s with refundFenceB := some ⟨txId⟩, utxoB := .refunded })) :
    t.refundFenceA = s.refundFenceA ∧ t.refundFenceB = s.refundFenceB := by
  cases h with
  | refundA txId _ _ _ => exact absurd rfl (hnotref.1 txId)
  | refundB txId _ _ _ => exact absurd rfl (hnotref.2 txId)
  | _ => exact ⟨rfl, rfl⟩

theorem crash_leaves_refund_fences_unclaimed {s : SplitState} {o : Outcome}
    (hcl : s.settleClaim = some o)
    (hnone : s.settleCached = none)
    (hnb : s.settleBurned = false)
    (hfa : s.refundFenceA = none)
    (hfb : s.refundFenceB = none) :
    let t := { s with settleBurned := true }
    Step s t ∧ t.refundFenceA = none ∧ t.refundFenceB = none :=
  ⟨Step.crashSettle o hcl hnone hnb, hfa, hfb⟩

/-- Separate refund authority for Owner A: after expiry, if Vault A is open and Owner A's own refund fence
    is unclaimed (regardless of settlement claim/cache/burn or Vault B's state), Owner A can refund. -/
theorem separate_refund_authority_A {s : SplitState} (txId : Nat)
    (hexp : s.expired = true)
    (hopen : s.utxoA = .open_)
    (hf : s.refundFenceA = none ∨ s.refundFenceA = some ⟨txId⟩) :
    Step s { s with refundFenceA := some ⟨txId⟩, utxoA := .refunded } :=
  Step.refundA txId hexp hopen hf

/-- Symmetric separate refund authority for Owner B. -/
theorem separate_refund_authority_B {s : SplitState} (txId : Nat)
    (hexp : s.expired = true)
    (hopen : s.utxoB = .open_)
    (hf : s.refundFenceB = none ∨ s.refundFenceB = some ⟨txId⟩) :
    Step s { s with refundFenceB := some ⟨txId⟩, utxoB := .refunded } :=
  Step.refundB txId hexp hopen hf

/-- Both refund orders (A -> B and B -> A) are reachable after a mid-claim settlement signer crash. -/
theorem both_refund_orders_after_crash (o : Outcome) (txA txB : Nat) :
    let sCrash : SplitState := { expired := true, settleClaim := some o, settleBurned := true }
    let sDone : SplitState :=
      { sCrash with refundFenceA := some ⟨txA⟩, refundFenceB := some ⟨txB⟩, utxoA := .refunded, utxoB := .refunded }
    Reachable ({} : SplitState) sCrash ∧
    (∃ sMidA, Step sCrash sMidA ∧ sMidA.utxoA = .refunded ∧ sMidA.utxoB = .open_ ∧ Step sMidA sDone) ∧
    (∃ sMidB, Step sCrash sMidB ∧ sMidB.utxoB = .refunded ∧ sMidB.utxoA = .open_ ∧ Step sMidB sDone) := by
  intro sCrash sDone
  have h1 : Step ({} : SplitState) { settleClaim := some o } := Step.claimSettle o rfl rfl rfl rfl
  have h2 : Step { settleClaim := some o } { settleClaim := some o, settleBurned := true } :=
    Step.crashSettle o rfl rfl rfl
  have h3 : Step { settleClaim := some o, settleBurned := true } sCrash := Step.expire rfl
  have hreach : Reachable ({} : SplitState) sCrash :=
    Reachable.tail (Reachable.tail (Reachable.tail (Reachable.refl _) h1) h2) h3
  refine ⟨hreach, ?_, ?_⟩
  · refine ⟨{ sCrash with refundFenceA := some ⟨txA⟩, utxoA := .refunded }, ?_, rfl, rfl, ?_⟩
    · exact Step.refundA txA rfl rfl (Or.inl rfl)
    · exact Step.refundB txB rfl rfl (Or.inl rfl)
  · refine ⟨{ sCrash with refundFenceB := some ⟨txB⟩, utxoB := .refunded }, ?_, rfl, rfl, ?_⟩
    · exact Step.refundB txB rfl rfl (Or.inl rfl)
    · exact Step.refundA txA rfl rfl (Or.inl rfl)

/-- Prior confirmed refund on EITHER collateral UTXO permanently blocks exact two-input CET settlement. -/
theorem prior_refund_blocks_exact_cet {s t : SplitState}
    (href : s.utxoA = .refunded ∨ s.utxoB = .refunded)
    (hstep : Step s t) :
    ¬ (t.utxoA = .settled ∧ t.utxoB = .settled) := by
  intro ⟨hAt, hBt⟩
  cases hstep with
  | mineCet _ _ hA hB =>
      rcases href with hAr | hBr
      · rw [hA] at hAr; cases hAr
      · rw [hB] at hBr; cases hBr
  | expire _ =>
      rcases href with hAr | hBr
      · rw [hAr] at hAt; cases hAt
      · rw [hBr] at hBt; cases hBt
  | claimSettle _ _ _ hA _ =>
      rw [hA] at hAt; cases hAt
  | cacheCet _ _ _ _ _ =>
      rcases href with hAr | hBr
      · rw [hAr] at hAt; cases hAt
      · rw [hBr] at hBt; cases hBt
  | crashSettle _ _ _ _ =>
      rcases href with hAr | hBr
      · rw [hAr] at hAt; cases hAt
      · rw [hBr] at hBt; cases hBt
  | refundA _ _ _ _ => cases hAt
  | refundB _ _ _ _ => cases hBt
  | reorgCet _ _ => cases hAt
  | reorgRefundA _ => cases hAt
  | reorgRefundB _ => cases hBt
  | replayCet _ _ =>
      rcases href with hAr | hBr
      · rw [hAr] at hAt; cases hAt
      · rw [hBr] at hBt; cases hBt

/-- Post-expiry race witness: CLTV does NOT upper-bound settlement validity; if a CET was cached before
    expiry and both UTXOs remain open after expiry, BOTH `mineCet` and `refundA` are simultaneously enabled. -/
theorem post_expiry_cet_race_possible (o : Outcome) (cetId refAId : Nat) :
    let sRace : SplitState := { expired := true, settleClaim := some o, settleCached := some ⟨o, cetId⟩ }
    Reachable ({} : SplitState) sRace ∧
    Step sRace { sRace with utxoA := .settled, utxoB := .settled } ∧
    Step sRace { sRace with refundFenceA := some ⟨refAId⟩, utxoA := .refunded } := by
  intro sRace
  have h1 : Step ({} : SplitState) { settleClaim := some o } := Step.claimSettle o rfl rfl rfl rfl
  have h2 : Step { settleClaim := some o } { settleClaim := some o, settleCached := some ⟨o, cetId⟩ } :=
    Step.cacheCet o cetId rfl rfl rfl
  have h3 : Step { settleClaim := some o, settleCached := some ⟨o, cetId⟩ } sRace := Step.expire rfl
  exact ⟨
    Reachable.tail (Reachable.tail (Reachable.tail (Reachable.refl _) h1) h2) h3,
    Step.mineCet ⟨o, cetId⟩ rfl rfl rfl,
    Step.refundA refAId rfl rfl (Or.inl rfl)
  ⟩

/-! ## Part 6: Negative Counterexample — SIGHASH_ALL|ANYONECANPAY (0x81) Input Substitution -/

/-- Extended transition relation adding `acpSubstituteB`: models a 0x81 witness on Input A being spliced
    with an external replacement input after Input B was already refunded. -/
inductive StepAcp : SplitState → SplitState → Prop where
  | base {s t : SplitState} : Step s t → StepAcp s t
  | acpSubstituteB {s : SplitState} (a : CetArtifact) :
      s.settleCached = some a →
      s.utxoA = .open_ →
      s.utxoB = .refunded →
      StepAcp s { s with utxoA := .settled }

inductive ReachableAcp : SplitState → SplitState → Prop where
  | refl (s : SplitState) : ReachableAcp s s
  | tail {s t u : SplitState} : ReachableAcp s t → StepAcp t u → ReachableAcp s u

/-- Negative theorem: under SIGHASH_ALL|ANYONECANPAY (0x81) input substitution, strict exact-CET
    atomicity (`utxoA = settled ↔ utxoB = settled`) is FALSE. -/
theorem acp_input_substitution_breaks_atomicity (o : Outcome) (cetId refBId : Nat) :
    ∃ s : SplitState,
      ReachableAcp ({} : SplitState) s ∧
      s.utxoA = .settled ∧
      s.utxoB = .refunded ∧
      ¬ (s.utxoA = .settled ↔ s.utxoB = .settled) := by
  let s1 : SplitState := { settleClaim := some o }
  let s2 : SplitState := { s1 with settleCached := some ⟨o, cetId⟩ }
  let s3 : SplitState := { s2 with expired := true }
  let s4 : SplitState := { s3 with refundFenceB := some ⟨refBId⟩, utxoB := .refunded }
  let s5 : SplitState := { s4 with utxoA := .settled }
  have h1 : StepAcp ({} : SplitState) s1 := StepAcp.base (Step.claimSettle o rfl rfl rfl rfl)
  have h2 : StepAcp s1 s2 := StepAcp.base (Step.cacheCet o cetId rfl rfl rfl)
  have h3 : StepAcp s2 s3 := StepAcp.base (Step.expire rfl)
  have h4 : StepAcp s3 s4 := StepAcp.base (Step.refundB refBId rfl rfl (Or.inl rfl))
  have h5 : StepAcp s4 s5 := StepAcp.acpSubstituteB ⟨o, cetId⟩ rfl rfl rfl
  refine ⟨s5, ?_, rfl, rfl, ?_⟩
  · exact ReachableAcp.tail (ReachableAcp.tail (ReachableAcp.tail (ReachableAcp.tail (ReachableAcp.tail (ReachableAcp.refl _) h1) h2) h3) h4) h5
  · simp [s5, s4]

#print axioms cet_value_conservation
#print axioms refund_a_conservation
#print axioms refund_b_conservation
#print axioms smoke_contract_valid
#print axioms exact_cet_atomic
#print axioms settlement_decision_immutable
#print axioms identical_byte_replay
#print axioms reorg_preserves_fences
#print axioms settlement_ops_leave_refund_fences_untouched
#print axioms crash_leaves_refund_fences_unclaimed
#print axioms separate_refund_authority_A
#print axioms separate_refund_authority_B
#print axioms both_refund_orders_after_crash
#print axioms prior_refund_blocks_exact_cet
#print axioms post_expiry_cet_race_possible
#print axioms acp_input_substitution_breaks_atomicity

end PqDlc03
