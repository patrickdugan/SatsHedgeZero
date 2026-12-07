/-
  PQ-DLC-08: Conditional State-Machine Invariants for Private Pre-Event Candidate Preparation,
  Claim-Before-Witness-Assembly, Shared Owner Fence, Cached Replay, and Crash Checkpoints.

  EXPLICIT SCOPE & LIMITATION NOTICE:
    These Lean 4.19.0 theorems prove finite abstract state-machine invariants ONLY (matching
    `preparation_model.py` and `prepared_custody.py`). They are NOT computational cryptographic
    security proofs (PQSB forgery bounds, SHA-256 hiding, SLH-DSA EUF-CMA, ML-KEM IND-CCA2)
    and NOT hardware/storage durability or distributed liveness proofs. A separate reviewed
    cryptographic protocol proof is required before any production custody enablement.

  Verified with Lean 4.19.0, zero `sorryAx`, zero warnings, standard kernel axioms only.
-/

namespace PqDlc08

inductive OwnerBranch where
  | recovery
  | refund
  deriving DecidableEq, Repr

structure OwnerPoolState where
  recoveryReady : Bool := false
  refundReady : Bool := false
  claimed : Option OwnerBranch := none
  claimedPlan : Option Nat := none
  cachedArtifact : Option Nat := none
  sealedArtifact : Option Nat := none
  exposed : Bool := false
  assembleCalls : Nat := 0
  deriving DecidableEq, Repr

/-- Private candidate preparation sets readiness ONLY; it NEVER claims the fence,
    NEVER calls witness assembly, and NEVER exposes any artifact. -/
def prepareOwner (s : OwnerPoolState) (b : OwnerBranch) : OwnerPoolState :=
  match b with
  | .recovery => { s with recoveryReady := true }
  | .refund   => { s with refundReady := true }

/-- Step 1 of `finalize`: atomic fence claim BEFORE witness assembly. -/
def claimFence (s : OwnerPoolState) (b : OwnerBranch) (plan : Nat) : Option OwnerPoolState :=
  match s.claimed with
  | none => some { s with claimed := some b, claimedPlan := some plan }
  | some _ => none

/-- Step 2 of `finalize`: assemble witness ONLY when fence is already claimed for `plan`,
    then cache validated artifact in VaultStore. -/
def assembleAndCache (s : OwnerPoolState) (plan artifact : Nat) : Option OwnerPoolState :=
  match s.claimed, s.claimedPlan, s.cachedArtifact with
  | some _, some p, none =>
      if p = plan then
        some { s with cachedArtifact := some artifact, assembleCalls := s.assembleCalls + 1 }
      else
        none
  | _, _, _ => none

/-- Step 3 of `finalize` (or `resume_seal` on restart): seal cached artifact in IndependentFence. -/
def sealArtifact (s : OwnerPoolState) : Option OwnerPoolState :=
  match s.claimed, s.cachedArtifact with
  | some _, some a => some { s with sealedArtifact := some a }
  | _, _ => none

/-- `release`: re-validate & `resume_seal`, check local policy `policyOk`, then expose cached bytes.
    On policy rejection (`policyOk = false`), cached & sealed bytes stay intact without exposure
    or a second assembly call. -/
def releaseCached (s : OwnerPoolState) (policyOk : Bool) : Option (OwnerPoolState × Nat) :=
  match sealArtifact s with
  | some sSealed =>
      match sSealed.cachedArtifact with
      | some a =>
          if policyOk then
            some ({ sSealed with exposed := true }, a)
          else
            none
      | none => none
  | none => none

/-- Theorem 1 (Private Readiness Does Not Claim or Expose): Preparing BOTH owner recovery and
    refund candidates privately leaves the shared fence unclaimed, assembly count 0, and
    exposed = false. -/
theorem prepare_both_does_not_claim_or_expose :
    let s0 : OwnerPoolState := {}
    let s1 := prepareOwner (prepareOwner s0 .recovery) .refund
    s1.recoveryReady = true ∧
    s1.refundReady = true ∧
    s1.claimed = none ∧
    s1.assembleCalls = 0 ∧
    s1.exposed = false := by
  decide

/-- Theorem 2 (Claim Precedes Witness Assembly): `assembleAndCache` strictly returns `none`
    whenever `s.claimed = none`. -/
theorem claim_precedes_witness_assembly (s : OwnerPoolState) (plan art : Nat)
    (hunclaimed : s.claimed = none) :
    assembleAndCache s plan art = none := by
  simp [assembleAndCache, hunclaimed]

/-- Theorem 3 (Frozen Template Plan Binding): Once claimed for `plan1`, `assembleAndCache`
    strictly rejects any altered template `plan2 ≠ plan1`. -/
theorem frozen_template_binds_plan (s : OwnerPoolState) (b : OwnerBranch) (plan1 plan2 art : Nat)
    (hne : plan1 ≠ plan2)
    (hc : s.claimed = some b) (hp : s.claimedPlan = some plan1) (hcache : s.cachedArtifact = none) :
    assembleAndCache s plan2 art = none := by
  simp [assembleAndCache, hc, hp, hcache, hne]

/-- Theorem 4 (Shared Owner Fence At-Most-One Branch): Once `immediate_recovery` claims the
    shared owner fence, claiming `refund` (or any second plan) strictly returns `none`. -/
theorem owner_shared_fence_excludes_other_branch (s : OwnerPoolState) (b1 b2 : OwnerBranch) (p1 p2 : Nat)
    (s1 : OwnerPoolState) (hclaim : claimFence s b1 p1 = some s1) :
    claimFence s1 b2 p2 = none := by
  cases h : s.claimed with
  | some _ => simp [claimFence, h] at hclaim
  | none =>
      simp [claimFence, h] at hclaim
      subst hclaim
      simp [claimFence]

/-- Theorem 5 (Crash 1 — SIGKILL Before Claim Preserves Refund Liveness): If crash happens
    after private preparation before claim, reopening the durable state permits claiming and
    completing `refund` with `assembleCalls = 1`. -/
theorem crash_before_claim_preserves_refund_liveness (planRef artRef : Nat) :
    let sPrep := prepareOwner (prepareOwner {} .recovery) .refund
    match claimFence sPrep .refund planRef with
    | some sClaimed =>
        match assembleAndCache sClaimed planRef artRef with
        | some sCached =>
            match releaseCached sCached true with
            | some (sOut, outArt) =>
                outArt = artRef ∧ sOut.assembleCalls = 1 ∧ sOut.exposed = true
            | none => False
        | none => False
    | none => False := by
  simp [prepareOwner, claimFence, assembleAndCache, releaseCached, sealArtifact]

/-- Theorem 6 (Crash 2 — SIGKILL After Claim Before Cache Burns Closed): If crash happens after
    claiming `recovery` before caching any artifact, BOTH `releaseCached` AND a subsequent
    `claimFence` for `refund` strictly return `none` (`0` second witness!). -/
theorem crash_after_claim_before_cache_burns_closed (planRec planRef : Nat) :
    let sPrep := prepareOwner (prepareOwner {} .recovery) .refund
    match claimFence sPrep .recovery planRec with
    | some sCrashed =>
        releaseCached sCrashed true = none ∧
        claimFence sCrashed .refund planRef = none ∧
        sCrashed.assembleCalls = 0
    | none => False := by
  simp [prepareOwner, claimFence, releaseCached, sealArtifact]

/-- Theorem 7 (Crash 3 — SIGKILL After Cache Before Seal Resumes Identical Replay): If crash
    happens after caching `artRec` and before `fence.seal`, `releaseCached` on restart resumes
    sealing and returns exact `artRec` with ZERO extra assembly calls (`assembleCalls = 1`). -/
theorem crash_after_cache_before_seal_resumes_identical_replay (planRec artRec : Nat) :
    let sPrep := prepareOwner (prepareOwner {} .recovery) .refund
    match claimFence sPrep .recovery planRec with
    | some sClaimed =>
        match assembleAndCache sClaimed planRec artRec with
        | some sCrashedBeforeSeal =>
            sCrashedBeforeSeal.sealedArtifact = none ∧
            match releaseCached sCrashedBeforeSeal true with
            | some (sRel1, out1) =>
                match releaseCached sRel1 true with
                | some (sRel2, out2) =>
                    out1 = artRec ∧ out2 = artRec ∧
                    sRel1.sealedArtifact = some artRec ∧
                    sRel2.assembleCalls = 1
                | none => False
            | none => False
        | none => False
    | none => False := by
  simp [prepareOwner, claimFence, assembleAndCache, releaseCached, sealArtifact]

/-- Theorem 8 (Mempool Policy Rejection Permits Identical Cached Retry With Zero Re-Sign):
    When `policyOk = false`, `releaseCached` rejects without setting `exposed = true`; retrying
    later when `policyOk = true` returns the exact cached artifact with unchanged `assembleCalls`. -/
theorem policy_rejection_preserves_exact_cached_retry (s : OwnerPoolState) (b : OwnerBranch) (art : Nat)
    (hc : s.claimed = some b) (hca : s.cachedArtifact = some art) :
    releaseCached s false = none ∧
    (∃ sOut, releaseCached s true = some (sOut, art) ∧ sOut.assembleCalls = s.assembleCalls ∧ sOut.exposed = true) := by
  simp [releaseCached, sealArtifact, hc, hca]

#print axioms prepare_both_does_not_claim_or_expose
#print axioms claim_precedes_witness_assembly
#print axioms frozen_template_binds_plan
#print axioms owner_shared_fence_excludes_other_branch
#print axioms crash_before_claim_preserves_refund_liveness
#print axioms crash_after_claim_before_cache_burns_closed
#print axioms crash_after_cache_before_seal_resumes_identical_replay
#print axioms policy_rejection_preserves_exact_cached_retry

end PqDlc08
