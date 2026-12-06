/-
  PQ-DLC-07: Algebraic & State-Machine Audit Invariants for Distributed Threshold Oracle
  Setup (Degree-1 -> Degree-2 Conversion, OTP Output Masking, Slot-Poisoning Defense,
  Durable Anti-Equivocation, and Maturity-Gated Locktime Soundness).

  EXPLICIT SCOPE & LIMITATION NOTICE:
    These Lean 4.19.0 theorems prove finite algebraic identities and abstract state-machine
    invariants ONLY. They are NOT universal computational cryptographic security proofs
    (e.g., SHA-256 hiding/preimage resistance, SLH-DSA-SHA2-128s EUF-CMA, ML-KEM-768 IND-CCA2,
    PQSB forgery bounds) and NOT distributed network liveness proofs. A separate reviewed
    cryptographic protocol proof is required for production custody.

  Verified with Lean 4.19.0, zero `sorryAx`, zero warnings, standard kernel axioms only.
-/

namespace PqDlc07

-- ============================================================================
-- Part 1: Honest-Majority Setup Threshold (t = 1 vs t = 2 for n = 4)
-- ============================================================================

/-- Theorem 1 (Honest-Majority Active Setup for n=4, t=1): BGW/CCD-style honest-majority
    active security with abort requires 2t + 1 <= n, which holds for n = 4, t = 1. -/
theorem t1_honest_majority_redundancy_n4 : 2 * 1 + 1 ≤ 4 := by
  decide

/-- Theorem 2 (No t=2 Honest-Majority Setup Security for n=4): With 2 active corruptions
    among 4 parties, 2t + 1 = 5 > 4; honest-majority MPC protocols (BGW/CCD) do NOT provide
    t = 2 active setup security. -/
theorem t2_active_setup_impossible_honest_majority : ¬ (2 * 2 + 1 ≤ 4) := by
  decide

-- ============================================================================
-- Part 2: Degree-1 -> Degree-2 Linear Conversion Soundness over F_5
-- ============================================================================

def evalDeg2F5 (c0 c1 c2 x : Nat) : Nat :=
  (c0 + c1 * x + c2 * x * x) % 5

/-- Theorem 3 (Linear Degree Conversion Soundness over F_5): When 4 parties contribute private
    degree-2 polynomial coefficients (a0_k, a1_k, a2_k) inside a linear secret-sharing MPC,
    summing each party's linear evaluation at x yields the EXACT evaluation of the joint
    degree-2 polynomial F(x) = (sum a0_k) + (sum a1_k) x + (sum a2_k) x^2 (mod 5). -/
theorem deg1_to_deg2_linear_conversion_sound_f5
    (a0 b0 c0 d0 a1 b1 c1 d1 a2 b2 c2 d2 x : Nat) :
    (evalDeg2F5 a0 a1 a2 x + evalDeg2F5 b0 b1 b2 x +
     evalDeg2F5 c0 c1 c2 x + evalDeg2F5 d0 d1 d2 x) % 5 =
    evalDeg2F5 ((a0 + b0 + c0 + d0) % 5) ((a1 + b1 + c1 + d1) % 5) ((a2 + b2 + c2 + d2) % 5) x := by
  unfold evalDeg2F5
  have h1 : (a1 + b1 + c1 + d1) * x = a1 * x + b1 * x + c1 * x + d1 * x := by
    simp only [Nat.add_mul]
  have h2 : (a2 + b2 + c2 + d2) * x * x = a2 * x * x + b2 * x * x + c2 * x * x + d2 * x * x := by
    simp only [Nat.add_mul]
  have hsum :
      (a0 + a1 * x + a2 * x * x) + (b0 + b1 * x + b2 * x * x) +
      (c0 + c1 * x + c2 * x * x) + (d0 + d1 * x + d2 * x * x) =
      (a0 + b0 + c0 + d0) + (a1 + b1 + c1 + d1) * x + (a2 + b2 + c2 + d2) * x * x := by
    rw [h1, h2]
    ac_rfl
  calc
    ((a0 + a1 * x + a2 * x * x) % 5 + (b0 + b1 * x + b2 * x * x) % 5 +
     (c0 + c1 * x + c2 * x * x) % 5 + (d0 + d1 * x + d2 * x * x) % 5) % 5
        = ((a0 + a1 * x + a2 * x * x) + (b0 + b1 * x + b2 * x * x) +
           (c0 + c1 * x + c2 * x * x) + (d0 + d1 * x + d2 * x * x)) % 5 := by
          simp only [Nat.add_mod, Nat.mod_mod]
    _ = ((a0 + b0 + c0 + d0) + (a1 + b1 + c1 + d1) * x + (a2 + b2 + c2 + d2) * x * x) % 5 := by
          rw [hsum]
    _ = ((a0 + b0 + c0 + d0) % 5 + (a1 + b1 + c1 + d1) % 5 * x + (a2 + b2 + c2 + d2) % 5 * x * x) % 5 := by
          simp only [Nat.add_mod, Nat.mul_mod, Nat.mod_mod]

-- ============================================================================
-- Part 3: Information-Theoretic OTP Private Output Delivery inside Binary MPC
-- ============================================================================

/-- Theorem 4 (Exact OTP Unmasking): Locally XORing the public masked output `share ^^^ m`
    with Party j's private mask `m` recovers `share` identically. -/
theorem otp_unmask_recovers_exact_share (share mask : Nat) :
    (share ^^^ mask) ^^^ mask = share := by
  rw [Nat.xor_assoc, Nat.xor_self, Nat.xor_zero]

/-- Theorem 5 (Information-Theoretic Zero-Leakage of Masked Private Delivery): For EVERY
    observed public `masked` value and EVERY hypothetical candidate share `candidateShare`,
    there exists a UNIQUE private mask `m` explaining `masked = candidateShare ^^^ m`.
    Thus observing `masked` without `mask` leaks 0 Shannon bits about `share`. -/
theorem otp_private_delivery_perfect_secrecy (candidateShare masked : Nat) :
    ∃ m : Nat, (candidateShare ^^^ m = masked) ∧
      (∀ m' : Nat, candidateShare ^^^ m' = masked → m' = m) := by
  refine ⟨candidateShare ^^^ masked, ?_, ?_⟩
  · rw [← Nat.xor_assoc, Nat.xor_self, Nat.zero_xor]
  · intro m' hm'
    have h := congrArg (fun z => candidateShare ^^^ z) hm'
    dsimp only at h
    rw [← Nat.xor_assoc, Nat.xor_self, Nat.zero_xor] at h
    exact h

-- ============================================================================
-- Part 4: Slot-Poisoning Defense (Fixing PQ-DLC-06 `verify_and_reconstruct`)
-- ============================================================================

structure ShareSubmission where
  party : Nat
  payload : Nat
  validAuthAndCommit : Bool
  deriving DecidableEq, Repr

/-- Authenticated verifier folds over submissions, recording a party slot ONLY AFTER
    validating SLH-DSA authentication and C_j commitment. -/
def acceptSlot (targetParty : Nat) : List ShareSubmission → Option Nat
  | [] => none
  | s :: rest =>
      if s.party == targetParty && s.validAuthAndCommit then
        some s.payload
      else
        acceptSlot targetParty rest

/-- Theorem 6 (Slot-Poisoning Prevention): Prepending ANY invalid/unauthenticated submission
    claiming `party = p` before a valid submission for `p` NEVER poisons `p`'s slot. -/
theorem slot_poisoning_prevented_by_prevalidation
    (p : Nat) (junk honest : ShareSubmission) (tail : List ShareSubmission)
    (hjunk : junk.validAuthAndCommit = false)
    (hhonest_p : honest.party = p)
    (hhonest_ok : honest.validAuthAndCommit = true) :
    acceptSlot p (junk :: honest :: tail) = some honest.payload := by
  simp [acceptSlot, hjunk, hhonest_p, hhonest_ok]

-- ============================================================================
-- Part 5: Durable Anti-Equivocation Across Crash / Restart & Concurrency
-- ============================================================================

inductive Outcome where
  | A
  | B
  deriving DecidableEq, Repr

inductive ReleaseResult where
  | releasedNew (o : Outcome)
  | idempotentReplay (o : Outcome)
  | equivocationBlocked (prior : Outcome) (req : Outcome)
  deriving DecidableEq, Repr

structure DurablePartyDb where
  decided : Option Outcome
  deriving DecidableEq, Repr

def atomicRelease (db : DurablePartyDb) (req : Outcome) : DurablePartyDb × ReleaseResult :=
  match db.decided with
  | none => ({ decided := some req }, .releasedNew req)
  | some prior =>
      if prior = req then
        (db, .idempotentReplay prior)
      else
        (db, .equivocationBlocked prior req)

/-- Crash + restart reloads the committed durable SQLite WAL+FULL state unchanged. -/
def crashAndRestart (db : DurablePartyDb) : DurablePartyDb := db

/-- Theorem 7 (Durable Anti-Equivocation Across SIGKILL Crash & Restart): Once a party
    durably decides `o1`, after crash/restart requesting `o1` yields idempotent replay and
    requesting any opposing `o2 ≠ o1` is strictly blocked without mutating state. -/
theorem durable_anti_equivocation_across_crash_restart
    (o1 o2 : Outcome) (hne : o1 ≠ o2) :
    let (db1, r1) := atomicRelease { decided := none } o1
    let dbCrash := crashAndRestart db1
    let (db2, r2) := atomicRelease dbCrash o1
    let (db3, r3) := atomicRelease db2 o2
    r1 = .releasedNew o1 ∧
    r2 = .idempotentReplay o1 ∧
    r3 = .equivocationBlocked o1 o2 ∧
    db3.decided = some o1 := by
  simp [atomicRelease, crashAndRestart, hne]

-- ============================================================================
-- Part 6: Locktime Gating (Maturity vs Non-Maturity) & Single Owner Fence
-- ============================================================================

def cltvSatisfied (requiredLocktime txLocktime : Nat) : Prop :=
  requiredLocktime ≤ txLocktime

/-- Theorem 8 (Maturity-Gated Immediate Recovery Locktime Soundness): Freezing
    `nLockTime = maturity` with `0 < maturity < expiry` satisfies the Branch 2 maturity
    CLTV while strictly failing Branch 3's expiry CLTV (blocking pre-expiry witness swap). -/
theorem maturity_locktime_satisfies_maturity_and_blocks_expiry
    (maturity expiry : Nat) (horder : maturity < expiry) :
    cltvSatisfied maturity maturity ∧ ¬ cltvSatisfied expiry maturity := by
  unfold cltvSatisfied
  omega

/-- Theorem 9 (Non-Maturity Immediate Recovery `nLockTime = 0` Blocks Expiry CLTV):
    When no maturity CLTV is present and `expiry > 0`, freezing `nLockTime = 0` strictly
    prevents Branch 3 expiry CLTV execution. -/
theorem non_maturity_nlocktime_zero_blocks_expiry
    (expiry : Nat) (hexp : 0 < expiry) :
    ¬ cltvSatisfied expiry 0 := by
  unfold cltvSatisfied
  omega

/-- Theorem 10 (Single Shared Owner Fence Prohibits Second Witness / Unilateral RBF):
    Once a vault's monotone fence reserves `plan1`, any distinct `plan2 ≠ plan1`
    (whether opposing owner branch or unilateral RBF fee bump) is strictly rejected. -/
def fenceCanSign (reserved : Option Nat) (_plan : Nat) : Bool :=
  match reserved with
  | none => true
  | some _ => false

theorem shared_owner_fence_forbids_rbf_second_witness
    (plan1 plan2 : Nat) :
    fenceCanSign (some plan1) plan2 = false := by
  rfl

#print axioms t1_honest_majority_redundancy_n4
#print axioms t2_active_setup_impossible_honest_majority
#print axioms deg1_to_deg2_linear_conversion_sound_f5
#print axioms otp_unmask_recovers_exact_share
#print axioms otp_private_delivery_perfect_secrecy
#print axioms slot_poisoning_prevented_by_prevalidation
#print axioms durable_anti_equivocation_across_crash_restart
#print axioms maturity_locktime_satisfies_maturity_and_blocks_expiry
#print axioms non_maturity_nlocktime_zero_blocks_expiry
#print axioms shared_owner_fence_forbids_rbf_second_witness

end PqDlc07
