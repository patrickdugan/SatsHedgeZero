import SatsHedgeZero.ObligationGraph

/-! Feasibility of an allocation certificate independent of any max-flow
solver. Sums use exact Int; the runtime checker uses bounded u128 and rejects
overflow. Unique source and tagged destination keys are explicit premises.
The result also applies to a domain-local list of sources and destinations. -/
namespace SatsHedgeZero.VaultAllocation

open SatsHedgeZero.ObligationGraph

inductive Target where
  | vault (id : Nat)
  | payout (id : Nat)
  deriving DecidableEq

structure Arc where
  source : Nat
  target : Target
  amount : Nat
  deriving DecidableEq

noncomputable def outgoing (arcs : List Arc) (key : Nat) : Int :=
  sumOn arcs (fun a => indicator a.source key a.amount)

noncomputable def incoming (arcs : List Arc) (key : Target) : Int :=
  sumOn arcs (fun a => indicator a.target key a.amount)

noncomputable def flowTotal (arcs : List Arc) : Int := sumOn arcs (fun a => a.amount)

noncomputable def usedRoute (arcs : List Arc) (source : Nat) (target : Target) : Int :=
  sumOn arcs (fun a => indicator (a.source, a.target) (source, target) a.amount)

noncomputable def RoutesValid (arcs : List Arc) (sources : List Nat) (targets : List Target)
    (sourceDomain : Nat → Nat) (targetDomain : Target → Nat)
    (allowed : Nat → Target → Prop) (capacity : Nat → Target → Nat) : Prop :=
  (∀ a ∈ arcs, a.source ∈ sources ∧ a.target ∈ targets ∧
    0 < a.amount ∧ allowed a.source a.target ∧ sourceDomain a.source = targetDomain a.target) ∧
  ∀ source target, usedRoute arcs source target ≤ (capacity source target : Int)

theorem routes_authorized {arcs sources targets sourceDomain targetDomain allowed capacity}
    (valid : RoutesValid arcs sources targets sourceDomain targetDomain allowed capacity)
    (a : Arc) (member : a ∈ arcs) :
    allowed a.source a.target ∧ sourceDomain a.source = targetDomain a.target :=
  ⟨(valid.1 a member).2.2.2.1, (valid.1 a member).2.2.2.2⟩

theorem aggregate_route_capacity {arcs sources targets sourceDomain targetDomain allowed capacity}
    (valid : RoutesValid arcs sources targets sourceDomain targetDomain allowed capacity)
    (source : Nat) (target : Target) :
    usedRoute arcs source target ≤ (capacity source target : Int) :=
  valid.2 source target

theorem sum_outgoing (arcs : List Arc) (sources : List Nat)
    (unique : sources.Nodup) (known : ∀ a ∈ arcs, a.source ∈ sources) :
    sumOn sources (outgoing arcs) = flowTotal arcs := by
  unfold outgoing flowTotal
  rw [sumOn_swap]
  apply sumOn_congr
  intro a ha
  rw [sumOn_indicator _ _ _ unique, if_pos (known a ha)]

theorem sum_incoming (arcs : List Arc) (targets : List Target)
    (unique : targets.Nodup) (known : ∀ a ∈ arcs, a.target ∈ targets) :
    sumOn targets (incoming arcs) = flowTotal arcs := by
  unfold incoming flowTotal
  rw [sumOn_swap]
  apply sumOn_congr
  intro a ha
  rw [sumOn_indicator _ _ _ unique, if_pos (known a ha)]

theorem flow_balance (arcs : List Arc) (sources : List Nat) (targets : List Target)
    (uniqueSources : sources.Nodup) (uniqueTargets : targets.Nodup)
    (known : ∀ a ∈ arcs, a.source ∈ sources ∧ a.target ∈ targets) :
    sumOn sources (outgoing arcs) = sumOn targets (incoming arcs) := by
  rw [sum_outgoing arcs sources uniqueSources (fun a h => (known a h).1),
    sum_incoming arcs targets uniqueTargets (fun a h => (known a h).2)]

theorem domain_flow_balance (arcs : List Arc) (sources : List Nat) (targets : List Target)
    (uniqueSources : sources.Nodup) (uniqueTargets : targets.Nodup)
    (closed : ∀ a ∈ arcs, a.source ∈ sources ↔ a.target ∈ targets) :
    sumOn sources (outgoing arcs) = sumOn targets (incoming arcs) := by
  unfold outgoing incoming
  rw [sumOn_swap sources arcs (fun key a => indicator a.source key a.amount),
    sumOn_swap targets arcs (fun key a => indicator a.target key a.amount)]
  apply sumOn_congr
  intro a ha
  rw [sumOn_indicator _ _ _ uniqueSources, sumOn_indicator _ _ _ uniqueTargets]
  by_cases h : a.source ∈ sources
  · simp [h, (closed a ha).mp h]
  · have ht : a.target ∉ targets := fun mem => h ((closed a ha).mpr mem)
    simp [h, ht]

theorem domain_members_closed (allSources localSources : List Nat)
    (allTargets localTargets : List Target)
    (sourceDomain : Nat → Nat) (targetDomain : Target → Nat) (tag : Nat)
    (a : Arc) (known : a.source ∈ allSources ∧ a.target ∈ allTargets)
    (same : sourceDomain a.source = targetDomain a.target)
    (srcExact : ∀ k, k ∈ localSources ↔ k ∈ allSources ∧ sourceDomain k = tag)
    (dstExact : ∀ k, k ∈ localTargets ↔ k ∈ allTargets ∧ targetDomain k = tag) :
    a.source ∈ localSources ↔ a.target ∈ localTargets := by
  rw [srcExact, dstExact, same]
  simp [known.1, known.2]

noncomputable def vaultTargets (vaults : List Nat) : List Target := vaults.map Target.vault
noncomputable def payoutTargets (accounts : List Nat) : List Target := accounts.map Target.payout

theorem target_sum_split (vaults accounts : List Nat) (f : Target → Int) :
    sumOn (vaultTargets vaults ++ payoutTargets accounts) f =
      sumOn vaults (fun v => f (.vault v)) + sumOn accounts (fun a => f (.payout a)) := by
  rw [sumOn_append]
  simp [sumOn, vaultTargets, payoutTargets, List.map_map, Function.comp_def]

structure VaultAmounts where
  input : Nat
  fee : Nat
  retained : Nat
  residual : Nat

noncomputable def VaultValid (arcs : List Arc) (v : Nat) (a : VaultAmounts) : Prop :=
  (a.fee : Int) + outgoing arcs v ≤ a.input ∧
  incoming arcs (.vault v) = a.retained ∧
  (a.residual : Int) = (a.retained : Int) + a.input - a.fee - outgoing arcs v

theorem vault_supply_bound {arcs v a} (valid : VaultValid arcs v a) :
    outgoing arcs v ≤ (a.input : Int) - a.fee := by
  unfold VaultValid at valid
  omega

theorem vault_residual_covers_retained {arcs v a} (valid : VaultValid arcs v a) :
    a.retained ≤ a.residual := by
  unfold VaultValid at valid
  omega

theorem vault_identity {arcs v a} (valid : VaultValid arcs v a) :
    (a.input : Int) + incoming arcs (.vault v) =
      (a.fee : Int) + a.residual + outgoing arcs v := by
  unfold VaultValid at valid
  omega

theorem vault_totals (arcs : List Arc) (vaults : List Nat) (amounts : Nat → VaultAmounts)
    (valid : ∀ v ∈ vaults, VaultValid arcs v (amounts v)) :
    sumOn vaults (fun v => (amounts v).input) +
      sumOn vaults (fun v => incoming arcs (.vault v)) =
    sumOn vaults (fun v => (amounts v).fee) +
      sumOn vaults (fun v => (amounts v).residual) + sumOn vaults (outgoing arcs) := by
  induction vaults with
  | nil => simp [sumOn]
  | cons v vs ih =>
    have head := vault_identity (valid v (by simp))
    have tail := ih (fun k hk => valid k (by simp [hk]))
    simp only [sumOn_cons] at *
    omega

/-- A complete certificate establishes conservation without any assumption
about augmenting paths or the internal state of the untrusted solver. -/
theorem certificate_conservation (arcs : List Arc) (vaults accounts : List Nat)
    (amounts : Nat → VaultAmounts) (payout : Nat → Nat)
    (uniqueSources : vaults.Nodup)
    (uniqueTargets : (vaultTargets vaults ++ payoutTargets accounts).Nodup)
    (closed : ∀ a ∈ arcs, a.source ∈ vaults ↔
      a.target ∈ vaultTargets vaults ++ payoutTargets accounts)
    (vaultValid : ∀ v ∈ vaults, VaultValid arcs v (amounts v))
    (payoutValid : ∀ a ∈ accounts, incoming arcs (.payout a) = payout a) :
    sumOn vaults (fun v => (amounts v).input) =
      sumOn vaults (fun v => (amounts v).fee) +
      sumOn vaults (fun v => (amounts v).residual) +
      sumOn accounts (fun a => payout a) := by
  have hf := domain_flow_balance arcs vaults (vaultTargets vaults ++ payoutTargets accounts)
    uniqueSources uniqueTargets closed
  rw [target_sum_split] at hf
  have hp : sumOn accounts (fun a => incoming arcs (.payout a)) =
      sumOn accounts (fun a => payout a) := sumOn_congr _ _ _ payoutValid
  rw [hp] at hf
  have hv := vault_totals arcs vaults amounts vaultValid
  omega

theorem certificate_residual_floor (arcs : List Arc) (vaults : List Nat)
    (amounts : Nat → VaultAmounts) (valid : ∀ v ∈ vaults, VaultValid arcs v (amounts v))
    (v : Nat) (member : v ∈ vaults) : (amounts v).retained ≤ (amounts v).residual :=
  vault_residual_covers_retained (valid v member)

/-- Saturating the total sink demand is sufficient only if every individual
flow is bounded by its own demand. This lemma states the exact list relation. -/
theorem saturation_forces_each (ids : List α) (got need : α → Int)
    (bounded : ∀ x ∈ ids, got x ≤ need x)
    (total : sumOn ids got = sumOn ids need) :
    ∀ x ∈ ids, got x = need x := by
  induction ids with
  | nil => simp
  | cons x xs ih =>
    have ht : sumOn xs got ≤ sumOn xs need := by
      have hb : ∀ y ∈ xs, got y ≤ need y := fun y hy => bounded y (by simp [hy])
      clear total bounded ih
      induction xs with
      | nil => simp [sumOn]
      | cons y ys jh =>
        have h := hb y (by simp)
        have hrest := jh (fun z hz => hb z (by simp [hz]))
        simp only [sumOn_cons]
        omega
    have hx := bounded x (by simp)
    simp only [sumOn_cons] at total
    have eqx : got x = need x := by omega
    have eqtail : sumOn xs got = sumOn xs need := by omega
    intro y hy
    rcases List.mem_cons.mp hy with eq | mem
    · subst y
      exact eqx
    · exact ih (fun z hz => bounded z (by simp [hz])) eqtail y mem

/-- The route guard supplies the domain-closure premise of the conservation
theorem. Local lists enumerate exactly the source and target keys of the domain. -/
theorem certificate_domain_conservation (arcs : List Arc)
    (allVaults localVaults localAccounts : List Nat) (allTargets : List Target)
    (sourceDomain : Nat → Nat) (targetDomain : Target → Nat) (tag : Nat)
    (allowed : Nat → Target → Prop) (capacity : Nat → Target → Nat)
    (amounts : Nat → VaultAmounts) (payout : Nat → Nat)
    (routes : RoutesValid arcs allVaults allTargets sourceDomain targetDomain allowed capacity)
    (uniqueSources : localVaults.Nodup)
    (uniqueTargets : (vaultTargets localVaults ++ payoutTargets localAccounts).Nodup)
    (srcExact : ∀ k, k ∈ localVaults ↔ k ∈ allVaults ∧ sourceDomain k = tag)
    (dstExact : ∀ k, k ∈ vaultTargets localVaults ++ payoutTargets localAccounts ↔
      k ∈ allTargets ∧ targetDomain k = tag)
    (vaultValid : ∀ v ∈ localVaults, VaultValid arcs v (amounts v))
    (payoutValid : ∀ a ∈ localAccounts, incoming arcs (.payout a) = payout a) :
    sumOn localVaults (fun v => (amounts v).input) =
      sumOn localVaults (fun v => (amounts v).fee) +
      sumOn localVaults (fun v => (amounts v).residual) +
      sumOn localAccounts (fun a => payout a) := by
  apply certificate_conservation arcs localVaults localAccounts amounts payout
    uniqueSources uniqueTargets
  · intro a h
    have valid := routes.1 a h
    exact domain_members_closed allVaults localVaults allTargets
      (vaultTargets localVaults ++ payoutTargets localAccounts)
      sourceDomain targetDomain tag a ⟨valid.1, valid.2.1⟩
      valid.2.2.2.2 srcExact dstExact
  · exact vaultValid
  · exact payoutValid

end SatsHedgeZero.VaultAllocation
