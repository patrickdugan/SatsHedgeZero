import Std

namespace ShzReserve

inductive Network where
  | mainnet | testnet | signet | regtest
  deriving DecidableEq

structure Deployments where
  network : Network
  online : Bool
  p2mr : Bool
  pqSig : Bool

def permitted (state : Deployments) : Prop :=
  state.network = .regtest ∧ state.online = false ∧
    state.p2mr = true ∧ state.pqSig = true

theorem publicNetworkCannotFundExperimental (state : Deployments)
    (publicNetwork : state.network ≠ .regtest) : ¬ permitted state :=
  fun proof => publicNetwork proof.1

theorem bothDeploymentsRequired (state : Deployments) (proof : permitted state) :
    state.p2mr = true ∧ state.pqSig = true :=
  proof.2.2

theorem reserveMigrationConservesSats (source fee dust : Nat)
    (budget : fee + dust ≤ source) :
    source - fee + fee = source ∧ dust ≤ source - fee := by
  omega

end ShzReserve
