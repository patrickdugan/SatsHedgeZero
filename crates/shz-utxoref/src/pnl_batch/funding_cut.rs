//! Primal/dual funding certificate for the bipartite vault-to-destination problem.
//! The checker does not inspect the residual network or run a max-flow solver.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use super::{
    PnlBatchSnapshotV1, RouteTarget, VerifiedPnlSettlementBatch, prepare_batch,
};
use crate::UtxoRefError;

type RouteAllocation = (String, RouteTarget, u64);

mod joint_expansion;
pub use joint_expansion::{
    CapitalOffer, JointExpansionPlan, JointExpansionPolicy, RouteOffer,
    analyze_joint_expansion, verify_joint_expansion,
    RouteSensitivityInterval, RouteSensitivityPoint, RouteSensitivityReport, RouteSensitivityRequest,
    analyze_route_sensitivity, verify_route_sensitivity,
    ChannelOpeningOffer, TopologyPolicy, TopologyPlan, TopologyProof, TopologyBound, TopologyFlowCertificate,
    analyze_topology, verify_topology,
};

mod placement;
pub use placement::{
    CapitalPlacementPlan, CapitalPlacementPolicy, analyze_capital_placement,
    verify_capital_placement,
};

/// A diagnostic witness of a funding deficit, bound to a validated snapshot.
/// Partial allocations are mathematical evidence, not authorization to settle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FundingCutCertificate {
    pub snapshot_hash: [u8; 32],
    /// Sink-side destinations T of the Hall cut, with unique tagged keys.
    pub blocked_targets: Vec<RouteTarget>,
    pub partial_allocations: Vec<RouteAllocation>,
    pub required_sats: u64,
    pub routed_sats: u64,
    pub blocked_demand_sats: u64,
    pub blocked_capacity_sats: u64,
    pub cut_capacity_sats: u64,
    pub deficit_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FundingAnalysis {
    Feasible(Box<VerifiedPnlSettlementBatch>),
    Deficit(Box<FundingCutCertificate>),
}

fn err(reason: &'static str) -> UtxoRefError {
    UtxoRefError::AccountingViolation(reason)
}

fn add<K: Ord>(map: &mut BTreeMap<K, u128>, key: K, value: u128) -> Result<u128, UtxoRefError> {
    let sum = map.entry(key).or_default();
    *sum = sum.checked_add(value).ok_or_else(|| err("funding cut sum overflow"))?;
    Ok(*sum)
}

fn sum(mut values: impl Iterator<Item = u128>) -> Result<u128, UtxoRefError> {
    values.try_fold(0u128, |a, b| a.checked_add(b))
        .ok_or_else(|| err("funding cut sum overflow"))
}

fn narrow(value: u128) -> Result<u64, UtxoRefError> {
    u64::try_from(value).map_err(|_| err("funding cut value overflow"))
}

#[derive(Clone)]
pub(super) struct FundingProblem {
    supplies: BTreeMap<String, u128>,
    demands: BTreeMap<RouteTarget, u128>,
    capacities: BTreeMap<(String, RouteTarget), u128>,
}

impl FundingProblem {
    /// Build independently from the validated snapshot and computed liabilities.
    /// Every destination is tagged (vault or payout), even if its demand is zero.
    pub(super) fn new(
        snapshot: &PnlBatchSnapshotV1,
        retained: &BTreeMap<String, u64>,
    ) -> Result<Self, UtxoRefError> {
        let mut supplies = BTreeMap::new();
        let mut demands = BTreeMap::new();
        let mut capacities = BTreeMap::new();
        let mut source_domains = BTreeMap::new();
        let mut target_domains = BTreeMap::new();
        for v in &snapshot.vaults {
            let avail = v.total_input_sats()?.checked_sub(v.fee_sats)
                .ok_or_else(|| err("funding cut fee exceeds input"))?;
            let target = RouteTarget::Vault(v.id.clone());
            let need = retained.get(&v.id).ok_or_else(|| err("funding cut missing retained demand"))?;
            supplies.insert(v.id.clone(), u128::from(avail));
            demands.insert(target.clone(), u128::from(*need));
            capacities.insert((v.id.clone(), target.clone()), u128::from(avail));
            source_domains.insert(v.id.clone(), v.netting_set_id.as_str());
            target_domains.insert(target, v.netting_set_id.as_str());
        }
        for a in &snapshot.accounts {
            let target = RouteTarget::Payout(a.id.clone());
            demands.insert(target.clone(), u128::from(a.payout_sats));
            target_domains.insert(target, a.netting_set_id.as_str());
        }
        for route in &snapshot.routes {
            let src = source_domains.get(&route.from_vault_id)
                .ok_or_else(|| err("funding cut unknown source"))?;
            let dst = target_domains.get(&route.to_target)
                .ok_or_else(|| err("funding cut unknown target"))?;
            if src != dst {
                return Err(err("funding cut cross-domain route"));
            }
            // As in the original solver, explicit self-retention permissions
            // are ignored; the implicit self arc already has the full supply.
            if matches!(&route.to_target, RouteTarget::Vault(v) if v == &route.from_vault_id) {
                continue;
            }
            add(&mut capacities, (route.from_vault_id.clone(), route.to_target.clone()),
                u128::from(route.capacity_sats))?;
        }
        // Preserve the solver's u64 total input/demand domain.
        narrow(sum(supplies.values().copied())?)?;
        narrow(sum(demands.values().copied())?)?;
        Ok(Self { supplies, demands, capacities })
    }

    /// Check feasibility of the primal witness and calculate its value.
    fn partial_value(&self, allocations: &[RouteAllocation]) -> Result<u64, UtxoRefError> {
        let mut route_used = BTreeMap::new();
        let mut outgoing = BTreeMap::new();
        let mut incoming = BTreeMap::new();
        for (from, target, value) in allocations {
            if *value == 0 {
                return Err(err("funding cut zero allocation"));
            }
            let key = (from.clone(), target.clone());
            let cap = self.capacities.get(&key)
                .ok_or_else(|| err("funding cut unauthorized allocation"))?;
            let supply = self.supplies.get(from)
                .ok_or_else(|| err("funding cut unknown allocation source"))?;
            let demand = self.demands.get(target)
                .ok_or_else(|| err("funding cut unknown allocation target"))?;
            let amount = u128::from(*value);
            if add(&mut route_used, key, amount)? > *cap
                || add(&mut outgoing, from.clone(), amount)? > *supply
                || add(&mut incoming, target.clone(), amount)? > *demand
            {
                return Err(err("funding cut infeasible partial allocation"));
            }
        }
        narrow(sum(outgoing.values().copied())?)
    }

    /// Check the dual witness: D(T), sum_i min(s_i, sum_{j in T} c_ij),
    /// and the full cut capacity D(all\T) + reachable capital.
    fn cut_values(&self, blocked: &[RouteTarget]) -> Result<(u64, u64, u64), UtxoRefError> {
        let mut selected = BTreeSet::new();
        let mut blocked_demand = 0u128;
        for target in blocked {
            if !selected.insert(target.clone()) {
                return Err(err("funding cut duplicate target"));
            }
            blocked_demand = blocked_demand.checked_add(*self.demands.get(target)
                .ok_or_else(|| err("funding cut unknown blocked target"))?)
                .ok_or_else(|| err("funding cut demand overflow"))?;
        }
        // Sparse traversal of aggregate permitted routes, never a dense V*A scan.
        let mut blocked_capacity_by_source = BTreeMap::new();
        for ((source, target), capacity) in &self.capacities {
            if selected.contains(target) {
                add(&mut blocked_capacity_by_source, source.clone(), *capacity)?;
            }
        }
        let blocked_capacity = sum(self.supplies.iter().map(|(source, supply)| {
            (*supply).min(blocked_capacity_by_source.get(source).copied().unwrap_or(0))
        }))?;
        let total = sum(self.demands.values().copied())?;
        let outside = total.checked_sub(blocked_demand)
            .ok_or_else(|| err("funding cut invalid target demand"))?;
        let cut = outside.checked_add(blocked_capacity)
            .ok_or_else(|| err("funding cut capacity overflow"))?;
        Ok((narrow(blocked_demand)?, narrow(blocked_capacity)?, narrow(cut)?))
    }

    pub(super) fn certify(
        &self, snapshot_hash: [u8; 32], blocked_targets: Vec<RouteTarget>,
        partial_allocations: Vec<RouteAllocation>, required_sats: u64, routed_sats: u64,
    ) -> Result<FundingCutCertificate, UtxoRefError> {
        let (blocked_demand_sats, blocked_capacity_sats, cut_capacity_sats) =
            self.cut_values(&blocked_targets)?;
        let deficit_sats = required_sats.checked_sub(routed_sats)
            .ok_or_else(|| err("funding cut flow exceeds demand"))?;
        let certificate = FundingCutCertificate {
            snapshot_hash, blocked_targets, partial_allocations, required_sats, routed_sats,
            blocked_demand_sats, blocked_capacity_sats, cut_capacity_sats, deficit_sats,
        };
        self.verify(&certificate)?;
        Ok(certificate)
    }

    fn verify(&self, c: &FundingCutCertificate) -> Result<(), UtxoRefError> {
        let required = narrow(sum(self.demands.values().copied())?)?;
        let routed = self.partial_value(&c.partial_allocations)?;
        let (blocked_demand, blocked_capacity, cut) = self.cut_values(&c.blocked_targets)?;
        if c.required_sats != required || c.routed_sats != routed
            || c.blocked_demand_sats != blocked_demand || c.blocked_capacity_sats != blocked_capacity
            || c.cut_capacity_sats != cut || routed != cut
            || c.deficit_sats == 0 || required.checked_sub(routed) != Some(c.deficit_sats)
            || blocked_demand.checked_sub(blocked_capacity) != Some(c.deficit_sats)
        {
            return Err(err("funding cut certificate not tight"));
        }
        Ok(())
    }
}

/// Recheck a deficit certificate against the original snapshot without invoking
/// Edmonds-Karp. The caller must supply the expected authenticated snapshot hash.
/// Account obligations and liabilities are reconstructed by the same validation
/// routine used by settlement; node truth and custody authentication remain external.
pub fn verify_funding_cut(
    snapshot: &PnlBatchSnapshotV1,
    expected_snapshot_hash: &[u8; 32],
    certificate: &FundingCutCertificate,
) -> Result<(), UtxoRefError> {
    let prepared = prepare_batch(snapshot, expected_snapshot_hash)?;
    if certificate.snapshot_hash != prepared.actual_hash {
        return Err(UtxoRefError::SnapshotMismatch);
    }
    FundingProblem::new(snapshot, &prepared.vault_retained_demand)?.verify(certificate)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pnl_batch::{
        AccountRecord, FundedVaultUtxo, NettingSetSpec, PermittedRoute, RealizedObligation,
        VaultRecord, analyze_pnl_batch_funding, solve_and_verify_pnl_batch,
    };
    use shz_dlc::BtcOutPoint;
    use shz_margin::CollateralAsset;

    fn vault(id: &str, domain: &str, tag: u8, supply: u64, demand: u64) -> VaultRecord {
        VaultRecord {
            id: id.into(), netting_set_id: domain.into(), change_script_pubkey: vec![0x51],
            fee_sats: 0, protected_sats: demand,
            utxos: vec![FundedVaultUtxo {
                outpoint: BtcOutPoint { txid: [tag; 32], vout: 0 },
                sats: supply, script_pubkey: vec![0x51],
            }],
        }
    }

    fn snapshot() -> PnlBatchSnapshotV1 {
        PnlBatchSnapshotV1 {
            network: "regtest".into(), epoch_id: 1, previous_state_root: [0; 32],
            netting_sets: vec![NettingSetSpec { id: "x".into(), collateral: CollateralAsset::VanillaBtc }],
            vaults: vec![], accounts: vec![], obligations: vec![],
            consumed_obligation_ids: vec![], spent_outpoints: vec![], routes: vec![],
        }
    }

    fn route(from: &str, target: RouteTarget, cap: u64) -> PermittedRoute {
        PermittedRoute { from_vault_id: from.into(), to_target: target, capacity_sats: cap }
    }

    // Independent dense, exhaustive subset enumeration. Small worlds only.
    fn oracle<const N: usize>(s: [u64; N], d: [u64; N], c: [[u64; N]; N]) -> u64 {
        let mut maximum = 0;
        for mask in 0..(1usize << N) {
            let demand: u64 = d.iter().enumerate().filter(|(j, _)| mask & (1 << j) != 0)
                .map(|(_, x)| *x).sum();
            let supply: u64 = s.iter().zip(c).map(|(&available, row)| {
                let cap: u64 = row.iter().enumerate().filter(|(j, _)| mask & (1 << j) != 0)
                    .map(|(_, x)| *x).sum();
                available.min(cap)
            }).sum();
            maximum = maximum.max(demand.saturating_sub(supply));
        }
        maximum
    }

    fn check_world<const N: usize>(s: [u64; N], d: [u64; N], c: [[u64; N]; N]) -> bool {
        let mut snap = snapshot();
        for (i, row) in c.iter().enumerate() {
            snap.vaults.push(vault(&i.to_string(), "x", (i + 1) as u8, s[i], d[i]));
            for (j, &cap) in row.iter().enumerate() {
                if i != j {
                    snap.routes.push(route(&i.to_string(), RouteTarget::Vault(j.to_string()), cap));
                }
            }
        }
        let expected = oracle(s, d, c);
        let hash = snap.snapshot_hash();
        match analyze_pnl_batch_funding(&snap, &hash).unwrap() {
            FundingAnalysis::Feasible(batch) => {
                assert_eq!(expected, 0);
                assert_eq!(batch.total_input_sats, s.iter().sum::<u64>());
                true
            }
            FundingAnalysis::Deficit(cert) => {
                assert!(expected > 0);
                assert_eq!(cert.deficit_sats, expected);
                verify_funding_cut(&snap, &hash, &cert).unwrap();
                assert_eq!(solve_and_verify_pnl_batch(&snap, &hash),
                    Err(UtxoRefError::CapacitatedFlowDeficit { deficit_sats: expected }));
                false
            }
        }
    }

    #[test]
    fn funding_cut_exhaustive_worlds() {
        let (mut checked, mut feasible) = (0, 0);
        for sa in 0..=2u64 {
            for sb in 0..=2u64 {
                for da in 0..=2u64 {
                    for db in 0..=2u64 {
                        for ab in 0..=2u64 {
                            for ba in 0..=2u64 {
                                feasible += usize::from(check_world([sa, sb], [da, db],
                                    [[sa, ab], [ba, sb]]));
                                checked += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!((checked, feasible), (729, 402));
        for supply_mask in 0..8u64 {
            for demand_mask in 0..8u64 {
                let s = std::array::from_fn::<_, 3, _>(|i| (supply_mask >> i) & 1);
                let d = std::array::from_fn::<_, 3, _>(|i| (demand_mask >> i) & 1);
                for route_mask in 0..64u64 {
                    let mut bit = 0;
                    let c = std::array::from_fn(|i| std::array::from_fn(|j| {
                        if i == j { s[i] } else {
                            let cap = (route_mask >> bit) & 1;
                            bit += 1;
                            cap
                        }
                    }));
                    feasible += usize::from(check_world(s, d, c));
                    checked += 1;
                }
            }
        }
        assert_eq!(checked, 4_825);
        println!("Funding cut oracle: {checked} worlds, {feasible} feasible, {} exact deficits", checked - feasible);
    }

    fn account(id: &str, equity: u64, payout: u64) -> AccountRecord {
        AccountRecord {
            id: id.into(), netting_set_id: "x".into(), vault_id: id.into(),
            equity_sats: equity, locked_sats: 0, payout_sats: payout,
            payout_script_pubkey: Some(vec![0x51]),
        }
    }

    #[test]
    fn funding_cut_tagged_destinations_and_mutations() {
        let mut snap = snapshot();
        snap.netting_sets.push(NettingSetSpec { id: "y".into(), collateral: CollateralAsset::VanillaBtc });
        snap.vaults = vec![vault("a", "x", 1, 10, 0), vault("b", "x", 2, 0, 0),
            vault("c", "y", 3, 20, 0)];
        snap.accounts = vec![account("a", 8, 0), account("b", 0, 1)];
        snap.obligations = vec![RealizedObligation { id: "ab".into(), netting_set_id: "x".into(),
            from_account_id: "a".into(), to_account_id: "b".into(), sats: 3 }];
        snap.routes = vec![route("a", RouteTarget::Vault("b".into()), 1),
            route("a", RouteTarget::Vault("a".into()), u64::MAX)];
        let hash = snap.snapshot_hash();
        let FundingAnalysis::Deficit(c) = analyze_pnl_batch_funding(&snap, &hash).unwrap() else {
            panic!("expected certified deficit");
        };
        assert_eq!((c.required_sats, c.routed_sats, c.deficit_sats), (8, 6, 2));
        assert_eq!(c.cut_capacity_sats, 6);
        assert!(c.blocked_targets.contains(&RouteTarget::Vault("b".into())));
        assert!(c.blocked_targets.contains(&RouteTarget::Payout("b".into())));
        verify_funding_cut(&snap, &hash, &c).unwrap();
        let mut mutations = Vec::new();
        for field in 0..6 {
            let mut bad = (*c).clone();
            match field {
                0 => bad.required_sats += 1,
                1 => bad.routed_sats += 1,
                2 => bad.deficit_sats += 1,
                3 => bad.blocked_demand_sats += 1,
                4 => bad.blocked_capacity_sats += 1,
                _ => bad.cut_capacity_sats += 1,
            }
            mutations.push(bad);
        }
        let mut bad = (*c).clone();
        bad.snapshot_hash[0] ^= 1;
        mutations.push(bad);
        let mut bad = (*c).clone();
        bad.blocked_targets.push(bad.blocked_targets[0].clone());
        mutations.push(bad);
        let mut bad = (*c).clone();
        bad.blocked_targets.push(RouteTarget::Payout("unknown".into()));
        mutations.push(bad);
        let mut bad = (*c).clone();
        bad.partial_allocations.pop();
        mutations.push(bad);
        let mut bad = (*c).clone();
        bad.partial_allocations.push(("a".into(), RouteTarget::Vault("b".into()), 1));
        mutations.push(bad);
        let mut bad = (*c).clone();
        bad.partial_allocations.push(("c".into(), RouteTarget::Payout("b".into()), 1));
        mutations.push(bad);
        let mut bad = (*c).clone();
        bad.partial_allocations.push(("a".into(), RouteTarget::Vault("a".into()), 0));
        mutations.push(bad);
        for (i, bad) in mutations.iter().enumerate() {
            assert!(verify_funding_cut(&snap, &hash, bad).is_err(), "mutation {i}");
        }
        let mut changed = snap.clone();
        changed.routes.push(route("c", RouteTarget::Payout("b".into()), 1));
        assert!(analyze_pnl_batch_funding(&changed, &changed.snapshot_hash()).is_err());
        let mut rebound = (*c).clone();
        rebound.snapshot_hash = changed.snapshot_hash();
        assert!(verify_funding_cut(&changed, &rebound.snapshot_hash, &rebound).is_err());
        assert_eq!(verify_funding_cut(&snap, &[0; 32], &c), Err(UtxoRefError::SnapshotMismatch));
        println!("Funding cut certificate mutations rejected: {}", mutations.len() + 3);
    }

    #[test]
    fn funding_cut_full_width_parallel_capacity() {
        let mut snap = snapshot();
        snap.vaults = vec![vault("a", "x", 1, u64::MAX - 1, 0),
            vault("b", "x", 2, 0, u64::MAX)];
        snap.routes = vec![route("a", RouteTarget::Vault("b".into()), u64::MAX),
            route("a", RouteTarget::Vault("b".into()), u64::MAX)];
        let hash = snap.snapshot_hash();
        let FundingAnalysis::Deficit(c) = analyze_pnl_batch_funding(&snap, &hash).unwrap() else {
            panic!("expected one sat deficit");
        };
        assert_eq!(c.routed_sats, u64::MAX - 1);
        assert_eq!(c.deficit_sats, 1);
        verify_funding_cut(&snap, &hash, &c).unwrap();
    }
}
