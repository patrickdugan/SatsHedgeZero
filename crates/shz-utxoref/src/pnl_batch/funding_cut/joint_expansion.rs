//! Joint collateral and explicit route expansion, with linear per-satoshi costs.
//! All expansion offers are hypothetical and bounded. No permission, UTXO,
//! signature or settlement authorization is created.

use std::collections::BTreeMap;
use serde::{Deserialize, Serialize};
use super::{FundingProblem, RouteAllocation, add, err, narrow, sum};
use super::placement::CapitalPlacementPolicy;
use crate::pnl_batch::{PnlBatchSnapshotV1, RouteTarget, prepare_batch};
use crate::UtxoRefError;

mod min_cost;
mod sensitivity;
mod topology;
pub use topology::{
    ChannelOpeningOffer, TopologyPolicy, TopologyPlan, TopologyProof, TopologyBound, TopologyFlowCertificate,
    analyze_topology, verify_topology,
};
use min_cost::{Arc, Network, Witness};
pub use sensitivity::{
    RouteSensitivityInterval, RouteSensitivityPoint, RouteSensitivityReport, RouteSensitivityRequest,
    analyze_route_sensitivity, verify_route_sensitivity,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapitalOffer {
    pub vault_id: String,
    pub max_additional_sats: u64,
    pub unit_cost: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteOffer {
    pub from_vault_id: String,
    pub target: RouteTarget,
    pub max_additional_sats: u64,
    pub unit_cost: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JointExpansionPolicy {
    pub self_retention: CapitalPlacementPolicy,
    pub capital_offers: Vec<CapitalOffer>,
    pub route_offers: Vec<RouteOffer>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JointExpansionPlan {
    pub snapshot_hash: [u8; 32],
    pub policy: JointExpansionPolicy,
    pub required_sats: u64,
    pub routed_sats: u64,
    pub unfilled_sats: u64,
    /// Sum of used paid capacity * caller-supplied unit cost. Units are
    /// arbitrary integer cost ticks, not necessarily actual satoshis.
    pub cost_units: u128,
    pub topups: BTreeMap<String, u64>,
    pub route_expansions: Vec<RouteAllocation>,
    pub allocations: Vec<RouteAllocation>,
    pub fits_batch_u64: bool,
    /// Canonical graph order, reconstructed from snapshot and policy.
    pub arc_flows: Vec<u64>,
    pub source_side: Vec<bool>,
    pub potentials: Vec<i128>,
}

enum Kind {
    ExistingSupply,
    Capital(String),
    Route(String, RouteTarget),
    Expansion(String, RouteTarget),
    Demand,
}

struct Problem {
    network: Network,
    kinds: Vec<Kind>,
    required: u64,
}

impl Problem {
    fn new(snapshot: &PnlBatchSnapshotV1, retained: &BTreeMap<String, u64>,
        policy: &JointExpansionPolicy) -> Result<Self, UtxoRefError>
    {
        let base = FundingProblem::new(snapshot, retained)?;
        let required = narrow(sum(base.demands.values().copied())?)?;
        let source_domains: BTreeMap<_, _> = snapshot.vaults.iter()
            .map(|v| (v.id.as_str(), v.netting_set_id.as_str())).collect();
        let target_domains: BTreeMap<_, _> = snapshot.vaults.iter()
            .map(|v| (RouteTarget::Vault(v.id.clone()), v.netting_set_id.as_str()))
            .chain(snapshot.accounts.iter()
                .map(|a| (RouteTarget::Payout(a.id.clone()), a.netting_set_id.as_str())))
            .collect();

        let mut capital = BTreeMap::new();
        for offer in &policy.capital_offers {
            if !base.supplies.contains_key(&offer.vault_id) || offer.max_additional_sats == 0
                || capital.insert(offer.vault_id.clone(), offer).is_some()
            {
                return Err(err("joint expansion invalid capital offer"));
            }
        }
        let mut expansions = BTreeMap::new();
        for offer in &policy.route_offers {
            let domain = source_domains.get(offer.from_vault_id.as_str())
                .ok_or_else(|| err("joint expansion unknown offer vault"))?;
            if target_domains.get(&offer.target) != Some(domain)
                || matches!(&offer.target, RouteTarget::Vault(id) if id == &offer.from_vault_id)
                || offer.max_additional_sats == 0
                || expansions.insert((offer.from_vault_id.clone(), offer.target.clone()), offer).is_some()
            {
                return Err(err("joint expansion invalid route offer"));
            }
        }

        let sink = 1usize.checked_add(base.supplies.len())
            .and_then(|n| n.checked_add(base.demands.len()))
            .ok_or_else(|| err("joint expansion node count overflow"))?;
        let nodes = sink.checked_add(1).ok_or_else(|| err("joint expansion node count overflow"))?;
        let sources: BTreeMap<_, _> = base.supplies.keys().enumerate()
            .map(|(i, id)| (id.clone(), i + 1)).collect();
        let targets: BTreeMap<_, _> = base.demands.keys().enumerate()
            .map(|(i, target)| (target.clone(), i + 1 + sources.len())).collect();
        let mut network = Network { nodes, source: 0, sink, arcs: Vec::new() };
        let mut kinds = Vec::new();
        let mut push = |from, to, cap, cost, kind| {
            network.arcs.push(Arc { from, to, cap, cost });
            kinds.push(kind);
        };
        for (id, &avail) in &base.supplies {
            let cap = narrow(avail)?;
            push(0, sources[id], cap.min(required), 0, Kind::ExistingSupply);
            if let Some(offer) = capital.get(id) {
                let extra = offer.max_additional_sats.min(required).min(u64::MAX - cap);
                push(0, sources[id], extra, offer.unit_cost, Kind::Capital(id.clone()));
            }
        }
        for ((id, target), &cap) in &base.capacities {
            // Under elastic self retention the same row supply bound also
            // bounds its self arc. Required demand is a harmless upper cap.
            let effective = if policy.self_retention == CapitalPlacementPolicy::ElasticSelfRetention
                && matches!(target, RouteTarget::Vault(v) if v == id)
            {
                u128::from(required)
            } else {
                cap.min(u128::from(required))
            };
            push(sources[id], targets[target], narrow(effective)?, 0,
                Kind::Route(id.clone(), target.clone()));
        }
        for ((id, target), offer) in expansions {
            push(sources[&id], targets[&target], offer.max_additional_sats.min(required),
                offer.unit_cost, Kind::Expansion(id, target));
        }
        for (target, &need) in &base.demands {
            push(targets[target], sink, narrow(need)?, 0, Kind::Demand);
        }
        Ok(Self { network, kinds, required })
    }

    fn summarize(&self, hash: [u8; 32], policy: &JointExpansionPolicy,
        inputs: u64, witness: Witness) -> Result<JointExpansionPlan, UtxoRefError>
    {
        let objective = self.network.verify(&witness)?;
        let mut topups = BTreeMap::new();
        let mut route_expansions = Vec::new();
        let mut routed = BTreeMap::new();
        for (kind, &amount) in self.kinds.iter().zip(&witness.flows) {
            if amount == 0 { continue; }
            match kind {
                Kind::Capital(id) => { topups.insert(id.clone(), amount); }
                Kind::Route(id, target) => {
                    add(&mut routed, (id.clone(), target.clone()), u128::from(amount))?;
                }
                Kind::Expansion(id, target) => {
                    route_expansions.push((id.clone(), target.clone(), amount));
                    add(&mut routed, (id.clone(), target.clone()), u128::from(amount))?;
                }
                Kind::ExistingSupply | Kind::Demand => {}
            }
        }
        let allocations = routed.into_iter().map(|((id, target), amount)| {
            Ok((id, target, narrow(amount)?))
        }).collect::<Result<Vec<_>, UtxoRefError>>()?;
        let additional = narrow(sum(topups.values().map(|&n| u128::from(n)))?)?;
        Ok(JointExpansionPlan {
            snapshot_hash: hash, policy: policy.clone(), required_sats: self.required,
            routed_sats: objective.value, unfilled_sats: self.required.checked_sub(objective.value)
                .ok_or_else(|| err("joint expansion value exceeds demand"))?,
            cost_units: objective.cost, topups, route_expansions, allocations,
            fits_batch_u64: inputs.checked_add(additional).is_some(),
            arc_flows: witness.flows, source_side: witness.source_side, potentials: witness.potentials,
        })
    }
}

/// Lexicographically maximize serviced demand, then minimize weighted cost.
/// Fixed fees and obligations. Paid capacities are limited by explicit offers.
/// Zero-cost offers are permitted; tied plans need not minimize raw top-ups.
pub fn analyze_joint_expansion(snapshot: &PnlBatchSnapshotV1, expected_hash: &[u8; 32],
    policy: &JointExpansionPolicy) -> Result<JointExpansionPlan, UtxoRefError>
{
    let prepared = prepare_batch(snapshot, expected_hash)?;
    let problem = Problem::new(snapshot, &prepared.vault_retained_demand, policy)?;
    let witness = problem.network.solve()?;
    problem.summarize(prepared.actual_hash, policy, prepared.total_input_sats, witness)
}

/// Reconstruct the exact offered network and check every certificate field.
/// No search or max-flow implementation is used by the verifier.
pub fn verify_joint_expansion(snapshot: &PnlBatchSnapshotV1, expected_hash: &[u8; 32],
    policy: &JointExpansionPolicy, plan: &JointExpansionPlan) -> Result<(), UtxoRefError>
{
    let prepared = prepare_batch(snapshot, expected_hash)?;
    if plan.snapshot_hash != prepared.actual_hash {
        return Err(UtxoRefError::SnapshotMismatch);
    }
    if &plan.policy != policy {
        return Err(err("joint expansion policy mismatch"));
    }
    let problem = Problem::new(snapshot, &prepared.vault_retained_demand, policy)?;
    let witness = Witness { flows: plan.arc_flows.clone(), source_side: plan.source_side.clone(),
        potentials: plan.potentials.clone() };
    if problem.summarize(prepared.actual_hash, policy, prepared.total_input_sats, witness)? != *plan {
        return Err(err("joint expansion plan summary mismatch"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pnl_batch::{
        AccountRecord, FundedVaultUtxo, NettingSetSpec, PermittedRoute,
        RealizedObligation, VaultRecord,
    };
    use shz_dlc::BtcOutPoint;
    use shz_margin::CollateralAsset;

    fn vault(id: &str, domain: &str, tag: u8, supply: u64, need: u64) -> VaultRecord {
        VaultRecord { id: id.into(), netting_set_id: domain.into(), change_script_pubkey: vec![0x51],
            fee_sats: 0, protected_sats: need, utxos: vec![FundedVaultUtxo {
                outpoint: BtcOutPoint { txid: [tag; 32], vout: 0 }, sats: supply, script_pubkey: vec![0x51],
            }] }
    }
    fn world(s: [u64; 2], d: [u64; 2], cross: [u64; 2]) -> PnlBatchSnapshotV1 {
        PnlBatchSnapshotV1 {
            network: "regtest".into(), epoch_id: 1, previous_state_root: [0; 32],
            netting_sets: vec![NettingSetSpec { id: "x".into(), collateral: CollateralAsset::VanillaBtc }],
            vaults: vec![vault("a", "x", 1, s[0], d[0]), vault("b", "x", 2, s[1], d[1])],
            accounts: vec![], obligations: vec![], consumed_obligation_ids: vec![], spent_outpoints: vec![],
            routes: vec![
                PermittedRoute { from_vault_id: "a".into(), to_target: RouteTarget::Vault("b".into()), capacity_sats: cross[0] },
                PermittedRoute { from_vault_id: "b".into(), to_target: RouteTarget::Vault("a".into()), capacity_sats: cross[1] },
            ],
        }
    }

    #[derive(Clone, Copy)]
    struct Tiny {
        s: [u64; 2], d: [u64; 2], cross: [u64; 2],
        extra: [u64; 2], expand: [u64; 2],
        capital_cost: [u64; 2], route_cost: [u64; 2],
    }

    impl Tiny {
        fn policy(self, elastic: bool) -> JointExpansionPolicy {
            let ids = ["a", "b"];
            JointExpansionPolicy {
                self_retention: if elastic { CapitalPlacementPolicy::ElasticSelfRetention }
                    else { CapitalPlacementPolicy::FixedRoutes },
                capital_offers: (0..2).filter(|&i| self.extra[i] != 0).map(|i| CapitalOffer {
                    vault_id: ids[i].into(), max_additional_sats: self.extra[i], unit_cost: self.capital_cost[i],
                }).collect(),
                route_offers: (0..2).filter(|&i| self.expand[i] != 0).map(|i| RouteOffer {
                    from_vault_id: ids[i].into(), target: RouteTarget::Vault(ids[1-i].into()),
                    max_additional_sats: self.expand[i], unit_cost: self.route_cost[i],
                }).collect(),
            }
        }

        // Independent enumeration of 2x2 integral flows, with demand bits.
        // Compute the least paid capacity for each candidate directly.
        fn brute(self, elastic: bool) -> (u64, u128) {
            let mut best = (0, 0);
            for mask in 0..16u64 {
                let aa = mask & 1;
                let ab = (mask >> 1) & 1;
                let ba = (mask >> 2) & 1;
                let bb = (mask >> 3) & 1;
                if aa + ba > self.d[0] || ab + bb > self.d[1] { continue; }
                let z = [(aa + ab).saturating_sub(self.s[0]), (ba + bb).saturating_sub(self.s[1])];
                let y = [ab.saturating_sub(self.cross[0]), ba.saturating_sub(self.cross[1])];
                if z[0] > self.extra[0] || z[1] > self.extra[1] || y[0] > self.expand[0]
                    || y[1] > self.expand[1] || (!elastic && (aa > self.s[0] || bb > self.s[1]))
                { continue; }
                let f = aa + ab + ba + bb;
                let cost = u128::from(z[0] * self.capital_cost[0] + z[1] * self.capital_cost[1]
                    + y[0] * self.route_cost[0] + y[1] * self.route_cost[1]);
                if f > best.0 || (f == best.0 && cost < best.1) { best = (f, cost); }
            }
            best
        }
    }

    #[test]
    fn joint_expansion_exhaustive() {
        let mut cases = 0;
        let mut full = 0;
        for mask in 0..1024u64 {
            let pair = |shift: u32| [(mask >> shift) & 1u64, (mask >> (shift + 1)) & 1u64];
            for (capital_cost, route_cost) in [([1, 3], [4, 2]), ([4, 2], [1, 3])] {
                let t = Tiny { s: pair(0), d: pair(2), cross: pair(4), extra: pair(6),
                    expand: pair(8), capital_cost, route_cost };
                let snap = world(t.s, t.d, t.cross);
                let hash = snap.snapshot_hash();
                for elastic in [false, true] {
                    let policy = t.policy(elastic);
                    let plan = analyze_joint_expansion(&snap, &hash, &policy).unwrap();
                    assert_eq!((plan.routed_sats, plan.cost_units), t.brute(elastic),
                        "mask {mask}, elastic {elastic}, policy {policy:?}");
                    verify_joint_expansion(&snap, &hash, &policy, &plan).unwrap();
                    cases += 1;
                    if plan.unfilled_sats == 0 { full += 1; }
                }
            }
        }
        assert_eq!(cases, 4096);
        println!("Joint expansion oracle: {cases} cases, {full} fully serviced");
    }

    #[test]
    fn joint_expansion_route_vs_capital() {
        let snap = world([1, 0], [0, 1], [0, 0]);
        let hash = snap.snapshot_hash();
        let t = Tiny { s: [1, 0], d: [0, 1], cross: [0, 0], extra: [0, 1],
            expand: [1, 0], capital_cost: [1, 5], route_cost: [2, 1] };
        let policy = t.policy(true);
        let plan = analyze_joint_expansion(&snap, &hash, &policy).unwrap();
        assert_eq!((plan.routed_sats, plan.cost_units), (1, 2));
        assert!(plan.topups.is_empty());
        assert_eq!(plan.route_expansions, vec![("a".into(), RouteTarget::Vault("b".into()), 1)]);
        let mut cheaper = policy.clone();
        cheaper.capital_offers[0].unit_cost = 1;
        let p2 = analyze_joint_expansion(&snap, &hash, &cheaper).unwrap();
        assert_eq!((p2.routed_sats, p2.cost_units), (1, 1));
        assert_eq!(p2.topups, BTreeMap::from([("b".into(), 1)]));
        assert!(p2.route_expansions.is_empty());

        let mut variants = Vec::new();
        let mut bad = plan.clone(); bad.cost_units += 1; variants.push(bad);
        let mut bad = plan.clone(); bad.arc_flows[0] = u64::MAX; variants.push(bad);
        let mut bad = plan.clone(); bad.source_side[0] = false; variants.push(bad);
        let mut bad = plan.clone(); bad.potentials.fill(0); variants.push(bad);
        let mut bad = plan.clone(); bad.potentials[0] = i128::MAX; variants.push(bad);
        let mut bad = plan.clone(); bad.route_expansions.clear(); variants.push(bad);
        let mut bad = plan.clone(); bad.topups.insert("a".into(), 1); variants.push(bad);
        let mut bad = plan.clone(); bad.snapshot_hash[0] ^= 1; variants.push(bad);
        let mut bad = plan.clone(); bad.allocations.pop(); variants.push(bad);
        let mut bad = plan.clone(); bad.fits_batch_u64 = false; variants.push(bad);
        let mut bad = plan.clone(); bad.unfilled_sats = 1; variants.push(bad);
        for (i, bad) in variants.iter().enumerate() {
            assert!(verify_joint_expansion(&snap, &hash, &policy, bad).is_err(), "mutation {i}");
        }
        assert!(verify_joint_expansion(&snap, &hash, &cheaper, &plan).is_err());
        println!("Joint expansion rejected {} certificate/policy mutations", variants.len() + 1);
    }

    #[test]
    fn joint_expansion_tagged_payout_and_invalid_offers() {
        let mut snap = world([3, 0], [0, 0], [0, 0]);
        snap.netting_sets.push(NettingSetSpec { id: "y".into(), collateral: CollateralAsset::VanillaBtc });
        snap.vaults.push(vault("c", "y", 3, 20, 0));
        let account = |id: &str, equity, payout| AccountRecord {
            id: id.into(), netting_set_id: "x".into(), vault_id: id.into(),
            equity_sats: equity, locked_sats: 0, payout_sats: payout,
            payout_script_pubkey: Some(vec![0x51]),
        };
        snap.accounts = vec![account("a", 3, 0), account("b", 0, 1)];
        snap.obligations = vec![RealizedObligation { id: "ab".into(), netting_set_id: "x".into(),
            from_account_id: "a".into(), to_account_id: "b".into(), sats: 1 }];
        let hash = snap.snapshot_hash();
        let mut policy = JointExpansionPolicy {
            self_retention: CapitalPlacementPolicy::ElasticSelfRetention,
            capital_offers: vec![], route_offers: vec![],
        };
        let base = analyze_joint_expansion(&snap, &hash, &policy).unwrap();
        assert_eq!((base.routed_sats, base.unfilled_sats, base.cost_units), (2, 1, 0));
        policy.route_offers.push(RouteOffer { from_vault_id: "a".into(),
            target: RouteTarget::Payout("b".into()), max_additional_sats: 1, unit_cost: 2 });
        let full = analyze_joint_expansion(&snap, &hash, &policy).unwrap();
        assert_eq!((full.routed_sats, full.unfilled_sats, full.cost_units), (3, 0, 2));
        verify_joint_expansion(&snap, &hash, &policy, &full).unwrap();

        let mut bad = policy.clone(); bad.route_offers[0].from_vault_id = "c".into();
        assert!(analyze_joint_expansion(&snap, &hash, &bad).is_err());
        let mut bad = policy.clone(); bad.route_offers[0].target = RouteTarget::Vault("a".into());
        assert!(analyze_joint_expansion(&snap, &hash, &bad).is_err());
        let mut bad = policy.clone(); bad.route_offers.push(bad.route_offers[0].clone());
        assert!(analyze_joint_expansion(&snap, &hash, &bad).is_err());
        let mut bad = policy.clone(); bad.capital_offers.push(CapitalOffer {
            vault_id: "missing".into(), max_additional_sats: 1, unit_cost: 1 });
        assert!(analyze_joint_expansion(&snap, &hash, &bad).is_err());
    }

    #[test]
    fn joint_expansion_full_width_cost_and_input_bounds() {
        let snap = world([u64::MAX, 0], [0, 1], [0, 0]);
        let hash = snap.snapshot_hash();
        let policy = JointExpansionPolicy {
            self_retention: CapitalPlacementPolicy::ElasticSelfRetention,
            capital_offers: vec![CapitalOffer { vault_id: "b".into(), max_additional_sats: 1, unit_cost: u64::MAX }],
            route_offers: vec![],
        };
        let p = analyze_joint_expansion(&snap, &hash, &policy).unwrap();
        assert_eq!(p.cost_units, u128::from(u64::MAX));
        assert!(!p.fits_batch_u64);
        verify_joint_expansion(&snap, &hash, &policy, &p).unwrap();

        let snap = world([0, 0], [0, u64::MAX], [0, 0]);
        let hash = snap.snapshot_hash();
        let overflow = JointExpansionPolicy {
            self_retention: CapitalPlacementPolicy::FixedRoutes,
            capital_offers: vec![CapitalOffer { vault_id: "a".into(),
                max_additional_sats: u64::MAX, unit_cost: u64::MAX }],
            route_offers: vec![RouteOffer { from_vault_id: "a".into(),
                target: RouteTarget::Vault("b".into()), max_additional_sats: u64::MAX, unit_cost: u64::MAX }],
        };
        assert!(analyze_joint_expansion(&snap, &hash, &overflow).is_err());
    }

    #[test]
    fn route_sensitivity_exhaustive() {
        let mut cases = 0;
        let mut intervals = 0;
        let mut stable = 0;
        let mut improving = 0;
        let mut positive_savings = 0;
        let request = RouteSensitivityRequest { from_vault_id: "a".into(),
            target: RouteTarget::Vault("b".into()), capacity_steps_sats: vec![1, 2, 3] };
        for mask in 0..1024u64 {
            let pair = |shift: u32| [(mask >> shift) & 1u64, (mask >> (shift + 1)) & 1u64];
            let t = Tiny { s: pair(0), d: pair(2), cross: pair(4), extra: pair(6),
                expand: pair(8), capital_cost: [1, 3], route_cost: [4, 2] };
            let snap = world(t.s, t.d, t.cross);
            let hash = snap.snapshot_hash();
            for elastic in [false, true] {
                let policy = t.policy(elastic);
                let report = analyze_route_sensitivity(&snap, &hash, &policy, &request).unwrap();
                verify_route_sensitivity(&snap, &hash, &policy, &request, &report).unwrap();
                for point in &report.points {
                    let mut expanded = t;
                    expanded.cross[0] += point.additional_capacity_sats;
                    assert_eq!((point.scenario.routed_sats, point.scenario.cost_units),
                        expanded.brute(elastic), "mask {mask}, elastic {elastic}, point {point:?}");
                    if let Some(change) = &point.change_from_previous {
                        intervals += 1;
                        if let Some(savings) = change.equal_service_savings_units {
                            stable += 1;
                            positive_savings += usize::from(savings > 0);
                            assert!(change.savings_lower_bound_units.unwrap() <= savings);
                            assert!(savings <= change.savings_upper_bound_units.unwrap());
                        } else {
                            improving += 1;
                            assert!(change.service_gain_sats > 0);
                        }
                    }
                    cases += 1;
                }
            }
        }
        assert_eq!((cases, intervals, stable + improving), (8192, 6144, 6144));
        println!("Route sensitivity oracle: {cases} optimal points, {stable} stable-service intervals, {improving} service gains, {positive_savings} positive savings");
    }

    #[test]
    fn route_sensitivity_breakpoint_and_mutations() {
        let snap = world([2, 0], [0, 3], [0, 0]);
        let hash = snap.snapshot_hash();
        let policy = JointExpansionPolicy {
            self_retention: CapitalPlacementPolicy::ElasticSelfRetention,
            capital_offers: vec![CapitalOffer { vault_id: "b".into(), max_additional_sats: 3, unit_cost: 5 }],
            route_offers: vec![RouteOffer { from_vault_id: "a".into(),
                target: RouteTarget::Vault("b".into()), max_additional_sats: 1, unit_cost: 2 }],
        };
        let request = RouteSensitivityRequest { from_vault_id: "a".into(),
            target: RouteTarget::Vault("b".into()), capacity_steps_sats: vec![1, 2, 3, u64::MAX] };
        let report = analyze_route_sensitivity(&snap, &hash, &policy, &request).unwrap();
        verify_route_sensitivity(&snap, &hash, &policy, &request, &report).unwrap();
        assert_eq!(report.points.iter().map(|p| p.scenario.cost_units).collect::<Vec<_>>(), vec![12, 7, 5, 5, 5]);
        assert!(report.points.iter().all(|p| p.scenario.routed_sats == 3));
        assert_eq!(report.points.iter().map(|p| p.equal_service_savings_from_base).collect::<Vec<_>>(),
            vec![Some(0), Some(5), Some(7), Some(7), Some(7)]);
        assert_eq!(report.points[4].effective_capacity_sats, 3);
        let mut bad = report.clone(); bad.points[1].scenario.cost_units += 1;
        assert!(verify_route_sensitivity(&snap, &hash, &policy, &request, &bad).is_err());
        let mut bad = report.clone(); bad.points[1].shadow_price_units_per_sat += 1;
        assert!(verify_route_sensitivity(&snap, &hash, &policy, &request, &bad).is_err());
        let mut bad = report.clone(); bad.points[1].change_from_previous.as_mut().unwrap().savings_upper_bound_units = Some(0);
        assert!(verify_route_sensitivity(&snap, &hash, &policy, &request, &bad).is_err());
        let mut bad = report.clone(); bad.points[1].additional_route_flow_sats = 0;
        assert!(verify_route_sensitivity(&snap, &hash, &policy, &request, &bad).is_err());
        let mut bad = report.clone(); bad.points.swap(1, 2);
        assert!(verify_route_sensitivity(&snap, &hash, &policy, &request, &bad).is_err());
        let mut bad = report.clone(); bad.points.pop();
        assert!(verify_route_sensitivity(&snap, &hash, &policy, &request, &bad).is_err());
        let mut bad = report.clone(); bad.snapshot_hash[0] ^= 1;
        assert!(verify_route_sensitivity(&snap, &hash, &policy, &request, &bad).is_err());
        let mut bad_request = request.clone(); bad_request.capacity_steps_sats = vec![1, 1];
        assert!(analyze_route_sensitivity(&snap, &hash, &policy, &bad_request).is_err());
        let mut bad_request = request.clone(); bad_request.target = RouteTarget::Vault("a".into());
        assert!(analyze_route_sensitivity(&snap, &hash, &policy, &bad_request).is_err());
        let mut bad_request = request.clone(); bad_request.target = RouteTarget::Payout("b".into());
        assert!(analyze_route_sensitivity(&snap, &hash, &policy, &bad_request).is_err());
        let mut bad_request = request.clone(); bad_request.capacity_steps_sats = vec![2, 3];
        assert!(verify_route_sensitivity(&snap, &hash, &policy, &bad_request, &report).is_err());
    }

    #[test]
    fn route_sensitivity_service_gain_is_not_a_saving() {
        let snap = world([1, 0], [0, 2], [0, 0]);
        let hash = snap.snapshot_hash();
        let policy = JointExpansionPolicy {
            self_retention: CapitalPlacementPolicy::FixedRoutes,
            capital_offers: vec![], route_offers: vec![],
        };
        let request = RouteSensitivityRequest { from_vault_id: "a".into(),
            target: RouteTarget::Vault("b".into()), capacity_steps_sats: vec![1, 2] };
        let report = analyze_route_sensitivity(&snap, &hash, &policy, &request).unwrap();
        let first = report.points[1].change_from_previous.as_ref().unwrap();
        assert_eq!(first.service_gain_sats, 1);
        assert_eq!(first.equal_service_savings_units, None);
        assert_eq!(report.points[1].equal_service_savings_from_base, None);
        assert_eq!(report.points[2].change_from_previous.as_ref().unwrap().equal_service_savings_units, Some(0));
        verify_route_sensitivity(&snap, &hash, &policy, &request, &report).unwrap();
    }

    #[test]
    fn topology_exhaustive_oracle() {
        let mut cases = 0usize;
        let mut fully = 0usize;
        let mut cover_entries = 0usize;
        let mut budget_prunes = 0usize;
        for mask in 0..64u64 {
            let pair = |shift: u32| [(mask >> shift) & 1u64, (mask >> (shift + 1)) & 1u64];
            let s = pair(0);
            let d = pair(2);
            let c = pair(4);
            let snap = world(s, d, c);
            let hash = snap.snapshot_hash();
            for elastic in [false, true] {
                for cap_budget in 0..=2u64 {
                    for capital_budget in 0..=2u64 {
                        let policy = TopologyPolicy {
                            base: JointExpansionPolicy {
                                self_retention: if elastic { CapitalPlacementPolicy::ElasticSelfRetention }
                                    else { CapitalPlacementPolicy::FixedRoutes },
                                capital_offers: vec![
                                    CapitalOffer { vault_id: "a".into(), max_additional_sats: 1, unit_cost: 4 },
                                    CapitalOffer { vault_id: "b".into(), max_additional_sats: 1, unit_cost: 1 },
                                ], route_offers: vec![],
                            },
                            candidates: vec![
                                ChannelOpeningOffer { route: RouteOffer { from_vault_id: "a".into(),
                                    target: RouteTarget::Vault("b".into()), max_additional_sats: 1, unit_cost: 2 },
                                    fixed_cost_units: 1 },
                                ChannelOpeningOffer { route: RouteOffer { from_vault_id: "b".into(),
                                    target: RouteTarget::Vault("a".into()), max_additional_sats: 1, unit_cost: 3 },
                                    fixed_cost_units: 4 },
                            ],
                            max_committed_capacity_sats: cap_budget, max_total_topup_sats: capital_budget,
                        };
                        // Separate brute-force oracle over all activation masks and
                        // integral allocation matrices, without min-cost flow.
                        let mut best = (0u64, 0u128);
                        for opened in 0..4u64 {
                            let on = [(opened >> 1) & 1, opened & 1];
                            if on[0] + on[1] > cap_budget { continue; }
                            for flows in 0..16u64 {
                                let aa = flows & 1;
                                let ab = (flows >> 1) & 1;
                                let ba = (flows >> 2) & 1;
                                let bb = (flows >> 3) & 1;
                                if aa + ba > d[0] || ab + bb > d[1]
                                    || (!elastic && (aa > s[0] || bb > s[1]))
                                { continue; }
                                let z = [(aa + ab).saturating_sub(s[0]), (ba + bb).saturating_sub(s[1])];
                                let y = [ab.saturating_sub(c[0]), ba.saturating_sub(c[1])];
                                if z[0] > 1 || z[1] > 1 || z[0] + z[1] > capital_budget
                                    || y[0] > on[0] || y[1] > on[1] { continue; }
                                let value = aa + ab + ba + bb;
                                let cost = u128::from(4*z[0] + z[1] + 2*y[0] + 3*y[1] + on[0] + 4*on[1]);
                                if value > best.0 || (value == best.0 && cost < best.1) {
                                    best = (value, cost);
                                }
                            }
                        }
                        let plan = analyze_topology(&snap, &hash, &policy).unwrap();
                        assert_eq!((plan.winner.routed_sats, plan.total_cost_units), best,
                            "world {mask}, elastic {elastic}, budgets {cap_budget}/{capital_budget}");
                        verify_topology(&snap, &hash, &policy, &plan).unwrap();
                        cases += 1;
                        fully += usize::from(plan.winner.unfilled_sats == 0);
                        cover_entries += plan.cover.len();
                        budget_prunes += plan.cover.iter().filter(|p| matches!(p.bound, TopologyBound::Budget)).count();
                    }
                }
            }
        }
        assert_eq!(cases, 1152);
        assert!(budget_prunes > 0);
        println!("Topology oracle: {cases} cases, {fully} fully serviced, {cover_entries} cover entries, {budget_prunes} budget prunes");
    }

    #[test]
    fn topology_fixed_cost_gate_and_mutations() {
        let snap = world([2, 0], [0, 2], [0, 0]);
        let hash = snap.snapshot_hash();
        let mut policy = TopologyPolicy {
            base: JointExpansionPolicy {
                self_retention: CapitalPlacementPolicy::ElasticSelfRetention,
                capital_offers: vec![CapitalOffer { vault_id: "b".into(), max_additional_sats: 2, unit_cost: 5 }],
                route_offers: vec![],
            },
            candidates: vec![ChannelOpeningOffer {
                route: RouteOffer { from_vault_id: "a".into(),
                    target: RouteTarget::Vault("b".into()), max_additional_sats: 2, unit_cost: 1 },
                fixed_cost_units: 3,
            }],
            max_committed_capacity_sats: 2, max_total_topup_sats: 2,
        };
        let plan = analyze_topology(&snap, &hash, &policy).unwrap();
        assert_eq!((plan.winning_mask, plan.winner.routed_sats, plan.total_cost_units), (1, 2, 5));
        assert_eq!(plan.fixed_cost_units, 3);
        assert!(plan.winner.topups.is_empty());
        verify_topology(&snap, &hash, &policy, &plan).unwrap();

        let mut variants = Vec::new();
        let mut bad = plan.clone(); bad.cover.pop(); variants.push(bad);
        let mut bad = plan.clone(); bad.cover.push(bad.cover[0].clone()); variants.push(bad);
        let mut bad = plan.clone(); bad.cover[0].prefix = u16::MAX; variants.push(bad);
        let mut bad = plan.clone(); bad.cover[0].bound = TopologyBound::Budget; variants.push(bad);
        let mut bad = plan.clone(); bad.winning_mask = 0; variants.push(bad);
        let mut bad = plan.clone(); bad.total_cost_units += 1; variants.push(bad);
        let mut bad = plan.clone(); bad.fixed_cost_units = 0; variants.push(bad);
        let mut bad = plan.clone(); bad.committed_capacity_sats = 0; variants.push(bad);
        let mut bad = plan.clone(); bad.winner.arc_flows[0] = u64::MAX; variants.push(bad);
        let mut bad = plan.clone(); bad.snapshot_hash[0] ^= 1; variants.push(bad);
        let mut bad = plan.clone();
        if let TopologyBound::Relaxed(w) = &mut bad.cover[0].bound {
            w.source_side[0] = false;
        } else { panic!("expected relaxed proof"); }
        variants.push(bad);
        for (i, bad) in variants.iter().enumerate() {
            assert!(verify_topology(&snap, &hash, &policy, bad).is_err(), "mutation {i}");
        }

        policy.max_committed_capacity_sats = 1;
        let limited = analyze_topology(&snap, &hash, &policy).unwrap();
        assert_eq!((limited.winning_mask, limited.winner.routed_sats, limited.total_cost_units), (0, 2, 10));
        assert!(verify_topology(&snap, &hash, &policy, &plan).is_err());
        policy.max_total_topup_sats = 0;
        let blocked = analyze_topology(&snap, &hash, &policy).unwrap();
        assert_eq!((blocked.winner.routed_sats, blocked.total_cost_units), (0, 0));

        // Two vaults compete for one common unit of added collateral.
        let snap = world([0, 0], [1, 1], [0, 0]);
        let hash = snap.snapshot_hash();
        policy.candidates.clear();
        policy.base.capital_offers = vec![
            CapitalOffer { vault_id: "a".into(), max_additional_sats: 1, unit_cost: 3 },
            CapitalOffer { vault_id: "b".into(), max_additional_sats: 1, unit_cost: 1 },
        ];
        policy.max_total_topup_sats = 1;
        let shared = analyze_topology(&snap, &hash, &policy).unwrap();
        assert_eq!((shared.winner.routed_sats, shared.total_cost_units), (1, 1));
        assert_eq!(shared.winner.topups, BTreeMap::from([("b".into(), 1)]));
        verify_topology(&snap, &hash, &policy, &shared).unwrap();
        assert_eq!(shared.cover.len(), 1);
    }

    #[test]
    fn topology_rejects_invalid_even_disabled_candidates() {
        let snap = world([1, 0], [0, 1], [0, 0]);
        let hash = snap.snapshot_hash();
        let mut policy = TopologyPolicy {
            base: JointExpansionPolicy { self_retention: CapitalPlacementPolicy::FixedRoutes,
                capital_offers: vec![], route_offers: vec![] },
            candidates: vec![ChannelOpeningOffer {
                route: RouteOffer { from_vault_id: "a".into(), target: RouteTarget::Vault("missing".into()),
                    max_additional_sats: 1, unit_cost: 0 }, fixed_cost_units: 0,
            }],
            max_committed_capacity_sats: 0, max_total_topup_sats: 0,
        };
        assert!(analyze_topology(&snap, &hash, &policy).is_err());
        policy.candidates[0].route.target = RouteTarget::Vault("b".into());
        policy.candidates.push(policy.candidates[0].clone());
        assert!(analyze_topology(&snap, &hash, &policy).is_err());
        policy.candidates = vec![policy.candidates[0].clone(); 13];
        assert!(analyze_topology(&snap, &hash, &policy).is_err());
    }
}
