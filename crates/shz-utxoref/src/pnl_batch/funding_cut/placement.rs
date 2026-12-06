//! Optimal diagnostic capital placement over existing vaults.
//! Two augmentations reuse one residual network. Independent verification uses
//! only the original cut, the final allocation, and per-destination ceilings.
//! No transaction, settlement authorization, or simulated UTXO is produced.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::{FundingCutCertificate, FundingProblem, RouteAllocation, add, err, narrow, sum};
use crate::UtxoRefError;
use crate::pnl_batch::{MaxFlowGraph, PnlBatchSnapshotV1, RouteTarget, prepare_batch};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapitalPlacementPolicy {
    /// All route capacities, including implicit self retention, stay fixed.
    FixedRoutes,
    /// A vault's implicit self-retention capacity increases with its top-up.
    /// All explicit route permissions stay fixed.
    ElasticSelfRetention,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CapitalPlacementPlan {
    pub snapshot_hash: [u8; 32],
    pub policy: CapitalPlacementPolicy,
    pub required_sats: u64,
    pub base_routed_sats: u64,
    pub max_routable_sats: u64,
    pub unavoidable_deficit_sats: u64,
    /// Minimum funding needed to attain max_routable_sats. When the unavoidable
    /// deficit is positive this is a best-effort plan, not full settlement.
    pub minimum_additional_sats: u64,
    pub topups: BTreeMap<String, u64>,
    pub allocations: Vec<RouteAllocation>,
    pub route_shortfalls: Vec<(RouteTarget, u64)>,
    pub base_cut: Option<FundingCutCertificate>,
    /// Whether original total inputs plus top-ups fit the legacy u64 domain.
    /// Assumes unchanged fees; never a statement of spendability or custody.
    pub fits_batch_u64: bool,
}

impl FundingProblem {
    fn placement_ceiling(&self, policy: CapitalPlacementPolicy, required: u64)
        -> Result<Vec<(RouteTarget, u64)>, UtxoRefError>
    {
        let mut incoming = BTreeMap::new();
        for ((source, target), &cap) in &self.capacities {
            let effective = if policy == CapitalPlacementPolicy::ElasticSelfRetention
                && matches!(target, RouteTarget::Vault(id) if id == source)
            {
                // With arbitrary top-ups, a home vault can cover its entire
                // demand. Total demand bounds every useful individual flow.
                cap.max(u128::from(required))
            } else {
                cap
            };
            // Clip cumulative capacity at the destination demand. This avoids
            // overflow and preserves the exact demand-minus-capacity result.
            let need = self.demands[target];
            let x = incoming.entry(target.clone()).or_insert(0u128);
            *x += effective.min(need - *x);
        }
        self.demands.iter().filter_map(|(target, &need)| {
            let missing = need - incoming.get(target).copied().unwrap_or(0);
            if missing == 0 { None } else {
                Some(narrow(missing).map(|n| (target.clone(), n)))
            }
        }).collect()
    }

    fn with_topups(&self, topups: &BTreeMap<String, u64>, policy: CapitalPlacementPolicy)
        -> Result<Self, UtxoRefError>
    {
        let mut next = self.clone();
        for (id, &extra) in topups {
            if extra == 0 {
                return Err(err("capital placement zero top-up"));
            }
            let available = next.supplies.get_mut(id)
                .ok_or_else(|| err("capital placement unknown vault"))?;
            *available = available.checked_add(u128::from(extra))
                .ok_or_else(|| err("capital placement supply overflow"))?;
            narrow(*available)?;
            if policy == CapitalPlacementPolicy::ElasticSelfRetention {
                next.capacities.insert((id.clone(), RouteTarget::Vault(id.clone())), *available);
            }
        }
        Ok(next)
    }

    fn canonical_topups(&self, allocations: &[RouteAllocation])
        -> Result<BTreeMap<String, u64>, UtxoRefError>
    {
        let mut outgoing = BTreeMap::new();
        for (source, _, sats) in allocations {
            if !self.supplies.contains_key(source) {
                return Err(err("capital placement unknown allocation vault"));
            }
            add(&mut outgoing, source.clone(), u128::from(*sats))?;
        }
        outgoing.into_iter().filter_map(|(id, used)| {
            let extra = used.saturating_sub(self.supplies[&id]);
            if extra == 0 { None } else { Some(narrow(extra).map(|n| (id, n))) }
        }).collect()
    }

    fn verify_placement(&self, original_inputs: u64, plan: &CapitalPlacementPlan)
        -> Result<(), UtxoRefError>
    {
        let required = narrow(sum(self.demands.values().copied())?)?;
        let shortfalls = self.placement_ceiling(plan.policy, required)?;
        let unavoidable = narrow(sum(shortfalls.iter().map(|(_, n)| u128::from(*n)))?)?;
        let ceiling = required.checked_sub(unavoidable)
            .ok_or_else(|| err("capital placement ceiling"))?;
        let base = if let Some(cut) = &plan.base_cut {
            if cut.snapshot_hash != plan.snapshot_hash {
                return Err(UtxoRefError::SnapshotMismatch);
            }
            self.verify(cut)?;
            cut.routed_sats
        } else {
            // With no positive-deficit certificate, zero additional funding
            // and a full final allocation witness must certify base feasibility.
            required
        };
        let extra = ceiling.checked_sub(base).ok_or_else(|| err("capital placement base exceeds ceiling"))?;
        let reported_extra = narrow(sum(plan.topups.values().map(|n| u128::from(*n)))?)?;
        if plan.required_sats != required || plan.base_routed_sats != base
            || plan.max_routable_sats != ceiling || plan.unavoidable_deficit_sats != unavoidable
            || plan.route_shortfalls != shortfalls || plan.minimum_additional_sats != extra
            || reported_extra != extra || plan.topups != self.canonical_topups(&plan.allocations)?
            || plan.fits_batch_u64 != original_inputs.checked_add(extra).is_some()
        {
            return Err(err("capital placement invalid objective or top-ups"));
        }
        let funded = self.with_topups(&plan.topups, plan.policy)?.partial_value(&plan.allocations)?;
        if funded != ceiling {
            return Err(err("capital placement allocation does not attain ceiling"));
        }
        Ok(())
    }
}

// All indices in the following solver are constructed locally from unique
// prepared snapshot keys. A route cap larger than u64::MAX is equivalent to
// u64::MAX for any allocation in the accepted total-demand domain.
fn allocations(graph: &MaxFlowGraph) -> Result<Vec<RouteAllocation>, UtxoRefError> {
    let mut result = Vec::new();
    for edges in &graph.adj {
        for e in edges {
            if let Some((source, target)) = &e.route_meta {
                let flow = e.initial_cap.checked_sub(e.res_cap)
                    .ok_or_else(|| err("capital placement invalid residual"))?;
                if flow > 0 {
                    result.push((source.clone(), target.clone(), flow));
                }
            }
        }
    }
    Ok(result)
}

fn raise(graph: &mut MaxFlowGraph, node: usize, edge: usize, cap: u64)
    -> Result<(), UtxoRefError>
{
    let e = &mut graph.adj[node][edge];
    let increase = cap.saturating_sub(e.initial_cap);
    e.initial_cap = e.initial_cap.checked_add(increase)
        .ok_or_else(|| err("capital placement capacity overflow"))?;
    e.res_cap = e.res_cap.checked_add(increase)
        .ok_or_else(|| err("capital placement residual overflow"))?;
    Ok(())
}

/// Find a minimum-capital allocation attaining the maximum routable demand.
/// Supply may be added freely to existing vaults; explicit route limits and
/// netting-domain isolation remain unchanged. Fees, obligations, and demands
/// are frozen. This is a diagnostic plan, not a modified spendable snapshot.
pub fn analyze_capital_placement(
    snapshot: &PnlBatchSnapshotV1, expected_hash: &[u8; 32], policy: CapitalPlacementPolicy,
) -> Result<CapitalPlacementPlan, UtxoRefError> {
    let prepared = prepare_batch(snapshot, expected_hash)?;
    let problem = FundingProblem::new(snapshot, &prepared.vault_retained_demand)?;
    let required = narrow(sum(problem.demands.values().copied())?)?;
    let sources: Vec<_> = problem.supplies.keys().cloned().collect();
    let targets: Vec<_> = problem.demands.keys().cloned().collect();
    let src_nodes: BTreeMap<_, _> = sources.iter().enumerate().map(|(i, k)| (k.clone(), i + 1)).collect();
    let dst_nodes: BTreeMap<_, _> = targets.iter().enumerate()
        .map(|(i, k)| (k.clone(), i + 1 + sources.len())).collect();
    let sink = 1usize.checked_add(sources.len()).and_then(|n| n.checked_add(targets.len()))
        .ok_or_else(|| err("capital placement graph size overflow"))?;
    let mut graph = MaxFlowGraph::new(sink.checked_add(1)
        .ok_or_else(|| err("capital placement graph size overflow"))?);
    for id in &sources {
        graph.add_edge(0, src_nodes[id], narrow(problem.supplies[id])?, None);
    }
    let mut self_edges = Vec::new();
    for ((source, target), &cap) in &problem.capacities {
        let from = src_nodes[source];
        let to = dst_nodes[target];
        if matches!(target, RouteTarget::Vault(id) if id == source) {
            self_edges.push((from, graph.adj[from].len()));
        }
        graph.add_edge(from, to, narrow(cap.min(u128::from(u64::MAX)))?,
            Some((source.clone(), target.clone())));
    }
    for target in &targets {
        graph.add_edge(dst_nodes[target], sink, narrow(problem.demands[target])?, None);
    }
    let base = graph.edmonds_karp(0, sink)?;
    let base_cut = if base < required {
        let seen = graph.reachable(0);
        if seen[sink] {
            return Err(err("capital placement residual path"));
        }
        let blocked = targets.iter().filter(|j| !seen[dst_nodes[*j]]).cloned().collect();
        Some(problem.certify(prepared.actual_hash, blocked, allocations(&graph)?, required, base)?)
    } else {
        None
    };
    if base > required {
        return Err(err("capital placement base flow"));
    }
    // The first-stage flow is preserved. Augmenting paths never revisit the
    // super-source, so each source's flow is nondecreasing in the second stage.
    for i in 0..sources.len() {
        raise(&mut graph, 0, i, required)?;
    }
    if policy == CapitalPlacementPolicy::ElasticSelfRetention {
        for (node, edge) in self_edges {
            raise(&mut graph, node, edge, required)?;
        }
    }
    let added_flow = graph.edmonds_karp(0, sink)?;
    let routed = base.checked_add(added_flow).ok_or_else(|| err("capital placement total overflow"))?;
    let final_allocations = allocations(&graph)?;
    let topups = problem.canonical_topups(&final_allocations)?;
    let shortfalls = problem.placement_ceiling(policy, required)?;
    let unavoidable = narrow(sum(shortfalls.iter().map(|(_, n)| u128::from(*n)))?)?;
    let plan = CapitalPlacementPlan {
        snapshot_hash: prepared.actual_hash, policy, required_sats: required,
        base_routed_sats: base, max_routable_sats: routed, unavoidable_deficit_sats: unavoidable,
        minimum_additional_sats: narrow(sum(topups.values().map(|n| u128::from(*n)))?)?,
        fits_batch_u64: prepared.total_input_sats.checked_add(added_flow).is_some(),
        topups, allocations: final_allocations, route_shortfalls: shortfalls, base_cut,
    };
    problem.verify_placement(prepared.total_input_sats, &plan)?;
    Ok(plan)
}

/// Reconstruct and check the objective and witnesses without invoking a solver.
/// The caller chooses the expected placement policy and authenticated hash.
pub fn verify_capital_placement(
    snapshot: &PnlBatchSnapshotV1, expected_hash: &[u8; 32],
    policy: CapitalPlacementPolicy, plan: &CapitalPlacementPlan,
) -> Result<(), UtxoRefError> {
    let prepared = prepare_batch(snapshot, expected_hash)?;
    if prepared.actual_hash != plan.snapshot_hash {
        return Err(UtxoRefError::SnapshotMismatch);
    }
    if plan.policy != policy {
        return Err(err("capital placement policy mismatch"));
    }
    FundingProblem::new(snapshot, &prepared.vault_retained_demand)?
        .verify_placement(prepared.total_input_sats, plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pnl_batch::{FundedVaultUtxo, NettingSetSpec, PermittedRoute, VaultRecord};
    use shz_dlc::BtcOutPoint;
    use shz_margin::CollateralAsset;

    fn world(s: &[u64], d: &[u64], c: &[Vec<u64>]) -> PnlBatchSnapshotV1 {
        let vaults = s.iter().zip(d).enumerate().map(|(i, (&supply, &demand))| VaultRecord {
            id: i.to_string(), netting_set_id: "x".into(), change_script_pubkey: vec![0x51],
            fee_sats: 0, protected_sats: demand,
            utxos: vec![FundedVaultUtxo {
                outpoint: BtcOutPoint { txid: [(i + 1) as u8; 32], vout: 0 },
                sats: supply, script_pubkey: vec![0x51],
            }],
        }).collect();
        let mut routes = Vec::new();
        for (i, row) in c.iter().enumerate() {
            for (j, &capacity_sats) in row.iter().enumerate() {
                if i != j && capacity_sats != 0 {
                    routes.push(PermittedRoute {
                        from_vault_id: i.to_string(), to_target: RouteTarget::Vault(j.to_string()),
                        capacity_sats,
                    });
                }
            }
        }
        PnlBatchSnapshotV1 {
            network: "regtest".into(), epoch_id: 1, previous_state_root: [0; 32],
            netting_sets: vec![NettingSetSpec { id: "x".into(), collateral: CollateralAsset::VanillaBtc }],
            vaults, accounts: vec![], obligations: vec![], consumed_obligation_ids: vec![],
            spent_outpoints: vec![], routes,
        }
    }

    // Independent two-by-two exhaustive allocation oracle. Optimizes
    // lexicographically: maximize served demand, then minimize added capital.
    fn brute(s: [u64; 2], d: [u64; 2], c: [[u64; 2]; 2], elastic: bool) -> (u64, u64) {
        let (mut best, mut cheapest) = (0, 0);
        let diag0 = if elastic { d[0] } else { s[0] };
        let diag1 = if elastic { d[1] } else { s[1] };
        for aa in 0..=diag0.min(d[0]) {
            for ab in 0..=c[0][1].min(d[1]) {
                for ba in 0..=c[1][0].min(d[0] - aa) {
                    for bb in 0..=diag1.min(d[1] - ab) {
                        let value = aa + ab + ba + bb;
                        let extra = (aa + ab).saturating_sub(s[0]) + (ba + bb).saturating_sub(s[1]);
                        if value > best || (value == best && extra < cheapest) {
                            best = value;
                            cheapest = extra;
                        }
                    }
                }
            }
        }
        (best, cheapest)
    }

    #[test]
    fn capital_placement_exhaustive() {
        let mut cases = 0;
        let mut feasible = 0;
        let mut blocked = 0;
        for a in 0..=2 {
            for b in 0..=2 {
                for x in 0..=2 {
                    for y in 0..=2 {
                        for ab in 0..=2 {
                            for ba in 0..=2 {
                                let s = [a, b];
                                let d = [x, y];
                                let c = [[a, ab], [ba, b]];
                                let snap = world(&s, &d, &[c[0].to_vec(), c[1].to_vec()]);
                                let hash = snap.snapshot_hash();
                                for policy in [CapitalPlacementPolicy::FixedRoutes,
                                    CapitalPlacementPolicy::ElasticSelfRetention] {
                                    let expected = brute(s, d, c, policy == CapitalPlacementPolicy::ElasticSelfRetention);
                                    let plan = analyze_capital_placement(&snap, &hash, policy).unwrap();
                                    assert_eq!((plan.max_routable_sats, plan.minimum_additional_sats), expected);
                                    verify_capital_placement(&snap, &hash, policy, &plan).unwrap();
                                    cases += 1;
                                    if plan.unavoidable_deficit_sats == 0 { feasible += 1; } else { blocked += 1; }
                                }
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(cases, 1458);
        println!("Capital placement oracle: {cases} policy-worlds, {feasible} fully fundable, {blocked} route limited");
    }

    #[test]
    fn capital_placement_rerouting_and_mutations() {
        // Base flow fills vault 0 with one unit. A top-up at vault 0 can
        // instead fund vault 1 via a cross route; fixed self capacity suffices.
        let snap = world(&[1, 0], &[1, 1], &[vec![0, 1], vec![0, 0]]);
        let hash = snap.snapshot_hash();
        let policy = CapitalPlacementPolicy::FixedRoutes;
        let plan = analyze_capital_placement(&snap, &hash, policy).unwrap();
        assert_eq!((plan.base_routed_sats, plan.max_routable_sats, plan.minimum_additional_sats), (1, 2, 1));
        assert_eq!(plan.topups, BTreeMap::from([("0".into(), 1)]));
        let mut changes = Vec::new();
        let mut bad = plan.clone(); bad.minimum_additional_sats += 1; changes.push(bad);
        let mut bad = plan.clone(); bad.topups.insert("1".into(), 1); changes.push(bad);
        let mut bad = plan.clone(); bad.allocations.pop(); changes.push(bad);
        let mut bad = plan.clone(); bad.unavoidable_deficit_sats = 1; changes.push(bad);
        let mut bad = plan.clone(); bad.base_cut = None; changes.push(bad);
        let mut bad = plan.clone(); bad.snapshot_hash[0] ^= 1; changes.push(bad);
        let mut bad = plan.clone(); bad.route_shortfalls.push((RouteTarget::Vault("0".into()), 1)); changes.push(bad);
        let mut bad = plan.clone(); bad.fits_batch_u64 = !bad.fits_batch_u64; changes.push(bad);
        let mut bad = plan.clone(); bad.allocations.push(("0".into(), RouteTarget::Vault("1".into()), 1)); changes.push(bad);
        for (i, bad) in changes.iter().enumerate() {
            assert!(verify_capital_placement(&snap, &hash, policy, bad).is_err(), "mutation {i}");
        }
        assert!(verify_capital_placement(&snap, &hash, CapitalPlacementPolicy::ElasticSelfRetention, &plan).is_err());
    }

    #[test]
    fn capital_placement_full_width_and_batch_overflow() {
        let snap = world(&[u64::MAX, 0], &[0, 1], &[vec![0, 0], vec![0, 0]]);
        let hash = snap.snapshot_hash();
        let policy = CapitalPlacementPolicy::ElasticSelfRetention;
        let plan = analyze_capital_placement(&snap, &hash, policy).unwrap();
        assert_eq!(plan.minimum_additional_sats, 1);
        assert_eq!(plan.unavoidable_deficit_sats, 0);
        assert!(!plan.fits_batch_u64);
        verify_capital_placement(&snap, &hash, policy, &plan).unwrap();
        let fixed = analyze_capital_placement(&snap, &hash, CapitalPlacementPolicy::FixedRoutes).unwrap();
        assert_eq!((fixed.minimum_additional_sats, fixed.unavoidable_deficit_sats), (0, 1));
    }
}
