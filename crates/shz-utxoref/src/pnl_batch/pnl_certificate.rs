//! Independent acceptance check for the bipartite allocation certificate.
//! No access to Edmonds-Karp residual state. Parallel explicit permissions are
//! additive, while explicit vault-to-self permissions are ignored, matching
//! the implicit self-retention arc in the graph constructor.

use std::collections::BTreeMap;

use super::{PnlBatchSnapshotV1, RouteTarget};
use crate::UtxoRefError;

fn err(reason: &'static str) -> UtxoRefError {
    UtxoRefError::AccountingViolation(reason)
}

fn add<K: Ord>(map: &mut BTreeMap<K, u128>, key: K, value: u128) -> Result<u128, UtxoRefError> {
    let sum = map.entry(key).or_default();
    *sum = sum.checked_add(value).ok_or_else(|| err("allocation certificate sum overflow"))?;
    Ok(*sum)
}

/// The snapshot has already passed identity, asset and obligation checks. This
/// acceptance gate independently validates the flow certificate and outputs.
/// It neither certifies infeasibility nor authenticates a serialized snapshot.
pub(super) fn verify_allocation(
    snapshot: &PnlBatchSnapshotV1,
    post_equities: &BTreeMap<String, u64>,
    payouts: &BTreeMap<String, u64>,
    residuals: &BTreeMap<String, u64>,
    allocations: &[(String, RouteTarget, u64)],
) -> Result<(), UtxoRefError> {
    if post_equities.len() != snapshot.accounts.len()
        || payouts.len() != snapshot.accounts.len()
        || residuals.len() != snapshot.vaults.len()
    {
        return Err(err("allocation certificate output shape"));
    }

    let mut supply = BTreeMap::<String, (u128, &str)>::new();
    let mut demand = BTreeMap::<String, u128>::new();
    let mut account_domain = BTreeMap::<String, &str>::new();
    let mut capacity = BTreeMap::<(String, RouteTarget), u128>::new();
    let mut domain_inputs = BTreeMap::<&str, u128>::new();
    let mut domain_outputs = BTreeMap::<&str, u128>::new();

    for v in &snapshot.vaults {
        let input = u128::from(v.total_input_sats()?);
        let avail = input.checked_sub(u128::from(v.fee_sats))
            .ok_or_else(|| err("allocation certificate fee exceeds input"))?;
        let domain = v.netting_set_id.as_str();
        if supply.insert(v.id.clone(), (avail, domain)).is_some() {
            return Err(err("allocation certificate duplicate vault"));
        }
        demand.insert(v.id.clone(), u128::from(v.protected_sats));
        capacity.insert((v.id.clone(), RouteTarget::Vault(v.id.clone())), avail);
        add(&mut domain_inputs, domain, input)?;
        add(&mut domain_outputs, domain, u128::from(v.fee_sats))?;
    }

    for a in &snapshot.accounts {
        let domain = a.netting_set_id.as_str();
        let (_, home_domain) = supply.get(&a.vault_id)
            .ok_or_else(|| err("allocation certificate unknown home vault"))?;
        if *home_domain != domain || account_domain.insert(a.id.clone(), domain).is_some() {
            return Err(err("allocation certificate account domain or identity"));
        }
        let post = post_equities.get(&a.id)
            .ok_or_else(|| err("allocation certificate missing post equity"))?;
        if *post < a.locked_sats || payouts.get(&a.id) != Some(&a.payout_sats) {
            return Err(err("allocation certificate account demand"));
        }
        add(&mut demand, a.vault_id.clone(), u128::from(*post))?;
        add(&mut domain_outputs, domain, u128::from(a.payout_sats))?;
    }

    let target_domain = |target: &RouteTarget| -> Option<&str> {
        match target {
            RouteTarget::Vault(id) => supply.get(id).map(|(_, domain)| *domain),
            RouteTarget::Payout(id) => account_domain.get(id).copied(),
        }
    };
    for route in &snapshot.routes {
        let (_, source_domain) = supply.get(&route.from_vault_id)
            .ok_or_else(|| err("allocation certificate unknown route source"))?;
        if target_domain(&route.to_target) != Some(*source_domain) {
            return Err(err("allocation certificate route domain"));
        }
        if matches!(&route.to_target, RouteTarget::Vault(id) if id == &route.from_vault_id) {
            continue;
        }
        add(&mut capacity, (route.from_vault_id.clone(), route.to_target.clone()),
            u128::from(route.capacity_sats))?;
    }

    let mut used = BTreeMap::<(String, RouteTarget), u128>::new();
    let mut outgoing = BTreeMap::<String, u128>::new();
    let mut incoming = BTreeMap::<RouteTarget, u128>::new();
    for (source, target, sats) in allocations {
        if *sats == 0 {
            return Err(err("allocation certificate zero flow"));
        }
        let (_, source_domain) = supply.get(source)
            .ok_or_else(|| err("allocation certificate unknown source"))?;
        if target_domain(target) != Some(*source_domain) {
            return Err(err("allocation certificate cross-domain allocation"));
        }
        let key = (source.clone(), target.clone());
        let cap = capacity.get(&key)
            .ok_or_else(|| err("allocation certificate unauthorized route"))?;
        let amount = u128::from(*sats);
        if add(&mut used, key, amount)? > *cap {
            return Err(err("allocation certificate route capacity"));
        }
        add(&mut outgoing, source.clone(), amount)?;
        add(&mut incoming, target.clone(), amount)?;
    }

    for v in &snapshot.vaults {
        let (avail, domain) = supply[&v.id];
        let out = outgoing.get(&v.id).copied().unwrap_or(0);
        let surplus = avail.checked_sub(out)
            .ok_or_else(|| err("allocation certificate source capacity"))?;
        let retained = demand[&v.id];
        let received = incoming.get(&RouteTarget::Vault(v.id.clone())).copied().unwrap_or(0);
        if received != retained {
            return Err(err("allocation certificate retained demand"));
        }
        let expected = retained.checked_add(surplus)
            .ok_or_else(|| err("allocation certificate residual overflow"))?;
        let actual = residuals.get(&v.id)
            .ok_or_else(|| err("allocation certificate missing residual"))?;
        if u128::from(*actual) != expected {
            return Err(err("allocation certificate local surplus"));
        }
        add(&mut domain_outputs, domain, expected)?;
    }
    for a in &snapshot.accounts {
        let received = incoming.get(&RouteTarget::Payout(a.id.clone())).copied().unwrap_or(0);
        if received != u128::from(a.payout_sats) {
            return Err(err("allocation certificate payout demand"));
        }
    }
    if domain_inputs != domain_outputs {
        return Err(err("allocation certificate domain conservation"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pnl_batch::{
        AccountRecord, FundedVaultUtxo, NettingSetSpec, PermittedRoute, RealizedObligation,
        VaultRecord, VerifiedPnlSettlementBatch, solve_and_verify_pnl_batch,
    };
    use shz_dlc::BtcOutPoint;
    use shz_margin::CollateralAsset;

    fn vault(id: &str, domain: &str, tag: u8, input: u64, fee: u64, protected: u64) -> VaultRecord {
        VaultRecord {
            id: id.into(), netting_set_id: domain.into(), change_script_pubkey: vec![0x51],
            fee_sats: fee, protected_sats: protected,
            utxos: vec![FundedVaultUtxo {
                outpoint: BtcOutPoint { txid: [tag; 32], vout: 0 },
                sats: input, script_pubkey: vec![0x51],
            }],
        }
    }

    fn account(id: &str, domain: &str, equity: u64, payout: u64) -> AccountRecord {
        AccountRecord {
            id: id.into(), netting_set_id: domain.into(), vault_id: id.into(),
            equity_sats: equity, locked_sats: 0, payout_sats: payout,
            payout_script_pubkey: Some(vec![0x51]),
        }
    }

    fn route(from: &str, to: RouteTarget, cap: u64) -> PermittedRoute {
        PermittedRoute { from_vault_id: from.into(), to_target: to, capacity_sats: cap }
    }

    fn empty_snapshot() -> PnlBatchSnapshotV1 {
        PnlBatchSnapshotV1 {
            network: "regtest".into(), epoch_id: 1, previous_state_root: [0; 32],
            netting_sets: vec![NettingSetSpec { id: "x".into(), collateral: CollateralAsset::VanillaBtc }],
            vaults: vec![], accounts: vec![], obligations: vec![],
            consumed_obligation_ids: vec![], spent_outpoints: vec![], routes: vec![],
        }
    }

    fn worked() -> PnlBatchSnapshotV1 {
        let mut s = empty_snapshot();
        s.netting_sets.push(NettingSetSpec { id: "y".into(), collateral: CollateralAsset::VanillaBtc });
        s.vaults = vec![vault("a", "x", 1, 9, 1, 0), vault("b", "x", 2, 3, 1, 0),
            vault("c", "y", 3, 5, 1, 0)];
        s.accounts = vec![account("a", "x", 6, 0), account("b", "x", 3, 1), account("c", "y", 2, 0)];
        s.obligations = vec![
            RealizedObligation { id: "ab".into(), netting_set_id: "x".into(),
                from_account_id: "a".into(), to_account_id: "b".into(), sats: 2 },
            RealizedObligation { id: "aa".into(), netting_set_id: "x".into(),
                from_account_id: "a".into(), to_account_id: "a".into(), sats: 7 },
        ];
        s.routes = vec![
            route("a", RouteTarget::Vault("b".into()), 1),
            route("a", RouteTarget::Vault("b".into()), 1),
            route("a", RouteTarget::Payout("b".into()), 1),
            route("a", RouteTarget::Vault("a".into()), u64::MAX),
        ];
        s
    }

    fn check(s: &PnlBatchSnapshotV1, b: &VerifiedPnlSettlementBatch) -> Result<(), UtxoRefError> {
        verify_allocation(s, &b.post_account_equities, &b.direct_payouts_sats,
            &b.vault_residuals_sats, &b.route_allocations)
    }

    #[test]
    fn allocation_certificate_accepts_parallel_routes_and_self_obligation() {
        let s = worked();
        let b = solve_and_verify_pnl_batch(&s, &s.snapshot_hash()).unwrap();
        assert_eq!(b.net_account_deltas["a"], -2);
        assert_eq!(b.net_account_deltas["b"], 2);
        assert_eq!(b.net_account_deltas["c"], 0);
        assert_eq!(b.post_account_equities["a"], 4);
        assert_eq!(b.post_account_equities["b"], 4);
        assert_eq!(b.direct_payouts_sats["b"], 1);
        assert_eq!(b.vault_residuals_sats["a"], 5);
        assert_eq!(b.vault_residuals_sats["b"], 4);
        assert_eq!(b.vault_residuals_sats["c"], 4);
        assert_eq!(b.total_input_sats, 17);
        assert_eq!(b.total_fee_sats, 3);
        check(&s, &b).unwrap();
    }

    #[test]
    fn allocation_certificate_rejects_mutations() {
        let s = worked();
        let b = solve_and_verify_pnl_batch(&s, &s.snapshot_hash()).unwrap();
        let mut variants = Vec::new();
        let mut changed = b.clone();
        changed.route_allocations.push(("a".into(), RouteTarget::Vault("b".into()), 1));
        variants.push(changed);
        let mut changed = b.clone();
        changed.route_allocations.push(("a".into(), RouteTarget::Vault("c".into()), 1));
        variants.push(changed);
        let mut changed = b.clone();
        changed.route_allocations.push(("b".into(), RouteTarget::Vault("a".into()), 1));
        variants.push(changed);
        let mut changed = b.clone();
        changed.route_allocations.push(("a".into(), RouteTarget::Payout("missing".into()), 1));
        variants.push(changed);
        let mut changed = b.clone();
        changed.route_allocations.pop();
        variants.push(changed);
        let mut changed = b.clone();
        changed.route_allocations.push(("a".into(), RouteTarget::Vault("a".into()), 0));
        variants.push(changed);
        let mut changed = b.clone();
        *changed.vault_residuals_sats.get_mut("a").unwrap() -= 1;
        *changed.vault_residuals_sats.get_mut("b").unwrap() += 1;
        variants.push(changed);
        let mut changed = b.clone();
        changed.direct_payouts_sats.insert("b".into(), 0);
        variants.push(changed);
        let mut changed = b.clone();
        changed.post_account_equities.insert("b".into(), 3);
        variants.push(changed);
        let mut changed = b.clone();
        changed.vault_residuals_sats.remove("c");
        variants.push(changed);
        for (i, changed) in variants.iter().enumerate() {
            assert!(check(&s, changed).is_err(), "accepted mutation {i}");
        }
        let mut changed = s.clone();
        changed.routes[0].capacity_sats = 0;
        assert!(check(&changed, &b).is_err());
        let mut changed = s.clone();
        changed.obligations[0].to_account_id = "c".into();
        assert!(solve_and_verify_pnl_batch(&changed, &changed.snapshot_hash()).is_err());
    }

    #[test]
    fn allocation_certificate_exhaustive_two_by_two_oracle() {
        let mut checked = 0;
        let mut feasible = 0;
        for sa in 0..=2u64 {
            for sb in 0..=2u64 {
                for da in 0..=2u64 {
                    for db in 0..=2u64 {
                        for ab in 0..=2u64 {
                            for ba in 0..=2u64 {
                                let mut best = 0;
                                for aa_flow in 0..=sa {
                                    for ab_flow in 0..=ab {
                                        for ba_flow in 0..=ba {
                                            for bb_flow in 0..=sb {
                                                if aa_flow + ab_flow <= sa && ba_flow + bb_flow <= sb
                                                    && aa_flow + ba_flow <= da && ab_flow + bb_flow <= db
                                                {
                                                    best = best.max(aa_flow + ab_flow + ba_flow + bb_flow);
                                                }
                                            }
                                        }
                                    }
                                }
                                let mut s = empty_snapshot();
                                s.vaults = vec![vault("a", "x", 1, sa, 0, da), vault("b", "x", 2, sb, 0, db)];
                                s.routes = vec![route("a", RouteTarget::Vault("b".into()), ab),
                                    route("b", RouteTarget::Vault("a".into()), ba)];
                                let result = solve_and_verify_pnl_batch(&s, &s.snapshot_hash());
                                if best == da + db {
                                    check(&s, &result.unwrap()).unwrap();
                                    feasible += 1;
                                } else {
                                    assert_eq!(result, Err(UtxoRefError::CapacitatedFlowDeficit {
                                        deficit_sats: da + db - best,
                                    }));
                                }
                                checked += 1;
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(checked, 729);
        assert!(feasible > 0 && feasible < checked);
        println!("Allocation oracle: {checked} worlds, {feasible} feasible");
    }
}
