//! Counterfactual free route-capacity increments on the certified joint network.
//! Existing offers, liabilities, domains and prices remain frozen. Every grid
//! point has its own tight cut and reduced-cost certificate; no actual
//! route permission, spend or signature is issued.

use serde::{Deserialize, Serialize};
use super::{Arc, FundingProblem, JointExpansionPlan, JointExpansionPolicy, Kind, Problem, Witness, err};
use crate::UtxoRefError;
use crate::pnl_batch::{PnlBatchSnapshotV1, RouteTarget, prepare_batch};

pub const MAX_SENSITIVITY_STEPS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSensitivityRequest {
    pub from_vault_id: String,
    pub target: RouteTarget,
    /// Strictly increasing positive increments, with zero baseline implicit.
    pub capacity_steps_sats: Vec<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSensitivityInterval {
    pub effective_capacity_increment_sats: u64,
    pub service_gain_sats: u64,
    /// Defined only when maximum serviced demand is unchanged.
    pub equal_service_savings_units: Option<u128>,
    /// Endpoint dual bounds on that exact cost saving.
    pub savings_lower_bound_units: Option<u128>,
    pub savings_upper_bound_units: Option<u128>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSensitivityPoint {
    pub additional_capacity_sats: u64,
    pub effective_capacity_sats: u64,
    pub additional_route_flow_sats: u64,
    /// max(0, p_head - p_tail) for the appended zero-cost route arc.
    /// This is a dual bound, not necessarily a unique marginal price.
    pub shadow_price_units_per_sat: u128,
    pub change_from_previous: Option<RouteSensitivityInterval>,
    /// Cost saving from baseline, defined only at baseline service.
    pub equal_service_savings_from_base: Option<u128>,
    /// Scenario-specific plan with one extra canonical arc. Verify only as
    /// part of this report, never through the standalone joint-plan API.
    pub scenario: JointExpansionPlan,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteSensitivityReport {
    pub snapshot_hash: [u8; 32],
    pub policy: JointExpansionPolicy,
    pub request: RouteSensitivityRequest,
    /// Zero baseline, followed by the requested grid in order.
    pub points: Vec<RouteSensitivityPoint>,
}

struct Probe {
    problem: Problem,
    edge: usize,
}

impl Probe {
    fn new(snapshot: &PnlBatchSnapshotV1,
        retained: &std::collections::BTreeMap<String, u64>,
        policy: &JointExpansionPolicy, request: &RouteSensitivityRequest)
        -> Result<Self, UtxoRefError>
    {
        let steps = &request.capacity_steps_sats;
        if steps.is_empty() || steps.len() > MAX_SENSITIVITY_STEPS
            || steps[0] == 0 || steps.windows(2).any(|w| w[0] >= w[1])
        {
            return Err(err("route sensitivity invalid grid"));
        }
        if matches!(&request.target, RouteTarget::Vault(id) if id == &request.from_vault_id) {
            return Err(err("route sensitivity self route"));
        }
        let domain = snapshot.vaults.iter().find(|v| v.id == request.from_vault_id)
            .map(|v| v.netting_set_id.as_str())
            .ok_or_else(|| err("route sensitivity unknown source"))?;
        let target_domain = match &request.target {
            RouteTarget::Vault(id) => snapshot.vaults.iter().find(|v| &v.id == id)
                .map(|v| v.netting_set_id.as_str()),
            RouteTarget::Payout(id) => snapshot.accounts.iter().find(|a| &a.id == id)
                .map(|a| a.netting_set_id.as_str()),
        };
        if target_domain != Some(domain) {
            return Err(err("route sensitivity unknown or cross-domain target"));
        }

        let mut problem = Problem::new(snapshot, retained, policy)?;
        // Identical key order to Problem::new. The appended edge is present
        // even at zero capacity, so every point has the same arc indexing.
        let base = FundingProblem::new(snapshot, retained)?;
        let from = 1 + base.supplies.keys().position(|id| id == &request.from_vault_id)
            .ok_or_else(|| err("route sensitivity missing source"))?;
        let to = 1 + base.supplies.len() + base.demands.keys().position(|j| j == &request.target)
            .ok_or_else(|| err("route sensitivity missing target"))?;
        let edge = problem.network.arcs.len();
        problem.network.arcs.push(Arc { from, to, cap: 0, cost: 0 });
        problem.kinds.push(Kind::Route(request.from_vault_id.clone(), request.target.clone()));
        Ok(Self { problem, edge })
    }

    fn set_capacity(&mut self, requested: u64) {
        // No useful arc flow exceeds total demand in this layered network.
        self.problem.network.arcs[self.edge].cap = requested.min(self.problem.required);
    }

    fn point(&self, requested: u64, hash: [u8; 32], policy: &JointExpansionPolicy,
        inputs: u64, witness: Witness, history: &[RouteSensitivityPoint])
        -> Result<RouteSensitivityPoint, UtxoRefError>
    {
        let scenario = self.problem.summarize(hash, policy, inputs, witness)?;
        let arc = self.problem.network.arcs[self.edge];
        let shadow = scenario.potentials[arc.to].checked_sub(scenario.potentials[arc.from])
            .ok_or_else(|| err("route sensitivity shadow overflow"))?.max(0) as u128;
        let point = RouteSensitivityPoint {
            additional_capacity_sats: requested,
            effective_capacity_sats: arc.cap,
            additional_route_flow_sats: scenario.arc_flows[self.edge],
            shadow_price_units_per_sat: shadow,
            change_from_previous: history.last().map(|before| interval(before, arc.cap, shadow, &scenario))
                .transpose()?,
            equal_service_savings_from_base: match history.first() {
                None => Some(0),
                Some(base) if base.scenario.routed_sats == scenario.routed_sats => {
                    Some(base.scenario.cost_units.checked_sub(scenario.cost_units)
                        .ok_or_else(|| err("route sensitivity base cost increased at equal service"))?)
                }
                Some(_) => None,
            },
            scenario,
        };
        Ok(point)
    }
}

fn interval(before: &RouteSensitivityPoint, capacity: u64, shadow: u128,
    after: &JointExpansionPlan) -> Result<RouteSensitivityInterval, UtxoRefError>
{
    let delta = capacity.checked_sub(before.effective_capacity_sats)
        .ok_or_else(|| err("route sensitivity capacity decreased"))?;
    let gain = after.routed_sats.checked_sub(before.scenario.routed_sats)
        .ok_or_else(|| err("route sensitivity service decreased"))?;
    if gain > delta {
        return Err(err("route sensitivity service gain exceeds capacity"));
    }
    let (savings, lower, upper) = if gain == 0 {
        let savings = before.scenario.cost_units.checked_sub(after.cost_units)
            .ok_or_else(|| err("route sensitivity cost increased at equal service"))?;
        let lower = shadow.checked_mul(u128::from(delta))
            .ok_or_else(|| err("route sensitivity lower dual bound overflow"))?;
        // The nonnegative objective gives an additional upper bound. Using
        // saturation before taking min preserves that bound if the product
        // itself is wider than u128.
        let upper = before.shadow_price_units_per_sat.saturating_mul(u128::from(delta))
            .min(before.scenario.cost_units);
        if savings < lower || savings > upper {
            return Err(err("route sensitivity dual interval not certified"));
        }
        (Some(savings), Some(lower), Some(upper))
    } else {
        (None, None, None)
    };
    Ok(RouteSensitivityInterval {
        effective_capacity_increment_sats: delta, service_gain_sats: gain,
        equal_service_savings_units: savings,
        savings_lower_bound_units: lower, savings_upper_bound_units: upper,
    })
}

/// Evaluate a same-domain non-self route at zero and each requested free
/// capacity increment. All original paid offers retain their unit costs.
/// The result is diagnostic only and can describe a hypothetical new route.
pub fn analyze_route_sensitivity(snapshot: &PnlBatchSnapshotV1, expected_hash: &[u8; 32],
    policy: &JointExpansionPolicy, request: &RouteSensitivityRequest)
    -> Result<RouteSensitivityReport, UtxoRefError>
{
    let prepared = prepare_batch(snapshot, expected_hash)?;
    let mut probe = Probe::new(snapshot, &prepared.vault_retained_demand, policy, request)?;
    let mut points = Vec::with_capacity(request.capacity_steps_sats.len() + 1);
    for k in std::iter::once(0).chain(request.capacity_steps_sats.iter().copied()) {
        probe.set_capacity(k);
        let witness = probe.problem.network.solve()?;
        points.push(probe.point(k, prepared.actual_hash, policy, prepared.total_input_sats,
            witness, &points)?);
    }
    Ok(RouteSensitivityReport {
        snapshot_hash: prepared.actual_hash, policy: policy.clone(), request: request.clone(), points,
    })
}

/// Independently reconstruct each network and check every primal, cut, dual
/// and interval claim. The expected request and policy prevent substitution.
/// No optimizer or path search is invoked.
pub fn verify_route_sensitivity(snapshot: &PnlBatchSnapshotV1, expected_hash: &[u8; 32],
    policy: &JointExpansionPolicy, request: &RouteSensitivityRequest, report: &RouteSensitivityReport)
    -> Result<(), UtxoRefError>
{
    let prepared = prepare_batch(snapshot, expected_hash)?;
    if report.snapshot_hash != prepared.actual_hash {
        return Err(UtxoRefError::SnapshotMismatch);
    }
    if &report.policy != policy || &report.request != request {
        return Err(err("route sensitivity request or policy mismatch"));
    }
    let mut probe = Probe::new(snapshot, &prepared.vault_retained_demand, policy, request)?;
    if report.points.len() != request.capacity_steps_sats.len() + 1 {
        return Err(err("route sensitivity report shape"));
    }
    for (i, (k, claimed)) in std::iter::once(0).chain(request.capacity_steps_sats.iter().copied())
        .zip(&report.points).enumerate()
    {
        probe.set_capacity(k);
        let witness = Witness { flows: claimed.scenario.arc_flows.clone(),
            source_side: claimed.scenario.source_side.clone(), potentials: claimed.scenario.potentials.clone() };
        let actual = probe.point(k, prepared.actual_hash, policy, prepared.total_input_sats,
            witness, &report.points[..i])?;
        if actual != *claimed {
            return Err(err("route sensitivity point mismatch"));
        }
    }
    Ok(())
}
