//! Fixed-charge bounded topology design. A branch-and-bound cover contains
//! either a forced-budget violation or a certified relaxation for every
//! activation mask. Shared top-up budget is a single source gate; candidate
//! route reservation budget charges the full offered capacity upon activation.
//! This is diagnostic and creates no channel, permission, or spend.

use std::collections::BTreeMap;
use serde::{Deserialize, Serialize};

use super::{Arc, JointExpansionPlan, JointExpansionPolicy, Kind, Problem, RouteOffer, Witness, err};
use crate::UtxoRefError;
use crate::pnl_batch::{PnlBatchSnapshotV1, prepare_batch};

const MAX_CANDIDATES: usize = 12;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChannelOpeningOffer {
    pub route: RouteOffer,
    pub fixed_cost_units: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyPolicy {
    /// Existing, always-available linear offers. Candidate expansion route
    /// keys must be distinct from these offers and from each other.
    pub base: JointExpansionPolicy,
    /// Candidate order defines the activation mask (first candidate is MSB).
    pub candidates: Vec<ChannelOpeningOffer>,
    pub max_committed_capacity_sats: u64,
    pub max_total_topup_sats: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyFlowCertificate {
    pub arc_flows: Vec<u64>,
    pub source_side: Vec<bool>,
    pub potentials: Vec<i128>,
}

impl From<Witness> for TopologyFlowCertificate {
    fn from(w: Witness) -> Self {
        Self { arc_flows: w.flows, source_side: w.source_side, potentials: w.potentials }
    }
}
impl TopologyFlowCertificate {
    fn witness(&self) -> Witness {
        Witness { flows: self.arc_flows.clone(), source_side: self.source_side.clone(),
            potentials: self.potentials.clone() }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum TopologyBound {
    /// Forced active candidates already exceed the reservation budget.
    Budget,
    /// All undecided candidates enabled, with their fixed charges omitted
    /// and their reservation budget relaxed. Shared capital gate retained.
    Relaxed(TopologyFlowCertificate),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyProof {
    pub depth: u8,
    pub prefix: u16,
    pub bound: TopologyBound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopologyPlan {
    pub snapshot_hash: [u8; 32],
    pub policy: TopologyPolicy,
    pub winning_mask: u16,
    pub committed_capacity_sats: u64,
    pub fixed_cost_units: u128,
    pub total_cost_units: u128,
    /// Scenario-specific plan with the shared top-up gate and masked
    /// candidate arcs. Verify through verify_topology, not the joint API.
    pub winner: JointExpansionPlan,
    /// Ordered, gap-free disjoint intervals covering all masks.
    pub cover: Vec<TopologyProof>,
}

#[derive(Clone, Copy)]
struct Span {
    lo: u16,
    hi: u16,
    relaxed: u16,
}

fn span(n: usize, depth: u8, prefix: u16) -> Result<Span, UtxoRefError> {
    let d = usize::from(depth);
    if n > MAX_CANDIDATES || d > n || prefix >= (1u16 << d) {
        return Err(err("topology invalid prefix"));
    }
    let width = 1u16 << (n - d);
    let lo = prefix * width;
    let hi = lo + width;
    Ok(Span { lo, hi, relaxed: hi - 1 })
}

#[derive(Clone, Copy)]
struct Score {
    value: u64,
    cost: u128,
}

fn dominates(best: Score, bound: Score) -> bool {
    best.value > bound.value || (best.value == bound.value && best.cost <= bound.cost)
}

struct TopologyProblem<'a> {
    problem: Problem,
    policy: &'a TopologyPolicy,
    all_policy: JointExpansionPolicy,
    candidate_edges: Vec<(usize, u64)>,
}

impl<'a> TopologyProblem<'a> {
    fn new(snapshot: &PnlBatchSnapshotV1, retained: &BTreeMap<String, u64>,
        policy: &'a TopologyPolicy) -> Result<Self, UtxoRefError>
    {
        if policy.candidates.len() > MAX_CANDIDATES {
            return Err(err("topology candidate limit"));
        }
        // Validate every candidate, including those a budget excludes.
        // Problem::new rejects duplicate route keys and cross-domain offers.
        let mut all_policy = policy.base.clone();
        all_policy.route_offers.extend(policy.candidates.iter().map(|c| c.route.clone()));
        let mut problem = Problem::new(snapshot, retained, &all_policy)?;
        let mut candidate_edges = Vec::with_capacity(policy.candidates.len());
        for candidate in &policy.candidates {
            let edge = problem.kinds.iter().position(|kind| {
                matches!(kind, Kind::Expansion(id, target)
                    if id == &candidate.route.from_vault_id && target == &candidate.route.target)
            }).ok_or_else(|| err("topology candidate arc missing"))?;
            candidate_edges.push((edge, problem.network.arcs[edge].cap));
        }
        // The gate only funds additional collateral arcs; existing supply
        // remains directly connected to the source. No domain-to-domain
        // transfer is introduced by this common source-side resource limit.
        let gate = problem.network.nodes;
        problem.network.nodes = gate.checked_add(1)
            .ok_or_else(|| err("topology node count overflow"))?;
        for (arc, kind) in problem.network.arcs.iter_mut().zip(&problem.kinds) {
            if matches!(kind, Kind::Capital(_)) {
                arc.from = gate;
            }
        }
        problem.network.arcs.push(Arc { from: problem.network.source, to: gate,
            cap: policy.max_total_topup_sats.min(problem.required), cost: 0 });
        problem.kinds.push(Kind::ExistingSupply);
        Ok(Self { problem, policy, all_policy, candidate_edges })
    }

    fn n(&self) -> usize { self.candidate_edges.len() }

    fn enabled(&self, mask: u16, i: usize) -> bool {
        (mask & (1u16 << (self.n() - 1 - i))) != 0
    }

    fn fees(&self, mask: u16) -> (u128, u128) {
        // At most twelve u64 quantities; their exact sums fit u128.
        self.policy.candidates.iter().enumerate()
            .filter(|(i, _)| self.enabled(mask, *i))
            .fold((0u128, 0u128), |(capacity, fee), (_, offer)| {
                (capacity + u128::from(offer.route.max_additional_sats),
                    fee + u128::from(offer.fixed_cost_units))
            })
    }

    fn set_mask(&mut self, mask: u16) {
        for (i, &(edge, cap)) in self.candidate_edges.iter().enumerate() {
            self.problem.network.arcs[edge].cap = if self.enabled(mask, i) { cap } else { 0 };
        }
    }

    fn score(&self, witness: &Witness, fixed_cost: u128) -> Result<Score, UtxoRefError> {
        let objective = self.problem.network.verify(witness)?;
        Ok(Score { value: objective.value, cost: objective.cost.checked_add(fixed_cost)
            .ok_or_else(|| err("topology objective overflow"))? })
    }

    fn solve_mask(&mut self, mask: u16, fixed_cost: u128)
        -> Result<(Witness, Score), UtxoRefError>
    {
        self.set_mask(mask);
        let witness = self.problem.network.solve()?;
        let score = self.score(&witness, fixed_cost)?;
        Ok((witness, score))
    }

    fn summary(&mut self, mask: u16, hash: [u8; 32], inputs: u64, witness: Witness)
        -> Result<JointExpansionPlan, UtxoRefError>
    {
        self.set_mask(mask);
        self.problem.summarize(hash, &self.all_policy, inputs, witness)
    }

    fn visit(&mut self, depth: u8, prefix: u16, best: &mut Incumbent,
        cover: &mut Vec<TopologyProof>) -> Result<(), UtxoRefError>
    {
        let block = span(self.n(), depth, prefix)?;
        let (reserved, fixed) = self.fees(block.lo);
        if reserved > u128::from(self.policy.max_committed_capacity_sats) {
            cover.push(TopologyProof { depth, prefix, bound: TopologyBound::Budget });
            return Ok(());
        }
        // Allow every undecided route, ignoring its fixed fee. This is a
        // relaxation of every activation mask inside the prefix interval.
        let (w, bound) = self.solve_mask(block.relaxed, fixed)?;
        if dominates(best.score, bound) {
            cover.push(TopologyProof { depth, prefix, bound: TopologyBound::Relaxed(w.into()) });
            return Ok(());
        }
        if usize::from(depth) == self.n() {
            *best = Incumbent { mask: block.lo, score: bound, witness: w.clone() };
            cover.push(TopologyProof { depth, prefix, bound: TopologyBound::Relaxed(w.into()) });
            return Ok(());
        }
        // Disabled first, then enabled. Leaves and pruned subtrees appear
        // in numeric mask order, so the verifier can check coverage linearly.
        self.visit(depth + 1, prefix * 2, best, cover)?;
        self.visit(depth + 1, prefix * 2 + 1, best, cover)
    }
}

struct Incumbent {
    mask: u16,
    score: Score,
    witness: Witness,
}

/// Maximize serviced demand first, then minimize total fixed and linear cost.
/// At most twelve candidate routes; shared additional capital and committed
/// route capacity budgets are explicit. Each min-cost solve retains the
/// existing fail-closed augmentation limit.
pub fn analyze_topology(snapshot: &PnlBatchSnapshotV1, expected_hash: &[u8; 32],
    policy: &TopologyPolicy) -> Result<TopologyPlan, UtxoRefError>
{
    let prepared = prepare_batch(snapshot, expected_hash)?;
    let mut p = TopologyProblem::new(snapshot, &prepared.vault_retained_demand, policy)?;
    let (witness, score) = p.solve_mask(0, 0)?;
    let mut best = Incumbent { mask: 0, score, witness };
    let mut cover = Vec::new();
    p.visit(0, 0, &mut best, &mut cover)?;
    let (reserved, fixed) = p.fees(best.mask);
    let winner = p.summary(best.mask, prepared.actual_hash, prepared.total_input_sats, best.witness)?;
    let plan = TopologyPlan {
        snapshot_hash: prepared.actual_hash, policy: policy.clone(), winning_mask: best.mask,
        committed_capacity_sats: u64::try_from(reserved)
            .map_err(|_| err("topology reservation overflow"))?,
        fixed_cost_units: fixed, total_cost_units: best.score.cost, winner, cover,
    };
    check_plan(&mut p, prepared.actual_hash, prepared.total_input_sats, &plan)?;
    Ok(plan)
}

fn check_plan(p: &mut TopologyProblem<'_>, hash: [u8; 32], inputs: u64,
    plan: &TopologyPlan) -> Result<(), UtxoRefError>
{
    let end = 1u16 << p.n();
    if plan.winning_mask >= end || plan.cover.is_empty() || plan.cover.len() > usize::from(end) {
        return Err(err("topology certificate shape"));
    }
    let (reserved, fixed) = p.fees(plan.winning_mask);
    if reserved > u128::from(p.policy.max_committed_capacity_sats)
        || reserved != u128::from(plan.committed_capacity_sats) || fixed != plan.fixed_cost_units
    {
        return Err(err("topology winner budget or fee"));
    }
    let witness = Witness { flows: plan.winner.arc_flows.clone(),
        source_side: plan.winner.source_side.clone(), potentials: plan.winner.potentials.clone() };
    let winner = p.summary(plan.winning_mask, hash, inputs, witness)?;
    let score = Score { value: winner.routed_sats, cost: winner.cost_units.checked_add(fixed)
        .ok_or_else(|| err("topology objective overflow"))? };
    if winner != plan.winner || score.cost != plan.total_cost_units {
        return Err(err("topology winner summary"));
    }
    let mut next = 0;
    for proof in &plan.cover {
        let block = span(p.n(), proof.depth, proof.prefix)?;
        if block.lo != next {
            return Err(err("topology cover gap or overlap"));
        }
        next = block.hi;
        let (reserved, fixed) = p.fees(block.lo);
        match &proof.bound {
            TopologyBound::Budget => {
                if reserved <= u128::from(p.policy.max_committed_capacity_sats) {
                    return Err(err("topology invalid budget prune"));
                }
            }
            TopologyBound::Relaxed(w) => {
                p.set_mask(block.relaxed);
                let bound = p.score(&w.witness(), fixed)?;
                if !dominates(score, bound) {
                    return Err(err("topology relaxation does not prove bound"));
                }
            }
        }
    }
    if next != end {
        return Err(err("topology incomplete cover"));
    }
    Ok(())
}

/// Rebuild the graph, winner, prefix partition and all bound witnesses.
/// This verifier performs no optimization or graph search. All plans are
/// hypothetical and bound to the caller's expected snapshot and policy.
pub fn verify_topology(snapshot: &PnlBatchSnapshotV1, expected_hash: &[u8; 32],
    policy: &TopologyPolicy, plan: &TopologyPlan) -> Result<(), UtxoRefError>
{
    let prepared = prepare_batch(snapshot, expected_hash)?;
    if plan.snapshot_hash != prepared.actual_hash {
        return Err(UtxoRefError::SnapshotMismatch);
    }
    if &plan.policy != policy {
        return Err(err("topology policy mismatch"));
    }
    let mut p = TopologyProblem::new(snapshot, &prepared.vault_retained_demand, policy)?;
    check_plan(&mut p, prepared.actual_hash, prepared.total_input_sats, plan)
}
