//! Exact bounded periodic rebalancing over caller-supplied cycle amounts.
//! The base trace is a single block. Additional cycles may redistribute
//! channel liquidity but cannot change net principal held by any node.
//! The optimizer is diagnostic: it never executes a payment or rebalance.

use std::collections::{BTreeMap, BTreeSet};
use serde::{Deserialize, Serialize};
use super::{
    LiquidityError, LiquidityTrace, MoveKind, RoutedMove, TemporalLiquidityReport,
    R, analyze_temporal_liquidity, checked, invalid, route_move,
};

const MAX_CANDIDATES: usize = 12;
const MAX_WORLDS: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CapitalObjective {
    MinimumCapacity,
    FixedSplitAdditional,
    FreelySplitAdditional,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycleOffer {
    pub epoch_id: u64,
    pub id: String,
    pub domain: String,
    pub start: String,
    pub path: Vec<String>,
    /// Strictly increasing positive integral amounts. Zero is implicit.
    pub positive_amounts_sats: Vec<u64>,
}

impl CycleOffer {
    fn movement(&self, sats: u64) -> RoutedMove {
        RoutedMove {
            id: self.id.clone(), kind: MoveKind::Rebalance, domain: self.domain.clone(),
            from: self.start.clone(), to: self.start.clone(), sats, path: self.path.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodicPolicy {
    pub candidates: Vec<CycleOffer>,
    pub capital_objective: CapitalObjective,
    /// Arbitrary cost ticks per sat of the selected capital objective.
    pub capital_weight: u64,
    /// Multiplier on gross resource cost ticks of rebalancing cycles.
    pub rebalance_weight: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodicWinner {
    pub world_index: usize,
    pub amounts_sats: Vec<u64>,
    pub objective_units: u128,
    pub liquidity: TemporalLiquidityReport,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum PeriodicBound {
    /// A nonzero outward node balance cannot be cancelled by any closed cycle.
    NodeImbalance { domain: String, node: String },
    /// A channel's relaxed remaining drift interval excludes zero.
    Drift { channel_id: String },
    /// Mandatory and selected cycle costs alone dominate the winner.
    Cost,
    /// Exact periodic leaf; recompute the sizing and cost formula.
    Leaf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodicProof {
    /// Start of the mixed-radix prefix interval.
    pub start: usize,
    pub depth: usize,
    pub bound: PeriodicBound,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeriodicPlan {
    pub trace_hash: [u8; 32],
    pub policy: PeriodicPolicy,
    pub total_worlds: usize,
    /// None is a certified impossibility in the specified finite choice grid.
    pub winner: Option<PeriodicWinner>,
    /// Ordered disjoint intervals covering the entire choice grid.
    pub cover: Vec<PeriodicProof>,
}

struct Candidate {
    epoch: usize,
    delta: Vec<i128>,
    unit_cost: u128,
}

struct Problem<'a> {
    trace: &'a LiquidityTrace,
    policy: &'a PeriodicPolicy,
    base: TemporalLiquidityReport,
    candidates: Vec<Candidate>,
    /// widths[i] is the product of radices from i through the final offer.
    widths: Vec<usize>,
    node_net: BTreeMap<(String, String), i128>,
}

fn node_add(map: &mut BTreeMap<(String, String), i128>, key: (String, String), amount: i128) -> R<()> {
    let n = map.entry(key).or_default();
    *n = checked(n.checked_add(amount))?;
    Ok(())
}

/// Compute per-domain outward principal from the channel drift vector.
pub(super) fn node_net(trace: &LiquidityTrace, shifts: &[i128]) -> R<BTreeMap<(String, String), i128>> {
    let mut net = BTreeMap::new();
    for (ch, &d) in trace.channels.iter().zip(shifts) {
        node_add(&mut net, (ch.domain.clone(), ch.left_node.clone()), d)?;
        node_add(&mut net, (ch.domain.clone(), ch.right_node.clone()), checked(d.checked_neg())?)?;
    }
    Ok(net)
}

impl<'a> Problem<'a> {
    fn new(trace: &'a LiquidityTrace, hash: &[u8; 32], policy: &'a PeriodicPolicy) -> R<Self> {
        if trace.repetitions != 1 || policy.capital_weight == 0
            || policy.candidates.len() > MAX_CANDIDATES
        {
            return Err(invalid("periodic policy limits"));
        }
        let base = analyze_temporal_liquidity(trace, hash)?;
        let index: BTreeMap<_, _> = trace.channels.iter().enumerate()
            .map(|(i, ch)| (ch.id.as_str(), i)).collect();
        let epochs: BTreeMap<_, _> = trace.epochs.iter().enumerate().map(|(i,e)| (e.id,i)).collect();
        let mut ids: BTreeSet<_> = trace.epochs.iter().flat_map(|e| e.moves.iter())
            .map(|m| m.id.as_str()).collect();
        let mut widths = vec![1usize; policy.candidates.len()+1];
        for (i, offer) in policy.candidates.iter().enumerate().rev() {
            let a = &offer.positive_amounts_sats;
            if a.is_empty() || a.len() >= MAX_WORLDS || a[0] == 0
                || a.windows(2).any(|w| w[0] >= w[1])
            {
                return Err(invalid("periodic candidate amount grid"));
            }
            widths[i] = checked(widths[i+1].checked_mul(a.len()+1))?;
            if widths[i] > MAX_WORLDS { return Err(invalid("periodic world limit")); }
        }

        let mut candidates = Vec::with_capacity(policy.candidates.len());
        for offer in &policy.candidates {
            if !ids.insert(offer.id.as_str()) {
                return Err(invalid("periodic duplicate move identity"));
            }
            let &epoch = epochs.get(&offer.epoch_id).ok_or_else(|| invalid("periodic unknown epoch"))?;
            let mut gross = vec![[0i128;2];trace.channels.len()];
            // Validate every cycle, even if its chosen amount is zero.
            let unit_cost = route_move(&offer.movement(1), &trace.channels, &index, &mut gross)?;
            let delta: Vec<_> = gross.iter().map(|[f,r]| f-r).collect();
            if node_net(trace, &delta)?.values().any(|&v| v != 0) {
                return Err(invalid("periodic candidate is not node-balanced"));
            }
            candidates.push(Candidate { epoch, delta, unit_cost });
        }
        let shifts: Vec<_> = base.channels.iter().map(|ch| ch.block_net_forward_sats).collect();
        let net = node_net(trace, &shifts)?;
        Ok(Self { trace, policy, base, candidates, widths, node_net: net })
    }

    fn worlds(&self) -> usize { self.widths[0] }

    fn amount(&self, world: usize, i: usize) -> u64 {
        let digit = (world / self.widths[i+1]) % (self.policy.candidates[i].positive_amounts_sats.len()+1);
        if digit == 0 { 0 } else { self.policy.candidates[i].positive_amounts_sats[digit-1] }
    }

    fn block_end(&self, start: usize, depth: usize) -> R<usize> {
        let &width = self.widths.get(depth).ok_or_else(|| invalid("periodic prefix depth"))?;
        if start >= self.worlds() || !start.is_multiple_of(width) {
            return Err(invalid("periodic prefix alignment"));
        }
        let end = checked(start.checked_add(width))?;
        if end > self.worlds() { return Err(invalid("periodic prefix end")); }
        Ok(end)
    }

    fn impossible_node(&self) -> Option<(&str, &str)> {
        self.node_net.iter().find(|(_, v)| **v != 0).map(|((domain,node),_)| (domain.as_str(),node.as_str()))
    }

    /// A conservative interval of final channel drift over a prefix block.
    /// Correlations among unchosen cycles can only narrow this interval.
    fn impossible_channel(&self, start: usize, depth: usize) -> R<Option<usize>> {
        let mut ranges: Vec<_> = self.base.channels.iter()
            .map(|ch| [ch.block_net_forward_sats; 2]).collect();
        for (i, candidate) in self.candidates.iter().enumerate() {
            let amount = if i < depth { self.amount(start,i) } else {
                *self.policy.candidates[i].positive_amounts_sats.last()
                    .ok_or_else(|| invalid("periodic empty amount grid"))?
            };
            for (r, &delta) in ranges.iter_mut().zip(&candidate.delta) {
                let d = checked(delta.checked_mul(i128::from(amount)))?;
                let (lo,hi) = if i < depth { (d,d) } else { (d.min(0),d.max(0)) };
                r[0] = checked(r[0].checked_add(lo))?;
                r[1] = checked(r[1].checked_add(hi))?;
            }
        }
        Ok(ranges.iter().position(|r| r[0] > 0 || r[1] < 0))
    }

    fn cost_bound(&self, start: usize, depth: usize) -> R<u128> {
        let mut cost = self.base.rebalance_cost_units;
        for (i, candidate) in self.candidates.iter().enumerate().take(depth) {
            cost = checked(cost.checked_add(checked(candidate.unit_cost.checked_mul(u128::from(self.amount(start,i))))?))?;
        }
        checked(cost.checked_mul(u128::from(self.policy.rebalance_weight)))
    }

    fn objective(&self, report: &TemporalLiquidityReport) -> R<u128> {
        let capital = match self.policy.capital_objective {
            CapitalObjective::MinimumCapacity => report.minimum_total_capacity_sats,
            CapitalObjective::FixedSplitAdditional => report.fixed_split_additional_sats,
            CapitalObjective::FreelySplitAdditional => report.freely_split_additional_sats,
        };
        let cap_cost = checked(capital.checked_mul(u128::from(self.policy.capital_weight)))?;
        let reb_cost = checked(report.rebalance_cost_units.checked_mul(u128::from(self.policy.rebalance_weight)))?;
        checked(cap_cost.checked_add(reb_cost))
    }

    fn evaluate(&self, world: usize) -> R<Option<PeriodicWinner>> {
        if world >= self.worlds() { return Err(invalid("periodic world index")); }
        let amounts: Vec<_> = (0..self.candidates.len()).map(|i| self.amount(world,i)).collect();
        let mut selected = self.trace.clone();
        for (i,&amount) in amounts.iter().enumerate() {
            if amount > 0 {
                selected.epochs[self.candidates[i].epoch].moves.push(self.policy.candidates[i].movement(amount));
            }
        }
        let hash = selected.trace_hash()?;
        let liquidity = analyze_temporal_liquidity(&selected, &hash)?;
        if liquidity.channels.iter().any(|ch| ch.block_net_forward_sats != 0) {
            return Ok(None);
        }
        Ok(Some(PeriodicWinner { world_index: world, amounts_sats: amounts,
            objective_units: self.objective(&liquidity)?, liquidity }))
    }

    fn visit(&self, start: usize, depth: usize, best: &mut Option<PeriodicWinner>,
        cover: &mut Vec<PeriodicProof>) -> R<()>
    {
        let end = self.block_end(start,depth)?;
        if let Some((domain,node)) = self.impossible_node() {
            cover.push(PeriodicProof { start,depth,bound:PeriodicBound::NodeImbalance {
                domain:domain.into(),node:node.into() } });
            return Ok(());
        }
        if let Some(i) = self.impossible_channel(start,depth)? {
            cover.push(PeriodicProof { start,depth,bound:PeriodicBound::Drift {
                channel_id:self.trace.channels[i].id.clone() } });
            return Ok(());
        }
        if let Some(winner) = best.as_ref()
            && self.cost_bound(start,depth)? >= winner.objective_units
        {
            cover.push(PeriodicProof { start,depth,bound:PeriodicBound::Cost });
            return Ok(());
        }
        if depth == self.candidates.len() {
            let candidate = self.evaluate(start)?.ok_or_else(|| invalid("periodic drift certificate disagreement"))?;
            if best.as_ref().is_none_or(|b| candidate.objective_units < b.objective_units) {
                *best = Some(candidate);
            }
            cover.push(PeriodicProof { start,depth,bound:PeriodicBound::Leaf });
            return Ok(());
        }
        let width = self.widths[depth+1];
        for child in (start..end).step_by(width) {
            self.visit(child,depth+1,best,cover)?;
        }
        Ok(())
    }

    fn check(&self, plan: &PeriodicPlan) -> R<()> {
        if plan.total_worlds != self.worlds() || plan.cover.is_empty() || plan.cover.len() > self.worlds() {
            return Err(invalid("periodic cover shape"));
        }
        if let Some(winner) = &plan.winner
            && self.evaluate(winner.world_index)?.as_ref() != Some(winner)
        {
            return Err(invalid("periodic winner mismatch"));
        }
        let mut next = 0;
        for proof in &plan.cover {
            if proof.start != next { return Err(invalid("periodic cover gap or overlap")); }
            next = self.block_end(proof.start,proof.depth)?;
            match &proof.bound {
                PeriodicBound::NodeImbalance { domain,node } => {
                    if self.node_net.get(&(domain.clone(),node.clone())).copied().unwrap_or(0) == 0 {
                        return Err(invalid("periodic invalid node prune"));
                    }
                }
                PeriodicBound::Drift { channel_id } => {
                    // Recompute the canonical first excluded channel. This
                    // stricter form is enough to validate every emitted proof.
                    let i = self.impossible_channel(proof.start,proof.depth)?
                        .ok_or_else(|| invalid("periodic invalid drift prune"))?;
                    if &self.trace.channels[i].id != channel_id {
                        return Err(invalid("periodic drift channel mismatch"));
                    }
                }
                PeriodicBound::Cost => {
                    let winner = plan.winner.as_ref().ok_or_else(|| invalid("periodic cost prune without winner"))?;
                    if self.cost_bound(proof.start,proof.depth)? < winner.objective_units {
                        return Err(invalid("periodic insufficient cost bound"));
                    }
                }
                PeriodicBound::Leaf => {
                    if proof.depth != self.candidates.len() {
                        return Err(invalid("periodic nonsingleton leaf"));
                    }
                    let candidate = self.evaluate(proof.start)?
                        .ok_or_else(|| invalid("periodic invalid leaf"))?;
                    let winner = plan.winner.as_ref().ok_or_else(|| invalid("periodic feasible leaf without winner"))?;
                    if candidate.objective_units < winner.objective_units {
                        return Err(invalid("periodic suboptimal winner"));
                    }
                }
            }
        }
        if next != self.worlds() { return Err(invalid("periodic incomplete cover")); }
        Ok(())
    }
}

/// Minimum weighted capital plus gross rebalance resource cost among the
/// supplied integral cycle choices that restore every channel balance.
pub fn analyze_periodic_rebalancing(trace: &LiquidityTrace, expected_hash: &[u8;32],
    policy: &PeriodicPolicy) -> R<PeriodicPlan>
{
    let p = Problem::new(trace,expected_hash,policy)?;
    let mut winner = None;
    let mut cover = Vec::new();
    p.visit(0,0,&mut winner,&mut cover)?;
    let plan = PeriodicPlan { trace_hash:p.base.trace_hash,policy:policy.clone(),
        total_worlds:p.worlds(),winner,cover };
    p.check(&plan)?;
    Ok(plan)
}

/// Verify the exact bounded optimum or impossibility. Checks the winner and
/// finite prefix partition, recomputing only its local proof obligations.
pub fn verify_periodic_rebalancing(trace: &LiquidityTrace, expected_hash: &[u8;32],
    policy: &PeriodicPolicy, plan: &PeriodicPlan) -> R<()>
{
    let p = Problem::new(trace,expected_hash,policy)?;
    if plan.trace_hash != p.base.trace_hash || &plan.policy != policy { return Err(LiquidityError::Mismatch); }
    p.check(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::temporal_liquidity::{EpochLiquidityPolicy, LiquidityChannel, LiquidityEpoch};

    fn trace(mask: u64, policy: EpochLiquidityPolicy) -> LiquidityTrace {
        let channels: Vec<_> = [("ab","a","b"),("bc","b","c"),("ca","c","a")].into_iter()
            .map(|(id,l,r)| LiquidityChannel { id:id.into(),domain:"x".into(),left_node:l.into(),
                right_node:r.into(),left_sats:1,right_sats:0,forward_unit_cost:1,reverse_unit_cost:1 }).collect();
        let mut epochs:Vec<_> = (0..3).map(|id| LiquidityEpoch { id,moves:vec![] }).collect();
        for (i,ch) in channels.iter().enumerate() {
            for reverse in [false,true] {
                let bit = i + if reverse {3} else {0};
                if (mask >> bit) & 1 != 0 {
                    let (from,to) = if reverse { (&ch.right_node,&ch.left_node) } else { (&ch.left_node,&ch.right_node) };
                    epochs[if reverse {2} else {0}].moves.push(RoutedMove { id:format!("p{bit}"),
                        kind:MoveKind::Payment,domain:"x".into(),from:from.clone(),to:to.clone(),
                        sats:1,path:vec![ch.id.clone()] });
                }
            }
        }
        LiquidityTrace {policy,repetitions:1,channels,epochs}
    }

    fn policy(capital_objective:CapitalObjective, rebalance_weight:u64) -> PeriodicPolicy {
        PeriodicPolicy {
            candidates: vec![
                CycleOffer { epoch_id:0,id:"r0".into(),domain:"x".into(),start:"a".into(),
                    path:vec!["ca".into(),"bc".into(),"ab".into()],positive_amounts_sats:vec![1,2] },
                CycleOffer { epoch_id:1,id:"r1".into(),domain:"x".into(),start:"a".into(),
                    path:vec!["ca".into(),"bc".into(),"ab".into()],positive_amounts_sats:vec![1,2] },
                CycleOffer { epoch_id:1,id:"f1".into(),domain:"x".into(),start:"a".into(),
                    path:vec!["ab".into(),"bc".into(),"ca".into()],positive_amounts_sats:vec![1] },
            ],
            capital_objective,capital_weight:3,rebalance_weight,
        }
    }

    // Independent direct simulator: enumerate initial splits for each channel,
    // then compare every amount triple. It does not use the summary algebra.
    fn brute(mask:u64, net:bool, mode:CapitalObjective, weight:u64) -> Option<u128> {
        let mut best = None;
        for r0 in 0..=2i128 {
            for r1 in 0..=2i128 {
                for f1 in 0..=1i128 {
                    let mut cap=0u128;
                    let mut valid=true;
                    for i in 0..3 {
                        let forward = i128::from((mask>>i)&1);
                        let reverse = i128::from((mask>>(i+3))&1);
                        let events=[[forward,r0],[f1,r1],[0,reverse]];
                        if events.iter().map(|[f,r]| f-r).sum::<i128>() != 0 { valid=false; break; }
                        let mut minimum=u128::MAX;
                        for l in 0..=8i128 {
                            for r in 0..=8i128 {
                                let (mut a,mut b)=(l,r);
                                let mut ok=true;
                                for [f,r] in events {
                                    let (out,back)=if net {((f-r).max(0),(r-f).max(0))} else {(f,r)};
                                    if a<out||b<back {ok=false;break;}
                                    a=a-out+back;b=b-back+out;
                                }
                                if ok {
                                    assert_eq!((a,b),(l,r));
                                    let cost=match mode {
                                        CapitalObjective::MinimumCapacity=>l+r,
                                        CapitalObjective::FixedSplitAdditional=>(l-1).max(0)+r,
                                        CapitalObjective::FreelySplitAdditional=>(l+r-1).max(0),
                                    };
                                    minimum=minimum.min(cost as u128);
                                }
                            }
                        }
                        assert_ne!(minimum,u128::MAX);
                        cap+=minimum;
                    }
                    if valid {
                        let cost=3*cap+3*(r0+r1+f1) as u128*u128::from(weight);
                        best=Some(best.map_or(cost,|v:u128| v.min(cost)));
                    }
                }
            }
        }
        best
    }

    #[test]
    fn periodic_rebalancing_exhaustive() {
        let (mut cases,mut feasible,mut entries,mut node_prunes,mut drift_prunes,mut cost_prunes)=(0,0,0,0,0,0);
        for mask in 0..64u64 {
            for net in [false,true] {
                let tr=trace(mask,if net {EpochLiquidityPolicy::AtomicNet} else {EpochLiquidityPolicy::GrossReserved});
                let hash=tr.trace_hash().unwrap();
                for mode in [CapitalObjective::MinimumCapacity,CapitalObjective::FixedSplitAdditional,
                    CapitalObjective::FreelySplitAdditional] {
                    for weight in [0,2] {
                        let p=policy(mode,weight);
                        let plan=analyze_periodic_rebalancing(&tr,&hash,&p).unwrap();
                        assert_eq!(plan.winner.as_ref().map(|w|w.objective_units),brute(mask,net,mode,weight),
                            "mask {mask}, net {net}, mode {mode:?}, weight {weight}");
                        verify_periodic_rebalancing(&tr,&hash,&p,&plan).unwrap();
                        cases+=1; feasible+=usize::from(plan.winner.is_some()); entries+=plan.cover.len();
                        for proof in &plan.cover { match proof.bound {
                            PeriodicBound::NodeImbalance { .. }=>node_prunes+=1,
                            PeriodicBound::Drift { .. }=>drift_prunes+=1,
                            PeriodicBound::Cost=>cost_prunes+=1,
                            PeriodicBound::Leaf=>{},
                        } }
                    }
                }
            }
        }
        assert_eq!(cases,768);
        assert!(node_prunes>0 && drift_prunes>0 && cost_prunes>0);
        println!("Periodic rebalance oracle: {cases} policy-worlds, {feasible} feasible, {entries} cover entries, {node_prunes} node prunes, {drift_prunes} drift prunes, {cost_prunes} cost prunes");
    }

    #[test]
    fn periodic_rebalancing_capacity_and_cycle_impossibility() {
        let tr=trace(7,EpochLiquidityPolicy::GrossReserved);
        let hash=tr.trace_hash().unwrap();
        let mut p=policy(CapitalObjective::MinimumCapacity,2);
        let plan=analyze_periodic_rebalancing(&tr,&hash,&p).unwrap();
        let win=plan.winner.as_ref().unwrap();
        // One reverse cycle after the three forward payments: 3 initial
        // sats across the ring, cost 3*3 + 2*3 = 15 ticks.
        assert_eq!(win.amounts_sats,vec![0,1,0]);
        assert_eq!(win.liquidity.minimum_total_capacity_sats,3);
        assert_eq!(win.objective_units,15);
        assert!(win.liquidity.current_split_feasible);
        let mut bad=plan.clone();bad.cover.pop();
        assert!(verify_periodic_rebalancing(&tr,&hash,&p,&bad).is_err());
        let mut bad=plan.clone();bad.cover[0].bound=PeriodicBound::NodeImbalance {domain:"x".into(),node:"a".into()};
        assert!(verify_periodic_rebalancing(&tr,&hash,&p,&bad).is_err());
        let mut bad=plan.clone();bad.winner=None;
        assert!(verify_periodic_rebalancing(&tr,&hash,&p,&bad).is_err());
        let mut bad=plan.clone();bad.winner.as_mut().unwrap().objective_units-=1;
        assert!(verify_periodic_rebalancing(&tr,&hash,&p,&bad).is_err());
        let mut bad=plan.clone();bad.trace_hash[0]^=1;
        assert!(verify_periodic_rebalancing(&tr,&hash,&p,&bad).is_err());
        let mut bad=plan.clone();bad.cover[0].start=usize::MAX;
        assert!(verify_periodic_rebalancing(&tr,&hash,&p,&bad).is_err());
        p.candidates.clear();
        let impossible=analyze_periodic_rebalancing(&tr,&hash,&p).unwrap();
        assert!(impossible.winner.is_none());
        assert!(matches!(impossible.cover[0].bound,PeriodicBound::Drift {..}));

        let tr=trace(1,EpochLiquidityPolicy::GrossReserved);
        let hash=tr.trace_hash().unwrap();
        let p=policy(CapitalObjective::MinimumCapacity,2);
        let impossible=analyze_periodic_rebalancing(&tr,&hash,&p).unwrap();
        assert!(impossible.winner.is_none());
        assert_eq!(impossible.cover.len(),1);
        assert!(matches!(impossible.cover[0].bound,PeriodicBound::NodeImbalance {..}));
        verify_periodic_rebalancing(&tr,&hash,&p,&impossible).unwrap();
    }

    #[test]
    fn periodic_rebalancing_rejects_invalid_offers_and_limits() {
        let tr=trace(7,EpochLiquidityPolicy::GrossReserved);
        let hash=tr.trace_hash().unwrap();
        let p=policy(CapitalObjective::MinimumCapacity,2);
        let mut variants=Vec::new();
        let mut bad=p.clone();bad.candidates[0].path.swap(0,1);variants.push(bad);
        let mut bad=p.clone();bad.candidates[0].domain="y".into();variants.push(bad);
        let mut bad=p.clone();bad.candidates[0].epoch_id=99;variants.push(bad);
        let mut bad=p.clone();bad.candidates[0].positive_amounts_sats=vec![2,1];variants.push(bad);
        let mut bad=p.clone();bad.candidates[0].positive_amounts_sats=vec![0];variants.push(bad);
        let mut bad=p.clone();bad.candidates[0].positive_amounts_sats=(1..=4095).collect();variants.push(bad);
        let mut bad=p.clone();bad.capital_weight=0;variants.push(bad);
        let mut bad=p.clone();bad.candidates.push(bad.candidates[0].clone());variants.push(bad);
        for (i,bad) in variants.iter().enumerate() {
            assert!(analyze_periodic_rebalancing(&tr,&hash,bad).is_err(),"mutation {i}");
        }
        let mut repeated=tr.clone();repeated.repetitions=2;
        assert!(analyze_periodic_rebalancing(&repeated,&repeated.trace_hash().unwrap(),&p).is_err());
    }
}
