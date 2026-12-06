//! Deterministic sign-compatible corrective circulation decomposition.
//! Every extracted cycle exhausts at least one residual channel. The
//! independent verifier checks path identities, directions, exact amounts,
//! progress, cancellation and gross directional resource cost. No live LDK.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use super::{LiquidityError, LiquidityTrace, LiquidityEpoch, MoveKind, RoutedMove,
    TemporalLiquidityReport, R, analyze_temporal_liquidity, checked, invalid, route_move};
use super::periodic::{CycleOffer, node_net};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrectionCycle {
    pub domain: String,
    pub start: String,
    /// Ordered distinct channel IDs forming a simple closed cycle.
    pub path: Vec<String>,
    /// Wide mathematical principal amount. Scheduling requires u64 amounts.
    pub sats: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DriftCorrection {
    Imbalanced { domain: String, node: String, outward_sats: i128 },
    Balanced {
        cycles: Vec<CorrectionCycle>,
        /// Minimum gross corrective resource cost, without timing constraints.
        minimum_correction_cost_units: u128,
        nonzero_channels: usize,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CycleDecompositionReport {
    pub trace_hash: [u8; 32],
    pub correction: DriftCorrection,
}

struct Edge<'a> {
    index: usize,
    domain: &'a str,
    from: &'a str,
    to: &'a str,
    amount: u128,
}

struct Problem<'a> {
    trace: &'a LiquidityTrace,
    base: TemporalLiquidityReport,
    shifts: Vec<i128>,
}

impl<'a> Problem<'a> {
    fn new(trace: &'a LiquidityTrace, hash: &[u8; 32]) -> R<Self> {
        if trace.repetitions != 1 {
            return Err(invalid("cycle decomposition requires one block"));
        }
        let base = analyze_temporal_liquidity(trace, hash)?;
        let shifts = base.channels.iter().map(|ch| ch.block_net_forward_sats).collect();
        Ok(Self { trace, base, shifts })
    }

    fn imbalance(&self) -> R<Option<DriftCorrection>> {
        let net = node_net(self.trace, &self.shifts)?;
        Ok(net.into_iter().find(|(_, v)| *v != 0).map(|((domain,node),outward_sats)|
            DriftCorrection::Imbalanced { domain,node,outward_sats }))
    }

    fn residual(&self) -> Vec<Edge<'a>> {
        self.trace.channels.iter().zip(&self.shifts).enumerate()
            .filter(|(_, (_, shift))| **shift != 0)
            .map(|(index,(ch,&shift))| {
                // Positive original forward drift must be corrected in reverse.
                let (from,to) = if shift > 0 {
                    (ch.right_node.as_str(),ch.left_node.as_str())
                } else {
                    (ch.left_node.as_str(),ch.right_node.as_str())
                };
                Edge { index,domain:ch.domain.as_str(),from,to,amount:shift.unsigned_abs() }
            }).collect()
    }

    fn minimum_cost(&self) -> R<u128> {
        self.trace.channels.iter().zip(&self.shifts).try_fold(0u128, |cost,(ch,&s)| {
            let rate = if s > 0 {ch.reverse_unit_cost} else {ch.forward_unit_cost};
            checked(cost.checked_add(checked(s.unsigned_abs().checked_mul(u128::from(rate)))?))
        })
    }

    fn solve(&self) -> R<DriftCorrection> {
        if let Some(witness) = self.imbalance()? { return Ok(witness); }
        let mut edges = self.residual();
        let nonzero_channels = edges.len();
        // One outgoing index list per domain and node. Edges retain their
        // original order; every positive residual step is deterministic.
        let mut adj = BTreeMap::<(&str,&str),Vec<usize>>::new();
        for (i,e) in edges.iter().enumerate() {
            adj.entry((e.domain,e.from)).or_default().push(i);
        }
        let mut cycles = Vec::new();
        while let Some(first) = edges.iter().position(|e| e.amount != 0) {
            if cycles.len() >= nonzero_channels {
                return Err(invalid("cycle extraction progress bound"));
            }
            let domain = edges[first].domain;
            let mut node = edges[first].from;
            let mut seen = BTreeMap::new();
            let mut path = Vec::new();
            let (start, cycle) = loop {
                if let Some(&offset) = seen.get(node) {
                    break (node,&path[offset..]);
                }
                seen.insert(node,path.len());
                let i = adj.get(&(domain,node)).and_then(|out| {
                    out.iter().copied().find(|&i| edges[i].amount > 0)
                }).ok_or_else(|| invalid("positive circulation has dead end"))?;
                path.push(i);
                node = edges[i].to;
            };
            let amount = cycle.iter().map(|&i| edges[i].amount).min()
                .ok_or_else(|| invalid("empty corrective cycle"))?;
            if amount == 0 || cycle.len() < 2 {
                return Err(invalid("invalid corrective bottleneck"));
            }
            let mut channel_ids = Vec::with_capacity(cycle.len());
            for &i in cycle {
                let edge = &mut edges[i];
                edge.amount = checked(edge.amount.checked_sub(amount))?;
                channel_ids.push(self.trace.channels[edge.index].id.clone());
            }
            cycles.push(CorrectionCycle { domain:domain.into(),start:start.into(),
                path:channel_ids,sats:amount });
        }
        Ok(DriftCorrection::Balanced { cycles,
            minimum_correction_cost_units:self.minimum_cost()?,nonzero_channels })
    }

    fn verify(&self, correction: &DriftCorrection) -> R<()> {
        if let DriftCorrection::Imbalanced { domain,node,outward_sats } = correction {
            let net = node_net(self.trace,&self.shifts)?;
            if *outward_sats == 0 || net.get(&(domain.clone(),node.clone())) != Some(outward_sats) {
                return Err(invalid("invalid node imbalance witness"));
            }
            return Ok(());
        }
        let DriftCorrection::Balanced { cycles,minimum_correction_cost_units,nonzero_channels } = correction
            else { return Err(invalid("correction shape")); };
        if self.imbalance()?.is_some() { return Err(invalid("balanced correction of imbalanced trace")); }
        let mut remaining: BTreeMap<_,_> = self.residual().into_iter()
            .map(|e| (self.trace.channels[e.index].id.as_str(),e)).collect();
        if *nonzero_channels != remaining.len() || cycles.len() > remaining.len() {
            return Err(invalid("correction support count"));
        }
        let index: BTreeMap<_,_> = self.trace.channels.iter().enumerate()
            .map(|(i,ch)| (ch.id.as_str(),i)).collect();
        let mut cost = 0u128;
        for cycle in cycles {
            if cycle.sats == 0 || cycle.path.len() < 2 { return Err(invalid("zero or short cycle")); }
            // Existing path checker validates a unit cycle, including simple
            // nodes and distinct channel IDs. Scale only after this check.
            let mut gross = vec![[0i128;2];self.trace.channels.len()];
            let unit_cost = route_move(&RoutedMove {
                id:"cycle-proof".into(),kind:MoveKind::Rebalance,domain:cycle.domain.clone(),
                from:cycle.start.clone(),to:cycle.start.clone(),sats:1,path:cycle.path.clone(),
            },&self.trace.channels,&index,&mut gross)?;
            let mut killed = false;
            for id in &cycle.path {
                let edge = remaining.get_mut(id.as_str()).ok_or_else(|| invalid("correction outside drift support"))?;
                let ch = &self.trace.channels[edge.index];
                let direction = if edge.from == ch.left_node {0} else {1};
                if gross[edge.index][direction] != 1 || gross[edge.index][1-direction] != 0
                    || cycle.sats > edge.amount
                {
                    return Err(invalid("correction sign or amount mismatch"));
                }
                edge.amount = checked(edge.amount.checked_sub(cycle.sats))?;
                killed |= edge.amount == 0;
            }
            if !killed { return Err(invalid("correction fails bottleneck progress")); }
            cost = checked(cost.checked_add(checked(unit_cost.checked_mul(cycle.sats))?))?;
        }
        if remaining.values().any(|e| e.amount != 0)
            || cost != *minimum_correction_cost_units || cost != self.minimum_cost()?
        {
            return Err(invalid("incomplete or nonminimal corrective resource cost"));
        }
        Ok(())
    }
}

/// Decompose the reverse of an authenticated block's drift, or return an
/// independently checkable node-imbalance witness. No liquidity is moved.
pub fn decompose_channel_drift(trace: &LiquidityTrace, expected_hash: &[u8;32])
    -> R<CycleDecompositionReport>
{
    let p = Problem::new(trace,expected_hash)?;
    let correction = p.solve()?;
    p.verify(&correction)?;
    Ok(CycleDecompositionReport { trace_hash:p.base.trace_hash,correction })
}

/// Check the reported cycles without running decomposition search.
pub fn verify_channel_drift(trace: &LiquidityTrace, expected_hash: &[u8;32],
    report: &CycleDecompositionReport) -> R<()>
{
    let p = Problem::new(trace,expected_hash)?;
    if report.trace_hash != p.base.trace_hash { return Err(LiquidityError::Mismatch); }
    p.verify(&report.correction)
}

fn cycles(report: &CycleDecompositionReport) -> R<&[CorrectionCycle]> {
    match &report.correction {
        DriftCorrection::Balanced {cycles,..} => Ok(cycles),
        DriftCorrection::Imbalanced {..} => Err(invalid("node imbalance cannot be corrected by cycles")),
    }
}

fn fresh_id(used: &mut BTreeSet<String>, epoch: u64, index: usize) -> R<String> {
    let id = format!("shz-correct-{epoch}-{index}");
    if !used.insert(id.clone()) { return Err(invalid("generated cycle identity collision")); }
    Ok(id)
}

fn existing_ids(trace: &LiquidityTrace) -> BTreeSet<String> {
    trace.epochs.iter().flat_map(|e|e.moves.iter()).map(|m|m.id.clone()).collect()
}

/// Append one gross-reserved or atomic-net epoch containing all corrective
/// cycles. The original policy is retained. The returned report certifies
/// periodic drift and exact required capacity, not current spendability.
/// Wide cycle amounts that cannot be represented as a u64 move are rejected.
pub fn append_correction_epoch(trace: &LiquidityTrace, expected_hash: &[u8;32],
    report: &CycleDecompositionReport, epoch_id:u64) -> R<(LiquidityTrace,TemporalLiquidityReport)>
{
    verify_channel_drift(trace,expected_hash,report)?;
    if trace.epochs.last().is_some_and(|e|e.id >= epoch_id) {
        return Err(invalid("correction epoch must follow original block"));
    }
    let mut used = existing_ids(trace);
    let mut moves = Vec::new();
    for (i,cycle) in cycles(report)?.iter().enumerate() {
        moves.push(RoutedMove { id:fresh_id(&mut used,epoch_id,i)?,kind:MoveKind::Rebalance,
            domain:cycle.domain.clone(),from:cycle.start.clone(),to:cycle.start.clone(),
            sats:u64::try_from(cycle.sats).map_err(|_| LiquidityError::Overflow)?,path:cycle.path.clone() });
    }
    let mut selected = trace.clone();
    selected.epochs.push(LiquidityEpoch { id:epoch_id,moves });
    let sizing = analyze_temporal_liquidity(&selected,&selected.trace_hash()?)?;
    if sizing.channels.iter().any(|ch| ch.block_net_forward_sats != 0) {
        return Err(invalid("generated schedule has nonzero drift"));
    }
    Ok((selected,sizing))
}

/// Supply each generated whole-cycle amount at each selected existing epoch.
/// The prior periodic optimizer can choose timing among this finite grid.
/// The 12-offer/4096-world limit is enforced before building the grid.
/// Alternative decompositions and split cycle amounts are outside this helper.
pub fn correction_timing_offers(trace:&LiquidityTrace,expected_hash:&[u8;32],
    report:&CycleDecompositionReport,epoch_ids:&[u64]) -> R<Vec<CycleOffer>>
{
    verify_channel_drift(trace,expected_hash,report)?;
    let cs = cycles(report)?;
    if epoch_ids.is_empty() || epoch_ids.windows(2).any(|w| w[0]>=w[1])
        || epoch_ids.iter().any(|id| !trace.epochs.iter().any(|e| e.id==*id))
    {
        return Err(invalid("correction timing epochs"));
    }
    if checked(cs.len().checked_mul(epoch_ids.len()))? > 12 {
        return Err(invalid("correction timing offer limit"));
    }
    let mut used = existing_ids(trace);
    let mut offers = Vec::new();
    for &epoch_id in epoch_ids {
        for (i,cycle) in cs.iter().enumerate() {
            offers.push(CycleOffer { epoch_id,id:fresh_id(&mut used,epoch_id,i)?,
                domain:cycle.domain.clone(),start:cycle.start.clone(),path:cycle.path.clone(),
                positive_amounts_sats:vec![u64::try_from(cycle.sats).map_err(|_| LiquidityError::Overflow)?] });
        }
    }
    Ok(offers)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{EpochLiquidityPolicy,LiquidityChannel};
    use super::super::periodic::{CapitalObjective,PeriodicPolicy,analyze_periodic_rebalancing,
        verify_periodic_rebalancing};

    fn ch(id:&str,domain:&str,l:&str,r:&str)->LiquidityChannel {
        LiquidityChannel { id:id.into(),domain:domain.into(),left_node:l.into(),right_node:r.into(),
            left_sats:4,right_sats:4,forward_unit_cost:2,reverse_unit_cost:3 }
    }

    fn trace(channels:Vec<LiquidityChannel>,shift:&[i128])->LiquidityTrace {
        let mut moves=Vec::new();
        for (c,&s) in channels.iter().zip(shift) {
            if s==0 { continue; }
            let (from,to)=if s>0 {(&c.left_node,&c.right_node)} else {(&c.right_node,&c.left_node)};
            moves.push(RoutedMove { id:format!("p-{}",c.id),kind:MoveKind::Payment,domain:c.domain.clone(),
                from:from.clone(),to:to.clone(),sats:u64::try_from(s.unsigned_abs()).unwrap(),path:vec![c.id.clone()] });
        }
        LiquidityTrace { policy:EpochLiquidityPolicy::GrossReserved,repetitions:1,channels,
            epochs:vec![LiquidityEpoch{id:1,moves},LiquidityEpoch{id:2,moves:vec![]}] }
    }

    #[test]
    fn cycle_decomposition_exhaustive_multigraph() {
        let channels=vec![ch("ab","x","a","b"),ch("bc","x","b","c"),
            ch("ca","x","c","a"),ch("ac","x","a","c"),ch("ba","x","b","a"),
            ch("ab2","x","a","b")];
        let (mut worlds,mut balanced,mut extracted,mut max_cycles)=(0,0,0,0);
        for code in 0..15625u32 {
            let mut v=code;
            let shift=std::array::from_fn::<_,6,_>(|_| {let s=i128::from(v%5)-2;v/=5;s});
            // Independent incidence formula for this multigraph.
            let a=shift[0]-shift[2]+shift[3]-shift[4]+shift[5];
            let b=shift[1]-shift[0]+shift[4]-shift[5];
            let c=shift[2]-shift[1]-shift[3];
            let tr=trace(channels.clone(),&shift);
            let hash=tr.trace_hash().unwrap();
            let report=decompose_channel_drift(&tr,&hash).unwrap();
            verify_channel_drift(&tr,&hash,&report).unwrap();
            match &report.correction {
                DriftCorrection::Imbalanced{outward_sats,..}=>{
                    assert!(a!=0||b!=0||c!=0);assert_ne!(*outward_sats,0);
                }
                DriftCorrection::Balanced{cycles,minimum_correction_cost_units,nonzero_channels}=>{
                    assert_eq!((a,b,c),(0,0,0));balanced+=1;extracted+=cycles.len();
                    max_cycles=max_cycles.max(cycles.len());
                    assert_eq!(*nonzero_channels,shift.iter().filter(|&&s|s!=0).count());
                    assert!(cycles.len()<=*nonzero_channels);
                    let expected=shift.iter().map(|&s|if s>0 {s.unsigned_abs()*3} else {s.unsigned_abs()*2}).sum::<u128>();
                    assert_eq!(*minimum_correction_cost_units,expected);
                    let (_,sizing)=append_correction_epoch(&tr,&hash,&report,3).unwrap();
                    assert!(sizing.channels.iter().all(|ch|ch.block_net_forward_sats==0));
                    assert_eq!(sizing.rebalance_cost_units,expected);
                }
            }
            worlds+=1;
        }
        assert_eq!(worlds,15625);
        println!("Cycle decomposition oracle: {worlds} signed worlds, {balanced} circulations, {extracted} cycles, maximum {max_cycles}");
    }

    #[test]
    fn cycle_decomposition_periodic_timing_and_mutations() {
        let tr=trace(vec![ch("ab","x","a","b"),ch("bc","x","b","c"),ch("ca","x","c","a")],&[2,2,2]);
        let hash=tr.trace_hash().unwrap();
        let report=decompose_channel_drift(&tr,&hash).unwrap();
        let DriftCorrection::Balanced{cycles,..}=&report.correction else {panic!("expected balanced");};
        assert_eq!(cycles.len(),1);assert_eq!(cycles[0].sats,2);
        let (schedule,sizing)=append_correction_epoch(&tr,&hash,&report,3).unwrap();
        assert_eq!(sizing.minimum_total_capacity_sats,6);
        assert!(sizing.current_split_feasible);
        let mut repeated=schedule.clone();repeated.repetitions=u64::MAX;
        let sizing2=analyze_temporal_liquidity(&repeated,&repeated.trace_hash().unwrap()).unwrap();
        assert_eq!(sizing2.minimum_total_capacity_sats,6);
        let policy=PeriodicPolicy{candidates:correction_timing_offers(&tr,&hash,&report,&[1,2]).unwrap(),
            capital_objective:CapitalObjective::MinimumCapacity,capital_weight:1,rebalance_weight:1};
        let plan=analyze_periodic_rebalancing(&tr,&hash,&policy).unwrap();
        verify_periodic_rebalancing(&tr,&hash,&policy,&plan).unwrap();
        let win=plan.winner.unwrap();
        assert_eq!(win.amounts_sats,vec![0,2]);
        assert_eq!(win.objective_units,24);

        let mut mutations=Vec::new();
        let mut bad=report.clone();bad.trace_hash[0]^=1;mutations.push(bad);
        let mut bad=report.clone();if let DriftCorrection::Balanced{cycles,..}=&mut bad.correction {cycles.clear();}mutations.push(bad);
        let mut bad=report.clone();if let DriftCorrection::Balanced{cycles,..}=&mut bad.correction {cycles[0].sats-=1;}mutations.push(bad);
        let mut bad=report.clone();if let DriftCorrection::Balanced{cycles,..}=&mut bad.correction {cycles[0].path.reverse();}mutations.push(bad);
        let mut bad=report.clone();if let DriftCorrection::Balanced{minimum_correction_cost_units,..}=&mut bad.correction {*minimum_correction_cost_units+=1;}mutations.push(bad);
        let mut bad=report.clone();if let DriftCorrection::Balanced{nonzero_channels,..}=&mut bad.correction {*nonzero_channels+=1;}mutations.push(bad);
        for (i,bad) in mutations.iter().enumerate(){assert!(verify_channel_drift(&tr,&hash,bad).is_err(),"mutation {i}");}
        assert!(correction_timing_offers(&tr,&hash,&report,&[2,1]).is_err());
        assert!(append_correction_epoch(&tr,&hash,&report,2).is_err());
    }

    #[test]
    fn cycle_decomposition_domains_parallel_and_wide() {
        let tr=trace(vec![ch("a","x","a","b"),ch("b","y","b","a")],&[1,1]);
        let hash=tr.trace_hash().unwrap();
        let r=decompose_channel_drift(&tr,&hash).unwrap();
        assert!(matches!(r.correction,DriftCorrection::Imbalanced{..}));
        assert!(append_correction_epoch(&tr,&hash,&r,3).is_err());
        let tr=trace(vec![ch("a","x","a","b"),ch("b","x","a","b")],&[2,-2]);
        let hash=tr.trace_hash().unwrap();
        let r=decompose_channel_drift(&tr,&hash).unwrap();
        let DriftCorrection::Balanced{cycles,..}=&r.correction else {panic!("expected parallel cycle");};
        assert_eq!(cycles[0].path.len(),2);
        assert_eq!(cycles[0].sats,2);
        verify_channel_drift(&tr,&hash,&r).unwrap();

        let mut tr=trace(vec![ch("a","x","a","b"),ch("b","x","b","a")],&[i128::from(u64::MAX);2]);
        // Repeat two large payments inside one block to exceed the per-move
        // representation while retaining a valid wide mathematical drift.
        let mut extra=tr.epochs[0].moves.clone();
        for m in &mut extra {m.id.push_str("-extra");}
        tr.epochs[1].moves=extra;
        for c in &mut tr.channels {c.forward_unit_cost=0;c.reverse_unit_cost=0;}
        let hash=tr.trace_hash().unwrap();
        let r=decompose_channel_drift(&tr,&hash).unwrap();
        let DriftCorrection::Balanced{cycles,..}=&r.correction else {panic!("expected wide cycle");};
        assert_eq!(cycles[0].sats,2*u128::from(u64::MAX));
        assert!(matches!(append_correction_epoch(&tr,&hash,&r,3),Err(LiquidityError::Overflow)));
        assert!(matches!(correction_timing_offers(&tr,&hash,&r,&[1]),Err(LiquidityError::Overflow)));
    }
}
