//! Bounded exact scheduling of the fixed corrective cycle decomposition.
//! Choose nonnegative quantum amounts across eligible epochs, conserving
//! each cycle's total. Prefix capital lower bounds are independently checked.
//! No actual channel operation, fee debit, or authorization is performed.

use std::collections::{BTreeMap, BTreeSet};
use serde::{Deserialize, Serialize};
use super::{EpochLiquidityPolicy, LiquidityError, LiquidityTrace, MoveKind, R,
    RoutedMove, TemporalLiquidityReport, analyze_temporal_liquidity, checked, invalid, route_move};
use super::cycle_decomposition::{CorrectionCycle, CycleDecompositionReport, DriftCorrection, verify_channel_drift};
use super::periodic::CapitalObjective;

const MAX_WORLDS: usize = 4096;
const MAX_CYCLES: usize = 12;
const MAX_EPOCHS: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitSchedulePolicy {
    pub epoch_ids: Vec<u64>,
    /// Must divide each corrective amount exactly. 1 gives the entire integer grid.
    pub quantum_sats: u64,
    pub capital_objective: CapitalObjective,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitWinner {
    /// Epoch-major, then decomposition order; quantities are in quantum units.
    pub units: Vec<u64>,
    pub objective_sats: u128,
    pub schedule: LiquidityTrace,
    pub liquidity: TemporalLiquidityReport,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SplitBound {
    CapitalLowerBound,
    ExactLeaf,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitProof {
    pub prefix_units: Vec<u64>,
    pub first_world: usize,
    pub worlds: usize,
    pub bound: SplitBound,
    pub lower_bound_sats: u128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SplitSchedulePlan {
    pub trace_hash: [u8; 32],
    pub decomposition: CycleDecompositionReport,
    pub policy: SplitSchedulePolicy,
    pub total_worlds: usize,
    pub winner: SplitWinner,
    pub cover: Vec<SplitProof>,
}

/// Count weak compositions of remaining units into slots, with a checked
/// saturation guard. A large amount in a single slot still has one choice.
fn compositions(units: u64, slots: usize) -> R<usize> {
    if slots == 0 { return Ok(usize::from(units == 0)); }
    let mut n = 1u128;
    for j in 1..slots {
        n = checked(n.checked_mul(u128::from(units) + j as u128))? / j as u128;
        if n > MAX_WORLDS as u128 { return Err(invalid("split schedule world limit")); }
    }
    Ok(n as usize)
}

struct Problem<'a> {
    trace: &'a LiquidityTrace,
    decomposition: &'a CycleDecompositionReport,
    policy: &'a SplitSchedulePolicy,
    cycles: &'a [CorrectionCycle],
    totals: Vec<u64>,
    eligible: Vec<usize>,
    ids: Vec<String>,
    gross_floor: Vec<u128>,
    expected_rebalance_cost: u128,
    total_worlds: usize,
}

impl<'a> Problem<'a> {
    fn new(trace: &'a LiquidityTrace, hash: &[u8; 32],
        decomposition: &'a CycleDecompositionReport, policy: &'a SplitSchedulePolicy) -> R<Self>
    {
        verify_channel_drift(trace, hash, decomposition)?;
        let DriftCorrection::Balanced { cycles, minimum_correction_cost_units, .. } = &decomposition.correction
            else { return Err(invalid("split schedule requires balanced drift")); };
        if cycles.len() > MAX_CYCLES || policy.epoch_ids.is_empty()
            || policy.epoch_ids.len() > MAX_EPOCHS || policy.quantum_sats == 0
            || policy.epoch_ids.windows(2).any(|w| w[0] >= w[1])
        { return Err(invalid("split schedule policy limits")); }
        let mut eligible = Vec::new();
        for id in &policy.epoch_ids {
            eligible.push(trace.epochs.iter().position(|e| &e.id == id)
                .ok_or_else(|| invalid("split schedule unknown epoch"))?);
        }
        let mut totals = Vec::new();
        let mut total_worlds = 1usize;
        for c in cycles {
            let sats = u64::try_from(c.sats).map_err(|_| LiquidityError::Overflow)?;
            if !sats.is_multiple_of(policy.quantum_sats) {
                return Err(invalid("split schedule indivisible quantum"));
            }
            let units = sats / policy.quantum_sats;
            total_worlds = checked(total_worlds.checked_mul(compositions(units,eligible.len())?))?;
            if total_worlds > MAX_WORLDS { return Err(invalid("split schedule world limit")); }
            totals.push(units);
        }
        let mut used: BTreeSet<_> = trace.epochs.iter().flat_map(|e| &e.moves)
            .map(|m| m.id.clone()).collect();
        let mut ids = Vec::new();
        for &epoch in &eligible {
            for i in 0..cycles.len() {
                let id = format!("shz-split-{}-{i}",trace.epochs[epoch].id);
                if !used.insert(id.clone()) { return Err(invalid("split schedule move identity collision")); }
                ids.push(id);
            }
        }

        let base = analyze_temporal_liquidity(trace, hash)?;
        let expected_rebalance_cost = checked(base.rebalance_cost_units.checked_add(*minimum_correction_cost_units))?;
        // Gross transfers in a mandatory epoch give a capacity floor even
        // before any timing choices have been made. Atomic cancellation
        // does not have this floor, so it is deliberately zero in that mode.
        let mut gross_floor = vec![0u128; trace.channels.len()];
        if trace.policy == EpochLiquidityPolicy::GrossReserved {
            let index: BTreeMap<_,_> = trace.channels.iter().enumerate()
                .map(|(i,ch)| (ch.id.as_str(),i)).collect();
            for epoch in &trace.epochs {
                let mut gross = vec![[0i128;2];trace.channels.len()];
                for m in &epoch.moves { route_move(m,&trace.channels,&index,&mut gross)?; }
                for (floor,[f,r]) in gross_floor.iter_mut().zip(gross) {
                    let total = checked((f as u128).checked_add(r as u128))?;
                    *floor = (*floor).max(total);
                }
            }
        }
        Ok(Self { trace,decomposition,policy,cycles,totals,eligible,ids,
            gross_floor,expected_rebalance_cost,total_worlds })
    }

    fn depth(&self) -> usize { self.cycles.len()*self.eligible.len() }

    fn completions(&self, depth: usize, remaining: &[u64]) -> R<usize> {
        if self.cycles.is_empty() { return Ok(1); }
        let (epoch,offset)=(depth/self.cycles.len(),depth%self.cycles.len());
        remaining.iter().enumerate().try_fold(1usize,|count,(i,&n)| {
            let slots=self.eligible.len()-epoch-usize::from(i<offset);
            checked(count.checked_mul(compositions(n,slots)?))
        })
    }

    fn range(&self, depth:usize, remaining:&[u64]) -> (u64,u64) {
        let i=depth%self.cycles.len();
        let n=remaining[i];
        if depth/self.cycles.len()+1==self.eligible.len() { (n,n) } else { (0,n) }
    }

    /// Independent untrusted-prefix decoding. The rank is the number of
    /// earlier complete schedules, counted by exact composition counts.
    fn block(&self, prefix:&[u64]) -> R<(usize,usize)> {
        if prefix.len()>self.depth() { return Err(invalid("split prefix length")); }
        let mut remaining=self.totals.clone();
        let mut rank=0usize;
        for (depth,&amount) in prefix.iter().enumerate() {
            let i=depth%self.cycles.len();
            let (lo,hi)=self.range(depth,&remaining);
            if amount<lo || amount>hi { return Err(invalid("split prefix amount")); }
            let original=remaining[i];
            for earlier in lo..amount {
                remaining[i]=original-earlier;
                rank=checked(rank.checked_add(self.completions(depth+1,&remaining)?))?;
            }
            remaining[i]=original-amount;
        }
        let width=self.completions(prefix.len(),&remaining)?;
        if width==0 || checked(rank.checked_add(width))?>self.total_worlds {
            return Err(invalid("split prefix interval"));
        }
        Ok((rank,width))
    }

    /// Construct exactly the completed time prefix. Unchosen or partly
    /// assigned epochs are excluded, since their corrections may reduce
    /// requirements within that epoch under the atomic policy.
    fn schedule(&self, units:&[u64]) -> R<LiquidityTrace> {
        let completed=if self.cycles.is_empty(){self.eligible.len()}else{units.len()/self.cycles.len()};
        let end=self.eligible.get(completed).copied().unwrap_or(self.trace.epochs.len());
        let mut tr=self.trace.clone();
        tr.epochs.truncate(end);
        for (t,&epoch) in self.eligible.iter().take(completed).enumerate() {
            for (i,c) in self.cycles.iter().enumerate() {
                let k=t*self.cycles.len()+i;
                let sats=checked(units[k].checked_mul(self.policy.quantum_sats))?;
                if sats==0 { continue; }
                tr.epochs[epoch].moves.push(RoutedMove { id:self.ids[k].clone(),kind:MoveKind::Rebalance,
                    domain:c.domain.clone(),from:c.start.clone(),to:c.start.clone(),sats,path:c.path.clone() });
            }
        }
        Ok(tr)
    }

    fn objective(&self, report:&TemporalLiquidityReport) -> u128 {
        match self.policy.capital_objective {
            CapitalObjective::MinimumCapacity=>report.minimum_total_capacity_sats,
            CapitalObjective::FixedSplitAdditional=>report.fixed_split_additional_sats,
            CapitalObjective::FreelySplitAdditional=>report.freely_split_additional_sats,
        }
    }

    fn bound(&self, prefix:&[u64]) -> R<u128> {
        let tr=self.schedule(prefix)?;
        let report=analyze_temporal_liquidity(&tr,&tr.trace_hash()?)?;
        report.channels.iter().zip(&self.gross_floor).try_fold(0u128,|total,(ch,&floor)| {
            let k=u128::from(ch.current_capacity_sats);
            let lower=match self.policy.capital_objective {
                CapitalObjective::MinimumCapacity=>ch.minimum_capacity_sats.max(floor),
                CapitalObjective::FixedSplitAdditional=>{
                    checked(ch.fixed_split_topups_sats[0].checked_add(ch.fixed_split_topups_sats[1]))?
                        .max(floor.saturating_sub(k))
                }
                CapitalObjective::FreelySplitAdditional=>ch.minimum_capacity_sats.max(floor).saturating_sub(k),
            };
            checked(total.checked_add(lower))
        })
    }

    fn evaluate(&self, units:&[u64]) -> R<SplitWinner> {
        if units.len()!=self.depth() || self.block(units)?.1!=1 {
            return Err(invalid("split schedule incomplete leaf"));
        }
        let schedule=self.schedule(units)?;
        let liquidity=analyze_temporal_liquidity(&schedule,&schedule.trace_hash()?)?;
        if liquidity.channels.iter().any(|ch|ch.block_net_forward_sats!=0)
            || liquidity.rebalance_cost_units!=self.expected_rebalance_cost
        { return Err(invalid("split schedule drift or cost disagreement")); }
        Ok(SplitWinner {units:units.to_vec(),objective_sats:self.objective(&liquidity),schedule,liquidity})
    }

    fn visit(&self, prefix:&mut Vec<u64>, remaining:&mut [u64], first:usize,
        best:&mut SplitWinner,cover:&mut Vec<SplitProof>) -> R<()>
    {
        let depth=prefix.len();
        let worlds=self.completions(depth,remaining)?;
        let lower=self.bound(prefix)?;
        if lower>=best.objective_sats {
            cover.push(SplitProof{prefix_units:prefix.clone(),first_world:first,worlds,
                bound:SplitBound::CapitalLowerBound,lower_bound_sats:lower});
            return Ok(());
        }
        if depth==self.depth() {
            let winner=self.evaluate(prefix)?;
            if winner.objective_sats!=lower { return Err(invalid("split leaf bound disagreement")); }
            if winner.objective_sats<best.objective_sats { *best=winner; }
            cover.push(SplitProof{prefix_units:prefix.clone(),first_world:first,worlds,
                bound:SplitBound::ExactLeaf,lower_bound_sats:lower});
            return Ok(());
        }
        let i=depth%self.cycles.len();
        let original=remaining[i];
        let (lo,hi)=self.range(depth,remaining);
        let mut rank=first;
        for amount in lo..=hi {
            remaining[i]=original-amount;
            prefix.push(amount);
            let count=self.completions(depth+1,remaining)?;
            self.visit(prefix,remaining,rank,best,cover)?;
            prefix.pop();
            rank=checked(rank.checked_add(count))?;
        }
        remaining[i]=original;
        if rank!=checked(first.checked_add(worlds))? { return Err(invalid("split child coverage")); }
        Ok(())
    }

    fn check(&self,plan:&SplitSchedulePlan) -> R<()> {
        if plan.trace_hash!=self.decomposition.trace_hash || &plan.decomposition!=self.decomposition
            || &plan.policy!=self.policy || plan.total_worlds!=self.total_worlds
        { return Err(LiquidityError::Mismatch); }
        if plan.cover.is_empty() || plan.cover.len()>self.total_worlds
            || self.evaluate(&plan.winner.units)?!=plan.winner
        { return Err(invalid("split schedule winner or cover")); }
        let mut next=0usize;
        for proof in &plan.cover {
            let (first,worlds)=self.block(&proof.prefix_units)?;
            if first!=next || proof.first_world!=first || proof.worlds!=worlds {
                return Err(invalid("split schedule cover gap or overlap"));
            }
            next=checked(next.checked_add(worlds))?;
            let lower=self.bound(&proof.prefix_units)?;
            if lower!=proof.lower_bound_sats || lower<plan.winner.objective_sats {
                return Err(invalid("split schedule insufficient lower bound"));
            }
            if proof.bound==SplitBound::ExactLeaf
                && (proof.prefix_units.len()!=self.depth()
                    || self.evaluate(&proof.prefix_units)?.objective_sats!=lower)
            { return Err(invalid("split schedule invalid exact leaf")); }
        }
        if next!=self.total_worlds { return Err(invalid("split schedule incomplete cover")); }
        Ok(())
    }
}

/// Optimize all quantum splits of the verified fixed decomposition across
/// eligible epochs. The objective is exact required capital, not live liquidity.
pub fn analyze_split_schedule(trace:&LiquidityTrace,hash:&[u8;32],
    decomposition:&CycleDecompositionReport,policy:&SplitSchedulePolicy) -> R<SplitSchedulePlan>
{
    let p=Problem::new(trace,hash,decomposition,policy)?;
    let mut seed=vec![0u64;p.depth()];
    let last=(p.eligible.len()-1)*p.cycles.len();
    seed[last..].copy_from_slice(&p.totals);
    let mut best=p.evaluate(&seed)?;
    let mut cover=Vec::new();
    p.visit(&mut Vec::new(),&mut p.totals.clone(),0,&mut best,&mut cover)?;
    let plan=SplitSchedulePlan {trace_hash:*hash,decomposition:decomposition.clone(),policy:policy.clone(),
        total_worlds:p.total_worlds,winner:best,cover};
    p.check(&plan)?;
    Ok(plan)
}

/// Verify the incumbent and all exact ranked prefix bounds without searching.
pub fn verify_split_schedule(trace:&LiquidityTrace,hash:&[u8;32],
    decomposition:&CycleDecompositionReport,policy:&SplitSchedulePolicy,plan:&SplitSchedulePlan)->R<()>
{
    Problem::new(trace,hash,decomposition,policy)?.check(plan)
}

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::{LiquidityChannel,LiquidityEpoch};
    use super::super::cycle_decomposition::decompose_channel_drift;

    fn world(a:[u64;2],b:[u64;2],policy:EpochLiquidityPolicy)->LiquidityTrace {
        let channels:Vec<_>=[("ab","a","b"),("bc","b","c"),("ca","c","a"),
            ("bd","b","d"),("da","d","a")].into_iter().map(|(id,l,r)|LiquidityChannel{
                id:id.into(),domain:"x".into(),left_node:l.into(),right_node:r.into(),left_sats:1,
                right_sats:0,forward_unit_cost:1,reverse_unit_cost:2}).collect();
        let mut epochs:Vec<_>=(0..4).map(|id|LiquidityEpoch{id,moves:vec![]}).collect();
        for t in 0..2 {
            for (i,ch) in channels.iter().enumerate() {
                let sats=if i==0{a[t]+b[t]}else if i<=2{a[t]}else{b[t]};
                if sats==0{continue;}
                epochs[2*t].moves.push(RoutedMove{id:format!("p-{t}-{i}"),kind:MoveKind::Payment,
                    domain:"x".into(),from:ch.left_node.clone(),to:ch.right_node.clone(),sats,path:vec![ch.id.clone()]});
            }
        }
        LiquidityTrace{policy,repetitions:1,channels,epochs}
    }

    // Independent direct simulation of every per-cycle integer split and
    // every candidate initial balance pair. This oracle knows the two
    // physical triangles, and does not use summary algebra or prefix ranks.
    fn brute(a:[u64;2],b:[u64;2],mode:CapitalObjective,net:bool,eligible:[usize;2])->u128 {
        let mut best=u128::MAX;
        let at=a[0]+a[1];let bt=b[0]+b[1];
        for x in 0..=at {
            for y in 0..=bt {
                let mut total=0u128;
                for i in 0..5 {
                    let (forward0,forward1,reverse0,reverse1)=if i==0{(a[0]+b[0],a[1]+b[1],x+y,at+bt-x-y)}
                        else if i<=2{(a[0],a[1],x,at-x)}else{(b[0],b[1],y,bt-y)};
                    let mut events=[[0u64;2];4];
                    events[0][0]=forward0;events[2][0]=forward1;
                    events[eligible[0]][1]=reverse0;events[eligible[1]][1]=reverse1;
                    let mut min=u128::MAX;
                    for l in 0..=8i128 {
                        for r in 0..=8i128 {
                            let (mut p,mut q)=(l,r);
                            let mut ok=true;
                            for [f,r] in events {
                                let (f,r)=(i128::from(f),i128::from(r));
                                let (f,r)=if net{((f-r).max(0),(r-f).max(0))}else{(f,r)};
                                if p<f||q<r{ok=false;break;}
                                p=p-f+r;q=q-r+f;
                            }
                            if ok {
                                assert_eq!((p,q),(l,r));
                                let score=match mode{
                                    CapitalObjective::MinimumCapacity=>l+r,
                                    CapitalObjective::FixedSplitAdditional=>(l-1).max(0)+r,
                                    CapitalObjective::FreelySplitAdditional=>(l+r-1).max(0),
                                };
                                min=min.min(score as u128);
                            }
                        }
                    }
                    assert_ne!(min,u128::MAX);total+=min;
                }
                best=best.min(total);
            }
        }
        best
    }

    #[test]
    fn split_schedule_exhaustive_two_cycles() {
        let (mut cases,mut worlds,mut cover_entries,mut pruned_worlds)=(0usize,0usize,0usize,0usize);
        for code in 0..81u32 {
            let mut n=code;
            let mut take=||{let x=u64::from(n%3);n/=3;x};
            let a=[take(),take()];let b=[take(),take()];
            for net in [false,true] {
                let tr=world(a,b,if net{EpochLiquidityPolicy::AtomicNet}else{EpochLiquidityPolicy::GrossReserved});
                let hash=tr.trace_hash().unwrap();
                let d=decompose_channel_drift(&tr,&hash).unwrap();
                for eligible in [[1usize,3usize],[0usize,2usize]] {
                    for mode in [CapitalObjective::MinimumCapacity,CapitalObjective::FixedSplitAdditional,CapitalObjective::FreelySplitAdditional] {
                        let p=SplitSchedulePolicy{epoch_ids:eligible.map(|i|i as u64).to_vec(),quantum_sats:1,capital_objective:mode};
                        let plan=analyze_split_schedule(&tr,&hash,&d,&p).unwrap();
                        assert_eq!(plan.winner.objective_sats,brute(a,b,mode,net,eligible),"case {code} {net} {eligible:?} {mode:?}");
                        assert_eq!(plan.total_worlds,((a[0]+a[1]+1)*(b[0]+b[1]+1)) as usize);
                        verify_split_schedule(&tr,&hash,&d,&p,&plan).unwrap();
                        cases+=1;worlds+=plan.total_worlds;cover_entries+=plan.cover.len();
                        pruned_worlds+=plan.cover.iter().filter(|x|x.worlds>1).map(|x|x.worlds).sum::<usize>();
                    }
                }
            }
        }
        assert_eq!(cases,972);
        assert!(pruned_worlds>0);
        println!("Split schedule oracle: {cases} policy-worlds, {worlds} schedules, {cover_entries} cover entries, {pruned_worlds} multi-world bound coverage");
    }

    #[test]
    fn split_schedule_capital_improvement_and_mutations() {
        let tr=world([1,1],[0,0],EpochLiquidityPolicy::GrossReserved);
        let hash=tr.trace_hash().unwrap();
        let d=decompose_channel_drift(&tr,&hash).unwrap();
        let mut p=SplitSchedulePolicy{epoch_ids:vec![1,3],quantum_sats:1,capital_objective:CapitalObjective::MinimumCapacity};
        let plan=analyze_split_schedule(&tr,&hash,&d,&p).unwrap();
        assert_eq!(plan.winner.units,vec![1,1]);
        assert_eq!(plan.winner.objective_sats,3);
        assert_eq!(plan.winner.liquidity.rebalance_cost_units,12);
        assert!(plan.winner.liquidity.current_split_feasible);
        verify_split_schedule(&tr,&hash,&d,&p,&plan).unwrap();

        let mut variants=Vec::new();
        let mut bad=plan.clone();bad.cover.pop();variants.push(bad);
        let mut bad=plan.clone();bad.cover[0].first_world+=1;variants.push(bad);
        let mut bad=plan.clone();bad.cover[0].worlds+=1;variants.push(bad);
        let mut bad=plan.clone();bad.cover[0].lower_bound_sats+=1;variants.push(bad);
        let mut bad=plan.clone();bad.cover[0].prefix_units=vec![3];variants.push(bad);
        let mut bad=plan.clone();bad.winner.objective_sats-=1;variants.push(bad);
        let mut bad=plan.clone();bad.winner.units[0]=0;variants.push(bad);
        let mut bad=plan.clone();bad.trace_hash[0]^=1;variants.push(bad);
        for (i,bad) in variants.iter().enumerate(){assert!(verify_split_schedule(&tr,&hash,&d,&p,bad).is_err(),"mutation {i}");}
        p.quantum_sats=2;
        let whole=analyze_split_schedule(&tr,&hash,&d,&p).unwrap();
        assert_eq!(whole.winner.objective_sats,6);
        assert_eq!(whole.total_worlds,2);
        p.quantum_sats=3;
        assert!(analyze_split_schedule(&tr,&hash,&d,&p).is_err());
        p.quantum_sats=1;p.epoch_ids=vec![3,1];
        assert!(analyze_split_schedule(&tr,&hash,&d,&p).is_err());
    }

    #[test]
    fn split_schedule_counts_and_large_single_slot() {
        assert_eq!(compositions(0,16).unwrap(),1);
        assert_eq!(compositions(2,3).unwrap(),6);
        assert_eq!(compositions(3,4).unwrap(),20);
        assert_eq!(compositions(u64::MAX,1).unwrap(),1);
        assert!(compositions(u64::MAX,2).is_err());
        assert_eq!(compositions(4095,2).unwrap(),4096);
        assert!(compositions(4096,2).is_err());
        let tr=world([u64::MAX,0],[0,0],EpochLiquidityPolicy::GrossReserved);
        let hash=tr.trace_hash().unwrap();
        let d=decompose_channel_drift(&tr,&hash).unwrap();
        let mut p=SplitSchedulePolicy{epoch_ids:vec![3],quantum_sats:1,capital_objective:CapitalObjective::MinimumCapacity};
        let plan=analyze_split_schedule(&tr,&hash,&d,&p).unwrap();
        assert_eq!(plan.total_worlds,1);
        assert_eq!(plan.winner.objective_sats,3*u128::from(u64::MAX));
        verify_split_schedule(&tr,&hash,&d,&p,&plan).unwrap();
        p.epoch_ids=vec![1,3];
        assert!(analyze_split_schedule(&tr,&hash,&d,&p).is_err());
    }

    #[test]
    fn split_schedule_rank_three_and_four_slots() {
        let tr=world([1,1],[1,2],EpochLiquidityPolicy::GrossReserved);
        let hash=tr.trace_hash().unwrap();
        let d=decompose_channel_drift(&tr,&hash).unwrap();
        // Independent enumeration creates all weak compositions by
        // extending a list of partial sums, then sorts epoch-major rows.
        fn rows(total:u64,slots:usize)->Vec<Vec<u64>> {
            if slots==1{return vec![vec![total]];}
            let mut result=Vec::new();
            for x in 0..=total {
                for rest in rows(total-x,slots-1) {
                    let mut row=vec![x];row.extend(rest);result.push(row);
                }
            }
            result
        }
        for slots in [3usize,4usize] {
            let policy=SplitSchedulePolicy{epoch_ids:(0..slots as u64).collect(),
                quantum_sats:1,capital_objective:CapitalObjective::MinimumCapacity};
            let p=Problem::new(&tr,&hash,&d,&policy).unwrap();
            assert_eq!(p.totals.len(),2);
            let mut schedules=Vec::new();
            for a in rows(p.totals[0],slots) {
                for b in rows(p.totals[1],slots) {
                    let row=a.iter().zip(b).flat_map(|(&x,y)|[x,y]).collect::<Vec<_>>();
                    schedules.push(row);
                }
            }
            schedules.sort();
            assert_eq!(schedules.len(),p.total_worlds);
            let mut prefixes:BTreeMap<Vec<u64>,(usize,usize)>=BTreeMap::new();
            for (rank,row) in schedules.iter().enumerate() {
                for depth in 0..=row.len() {
                    let entry=prefixes.entry(row[..depth].to_vec()).or_insert((rank,0));
                    entry.1+=1;
                }
            }
            for (prefix,expected) in prefixes {
                assert_eq!(p.block(&prefix).unwrap(),expected);
            }
            let plan=analyze_split_schedule(&tr,&hash,&d,&policy).unwrap();
            let best=schedules.iter().map(|row|p.evaluate(row).unwrap().objective_sats).min().unwrap();
            assert_eq!(plan.winner.objective_sats,best);
            verify_split_schedule(&tr,&hash,&d,&policy,&plan).unwrap();
        }
    }
}
