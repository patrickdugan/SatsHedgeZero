//! Sparse integer capital model with independently checked rational dual
//! and branch certificates. No satoshi-grid enumeration, solver dependency,
//! or live channel operation is needed by the verifier.

use std::collections::{BTreeMap,BTreeSet};
use serde::{Deserialize,Serialize};
use super::{EpochLiquidityPolicy,LiquidityError,LiquidityTrace,MoveKind,R,RoutedMove,
    TemporalLiquidityReport,analyze_temporal_liquidity,checked,invalid,route_move};
use super::cycle_decomposition::{CorrectionCycle,CycleDecompositionReport,DriftCorrection,verify_channel_drift};
use super::periodic::CapitalObjective;
use super::split_scheduling::SplitSchedulePolicy;

const MAX_CYCLES:usize=64;
const MAX_ELIGIBLE:usize=64;
const MAX_CHANNELS:usize=128;
const MAX_EPOCHS:usize=256;
const MAX_TERMS:usize=1_000_000;
const MAX_PROOF_NODES:usize=8191;
const MAX_PROOF_DEPTH:usize=128;

/// All rows mean sum(coeff * x) >= rhs. Every variable is a nonnegative
/// integer. Coefficients and arithmetic are exact signed integers.
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
pub struct LinearRow {
    pub terms:Vec<(usize,i128)>,
    pub rhs:i128,
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
pub struct LinearScheduleModel {
    /// The first variables are cumulative quantum counts, epoch-major.
    /// These are the only variables eligible for integer branching.
    pub cycle_upper_bounds:Vec<u64>,
    pub objective:Vec<i128>,
    pub rows:Vec<LinearRow>,
}

#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
pub enum LinearProofStep {
    /// y >= 0, A^T y <= denominator*c. The rational bound is b^T y / denominator.
    Bound { denominator:i128, multipliers:Vec<i128> },
    /// y >= 0, A^T y <= 0, b^T y > 0 proves infeasibility.
    Infeasible { multipliers:Vec<i128> },
    /// Preorder tree: left subtree x_v <= floor, right x_v >= floor+1.
    Split { variable:usize, floor:u64 },
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
pub struct LinearScheduleCertificate {
    pub primal:Vec<i128>,
    pub proof:Vec<LinearProofStep>,
}
#[derive(Debug,Clone,PartialEq,Eq,Serialize,Deserialize)]
pub struct CertifiedLinearSchedule {
    pub trace_hash:[u8;32],
    pub objective_sats:u128,
    pub schedule:LiquidityTrace,
    pub liquidity:TemporalLiquidityReport,
    pub proof_nodes:usize,
}

fn term(terms:&mut BTreeMap<usize,i128>,var:usize,coeff:i128)->R<()> {
    if coeff!=0 {
        let x=terms.entry(var).or_default();
        *x=checked(x.checked_add(coeff))?;
    }
    Ok(())
}
fn row(terms:BTreeMap<usize,i128>,rhs:i128)->LinearRow {
    LinearRow{terms:terms.into_iter().filter(|&(_,c)|c!=0).collect(),rhs}
}
fn single(var:usize,coeff:i128,rhs:i128)->LinearRow {
    LinearRow{terms:vec![(var,coeff)],rhs}
}

fn dot(terms:&[(usize,i128)],x:&[i128])->R<i128>{
    terms.iter().try_fold(0i128,|s,&(j,a)|{
        let v=*x.get(j).ok_or_else(||invalid("linear row index"))?;
        checked(s.checked_add(checked(a.checked_mul(v))?))
    })
}
fn primal_cost(model:&LinearScheduleModel,x:&[i128])->R<i128>{
    if x.len()!=model.objective.len()||x.iter().any(|&v|v<0) {
        return Err(invalid("linear primal shape or sign"));
    }
    for r in &model.rows {
        if dot(&r.terms,x)?<r.rhs{return Err(invalid("linear primal infeasible"));}
    }
    model.objective.iter().zip(x).try_fold(0i128,|s,(&c,&v)|{
        checked(s.checked_add(checked(c.checked_mul(v))?))
    })
}

/// Exact dual check, including additional branch rows. A zero scale is
/// reserved for Farkas certificates. No floating-point arithmetic.
fn dual_rhs(model:&LinearScheduleModel,branches:&[LinearRow],y:&[i128],scale:i128)->R<i128>{
    if scale<0||y.len()!=model.rows.len()+branches.len()||y.iter().any(|&v|v<0) {
        return Err(invalid("linear dual shape or sign"));
    }
    let mut coeff=vec![0i128;model.objective.len()];
    let mut rhs=0i128;
    for (r,&w) in model.rows.iter().chain(branches).zip(y) {
        if w==0{continue;}
        rhs=checked(rhs.checked_add(checked(r.rhs.checked_mul(w))?))?;
        for &(j,a) in &r.terms {
            let v=coeff.get_mut(j).ok_or_else(||invalid("linear dual row index"))?;
            *v=checked(v.checked_add(checked(a.checked_mul(w))?))?;
        }
    }
    for (&v,&c) in coeff.iter().zip(&model.objective) {
        if v>checked(c.checked_mul(scale))?{return Err(invalid("linear dual column bound"));}
    }
    Ok(rhs)
}

fn ceil_div(n:i128,d:i128)->R<i128>{
    if d<=0{return Err(invalid("linear nonpositive denominator"));}
    checked(n.div_euclid(d).checked_add(i128::from(n.rem_euclid(d)!=0)))
}

fn check_tree(model:&LinearScheduleModel,proof:&[LinearProofStep],at:&mut usize,
    branches:&mut Vec<LinearRow>,incumbent:i128,depth:usize)->R<()>
{
    if depth>MAX_PROOF_DEPTH{return Err(invalid("linear proof depth"));}
    let step=proof.get(*at).ok_or_else(||invalid("linear proof incomplete tree"))?;
    *at+=1;
    match step {
        LinearProofStep::Bound{denominator,multipliers}=>{
            if *denominator<=0{return Err(invalid("linear nonpositive denominator"));}
            let rhs=dual_rhs(model,branches,multipliers,*denominator)?;
            if ceil_div(rhs,*denominator)?<incumbent{return Err(invalid("linear proof bound below incumbent"));}
        }
        LinearProofStep::Infeasible{multipliers}=>{
            if dual_rhs(model,branches,multipliers,0)?<=0{return Err(invalid("linear Farkas bound"));}
        }
        LinearProofStep::Split{variable,floor}=>{
            let &upper=model.cycle_upper_bounds.get(*variable).ok_or_else(||invalid("linear branch variable"))?;
            if *floor>=upper{return Err(invalid("linear branch threshold"));}
            let k=i128::from(*floor);
            branches.push(single(*variable,-1,-k));
            check_tree(model,proof,at,branches,incumbent,depth+1)?;
            branches.pop();
            branches.push(single(*variable,1,k+1));
            check_tree(model,proof,at,branches,incumbent,depth+1)?;
            branches.pop();
        }
    }
    Ok(())
}
fn verify_integer_certificate(model:&LinearScheduleModel,c:&LinearScheduleCertificate)->R<i128>{
    let cost=primal_cost(model,&c.primal)?;
    if c.proof.is_empty()||c.proof.len()>MAX_PROOF_NODES{return Err(invalid("linear proof node limit"));}
    let mut at=0;
    check_tree(model,&c.proof,&mut at,&mut Vec::new(),cost,0)?;
    if at!=c.proof.len(){return Err(invalid("linear proof trailing nodes"));}
    Ok(cost)
}

struct Problem<'a>{
    trace:&'a LiquidityTrace,
    policy:&'a SplitSchedulePolicy,
    cycles:&'a [CorrectionCycle],
    eligible:Vec<usize>,
    totals:Vec<u64>,
    correction_cost:u128,
    model:LinearScheduleModel,
}

impl<'a> Problem<'a>{
    fn new(trace:&'a LiquidityTrace,hash:&[u8;32],decomposition:&'a CycleDecompositionReport,
        policy:&'a SplitSchedulePolicy)->R<Self>
    {
        if trace.channels.len()>MAX_CHANNELS||trace.epochs.len()>MAX_EPOCHS {
            return Err(invalid("linear trace size limit"));
        }
        verify_channel_drift(trace,hash,decomposition)?;
        let DriftCorrection::Balanced{cycles,minimum_correction_cost_units,..}=&decomposition.correction
            else{return Err(invalid("linear schedule requires balanced drift"));};
        if cycles.len()>MAX_CYCLES||policy.epoch_ids.is_empty()||policy.epoch_ids.len()>MAX_ELIGIBLE
            ||policy.quantum_sats==0||policy.epoch_ids.windows(2).any(|w|w[0]>=w[1]){
            return Err(invalid("linear schedule policy limits"));
        }
        let eligible=policy.epoch_ids.iter().map(|id|trace.epochs.iter().position(|e|&e.id==id)
            .ok_or_else(||invalid("linear unknown epoch"))).collect::<R<Vec<_>>>()?;
        let mut totals=Vec::new();
        for c in cycles{
            let a=u64::try_from(c.sats).map_err(|_|LiquidityError::Overflow)?;
            if !a.is_multiple_of(policy.quantum_sats){return Err(invalid("linear indivisible quantum"));}
            totals.push(a/policy.quantum_sats);
        }
        let index:BTreeMap<_,_>=trace.channels.iter().enumerate().map(|(i,ch)|(ch.id.as_str(),i)).collect();
        let mut signs=Vec::new();
        for c in cycles{
            let mut g=vec![[0i128;2];trace.channels.len()];
            route_move(&RoutedMove{id:"linear-unit".into(),kind:MoveKind::Rebalance,domain:c.domain.clone(),
                from:c.start.clone(),to:c.start.clone(),sats:1,path:c.path.clone()},&trace.channels,&index,&mut g)?;
            signs.push(g.into_iter().map(|[f,r]|f-r).collect::<Vec<_>>());
        }
        let k=cycles.len();
        let cv=k*eligible.len();
        let ec=trace.channels.len();
        let aux=match policy.capital_objective{
            CapitalObjective::MinimumCapacity=>0,
            CapitalObjective::FixedSplitAdditional=>2*ec,
            CapitalObjective::FreelySplitAdditional=>ec,
        };
        let mut objective=vec![0i128;cv+2*ec+aux];
        let cost_start=if aux==0{cv}else{cv+2*ec};
        objective[cost_start..].fill(1);
        let mut rows=Vec::new();
        for t in 1..eligible.len(){
            for i in 0..k{
                rows.push(LinearRow{terms:vec![((t-1)*k+i,-1),(t*k+i,1)],rhs:0});
            }
        }
        for (i,&total) in totals.iter().enumerate(){
            let j=(eligible.len()-1)*k+i;
            rows.push(single(j,1,i128::from(total)));
            rows.push(single(j,-1,-i128::from(total)));
        }
        // L/R are initial balances. For gross reservation, their constraints
        // use prior cumulative correction plus this epoch's outgoing amount.
        // For atomic netting, checking every post-epoch balance is sufficient.
        let q=i128::from(policy.quantum_sats);
        let mut shift=vec![0i128;ec];
        let mut previous:Option<usize>=None;
        let mut slot=0;
        let mut terms_used=rows.iter().map(|r|r.terms.len()).sum::<usize>();
        for (t,epoch) in trace.epochs.iter().enumerate(){
            let current=if eligible.get(slot)==Some(&t){let i=slot;slot+=1;Some(i)}else{previous};
            let mut gross=vec![[0i128;2];ec];
            for m in &epoch.moves{route_move(m,&trace.channels,&index,&mut gross)?;}
            for (e,[f,r]) in gross.into_iter().enumerate(){
                let l=cv+2*e;let rv=l+1;
                let mut left=BTreeMap::from([(l,1i128)]);
                let mut right=BTreeMap::from([(rv,1i128)]);
                let next=checked(checked(shift[e].checked_add(f))?.checked_sub(r))?;
                let (bl,br)=match trace.policy{
                    EpochLiquidityPolicy::GrossReserved=>{
                        for (i,s) in signs.iter().enumerate(){
                            // Positive direction: L needs current cumulative
                            // forward, R credits only prior forward. Reverse
                            // direction is exactly symmetric.
                            let (ls,rs,lc,rc)=match s[e]{
                                1=>(current,previous,-q,q),
                                -1=>(previous,current,q,-q),
                                0=>continue,
                                _=>return Err(invalid("linear invalid cycle sign")),
                            };
                            if let Some(j)=ls{term(&mut left,j*k+i,lc)?;}
                            if let Some(j)=rs{term(&mut right,j*k+i,rc)?;}
                        }
                        (checked(shift[e].checked_add(f))?,checked(r.checked_sub(shift[e]))?)
                    }
                    EpochLiquidityPolicy::AtomicNet=>{
                        if let Some(j)=current{
                            for (i,s) in signs.iter().enumerate(){
                                let v=checked(q.checked_mul(s[e]))?;
                                term(&mut left,j*k+i,-v)?;
                                term(&mut right,j*k+i,v)?;
                            }
                        }
                        (next,checked(next.checked_neg())?)
                    }
                };
                shift[e]=next;
                let a=row(left,bl);let b=row(right,br);
                terms_used=checked(terms_used.checked_add(a.terms.len()+b.terms.len()))?;
                if terms_used>MAX_TERMS{return Err(invalid("linear sparse model limit"));}
                rows.push(a);rows.push(b);
            }
            previous=current;
        }
        for (e,ch) in trace.channels.iter().enumerate(){
            let l=cv+2*e;let r=l+1;
            match policy.capital_objective{
                CapitalObjective::MinimumCapacity=>{},
                CapitalObjective::FixedSplitAdditional=>{
                    let a=cv+2*ec+2*e;
                    rows.push(LinearRow{terms:vec![(l,-1),(a,1)],rhs:-i128::from(ch.left_sats)});
                    rows.push(LinearRow{terms:vec![(r,-1),(a+1,1)],rhs:-i128::from(ch.right_sats)});
                }
                CapitalObjective::FreelySplitAdditional=>{
                    rows.push(LinearRow{terms:vec![(l,-1),(r,-1),(cv+2*ec+e,1)],
                        rhs:-i128::from(checked(ch.left_sats.checked_add(ch.right_sats))?)});
                }
            }
        }
        if rows.iter().map(|r|r.terms.len()).sum::<usize>()>MAX_TERMS{
            return Err(invalid("linear sparse model limit"));
        }
        let base=analyze_temporal_liquidity(trace,hash)?;
        let correction_cost=checked(base.rebalance_cost_units.checked_add(*minimum_correction_cost_units))?;
        let cycle_upper_bounds=(0..eligible.len()).flat_map(|_|totals.iter().copied()).collect();
        Ok(Self{trace,policy,cycles,eligible,totals,correction_cost,
            model:LinearScheduleModel{cycle_upper_bounds,objective,rows}})
    }

    fn schedule(&self,x:&[i128])->R<LiquidityTrace>{
        let mut tr=self.trace.clone();
        let mut used:BTreeSet<_>=tr.epochs.iter().flat_map(|e|&e.moves).map(|m|m.id.clone()).collect();
        let k=self.cycles.len();
        let mut prior=vec![0u64;k];
        for (t,&epoch) in self.eligible.iter().enumerate(){
            for (i,c) in self.cycles.iter().enumerate(){
                let value=u64::try_from(x[t*k+i]).map_err(|_|LiquidityError::Overflow)?;
                if value>self.totals[i]||value<prior[i]{return Err(invalid("linear cumulative amount"));}
                let sats=checked((value-prior[i]).checked_mul(self.policy.quantum_sats))?;
                prior[i]=value;
                if sats==0{continue;}
                let id=format!("shz-linear-{}-{i}",tr.epochs[epoch].id);
                if !used.insert(id.clone()){return Err(invalid("linear move identity collision"));}
                tr.epochs[epoch].moves.push(RoutedMove{id,kind:MoveKind::Rebalance,domain:c.domain.clone(),
                    from:c.start.clone(),to:c.start.clone(),sats,path:c.path.clone()});
            }
        }
        if prior!=self.totals{return Err(invalid("linear incomplete correction"));}
        Ok(tr)
    }

    fn verify(&self,hash:&[u8;32],c:&LinearScheduleCertificate)->R<CertifiedLinearSchedule>{
        let value=verify_integer_certificate(&self.model,c)?;
        let schedule=self.schedule(&c.primal)?;
        let liquidity=analyze_temporal_liquidity(&schedule,&schedule.trace_hash()?)?;
        let objective=match self.policy.capital_objective{
            CapitalObjective::MinimumCapacity=>liquidity.minimum_total_capacity_sats,
            CapitalObjective::FixedSplitAdditional=>liquidity.fixed_split_additional_sats,
            CapitalObjective::FreelySplitAdditional=>liquidity.freely_split_additional_sats,
        };
        if liquidity.channels.iter().any(|ch|ch.block_net_forward_sats!=0)
            ||liquidity.rebalance_cost_units!=self.correction_cost
            ||u128::try_from(value).ok()!=Some(objective)
        {return Err(invalid("linear temporal objective mismatch"));}
        Ok(CertifiedLinearSchedule{trace_hash:*hash,objective_sats:objective,schedule,liquidity,
            proof_nodes:c.proof.len()})
    }
}

/// Export a deterministic sparse integer model for an external optimizer.
/// No limit on the number of amount compositions, only graph dimensions.
pub fn build_linear_schedule_model(trace:&LiquidityTrace,hash:&[u8;32],
    decomposition:&CycleDecompositionReport,policy:&SplitSchedulePolicy)->R<LinearScheduleModel>{
    Ok(Problem::new(trace,hash,decomposition,policy)?.model)
}

/// Accept only an integer-feasible schedule with a complete exact optimality
/// certificate. The model and objective are rebuilt from pinned inputs.
pub fn verify_linear_schedule(trace:&LiquidityTrace,hash:&[u8;32],
    decomposition:&CycleDecompositionReport,policy:&SplitSchedulePolicy,
    certificate:&LinearScheduleCertificate)->R<CertifiedLinearSchedule>{
    Problem::new(trace,hash,decomposition,policy)?.verify(hash,certificate)
}

#[cfg(test)]
mod tests{
    use super::*;
    use super::super::{LiquidityChannel,LiquidityEpoch};
    use super::super::cycle_decomposition::decompose_channel_drift;

    fn ring(n:u64,mode:EpochLiquidityPolicy)->LiquidityTrace{
        let channels:Vec<_>=[("ab","a","b"),("bc","b","c"),("ca","c","a")].into_iter()
            .map(|(id,l,r)|LiquidityChannel{id:id.into(),domain:"x".into(),left_node:l.into(),right_node:r.into(),
                left_sats:1,right_sats:0,forward_unit_cost:1,reverse_unit_cost:2}).collect();
        let mut epochs:Vec<_>=(0..4).map(|id|LiquidityEpoch{id,moves:vec![]}).collect();
        for t in [0usize,2]{
            for ch in &channels{
                epochs[t].moves.push(RoutedMove{id:format!("p-{t}-{}",ch.id),kind:MoveKind::Payment,domain:"x".into(),
                    from:ch.left_node.clone(),to:ch.right_node.clone(),sats:n,path:vec![ch.id.clone()]});
            }
        }
        LiquidityTrace{policy:mode,repetitions:1,channels,epochs}
    }

    #[test]
    fn linear_schedule_large_root_certificate(){
        let n=1_000_000_000_000u64;
        for execution in [EpochLiquidityPolicy::GrossReserved,EpochLiquidityPolicy::AtomicNet]{
            let tr=ring(n,execution);let hash=tr.trace_hash().unwrap();
            let d=decompose_channel_drift(&tr,&hash).unwrap();
            for mode in [CapitalObjective::MinimumCapacity,CapitalObjective::FixedSplitAdditional,CapitalObjective::FreelySplitAdditional]{
                let p=SplitSchedulePolicy{epoch_ids:vec![1,3],quantum_sats:1,capital_objective:mode};
                let m=build_linear_schedule_model(&tr,&hash,&d,&p).unwrap();
                assert_eq!(m.cycle_upper_bounds,vec![2*n;2]);
                let mut x=vec![0i128;m.objective.len()];x[0]=i128::from(n);x[1]=i128::from(2*n);
                let mut y=vec![0i128;m.rows.len()];
                for e in 0..3{
                    let l=2+2*e;let r=l+1;
                    x[l]=i128::from(n);
                    let i=m.rows.iter().position(|row|row.terms==vec![(l,1)]&&row.rhs==i128::from(n)).unwrap();
                    y[i]=1;
                    let a=match mode{
                        CapitalObjective::MinimumCapacity=>continue,
                        CapitalObjective::FixedSplitAdditional=>8+2*e,
                        CapitalObjective::FreelySplitAdditional=>8+e,
                    };
                    x[a]=i128::from(n-1);
                    let terms=if mode==CapitalObjective::FixedSplitAdditional{vec![(l,-1),(a,1)]}
                        else{vec![(l,-1),(r,-1),(a,1)]};
                    let i=m.rows.iter().position(|row|row.terms==terms&&row.rhs==-1).unwrap();
                    y[i]=1;
                }
                let certificate=LinearScheduleCertificate{primal:x,proof:vec![LinearProofStep::Bound{denominator:1,multipliers:y}]};
                let res=verify_linear_schedule(&tr,&hash,&d,&p,&certificate).unwrap();
                let expected=if mode==CapitalObjective::MinimumCapacity{3*u128::from(n)}else{3*u128::from(n-1)};
                assert_eq!(res.objective_sats,expected);
                assert_eq!(res.liquidity.rebalance_cost_units,12*u128::from(n));
                assert_eq!(res.proof_nodes,1);
                let mut bad=certificate.clone();bad.primal[0]+=1;
                assert!(verify_linear_schedule(&tr,&hash,&d,&p,&bad).is_err());
                let mut bad=certificate.clone();if let LinearProofStep::Bound{multipliers,..}=&mut bad.proof[0]{multipliers.fill(0);}
                assert!(verify_linear_schedule(&tr,&hash,&d,&p,&bad).is_err());
            }
        }
        println!("Linear schedule: six trillion-satoshi-grid root certificates");
    }

    #[test]
    fn linear_schedule_exact_dual_rounding_and_branch(){
        let model=LinearScheduleModel{cycle_upper_bounds:vec![2],objective:vec![1],
            rows:vec![single(0,2,3),single(0,-1,-2)]};
        let cert=LinearScheduleCertificate{primal:vec![2],proof:vec![LinearProofStep::Bound{
            denominator:2,multipliers:vec![1,0]}]};
        assert_eq!(verify_integer_certificate(&model,&cert).unwrap(),2);
        assert_eq!(ceil_div(-3,2).unwrap(),-1);
        let mut bad=cert.clone();bad.proof[0]=LinearProofStep::Bound{denominator:1,multipliers:vec![1,0]};
        assert!(verify_integer_certificate(&model,&bad).is_err());
        let model=LinearScheduleModel{cycle_upper_bounds:vec![1],objective:vec![0,1],
            rows:vec![LinearRow{terms:vec![(0,2),(1,1)],rhs:1},
                LinearRow{terms:vec![(0,-2),(1,1)],rhs:-1},single(0,-1,-1)]};
        let cert=LinearScheduleCertificate{primal:vec![0,1],proof:vec![
            LinearProofStep::Split{variable:0,floor:0},
            LinearProofStep::Bound{denominator:1,multipliers:vec![1,0,0,2]},
            LinearProofStep::Bound{denominator:1,multipliers:vec![0,1,0,2]},
        ]};
        assert_eq!(verify_integer_certificate(&model,&cert).unwrap(),1);
        let mut bad=cert.clone();bad.proof.pop();assert!(verify_integer_certificate(&model,&bad).is_err());
        let mut bad=cert.clone();bad.proof.push(bad.proof[1].clone());assert!(verify_integer_certificate(&model,&bad).is_err());
        let mut bad=cert.clone();bad.proof[0]=LinearProofStep::Split{variable:1,floor:0};
        assert!(verify_integer_certificate(&model,&bad).is_err());
        let mut bad=cert.clone();bad.proof[1]=LinearProofStep::Bound{denominator:0,multipliers:vec![1,0,0,2]};
        assert!(verify_integer_certificate(&model,&bad).is_err());
        let mut bad=cert.clone();bad.proof[1]=LinearProofStep::Bound{denominator:1,multipliers:vec![-1,0,0,2]};
        assert!(verify_integer_certificate(&model,&bad).is_err());
        let model=LinearScheduleModel{cycle_upper_bounds:vec![2],objective:vec![1],
            rows:vec![single(0,1,1),single(0,-1,-2)]};
        let cert=LinearScheduleCertificate{primal:vec![1],proof:vec![
            LinearProofStep::Split{variable:0,floor:0},
            LinearProofStep::Infeasible{multipliers:vec![1,0,1]},
            LinearProofStep::Bound{denominator:1,multipliers:vec![1,0,0]},
        ]};
        assert_eq!(verify_integer_certificate(&model,&cert).unwrap(),1);
        let mut bad=cert;bad.proof[1]=LinearProofStep::Infeasible{multipliers:vec![0,0,0]};
        assert!(verify_integer_certificate(&model,&bad).is_err());
    }

    #[test]
    fn linear_schedule_matches_temporal_for_every_small_split(){
        for n in 1..=4u64{
            for execution in [EpochLiquidityPolicy::GrossReserved,EpochLiquidityPolicy::AtomicNet]{
                let tr=ring(n,execution);let hash=tr.trace_hash().unwrap();
                let d=decompose_channel_drift(&tr,&hash).unwrap();
                for ids in [vec![0,2],vec![1,3],vec![0,1,3]]{
                    for mode in [CapitalObjective::MinimumCapacity,CapitalObjective::FixedSplitAdditional,CapitalObjective::FreelySplitAdditional]{
                        let p=SplitSchedulePolicy{epoch_ids:ids.clone(),quantum_sats:1,capital_objective:mode};
                        let problem=Problem::new(&tr,&hash,&d,&p).unwrap();
                        let cv=ids.len();
                        for a in 0..=2*n{
                            for b in a..=2*n{
                                if cv==2&&b!=2*n{continue;}
                                let mut x=vec![0i128;problem.model.objective.len()];
                                x[0]=i128::from(a);x[1]=i128::from(b);
                                if cv==3{x[2]=i128::from(2*n);}
                                let schedule=problem.schedule(&x).unwrap();
                                let r=analyze_temporal_liquidity(&schedule,&schedule.trace_hash().unwrap()).unwrap();
                                for (e,ch) in r.channels.iter().enumerate(){
                                    x[cv+2*e]=i128::try_from(ch.minimum_left_sats).unwrap();
                                    x[cv+2*e+1]=i128::try_from(ch.minimum_right_sats).unwrap();
                                    match mode{
                                        CapitalObjective::MinimumCapacity=>{},
                                        CapitalObjective::FixedSplitAdditional=>{
                                            x[cv+6+2*e]=i128::try_from(ch.fixed_split_topups_sats[0]).unwrap();
                                            x[cv+6+2*e+1]=i128::try_from(ch.fixed_split_topups_sats[1]).unwrap();
                                        }
                                        CapitalObjective::FreelySplitAdditional=>x[cv+6+e]=i128::try_from(ch.freely_split_extra_sats).unwrap(),
                                    }
                                }
                                let cost=match mode{
                                    CapitalObjective::MinimumCapacity=>r.minimum_total_capacity_sats,
                                    CapitalObjective::FixedSplitAdditional=>r.fixed_split_additional_sats,
                                    CapitalObjective::FreelySplitAdditional=>r.freely_split_additional_sats,
                                };
                                assert_eq!(primal_cost(&problem.model,&x).unwrap(),i128::try_from(cost).unwrap());
                                // Reducing any positive directional requirement
                                // violates a model row. This tests necessity too.
                                for j in cv..cv+6{
                                    if x[j]>0{let mut bad=x.clone();bad[j]-=1;assert!(primal_cost(&problem.model,&bad).is_err());}
                                }
                            }
                        }
                    }
                }
            }
        }
    }
}
