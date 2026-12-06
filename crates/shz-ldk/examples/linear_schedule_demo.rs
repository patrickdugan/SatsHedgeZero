//! Model export and exact witness verification for the synthetic two-round ring.
use shz_ldk::temporal_liquidity::{
    EpochLiquidityPolicy,LiquidityChannel,LiquidityEpoch,LiquidityTrace,MoveKind,RoutedMove,
    cycle_decomposition::decompose_channel_drift,
    linear_scheduling::{LinearScheduleCertificate,build_linear_schedule_model,verify_linear_schedule},
    periodic::CapitalObjective,split_scheduling::SplitSchedulePolicy,
};

fn main()->Result<(),Box<dyn std::error::Error>>{
    let args:Vec<_>=std::env::args().skip(1).collect();
    if args.len()<2 || args.len()>3 {
        return Err("usage: linear_schedule_demo <model|verify> <round-sats> [certificate.json]".into());
    }
    let n:u64=args[1].parse()?;
    if n==0||n>u64::MAX/2{return Err("round amount outside 1..=u64::MAX/2".into());}
    let channels:Vec<_>=[("ab","a","b"),("bc","b","c"),("ca","c","a")].into_iter()
        .map(|(id,l,r)|LiquidityChannel{id:id.into(),domain:"demo".into(),left_node:l.into(),right_node:r.into(),
            left_sats:1,right_sats:0,forward_unit_cost:1,reverse_unit_cost:2}).collect();
    let mut epochs:Vec<_>=(0..4).map(|id|LiquidityEpoch{id,moves:vec![]}).collect();
    for t in [0usize,2]{
        for ch in &channels{
            epochs[t].moves.push(RoutedMove{id:format!("p-{t}-{}",ch.id),kind:MoveKind::Payment,domain:"demo".into(),
                from:ch.left_node.clone(),to:ch.right_node.clone(),sats:n,path:vec![ch.id.clone()]});
        }
    }
    let trace=LiquidityTrace{policy:EpochLiquidityPolicy::GrossReserved,repetitions:1,channels,epochs};
    let hash=trace.trace_hash()?;
    let d=decompose_channel_drift(&trace,&hash)?;
    let p=SplitSchedulePolicy{epoch_ids:vec![1,3],quantum_sats:1,capital_objective:CapitalObjective::MinimumCapacity};
    match args[0].as_str(){
        "model" if args.len()==2=>{
            println!("{}",serde_json::to_string(&build_linear_schedule_model(&trace,&hash,&d,&p)?)?);
        }
        "verify" if args.len()==3=>{
            let c:LinearScheduleCertificate=serde_json::from_str(&std::fs::read_to_string(&args[2])?)?;
            let r=verify_linear_schedule(&trace,&hash,&d,&p,&c)?;
            println!("{}",serde_json::to_string_pretty(&r)?);
        }
        _=>return Err("invalid command or arity".into()),
    }
    Ok(())
}
