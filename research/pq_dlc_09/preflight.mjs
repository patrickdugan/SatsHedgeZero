// PQ-DLC-09. No signing, network or key material. Node.js >=18.
import {readFileSync} from 'node:fs';
function check(condition,message){if(!condition)throw new Error(message);}

function cdf(t,mean,jobs){
  check(Number.isFinite(t)&&t>=0&&Number.isFinite(mean)&&mean>0&&[1,2].includes(jobs),"invalid model parameters");
  const x=t/mean;if(x>750)return 1;
  return Math.max(0,Math.min(1,-Math.expm1(-x)-(jobs===2?x*Math.exp(-x):0)));
}

function quantile(mean,jobs,p){
  check(Number.isFinite(p)&&p>0&&p<1,"invalid quantile");
  let lo=0,hi=mean*jobs;
  while(cdf(hi,mean,jobs)<p)hi*=2;
  for(let i=0;i<80;i++){const m=(lo+hi)/2;if(cdf(m,mean,jobs)<p)lo=m;else hi=m;}
  return hi;
}

function eligible(e){
  // Metadata preflight only. These booleans are not proof and confer no signing authority.
  if(!e||typeof e!=="object")return false;
  return typeof e.commit==="string"&&/^[0-9a-f]{40}$/.test(e.commit)&&e.commit!=="0".repeat(40)
    &&typeof e.license==="string"&&e.license.trim().length>0
    &&["regtest"].includes(e.network)&&e.networkactive===false&&e.peers===0
    &&e.synthetic_only===true&&e.production_enabled===false
    &&e.exact_script_and_witness_vectors===true&&e.independent_parser===true
    &&e.single_disclosure_fence===true&&e.private_preparation===true
    &&e.consensus_and_policy_separated===true&&e.security_review_recorded===true;
}

function analyze(input){
  check(input.schema_version==="shz-pq-dlc-08/canonical-receipt/v1","unexpected baseline schema");
  const s=input.summary;
  check(s.track_b_target80_jobs_total===20&&s.track_b_target80_mined===15&&s.track_b_target80_right_censored===5&&s.track_b_double_disclosures===0,"unexpected baseline counts");
  const names=Object.keys(s.track_b_configs).sort();
  check(names.length===4&&s.track_b_target88_bounded_probes.length===4,"unexpected baseline layouts");
  const rows=[];
  for(const name of names){
    const a=s.track_b_configs[name], b=s.track_b_target88_bounded_probes.filter(x=>x.config===name);
    check(b.length===1,"missing or duplicate target88 config");
    for(const [bits,mean,kind] of [[80,a.gpu_prep_mle_mean_seconds,"censored MLE from prior live trials"],[88,b[0].projected_mean_hours*3600,"prior bounded-probe projection"]]){
      check(Number.isFinite(mean)&&mean>0,"invalid baseline mean");
      const p99=quantile(mean,2,.99);
      rows.push({layout:name,bits,baseline_kind:kind,baseline_mean_s:mean,
        p99_two_serial_s:p99,speedup_required_p99_two_within_7200s:p99/7200,
        speedup_required_p99_two_within_600s:p99/600,
        scenarios:[1,4,10,20,28,100].map(speedup=>({speedup,mean_one_s:mean/speedup,p99_two_serial_s:p99/speedup,p_two_ready_in_7200s:cdf(7200,mean/speedup,2),p_two_ready_in_600s:cdf(600,mean/speedup,2)}))});
    }
  }
  const authorClaims=[
    {label:"SegWit80 HASH160 L40S",baseline_s:2.21,reported_s:.079,comparison:"author reports matching hardware, baseline build may differ"},
    {label:"SegWit80 HASH256 L40S",baseline_s:2.21,reported_s:.109,comparison:"different commitment mode; arithmetic only"},
    {label:"Legacy144 vs 140 L40S",baseline_s:29.5*60,reported_s:3.34,comparison:"different security levels; expected baseline vs reported mean"},
    {label:"Legacy151 vs 148",baseline_s:40.8*3600,reported_s:6.75,comparison:"different GPUs and security levels"}
  ].map(r=>({...r,arithmetic_ratio:r.baseline_s/r.reported_s,evidence:"author-reported, not independently reproduced"}));
  return {schema:"shz-pq-dlc-09/preflight/v1",baseline_commit:"056bab853c01c51de8dbbffc9773f6bd8dd2ba83",source_status:"BLOCKED_NO_VERIFIED_ROVIK_SOURCE",rovik_signatures_generated:0,rovik_regtest_spends:0,gpu_jobs:0,production_enabled:false,author_claims:authorClaims,scope:"Conditional IID exponential search, two serial independent jobs; excludes oracle, signing assembly, policy, confirmation, and resource contention. Speedups are sensitivity scenarios, not measured or inferred Rovik DLC performance.",rows};
}

function tests(input){
  let n=0;
  function t(condition,name){check(condition,name);n++;}
  function throws(fn){try{fn();return false;}catch{return true;}}
  t(cdf(0,2,1)===0&&cdf(0,2,2)===0,"zero time");
  t(Math.abs(cdf(2,2,1)-(1-Math.exp(-1)))<1e-15,"one-job CDF");
  t(Math.abs(cdf(2,2,2)-(1-2*Math.exp(-1)))<1e-15,"two-job CDF");
  t(Math.abs(quantile(1,2,.99)-6.6383520679938)<1e-10,"p99 factor");
  t(Math.abs(quantile(3,1,.99)-3*Math.log(100))<1e-12,"p99 one");
  t(cdf(100,10,2)>cdf(50,10,2),"monotonic time");
  t(cdf(100,5,2)>cdf(100,10,2),"monotonic rate");
  t(throws(()=>cdf(-1,1,2))&&throws(()=>cdf(1,0,2))&&throws(()=>cdf(1,1,3))&&throws(()=>quantile(1,1,1)),"invalid parameters");
  const r=analyze(input);
  t(r.rows.length===8&&r.rows.every(x=>x.scenarios.length===6),"full matrix");
  t(r.rows.every(x=>Math.abs(cdf(7200,x.baseline_mean_s/x.speedup_required_p99_two_within_7200s,2)-.99)<1e-12),"threshold replay");
  t(r.rows.every(x=>x.scenarios.every(y=>y.p_two_ready_in_7200s>=y.p_two_ready_in_600s)),"deadline monotonic");
  t(r.rows.filter(x=>x.bits===88).every(x=>x.baseline_kind.includes("projection")),"projection label");
  t(r.author_claims.every(x=>x.evidence.includes("not independently")),"claim provenance");
  t(r.production_enabled===false&&r.rovik_regtest_spends===0&&r.gpu_jobs===0,"no fabricated execution");
  t(throws(()=>analyze({...input,schema_version:"wrong"})),"reject wrong receipt");
  const good={commit:"a".repeat(40),license:"fixture-only",network:"regtest",networkactive:false,peers:0,synthetic_only:true,production_enabled:false,exact_script_and_witness_vectors:true,independent_parser:true,single_disclosure_fence:true,private_preparation:true,consensus_and_policy_separated:true,security_review_recorded:true};
  t(eligible(good),"synthetic metadata positive control");
  for(const key of Object.keys(good)){const v={...good};delete v[key];t(!eligible(v),"missing "+key);}
  for(const [key,value] of [["commit","0".repeat(40)],["license"," "],["network","mainnet"],["networkactive",true],["peers",1],["synthetic_only",false],["production_enabled",true],["single_disclosure_fence",false],["private_preparation",false],["security_review_recorded",false]])t(!eligible({...good,[key]:value}),"reject "+key);
  return n;
}

const input=JSON.parse(readFileSync(process.argv[2]||new URL('../pq_dlc_08/receipt.json',import.meta.url),'utf8'));
const report=analyze(input);
report.self_checks_passed=tests(input);
console.log(JSON.stringify(report,null,2));
