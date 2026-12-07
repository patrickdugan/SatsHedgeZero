// Deterministic toy exposure and batch-size audit; no Bitcoin keys or signing.
import {readFileSync} from 'node:fs';
function run(input){
 let checks=0;const assert=(b,m)=>{if(!b)throw Error(m);checks++;};
 function C(n,k){if(k<0||k>n)return 0n;k=Math.min(k,n-k);let r=1n;for(let j=1;j<=k;j++)r=r*BigInt(n-k+j)/BigInt(j);return r;}
 function frac(a,b){return Number(a)/Number(b);}
 function distribution(n,h){
  // Independent uniform h-subset of a fixed linear chain, or independent random chain placement.
  const den=C(n,h);let counts=[],sum=0n,weighted=0n;
  for(let k=h;k<=n;k++){let ct=C(k-1,h-1);counts.push([k,ct.toString()]);sum+=ct;weighted+=BigInt(k)*ct;}
  assert(sum===den,"normalized distribution");assert(weighted*BigInt(h+1)===den*BigInt(h*(n+1)),"exact mean");
  return {n,h,sample_space:den.toString(),expected_recoverable:frac(weighted,den),expected_extra:frac(weighted,den)-h,p_no_extra:frac(1n,den),p_at_least_90_percent:frac(counts.filter(([k])=>10*k>=9*n).reduce((a,[,v])=>a+BigInt(v),0n),den),counts};
 }
 function enumerate(n,h){
  let hist=Array(n+1).fill(0n);
  function go(a,left){if(!left){hist[n-a[0]]++;return;}for(let i=a.length?a[a.length-1]+1:0;i<=n-left;i++)go([...a,i],left-1);}
  go([],h);return hist;
 }
 for(let n=2;n<=12;n++)for(let h=1;h<=n;h++){let d=distribution(n,h),e=enumerate(n,h);assert(d.counts.every(([k,v])=>e[k]===BigInt(v)),"enumeration");}
 function pick(n,c,gates){
  const p=Array.from({length:n},(_,i)=>i),tags=[];
  for(let i=0;i<gates.length;i++){
   let at=p.indexOf(gates[i]);if(at<0)return null;p.splice(at,1);
   if(i<c){if(at+i>=p.length)return null;let t=p.splice(at+i,1)[0];if(gates.slice(i+1).includes(t))return null;tags.push(t);}
  }return tags;
 }
 const fac=n=>{let p=1;for(let i=2;i<=n;i++)p*=i;return p;};
 function arrangements(n,h,c,gates,tags){
  const memo=new Map();
  function go(goneG,goneT){let i=goneG.length;if(i===c)return fac(h-c);
   let key=goneG.slice().sort((a,b)=>a-b).join(",")+"|"+goneT.slice().sort((a,b)=>a-b).join(",");if(memo.has(key))return memo.get(key);
   let sum=0;const gone=new Set([...goneG,...goneT]);
   for(let g of gates){if(goneG.includes(g))continue;let p=g+1,skip=i;while(p<n&&(gone.has(p)||skip)){if(!gone.has(p))skip--;p++;}if(p<n&&tags.includes(p)&&!goneT.includes(p))sum+=go([...goneG,g],[...goneT,p]);}
   memo.set(key,sum);return sum;
  }return go([],[]);
 }
 function sample(n,h,c,seed,goal=2000){
  // Uniform partial Fisher-Yates; rejection conditions mirror the pinned source.
  let state=seed>>>0;
  function next(){state=(state+0x6D2B79F5)>>>0;let t=state;t=Math.imul(t^(t>>>15),t|1);t^=t+Math.imul(t^(t>>>7),t|61);return (t^(t>>>14))>>>0;}
  function below(k){let limit=Math.floor(4294967296/k)*k,v;do{v=next();}while(v>=limit);return v%k;}
  let draws=0,valid=0,accepted=0,extraF=0,extraR=0,totalF=0,totalR=0,zeroF=0,zeroR=0;
  while(accepted<goal&&draws<goal*500){
   draws++;let p=Array.from({length:n},(_,i)=>i);
   for(let i=0;i<h;i++){let j=i+below(n-i);[p[i],p[j]]=[p[j],p[i]];}
   let g=p.slice(0,h),t=pick(n,c,g);if(!t)continue;valid++;
   if(arrangements(n,h,c,g,t)>fac(h-c))continue;
   accepted++;let f=n-Math.min(...g),r=Math.max(...g)+1;assert(f>=h&&r>=h,"closure contains shown entries");
   totalF+=f;totalR+=r;extraF+=f>h;extraR+=r>h;zeroF+=f===h;zeroR+=r===h;
  }
  assert(accepted===goal,"sample cap");assert(extraF+zeroF===goal&&extraR+zeroR===goal,"partition");
  return {n,h,c,seed,draws,valid,accepted,cutoff:fac(h-c),retention:accepted/valid,forward:{mean_recoverable:totalF/accepted,extra_exposure_count:extraF,zero_extra_count:zeroF},reverse:{mean_recoverable:totalR/accepted,extra_exposure_count:extraR,zero_extra_count:zeroR}};
 }
 const configs=[[79,9,4],[42,9,4],[40,7,6],[31,9,4],[51,9,4]];
 const exposure=configs.map(([n,h,c],i)=>({uniform_subset:distribution(n,h),pinned_same_order:sample(n,h,c,20261208+i)}));
 // The hypothetical chain maps one revealed full opening to the next full opening.
 // No real openings or transactions are generated; this is a disclosure abstraction only.
 const batches=[];
 for(const [v,t,m,budget] of [["standalone",80,1,7200],["standalone",80,28,7200],["direct",80,1,7200],["direct",80,28,7200],["direct",88,28,7200]]){
   let a=input.results[v][t].by_mean_budget[m][budget];assert(!!a,"prior budget row");
   const inc=v==="standalone"?31:43;
   const rows=[1,2,3,4,8,16,32].map(k=>({payouts:k,upper_vbytes:a.upper_vbytes+(k-1)*inc,upper_vbytes_per_payout:(a.upper_vbytes+(k-1)*inc)/k}));
   assert(rows.every((r,i)=>!i||r.upper_vbytes_per_payout<rows[i-1].upper_vbytes_per_payout),"amortization");
   batches.push({layout:v,bits:t,hypothetical_rate_multiplier:m,base_upper_vbytes:a.upper_vbytes,extra_output_bytes:inc,rows,first_under_500:rows.find(r=>r.upper_vbytes_per_payout<500)});
 }
 return {schema:"shz-pq-dlc-11/pool-compression/v1",source_commit:"944bc932151ea61bfd4774b6855a36a2b96b62bb",parent:"b61ec757468e62b8a633581759e7559dd04ca953",status:"REJECT_OPENING_CHAIN_INHERITED_PROOF__BATCHING_MODEL_ONLY",scope:"Synthetic combinatorics only. Opening chain assumes full valid openings derivable forward; no attack, actual opening, new signer, script, GPU, Core or Lean execution. Uniform subset analytic model and fixed pool-order retained-assignment Monte Carlo are separate. Batching assumes one input, same output type, same fixed nonce output and no output-count CompactSize boundary; conditional size arithmetic only.",exposure,entropy_examples:[40,42,79].map(n=>({n,full_pool_bits:160*n,uniform_lossless_fixed_length_16B_per_entry_log2_success_upper:-32*n})),batches,checks_passed:checks};
}
const input=JSON.parse(readFileSync(process.argv[2]||new URL('../pq_dlc_10/receipt.json',import.meta.url),'utf8'));
console.log(JSON.stringify(run(input),null,2));
