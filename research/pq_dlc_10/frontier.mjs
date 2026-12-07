// Node.js 18+; deterministic exact-integer parameter screening only.
import {readFileSync} from 'node:fs';
function run(prior){
const Q=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n,P=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const qp=Array.from({length:12},(_,i)=>Q**BigInt(i));
const fac=Array.from({length:11},(_,i)=>{let r=1n;for(let j=2;j<=i;j++)r*=BigInt(j);return r;});
let checks=0;
function assert(x,msg){if(!x)throw Error(msg);checks++;}
function min(a,b){return a<b?a:b;}
function der(l,limit=Q){const lo=l===1?1n:1n<<BigInt(8*l-9),hi=min((1n<<BigInt(8*l-1))-1n,limit-1n);return hi<lo?0n:hi-lo+1n;}
function delta(l){let a=0n,b=0n;for(let i=1;i<=33;i++)for(let j=1;j<=33;j++)if(i+j<=l-7){a+=der(i)*der(j);b+=der(i,P-Q)*der(j);}let e=l-40;return 4n*(e>=1?(1n<<BigInt(8*e-1))-1n:0n)*Q+256n*(16n*a+48n*b);}
const d={},s={},e={},rad={};for(let l=45;l<=59;l++){rad[l]=(1n<<BigInt(8*(l-28)-1))-1n;let low=1n<<BigInt(8*(l-28)-9);d[l]=4n*rad[l];s[l]=4n*(rad[l]-low+1n);e[l]=delta(l);}
function factors(n,h,c){return Array.from({length:h},(_,i)=>i<c?n-3*(i+1)+2:n-c-i);}
function weight(n,h,c){return factors(n,h,c).reduce((a,b)=>a*BigInt(b),1n);}
function bit(x){const k=Math.max(0,x.toString(2).length-53);return Math.log2(Number(x>>BigInt(k)))+k;}
function terms(L){const h=L.length;let dp=1n,sp=1n,ex=0n;for(let i=0;i<h;i++){ex+=(fac[h]/fac[h-i-1])*dp*e[L[i]]*qp[h-i-1];dp*=d[L[i]];sp*=s[L[i]];}return {dp:dp*Q,sp,ex};}
function metrics(n,h,c,L){const t=terms(L),alpha=fac[h-c]*t.dp+t.ex;return {alpha,success:weight(n,h,c)*t.sp*qp[10-h],security:bit(qp[h+1])-bit(alpha),work:bit(qp[h])-bit(weight(n,h,c)*t.sp)};}
function numBytes(v){return v<=16?1:1+Math.ceil((Math.floor(Math.log2(v))+2)/8);}
function scriptBase(n,h,c){let below=[];for(let i=h-1;i>=0;i--){if(i<c)below.push("tag"+i);for(let x of ["T","A","opening","B","index"])below.push(x+i);}let pool=n,top=0,z=21*n;const depth=x=>top+pool+below.length-1-below.indexOf(x);const remove=x=>below.splice(below.indexOf(x),1);for(let i=0;i<h;i++){z+=numBytes(depth("index"+i))+1;if(i>=c)remove("index"+i);z++;pool--;top=1;z+=numBytes(depth("opening"+i))+3;top=0;if(i<c){z+=numBytes(depth("index"+i))+1;remove("index"+i);if(i)z+=numBytes(i)+1;z++;pool--;top=1;z+=numBytes(depth("tag"+i))+3;remove("tag"+i);top=0;}}return z+Math.ceil(pool/2)+15*h+35;}
const variants={standalone:{go:0,gb:0,base:125,tail:[]},direct:{go:2,gb:35,base:137,tail:[32,1]},direct_maturity:{go:4,gb:41,base:137,tail:[32,1]},recovery:{go:7,gb:73,base:137,tail:[32,1,0]},recovery_maturity:{go:11,gb:85,base:137,tail:[32,1,0]}};
const vi=x=>x<253?1:3;
function resources(n,h,c,L,v){let script=scriptBase(n,h,c),ops=16*h+6*c+Math.ceil((n-h-c)/2)+Number(c===0);const a=variants[v];if(v!=="standalone"){script+=21*n+40+numBytes(1000000)+a.gb;ops+=6+a.go;}let items=[73,...a.tail];for(let i=0;i<h;i++){if(i<c)items.push(32);items.push(L[i],33,60,33,1);}let witness=2+vi(items.length+1)+items.reduce((a,x)=>a+vi(x)+x,0)+vi(script)+script;return {script,ops,items:items.length+1,vb:Math.ceil((4*a.base+witness)/4),weight:4*a.base+witness,standard:ops<=201&&script<=3600&&items.length<=100};}
function packing(n,m){let r=rad[m];return 4n*BigInt(n)*(r+1n)<Q&&(((Q-1n)/2n-r)-(r+1n)+1n)/BigInt(n)-2n*r-1n>=(1n<<200n);}
const published=[56,...Array(8).fill(59)],p=metrics(79,9,4,published),pres=resources(79,9,4,published,"standalone");
assert(pres.script===1985&&pres.ops===201,"published script bytes/ops");
assert(Math.abs(p.security-80.093109)<1e-5,"published security");
assert(Math.abs(bit(qp[10])-bit(p.success)-p.work)<1e-10,"common denominator");
const priorKeys={direct:"pq_dlc_06_compressed_direct",direct_maturity:"pq_dlc_06_compressed_direct_maturity",recovery:"pq_dlc_06_compressed_imm_rec_6a",recovery_maturity:"pq_dlc_06_compressed_imm_rec_6a_maturity"};
const baseline={standalone:{}};
for(const b of [80,88]){let L=[b===80?56:55,...Array(8).fill(59)],m=metrics(79,9,4,L),r=resources(79,9,4,L,"standalone");baseline.standalone[b]={n:79,h:9,c:4,L,security:m.security,log2_work:m.work,...r};}
for(const [v,key] of Object.entries(priorKeys)){baseline[v]={};for(const b of [80,88]){let a=prior[key][b],L=a.lengths,m=metrics(a.n,a.h,a.c,L),r=resources(a.n,a.h,a.c,L,v);assert(Math.abs(m.security-a.classical_single_target_forgery_bits)<1e-5,v+" security "+b);assert(Math.abs(m.work-a.optimistic_log2_trials)<1e-5,v+" work "+b);assert(r.script===a.compiled_script.compiled_bytes&&r.ops===a.compiled_script.compiled_ops&&r.items===a.compiled_script.max_witness_items_including_script,v+" resources "+b);baseline[v][b]={n:a.n,h:a.h,c:a.c,L,security:m.security,log2_work:m.work,...r};}}
const targets=[80,88,96],best={};for(const v of Object.keys(variants)){best[v]={};for(const b of targets)best[v][b]=new Map();}
let profiles=0,screened=0,retainedProfiles=0;
for(let h=1;h<=10;h++){
 const low=h<=4?45:h<=7?50:54;
 const maps=Array.from({length:h+1},()=>new Map());
 function visit(L,start){
   if(L.length<h){for(let l=start;l<=59;l++)visit([...L,l],l);return;}
   profiles++;const t=terms(L),sum=L.reduce((a,b)=>a+b,0),max=L[h-1],k=sum+":"+max;
   for(let c=1;c<=h;c++){const alpha=fac[h-c]*t.dp+t.ex;if(alpha*(1n<<80n)>qp[h+1])continue;const old=maps[c].get(k);if(!old||alpha<old.alpha)maps[c].set(k,{L,sum,max,alpha,sp:t.sp});}
 }
 visit([],low);
 for(let c=1;c<=h;c++){
  retainedProfiles+=maps[c].size;
  for(let n=h+c;n<=127;n++){
   if(factors(n,h,c).some(x=>x<=0))continue;
   const W=weight(n,h,c),scale=W*qp[10-h];
   for(const a of maps[c].values()){
    if(!packing(n,a.max))continue;
    const accepted=targets.filter(b=>a.alpha*(1n<<BigInt(b))<=qp[h+1]);if(!accepted.length)continue;
    const success=scale*a.sp;
    for(const v of Object.keys(variants)){
     const r=resources(n,h,c,a.L,v);if(!r.standard)continue;
     screened++;
     for(const b of accepted){const map=best[v][b],old=map.get(r.vb);if(!old||success>old.success)map.set(r.vb,{n,h,c,L:a.L,alpha:a.alpha,success,...r});}
    }
   }
  }
 }
}
function row(a){return {n:a.n,h:a.h,c:a.c,L:a.L,security_bits:bit(qp[a.h+1])-bit(a.alpha),log2_work:bit(qp[10])-bit(a.success),upper_vbytes:a.vb,script_bytes:a.script,ops:a.ops,witness_items:a.items,mean_s_at_500M:2**(bit(qp[10])-bit(a.success))/5e8};}
const budgets=[1,60,600,7200,86400],results={};
for(const v of Object.keys(best)){
 results[v]={};
 for(const b of targets){
  let front=[],top=0n;for(const a of [...best[v][b].values()].sort((x,y)=>x.vb-y.vb)){if(a.success>top){front.push(a);top=a.success;}}
  assert(front.length>0,v+" nonempty "+b);
  assert(front.every((a,i)=>!i||(a.vb>front[i-1].vb&&a.success>front[i-1].success)),v+" strict frontier "+b);
  assert(front.every(a=>a.alpha*(1n<<BigInt(b))<=qp[a.h+1]&&a.standard&&packing(a.n,a.L[a.h-1])),v+" security and resource gates "+b);
  const byBudget={};
  for(const mult of [1,28]){byBudget[mult]={};for(const secs of budgets){const candidate=front.find(a=>a.success*BigInt(mult)*500000000n*BigInt(secs)>=qp[10]);byBudget[mult][secs]=candidate?row(candidate):null;}}
  results[v][b]={frontier_count:front.length,minimum_size_any_work:row(front[0]),fastest:row(front[front.length-1]),by_mean_budget:byBudget,frontier:front.map(a=>{let r=row(a);return [r.upper_vbytes,r.log2_work,r.security_bits,r.n,r.h,r.c,r.L,r.script_bytes,r.ops];})};
 }
}
return {schema:"shz-pq-dlc-10/minimum-weight/v1",scope:"Pinned Espresso one-disclosure algebra, exact BigInt security and work comparisons. Optimistic f=1; fixed hypothetical candidate rate 500M/s; 28x scenario not measured or portable. Script/witness sizes modeled upper bounds, not serialized transactions or Core policy tests. No new signer or production deployment.",upstream_commit:"944bc932151ea61bfd4774b6855a36a2b96b62bb",domain:{h:[1,10],c:"1..h",n:"h+c..127",lengths:"nondecreasing; 45..59 for h<=4; 50..59 for 5<=h<=7; 54..59 for h>=8",cutoff:"(h-c)!",targets,profiles,retainedProfiles,screened_variant_profile_layouts:screened,baseline_crosscheck:"published standalone and eight prior DLC parameter/resource rows",frontier_columns:["upper_vbytes","log2_expected_trials_f1","classical_security_bits","n","h","c","lengths","script_bytes","ops"]},baseline,results,checks_passed:checks};
}
const input=JSON.parse(readFileSync(process.argv[2]||new URL('../pq_dlc_07/receipts/track_c_frontier_and_review.json',import.meta.url),'utf8'));
console.log(JSON.stringify(run(input.frontier_by_variant_and_classical_bits),null,2));
