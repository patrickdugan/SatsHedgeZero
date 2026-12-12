"use strict";
// SHZ-AUCTION-03A: synthetic ordered-fill settlement, authenticated local replay.
// Native reference only. No Bitcoin scripts, private keys, live exchange, or funded verdict.
const K = [0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2];
const IV = [0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19];
const rr=(x,n)=>(x>>>n)|(x<<(32-n));
function shaASCII(s) {
  // Portable SHA-256 for ASCII-only canonical synthetic encodings; not production crypto.
  const size=Math.ceil((s.length+9)/64)*64, b=new Uint8Array(size);
  for(let i=0;i<s.length;i++){const c=s.charCodeAt(i);if(c>127)throw Error("non-ASCII");b[i]=c;}
  b[s.length]=128; const dv=new DataView(b.buffer);
  dv.setUint32(size-8,Math.floor(s.length/0x20000000));dv.setUint32(size-4,(s.length*8)>>>0);
  const h=IV.slice(), w=new Uint32Array(64);
  for(let o=0;o<size;o+=64){
    for(let j=0;j<16;j++)w[j]=dv.getUint32(o+j*4);
    for(let j=16;j<64;j++){const x=w[j-15],y=w[j-2];w[j]=(w[j-16]+(rr(x,7)^rr(x,18)^(x>>>3))+w[j-7]+(rr(y,17)^rr(y,19)^(y>>>10)))>>>0;}
    let [a,c,d,e,f,g,i,k]=h;
    for(let j=0;j<64;j++){
      const t1=(k+(rr(f,6)^rr(f,11)^rr(f,25))+((f&g)^(~f&i))+K[j]+w[j])|0;
      const t2=((rr(a,2)^rr(a,13)^rr(a,22))+((a&c)^(a&d)^(c&d)))|0;
      k=i;i=g;g=f;f=(e+t1)|0;e=d;d=c;c=a;a=(t1+t2)|0;
    }
    [a,c,d,e,f,g,i,k].forEach((v,j)=>h[j]=(h[j]+v)>>>0);
  }
  return h.map(v=>v.toString(16).padStart(8,"0")).join("");
}
const H=x=>shaASCII(JSON.stringify(x));
const leaf=(kind,i,v)=>H(["shz03/leaf/v1",kind,i,v]);
const node=(a,b)=>H(["shz03/node/v1",a,b]);
const isHash=x=>typeof x==="string"&&/^[0-9a-f]{64}$/.test(x);
const uint=(x,max=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(x)&&x>=0&&x<=max;
const check=(x,msg)=>{if(!x)throw Error(msg);};
const copy=x=>JSON.parse(JSON.stringify(x));
const width=n=>2**Math.ceil(Math.log2(Math.max(1,n)));
class Tree {
  constructor(kind,values) {
    this.kind=kind;this.n=values.length;this.w=width(this.n);this.t=new Array(2*this.w);
    for(let i=0;i<this.w;i++)this.t[this.w+i]=leaf(kind,i,i<this.n?values[i]:null);
    for(let i=this.w-1;i>0;i--)this.t[i]=node(this.t[2*i],this.t[2*i+1]);
  }
  get root(){return this.t[1];}
  path(i){check(uint(i,this.n-1),"index");let a=[];for(let j=this.w+i;j>1;j=Math.floor(j/2))a.push(this.t[j^1]);return a;}
  update(i,v){check(uint(i,this.n-1),"index");let j=this.w+i;this.t[j]=leaf(this.kind,i,v);while(j>1){j=Math.floor(j/2);this.t[j]=node(this.t[j*2],this.t[j*2+1]);}}
}
function rootFrom(kind,n,i,v,p){
  check(uint(i,n-1)&&Array.isArray(p)&&p.length===Math.log2(width(n))&&p.every(isHash),"path");
  let h=leaf(kind,i,v),j=i;
  for(const s of p){h=(j%2)?node(s,h):node(h,s);j=Math.floor(j/2);}
  return h;
}
function roundEven(n,d){
  check(d>0n,"denominator");let sign=n<0n?-1n:1n;n=n<0n?-n:n;
  let q=n/d,r=n%d;if(2n*r>d||(2n*r===d&&q%2n===1n))q++;
  return sign*q;
}
// Fill = [sequence, long id, short id, quantity, bid, ask, maturity, long margin, short margin, fee].
// Header = [account count, fill count, fee account id, clearing price, oracle price, maturity].
function fillPayout(h,f,index){
  check(Array.isArray(f)&&f.length===10&&f.every(v=>uint(v)),"fill encoding");
  const [n,m,feeId,p0,pt,expiry]=h;
  const [seq,l,s,q,bid,ask,mat,lm,sm,fee]=f;
  check(seq===index&&index<m&&l<n&&s<n&&l!==s&&l!==feeId&&s!==feeId,"fill identity");
  check(q>0&&bid>=p0&&p0>=ask&&mat===expiry&&fee<=sm,"fill terms");
  let x=roundEven(BigInt(q)*100000000n*(BigInt(pt)-BigInt(p0)),BigInt(p0)*BigInt(pt));
  x=x < -BigInt(lm)?-BigInt(lm):x>BigInt(sm)?BigInt(sm):x;
  // Fee charged against short payout in this explicitly scoped toy convention.
  const lp=BigInt(lm)+x,sp=BigInt(sm)-x-BigInt(fee);
  check(lp>=0n&&sp>=0n&&lp<=BigInt(Number.MAX_SAFE_INTEGER)&&sp<=BigInt(Number.MAX_SAFE_INTEGER),"payout");
  return [[l,lm,Number(lp)],[s,sm,Number(sp)],[feeId,0,fee]];
}
function updateAccount(a,margin,payout){
  check(Array.isArray(a)&&a.length===2&&a.every(v=>uint(v))&&a[1]<=a[0],"account encoding");
  check(a[1]>=margin&&a[0]>=margin,"opening reservation");
  let next=[a[0]-margin+payout,a[1]-margin];
  check(next.every(v=>uint(v))&&next[1]<=next[0],"balance");
  return next;
}
// Account leaf [balance, unspent opening reservation budget]. Payouts never refill that budget.
function endpointCheck(st,e0,e1){
  try{
    const [n,m,fee,p0,pt,mat]=st.header;
    check(st.header.length===6&&[n,m,fee,p0,pt,mat].every(v=>uint(v))&&n>=3&&n<=65536&&m>=1&&m<=65536&&fee<n&&p0>0&&pt>0,"header");
    check([st.fillRoot,st.openRoot,st.closeRoot,st.traceRoot].every(isHash),"roots");
    return rootFrom("trace",m+1,0,[0,st.openRoot],e0)===st.traceRoot&&rootFrom("trace",m+1,m,[m,st.closeRoot],e1)===st.traceRoot;
  }catch(_){return false;}
}
// Caller supplies a trusted statement and has separately checked both endpoints.
// A valid opening showing a bad step is distinguished from unauthenticated evidence.
function classify(st,w){
  try{
    const [n,m]=st.header,i=w.i;
    check(uint(i,m-1)&&isHash(w.pre)&&isHash(w.post),"step");
    check(rootFrom("trace",m+1,i,[i,w.pre],w.prePath)===st.traceRoot,"pre");
    check(rootFrom("trace",m+1,i+1,[i+1,w.post],w.postPath)===st.traceRoot,"post");
    check(rootFrom("fills",m,i,w.fill,w.fillPath)===st.fillRoot,"fill root");
    let changes;try{changes=fillPayout(st.header,w.fill,i);}catch(_){return "invalid_committed_input";}
    check(Array.isArray(w.accounts)&&w.accounts.length===3,"openings");
    // Open each account against the SAME authenticated pre-state before classifying a semantic fault.
    for(let j=0;j<3;j++){const a=w.accounts[j];check(a.id===changes[j][0]&&rootFrom("accounts",n,a.id,a.old,a.prePath)===w.pre,"account pre");}
    let next;try{next=changes.map((c,j)=>updateAccount(w.accounts[j].old,c[1],c[2]));}catch(_){return "invalid_committed_transition";}
    // Sequential update paths are checked against the evolving root, so untouched leaves stay fixed.
    let root=w.pre;
    for(let j=0;j<3;j++){
      const a=w.accounts[j];check(rootFrom("accounts",n,a.id,a.old,a.updatePath)===root,"account update");
      root=rootFrom("accounts",n,a.id,next[j],a.updatePath);
    }
    return root===w.post?"valid":"invalid_committed_transition";
  }catch(_){return "invalid_witness";}
}
function build(header,initial,fills){
  const n=header[0],m=header[1];check(initial.length===n&&fills.length===m,"length");
  const a=copy(initial),at=new Tree("accounts",a),ft=new Tree("fills",fills);
  const states=[[0,at.root]],witness=[];
  for(let i=0;i<m;i++){
    const pre=at.root,changes=fillPayout(header,fills[i],i);
    const openings=changes.map(([id])=>({id,old:a[id].slice(),prePath:at.path(id)}));
    for(let j=0;j<3;j++){
      const [id,margin,payout]=changes[j],o=openings[j];o.updatePath=at.path(id);
      a[id]=updateAccount(a[id],margin,payout);at.update(id,a[id]);
    }
    states.push([i+1,at.root]);witness.push({i,pre,post:at.root,fill:fills[i],fillPath:ft.path(i),accounts:openings});
  }
  const tt=new Tree("trace",states),st={header,fillRoot:ft.root,openRoot:states[0][1],closeRoot:at.root,traceRoot:tt.root};
  for(const w of witness){w.prePath=tt.path(w.i);w.postPath=tt.path(w.i+1);}
  return {st,states,witness,final:a,endpoint:[tt.path(0),tt.path(m)],traceNodes:2*tt.w-1};
}
// Independent arithmetic/replay reference, using signed quotient with remainder and explicit deltas.
function reference(h,initial,fills){
  const a=copy(initial),p=BigInt(h[3]),t=BigInt(h[4]);
  for(const f of fills){
    const n=BigInt(f[3])*100000000n*t-BigInt(f[3])*100000000n*p,d=p*t;
    let q=n/d,r=n%d;if(r<0n)r=-r;
    if(r*2n>d||(r*2n===d&&q%2n!==0n))q+=n<0n?-1n:1n;
    q=q< -BigInt(f[7])?-BigInt(f[7]):q>BigInt(f[8])?BigInt(f[8]):q;
    const x=Number(q);
    a[f[1]][0]+=x;a[f[1]][1]-=f[7];
    a[f[2]][0]-=x+f[9];a[f[2]][1]-=f[8];
    a[h[2]][0]+=f[9];
  }
  return a;
}
function fixture(m,n=256){
  const h=[n,m,n-1,50000,55000,7],initial=Array.from({length:n},()=>[1000000000,1000000000]);
  const fills=Array.from({length:m},(_,i)=>{let l=(i*17)%(n-1),s=(l+1+(i*13)%(n-2))%(n-1);return [i,l,s,1+i%4,51000,49000,7,1000,1000,3];});
  return {h,initial,fills};
}
function main(){
  const tests=[];const test=(name,b)=>{check(b,name);tests.push(name);};
  test("sha_empty",shaASCII("")==="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  test("sha_abc",shaASCII("abc")==="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  test("sha_multiblock",shaASCII("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq")==="248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  test("ties_even",[-5n,-3n,-1n,1n,3n,5n].map(x=>String(roundEven(x,2n))).join(",")==="-2,-2,0,0,2,2");
  const runs=[];
  for(const m of [16,1024,8192]){
    const f=fixture(m),b=build(f.h,f.initial,f.fills);
    test("endpoints_"+m,endpointCheck(b.st,...b.endpoint));
    test("reference_"+m,JSON.stringify(b.final)===JSON.stringify(reference(f.h,f.initial,f.fills)));
    test("conservation_"+m,b.final.reduce((x,y)=>x+y[0],0)===f.initial.reduce((x,y)=>x+y[0],0));
    const chosen=m<=1024?b.witness:b.witness.filter((w)=>w.i%128===0||w.i===m-1);
    test("local_replay_"+m,chosen.every(w=>classify(b.st,w)==="valid"));
    const sizes=chosen.map(w=>JSON.stringify(w).length);
    runs.push({fills:m,accounts:f.h[0],verified_transitions:chosen.length,trace_depth:Math.log2(width(m+1)),account_depth:Math.log2(width(f.h[0])),min_witness_json_bytes:Math.min(...sizes),max_witness_json_bytes:Math.max(...sizes),mean_witness_json_bytes:sizes.reduce((a,b)=>a+b,0)/sizes.length,trace_hash_bytes_full_tree:b.traceNodes*32,fill_manifest_json_bytes:JSON.stringify(f.fills).length,statement:b.st});
    if(m!==16)continue;
    const w=b.witness[0];
    for(const [name,edit] of [
      ["bad_fill_opening",v=>v.fill[3]++],["wrong_index",v=>v.i++],
      ["bad_pre_root",v=>v.pre="0".repeat(64)],["bad_post_root",v=>v.post="0".repeat(64)],
      ["account_old",v=>v.accounts[0].old[0]++],["account_id",v=>v.accounts[0].id++],
      ["path_length",v=>v.accounts[0].updatePath.pop()],["path_order",v=>v.accounts[0].prePath.reverse()],
      ["missing_account",v=>v.accounts.pop()],["wrong_fill_path",v=>v.fillPath[0]="0".repeat(64)]
    ]){
      const x=copy(w);edit(x);test(name,classify(b.st,x)==="invalid_witness");
    }
    test("wrong_endpoint",!endpointCheck({...b.st,closeRoot:"0".repeat(64)},...b.endpoint));
    // Commit a different transition, then provide honest authenticated pre-state evidence.
    const bad=copy(b.states);bad[1][1]="0".repeat(64);const bt=new Tree("trace",bad);
    const ww={...copy(w),post:bad[1][1],prePath:bt.path(0),postPath:bt.path(1)};
    const bst={...b.st,traceRoot:bt.root};
    test("committed_wrong_post_with_valid_openings",endpointCheck(bst,bt.path(0),bt.path(m))&&classify(bst,ww)==="invalid_committed_transition");
    const ff=copy(f.fills);ff[0][6]++;
    const ft=new Tree("fills",ff);
    test("committed_wrong_maturity",classify({...b.st,fillRoot:ft.root},{...copy(w),fill:ff[0],fillPath:ft.path(0)})==="invalid_committed_input");
    const aa=copy(f.initial);aa[w.accounts[0].id]=[1000000000,0];
    const at=new Tree("accounts",aa), ss=copy(b.states);ss[0][1]=at.root;const tr=new Tree("trace",ss);
    const ow=copy(w);ow.pre=at.root;ow.prePath=tr.path(0);ow.postPath=tr.path(1);
    for(const o of ow.accounts){o.old=aa[o.id];o.prePath=at.path(o.id);}
    test("committed_reservation_failure",classify({...b.st,openRoot:at.root,traceRoot:tr.root},ow)==="invalid_committed_transition");
  }
  return {schema:"shz-auction-03a/native-pilot/v1",synthetic_only:true,production_ready:false,funded_verdict_binding:false,global_auction_validity:false,full_setup_cost_measured:false,whir_equivalence_proved:false,paid_cloud_resources:0,tests_passed:tests.length,tests,runs};
}
if(typeof module!=="undefined"&&typeof require!=="undefined"&&require.main===module)console.log(JSON.stringify(main(),null,2));
