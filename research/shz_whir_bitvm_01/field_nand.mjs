// Research-only NAND circuit lowering. Inputs are 31-bit LE canonical KoalaBear words; callers must AND canonical checks into acceptance. Extension X^5+X^2-1. No complete verifier or garbling claim.
class Circuit {
  constructor(){this.gates=[];this.inputs=0;this.sealed=false}
  input(n){if(this.sealed)throw Error("inputs must precede gates");return Array.from({length:n},()=>this.inputs++)}
  nand(a,b){this.sealed=true;this.gates.push([a,b]);return this.inputs+this.gates.length-1}
  not(a){return this.nand(a,a)}
  and(a,b){return this.not(this.nand(a,b))}
  or(a,b){return this.nand(this.not(a),this.not(b))}
  xor(a,b){const t=this.nand(a,b);return this.nand(this.nand(a,t),this.nand(b,t))}
  mux(s,a,b){return this.nand(this.nand(s,a),this.nand(this.not(s),b))}
  constants(w){this.one=this.nand(w,this.not(w));this.zero=this.not(this.one)}
  bits(n,width){return Array.from({length:width},(_,i)=>((BigInt(n)>>BigInt(i))&1n)?this.one:this.zero)}
  add(a,b,carry=this.zero){if(a.length!==b.length)throw Error("width");const out=[];for(let i=0;i<a.length;i++){const x=this.xor(a[i],b[i]);out.push(this.xor(x,carry));carry=this.or(this.and(a[i],b[i]),this.and(x,carry))}return [out,carry]}
  sub(a,b){return this.add(a,b.map(x=>this.not(x)),this.one)}
  lt(a,b){return this.not(this.sub(a,b)[1])}
  select(s,a,b){return a.map((x,i)=>this.mux(s,x,b[i]))}
  eq(a,b){if(a.length!==b.length)throw Error("width");return a.reduce((s,x,i)=>this.and(s,this.not(this.xor(x,b[i]))),this.one)}
  canonical(a){return this.lt(a,this.bits(2130706433n,31))}
  fadd(a,b){const [lo,hi]=this.add(a,b);const sum=[...lo,hi];const [d,noBorrow]=this.sub(sum,this.bits(2130706433n,32));return this.select(noBorrow,d,sum).slice(0,31)}
  fneg(a){const [d]=this.sub(this.bits(2130706433n,31),a);return this.select(this.eq(a,this.bits(0,31)),a,d)}
  fsub(a,b){return this.fadd(a,this.fneg(b))}
  fmul(a,b){let acc=this.bits(0,31),x=a;for(let i=0;i<31;i++){acc=this.fadd(acc,x.map(w=>this.and(w,b[i])));if(i!==30)x=this.fadd(x,x)}return acc}
  extMul(a,b){const t=Array.from({length:9},()=>this.bits(0,31));for(let i=0;i<5;i++)for(let j=0;j<5;j++)t[i+j]=this.fadd(t[i+j],this.fmul(a[i],b[j]));for(let k=8;k>=5;k--){t[k-5]=this.fadd(t[k-5],t[k]);t[k-3]=this.fsub(t[k-3],t[k])}return t.slice(0,5)}
  run(input){if(input.length!==this.inputs||input.some(x=>x!==0&&x!==1))throw Error("bad input");const w=new Uint8Array(this.inputs+this.gates.length);w.set(input);for(let i=0;i<this.gates.length;i++){const [a,b]=this.gates[i];w[this.inputs+i]=1-(w[a]&w[b])}return w}
}

function bitValues(n,width=31){return Array.from({length:width},(_,i)=>Number((BigInt(n)>>BigInt(i))&1n))}

function value(w,ids){return ids.reduce((n,id,i)=>n+(BigInt(w[id])<<BigInt(i)),0n)}

function selftest(){const p=2130706433n;const c=new Circuit();const a=c.input(31),b=c.input(31);c.constants(a[0]);const ok=c.and(c.canonical(a),c.canonical(b));const add=c.fadd(a,b),sub=c.fsub(a,b),mul=c.fmul(a,b);let cases=0;const vals=[0n,1n,2n,17n,p/2n,p-2n,p-1n];for(const x of vals)for(const y of vals){const w=c.run([...bitValues(x),...bitValues(y)]);if(!w[ok]||value(w,add)!==(x+y)%p||value(w,sub)!==(x-y+p)%p||value(w,mul)!==x*y%p)throw Error("field mismatch");cases++}for(const x of [p,p+1n,(1n<<31n)-1n]){const w=c.run([...bitValues(x),...bitValues(1n)]);if(w[ok])throw Error("noncanonical accepted");cases++}const e=new Circuit();const ea=Array.from({length:5},()=>e.input(31)),eb=Array.from({length:5},()=>e.input(31));e.constants(ea[0][0]);const out=e.extMul(ea,eb);const av=[p-1n,2n,3n,4n,5n],bv=[6n,7n,8n,9n,p-2n];const t=Array(9).fill(0n);for(let i=0;i<5;i++)for(let j=0;j<5;j++)t[i+j]=(t[i+j]+av[i]*bv[j])%p;for(let k=8;k>=5;k--){t[k-5]=(t[k-5]+t[k])%p;t[k-3]=(t[k-3]-t[k]+p)%p}const w=e.run([...av.flatMap(x=>bitValues(x)),...bv.flatMap(x=>bitValues(x))]);if(out.some((ids,i)=>value(w,ids)!==t[i]))throw Error("extension mismatch");return {base_cases:cases,base_gates:c.gates.length,extension_cases:1,extension_gates:e.gates.length}}
export {Circuit,bitValues,value,selftest};
