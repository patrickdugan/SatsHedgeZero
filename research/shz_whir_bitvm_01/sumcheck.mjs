const P=2130706433n;
const mod=x=>((x%P)+P)%P;
const inv2=(P+1n)/2n;
function pow(a,n){let y=1n;while(n){if(n&1n)y=mod(y*a);a=mod(a*a);n>>=1n}return y}
const INV6=pow(6n,P-2n);

export function extensionOps(c){
  const scalar=x=>[c.bits(x,31),...Array.from({length:4},()=>c.bits(0,31))];
  return {scalar,add:(a,b)=>a.map((x,i)=>c.fadd(x,b[i])),
    sub:(a,b)=>a.map((x,i)=>c.fsub(x,b[i])),
    mul:(a,b)=>c.extMul(a,b),
    scale:(a,b)=>a.map(x=>c.fmul(x,c.bits(b,31)))};
}

// Spartan compact wire h(0),h(2),[h(3)]. h(1) is reconstructed from the claim.
// This is a local polynomial evaluation; caller must derive challenge from transcript,
// constrain canonical inputs, check every round count and the final terminal identity.
// WHIR's h(0),h(infinity) format is a separate adapter.
export function compactRound(ops,claim,wire,x){
  if(wire.length!==2&&wire.length!==3)throw Error("degree");
  const {scalar,add,sub,mul,scale}=ops;
  const [h0,h2,h3]=wire;
  const h1=sub(claim,h0);
  const d1=sub(h1,h0),d2=sub(sub(h2,h1),d1);
  const falling2=mul(x,sub(x,scalar(1n)));
  let result=add(add(h0,mul(d1,x)),scale(mul(d2,falling2),inv2));
  if(wire.length===3){
    const d3=sub(sub(sub(h3,h2),sub(h2,h1)),d2);
    const falling3=mul(falling2,sub(x,scalar(2n)));
    result=add(result,scale(mul(d3,falling3),INV6));
  }
  return result;
}

export function selftestRound(){
  const ops={scalar:mod,add:(a,b)=>mod(a+b),sub:(a,b)=>mod(a-b),
    mul:(a,b)=>mod(a*b),scale:(a,b)=>mod(a*b)};
  let cases=0;
  for(const degree of [2,3])for(const a of [0n,1n,17n,P-1n]){
    const f=x=>mod(4n+5n*x+a*x*x+(degree===3?9n*x*x*x:0n));
    const wire=[f(0n),f(2n),...(degree===3?[f(3n)]:[])];
    for(const x of [0n,1n,2n,3n,31n,P-1n]){
      if(compactRound(ops,mod(f(0n)+f(1n)),wire,x)!==f(x))throw Error("round");
      cases++;
    }
  }
  return cases;
}
