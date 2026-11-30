"use strict";
// Bounded asynchronous abstraction of HD-02D. Honest identities are symmetry-reduced.
// One fully Byzantine identity is overapproximated as always available. No network/crypto.
function explore(views, limit=250000, mutation="none") {
  // One Byzantine identity can issue both values and any valid prior QC.
  // Three honest members. Each triple is [change snapshot, prepare, commit].
  // Snapshot: 0 absent, 1 empty, 2+2*view+(value-1) prepared evidence.
  const blank="0".repeat(3*views), initial=[blank,blank,blank].join("|");
  const seen=new Map([[initial,null]]), queue=[initial];
  let head=0, transitions=0, committed=0, both=0, capped=false;
  const code=(v,x)=>2+2*v+x-1;
  function trace(s){let out=[];while(seen.get(s)){let [prev,a]=seen.get(s);out.push(a);s=prev}return out.reverse()}
  while(head<queue.length) {
    const state=queue[head++], nodes=state.split("|").map(s=>Array.from(s,Number));
    const qcs=Array.from({length:views},(_,v)=>[1,2].filter(x=>nodes.filter(n=>n[3*v+1]===x).length>=2));
    const decisions=new Set();
    for(let v=0;v<views;v++)for(const x of [1,2])if(nodes.filter(n=>n[3*v+2]===x).length>=2)decisions.add(x);
    if(decisions.size)committed++;
    if(decisions.size>1){both++;return {views,mutation,states:seen.size,expanded:head,transitions,committed,violations:both,complete:false,witness:trace(state),terminal:state}}
    const allowed=Array.from({length:views},(_,v)=>{
      const out=new Set(), reports=nodes.map(n=>n[3*v]);
      for(let i=0;i<3;i++)for(let j=i+1;j<3;j++){
        if(!reports[i]||!reports[j])continue;
        let top=Math.max(reports[i],reports[j]);
        if(top===1||mutation==="ignore-carry"){out.add(1);out.add(2);continue}
        out.add(1+(top-2)%2);
        for(let w=0;w<v;w++)for(const x of qcs[w])if(code(w,x)>top)out.add(x);
      }
      return out
    });
    function add(i,offset,val,action){
      transitions++;
      const next=nodes.map((n,j)=>j===i?n.map((a,k)=>k===offset?val:a).join(""):n.join("")).sort().join("|");
      if(!seen.has(next)){
        if(seen.size>=limit){capped=true;return}
        seen.set(next,[state,action]);queue.push(next)
      }
    }
    for(let i=0;i<3;i++){
      let n=nodes[i], floor=-1, prior=1;
      for(let v=0;v<views;v++){if(n[3*v]||n[3*v+1]||n[3*v+2])floor=v;if(n[3*v+2])prior=code(v,n[3*v+2])}
      for(let v=0;v<views;v++){
        if(v>floor)add(i,3*v,prior,["change",i,v,prior]);
        if(v<floor&&mutation!=="ignore-floor")continue;
        if(!n[3*v+1])for(const x of allowed[v])add(i,3*v+1,x,["prepare",i,v,x]);
        const x=n[3*v+1];
        if(x&&!n[3*v+2]&&qcs[v].includes(x))add(i,3*v+2,x,["commit",i,v,x]);
      }
    }
    if(capped)break
  }
  return {views,mutation,states:seen.size,expanded:head,transitions,committed,violations:both,complete:!capped}
}
const results = [explore(2), explore(3,250000), explore(2,250000,"ignore-carry"), explore(2,250000,"ignore-floor")];
console.log(JSON.stringify(results,null,2));
if (!results[0].complete || results[0].violations || results[1].violations || !results[2].violations || !results[3].violations) process.exitCode=1;
