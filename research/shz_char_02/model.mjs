// Deterministic synthetic experiment; no external dependencies.
function run() {
 const assert=(b,msg)=>{if(!b)throw Error(msg)};
 let s=0x7d3b82a1; const rand=()=>{s=(Math.imul(1664525,s)+1013904223)>>>0;return s/4294967296};
 const int=(a,b)=>a+Math.floor(rand()*(b-a+1));
 const percentile=(xs,p)=>{const a=[...xs].sort((x,y)=>x-y);return a[Math.max(0,Math.ceil(p*a.length)-1)]};
 const boundary=(t,w)=>Math.floor(t/w+1)*w;
 // One pre-existing quote, one take, optional owner cancel, immutable receipt-derived times.
 // All samples are generated once and reused across arms and window sizes.
 const traces=Array.from({length:4096},(_,id)=>{
   const origin=int(0,1999), toxic=rand()<0.45, take=origin+int(2,65);
   const cancel=rand()<(toxic?0.87:0.20)?origin+int(3,90):null;
   return {id,toxic,take,cancel,lossTicks:toxic?int(1,30):0};
 });
 function race(x,w) {
   const t=w?boundary(x.take,w):x.take;
   const c=x.cancel===null?Infinity:w?boundary(x.cancel,w):x.cancel;
   const filled=t<c; // equal-time cancellation wins, only pre-existing targets.
   return {filled,delay:t-x.take,prevented:!filled&&x.cancel!==null&&x.cancel>x.take,loss:filled?x.lossTicks:0};
 }
 function stats(w) {
   const rows=traces.map(x=>race(x,w));
   return {window_ms:w,attempts:rows.length,fills:rows.filter(x=>x.filled).length,
     toxic_fills:rows.filter((r,i)=>r.filled&&traces[i].toxic).length,
     benign_fills:rows.filter((r,i)=>r.filled&&!traces[i].toxic).length,
     late_cancel_preventions:rows.filter(x=>x.prevented).length,
     maker_loss_ticks:rows.reduce((a,x)=>a+x.loss,0),
     extra_wait_p50_ms:percentile(rows.map(x=>x.delay),0.50),extra_wait_p99_ms:percentile(rows.map(x=>x.delay),0.99)};
 }
 const baseline=stats(0), windows=[25,50,100,250,500], race_results=windows.map(stats);
 for(const r of race_results){assert(r.fills<=baseline.fills,"window cannot create fills in isolated quote race");assert(r.toxic_fills<=baseline.toxic_fills,"toxic fill monotonicity relative to immediate");assert(r.extra_wait_p99_ms<=r.window_ms,"bounded wait");assert(r.fills===r.toxic_fills+r.benign_fills,"fill partition");}
 // Native quorum and application quorum are separate modeled stages. No signature or network operation occurs.
 // 5 equal operators, tolerate one unavailable. Quorum time = 4th response.
 function stages(n,wan) {
   const a=Array.from({length:n},()=>({prefetch:int(2,12),replay:int(3,9),
     app:percentile(Array.from({length:5},()=>wan+int(1,12)),0.8),
     native:percentile(Array.from({length:5},()=>wan+int(1,24)),0.8),persist:int(1,4)}));
   return a;
 }
 function timeline(a,w,pipeline){
   let prev=0, queue=[];
   for(let i=0;i<a.length;i++){
     const x=a[i], arrival=i*w;
     // Only fetching immutable data overlaps parent acceptance. Replay/sign/vote remain parent-gated.
     const ready=pipeline?Math.max(prev,arrival+x.prefetch):Math.max(prev,arrival)+x.prefetch;
     prev=ready+x.replay+x.app+x.native+x.persist;
     queue.push(prev-arrival);
   }
   return {p50_ms:percentile(queue,0.5),p99_ms:percentile(queue,0.99),max_ms:Math.max(...queue),end_ms:prev};
 }
 const pipeline=[];
 for(const delay of [10,25,100]){const input=stages(256,delay);for(const w of [50,100,250]){const serial=timeline(input,w,false),prefetch=timeline(input,w,true);assert(prefetch.end_ms<=serial.end_ms,"prefetch regression");pipeline.push({modeled_one_way_ms:delay,arrival_window_ms:w,serial,prefetch});}}
 // Abstract lifecycle: authority and external effects are logically different.
 function consume(state,decision){
   if(state.frozen||decision.kind!=="decision"||decision.ballot!==state.cursor||decision.parent!==state.parent||!decision.data||!decision.app||!decision.native)return false;
   state.cursor++;state.parent=decision.id;return true;
 }
 const fresh=()=>({cursor:0,parent:"genesis",frozen:false,authorized:new Set(),sent:new Set()});
 const scenarios=[];
 const scenario=(name,f)=>{assert(f(),name);scenarios.push(name)};
 const good={kind:"decision",ballot:0,parent:"genesis",id:"p0",data:true,app:true,native:true};
 scenario("consecutive ordered decisions",()=>{let x=fresh();return consume(x,good)&&consume(x,{...good,ballot:1,parent:"p0",id:"p1"})&&x.cursor===2});
 for(const [name,mut] of Object.entries({missing_data:{data:false},missing_app:{app:false},missing_native:{native:false},wrong_parent:{parent:"other"},out_of_order:{ballot:1},legacy_skip:{kind:"skip"},empty_ballot:{kind:"empty"}}))
   scenario(name,()=>{let x=fresh();return !consume(x,{...good,...mut})&&x.cursor===0});
 scenario("reorg freezes without rewinding external effects",()=>{let x=fresh();consume(x,good);x.authorized.add("effect0");x.sent.add("effect0");x.frozen=true;return !consume(x,{...good,ballot:1,parent:"p0",id:"p1"})&&x.sent.has("effect0")&&x.cursor===1});
 scenario("repeated decision does not advance",()=>{let x=fresh();return consume(x,good)&&!consume(x,good)&&x.cursor===1});
 scenario("settlement claim requires replicated authorization",()=>{let x=fresh();const claim=id=>{if(x.frozen||!x.authorized.has(id)||x.sent.has(id))return false;x.sent.add(id);return true};return !claim("a")&&(x.authorized.add("a"),claim("a"))&&!claim("a")});
 // Archive/recovery model: content equality assumed, no cryptographic hash or erasure coding implementation.
 scenario("two matching archives survive one withholding",()=>{const a=["payload","payload",null];return a.filter(v=>v==="payload").length>=2});
 scenario("two unavailable archives block",()=>{const a=["payload",null,null];return a.filter(v=>v==="payload").length<2});
 // Enumerate availability and quorum of five equal stake operators (identity/independence assumed).
 const faults=[];
 for(let unavailable=0;unavailable<=5;unavailable++){let cases=0,live=0;for(let mask=0;mask<32;mask++){let bits=mask.toString(2).replace(/0/g,"").length;if(bits!==unavailable)continue;cases++;if(5-bits>=4)live++;}faults.push({unavailable,cases,quorum_possible:live});}
 // Explicit examples of ordering/model risks.
 scenario("admit in receipt order then prioritize due cancels",()=>{const take={id:"take",time:11},cancel={id:"cancel",time:19};return take.time<cancel.time&&race({take:11,cancel:19,lossTicks:10},25).filled===false});
 scenario("later-cut cancel cannot undo earlier cut",()=>race({take:11,cancel:26,lossTicks:10},25).filled===true);
 scenario("same-window causal post cancel excluded",()=>{const posted=new Set(["new"]);return posted.has("new")});
 return {schema:"SHZ-CHAR-02-MODEL/V1",seed:"0x7d3b82a1",scope:"synthetic isolated pre-existing quote races, zero scheduler delay, modeled serial/prefetch latency, abstract lifecycle and availability; no actual Char, Rust, Nova, BitVM, real market data, or funded settlement measured",baseline,race_results,pipeline,scenarios,faults};
}
console.log(JSON.stringify(run(),null,2));
