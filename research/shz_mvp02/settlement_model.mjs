// Executable bounded reference model. No network, keys, payments or live authorization.
function requireThat(ok,msg){if(!ok)throw Error(msg)}

function amount(x){requireThat(typeof x==="string"&&/^-?(0|[1-9]\d*)$/.test(x)&&x!=="-0","noncanonical amount");return BigInt(x)}

function admit(plan,limits){
 requireThat(Number.isSafeInteger(plan.sequence)&&plan.sequence>0&&/^[0-9a-f]{64}$/.test(plan.digest),"identity");
 requireThat(Array.isArray(plan.rows)&&plan.rows.length>0,"rows");
 const seen=new Set();let gross=0n,incoming=0n;
 requireThat(Number.isSafeInteger(limits.tip)&&limits.tip>=0&&Number.isSafeInteger(limits.safetyBlocks)&&limits.safetyBlocks>0,"chain clock");
 requireThat(Number.isSafeInteger(limits.minConf)&&limits.minConf>0,"confirmation policy");
 for(const row of plan.rows){
  requireThat(typeof row.id==="string"&&row.id.length>0&&!seen.has(row.id),"lane identity");seen.add(row.id);
  const net=amount(row.net), l=limits.lanes[row.id];
  requireThat(l&&l.canonical===true&&Number.isSafeInteger(l.confirmations)&&l.confirmations>=limits.minConf,"canonical collateral");
  requireThat(Number.isSafeInteger(l.refundHeight)&&l.refundHeight-limits.tip>=limits.safetyBlocks,"refund horizon");
  const owner=amount(l.ownerSpendable),venue=amount(l.venueSpendable);
  requireThat(owner>=0n&&venue>=0n,"negative capacity");
  if(net>0n){requireThat(net<=venue,"outbound lane capacity");gross+=net}
  else {requireThat(-net<=owner,"inbound lane capacity");incoming-=net}
 }
 const pool=amount(limits.unencumberedPool),fees=amount(limits.feeReserve),refundLoss=amount(limits.refundLossReserve);
 requireThat(fees>=0n&&refundLoss>=0n&&pool>=gross+fees+refundLoss,"gross pre-funded exposure");
 return {gross:gross.toString(),incoming:incoming.toString(),reserve:(gross+fees+refundLoss).toString()};
}

function start(plan,limits){return {plan:JSON.parse(JSON.stringify(plan)),reservation:admit(plan,limits),phase:"prepared",moved:[],inflight:null,quarantined:false,attested:false}}

function step(s,e){
 const n=JSON.parse(JSON.stringify(s));
 requireThat(e.sequence===n.plan.sequence&&e.digest===n.plan.digest,"batch substitution");
 if(e.kind==="restart")return n;
 if(e.kind==="abort"){
  requireThat(n.phase==="prepared"&&n.inflight===null&&n.moved.length===0,"irreversible fence");
  n.phase="aborted";return n;
 }
 if(e.kind==="start"){requireThat(n.phase==="prepared"&&!n.quarantined,"start");n.phase="started";return n}
 if(e.kind==="fault"){
  requireThat(["started","partial","settled"].includes(n.phase),"fault state");
  n.quarantined=true;return n;
 }
 if(e.kind==="recover"){
  requireThat(n.quarantined&&e.canonical===true&&e.monitorReconciled===true&&e.reservationIntact===true,"recovery evidence");
  n.quarantined=false;return n;
 }
 requireThat(!n.quarantined,"quarantine");
 if(e.kind==="send"){
  requireThat(["started","partial"].includes(n.phase)&&n.inflight===null,"send state");
  const row=n.plan.rows.find(r=>r.id===e.lane);
  requireThat(row&&!n.moved.some(r=>r.lane===e.lane)&&row.net===e.net&&typeof e.payment==="string"&&e.payment.length>0&&!n.moved.some(r=>r.payment===e.payment),"payment binding");
  n.inflight={lane:e.lane,net:e.net,payment:e.payment};return n;
 }
 if(e.kind==="observe"){
  const p=n.inflight;
  requireThat(p&&p.lane===e.lane&&p.net===e.net&&p.payment===e.payment,"observation binding");
  requireThat(e.monitorOwner===true&&e.monitorVenue===true&&e.quiescent===true,"monitor evidence");
  if(e.outcome==="pre"){requireThat(e.noTransfer===true,"uncertain payment");n.inflight=null;return n}
  requireThat(e.outcome==="post","ambiguous balance");
  n.moved.push(p);n.moved.sort((a,b)=>a.lane.localeCompare(b.lane));n.inflight=null;
  n.phase=n.moved.length===n.plan.rows.length?"settled":"partial";return n;
 }
 if(e.kind==="attest"){requireThat(n.phase==="settled"&&n.inflight===null&&e.independentMonitor===true,"attestation");n.attested=true;return n}
 if(e.kind==="commit"){
  requireThat(n.phase==="settled"&&n.attested&&n.moved.length===n.plan.rows.length,"commit");
  n.phase="committed";return n;
 }
 throw Error("unknown event")
}

function fixture(){
 const plan={sequence:1,digest:"a".repeat(64),rows:[{id:"A",net:"7"},{id:"B",net:"-5"},{id:"C",net:"3"}]};
 const lanes=Object.fromEntries(plan.rows.map(r=>[r.id,{canonical:true,confirmations:3,refundHeight:140,ownerSpendable:"100",venueSpendable:"100"}]));
 const limits={tip:100,safetyBlocks:20,minConf:2,unencumberedPool:"15",feeReserve:"2",refundLossReserve:"3",lanes};
 return {plan,limits};
}

function events(s){
 const base={sequence:s.plan.sequence,digest:s.plan.digest};
 const out=["restart","start","abort","fault","recover","attest","commit"].map(kind=>({...base,kind,canonical:true,monitorReconciled:true,reservationIntact:true,independentMonitor:true}));
 for(const r of s.plan.rows){const p={...base,lane:r.id,net:r.net,payment:"pay-"+r.id};out.push({...p,kind:"send"},...["pre","post","ambiguous"].map(outcome=>({...p,kind:"observe",outcome,monitorOwner:true,monitorVenue:true,quiescent:true,noTransfer:true})))}
 return out;
}

function explore(){
 const {plan,limits}=fixture(),initial=start(plan,limits),q=[initial],seen=new Set([JSON.stringify(initial)]);let accepted=0,rejected=0,committed=0,aborted=0;
 for(let i=0;i<q.length;i++){
  const s=q[i];
  requireThat(new Set(s.moved.map(r=>r.lane)).size===s.moved.length,"duplicate move");
  requireThat(s.phase!=="aborted"||s.moved.length===0,"abort after payment");
  requireThat(s.phase!=="committed"||(s.moved.length===plan.rows.length&&s.attested),"premature commit");
  if(s.phase==="committed")committed++;if(s.phase==="aborted")aborted++;
  for(const e of events(s)){let t;try{t=step(s,e)}catch{rejected++;continue}accepted++;const k=JSON.stringify(t);if(!seen.has(k)){seen.add(k);q.push(t)}}
 }
 requireThat(committed>0&&aborted>0,"missing terminals");
 return {states:seen.size,accepted,rejected,committed,aborted};
}

function negativeControls(){
 const {plan,limits}=fixture();let checks=0;
 function reject(f){let threw=false;try{f()}catch{threw=true}requireThat(threw,"negative control accepted");checks++}
 reject(()=>admit(plan,{...limits,unencumberedPool:"14"}));
 reject(()=>admit(plan,{...limits,lanes:{...limits.lanes,A:{...limits.lanes.A,canonical:false}}}));
 reject(()=>admit(plan,{...limits,lanes:{...limits.lanes,A:{...limits.lanes.A,refundHeight:119}}}));
 reject(()=>admit(plan,{...limits,lanes:{...limits.lanes,A:{...limits.lanes.A,venueSpendable:"6"}}}));
 reject(()=>admit(plan,{...limits,lanes:{...limits.lanes,B:{...limits.lanes.B,ownerSpendable:"4"}}}));
 reject(()=>admit({...plan,rows:[...plan.rows,plan.rows[0]]},limits));
 const base={sequence:1,digest:plan.digest};
 let s=step(start(plan,limits),{...base,kind:"start"});
 reject(()=>step(s,{...base,kind:"abort"}));
 reject(()=>step(s,{...base,kind:"commit"}));
 reject(()=>step(s,{...base,digest:"b".repeat(64),kind:"restart"}));
 const p={...base,lane:"A",net:"7",payment:"p1"};
 s=step(s,{...p,kind:"send"});
 reject(()=>step(s,{...p,kind:"send"}));
 reject(()=>step(s,{...p,kind:"observe",outcome:"post",monitorOwner:true,monitorVenue:false,quiescent:true}));
 reject(()=>step(s,{...p,net:"8",kind:"observe",outcome:"post",monitorOwner:true,monitorVenue:true,quiescent:true}));
 s=step(s,{...p,kind:"observe",outcome:"post",monitorOwner:true,monitorVenue:true,quiescent:true});
 reject(()=>step(s,{...base,kind:"abort"}));
 reject(()=>step(s,{...p,kind:"send"}));
 s=step(s,{...base,kind:"fault"});
 reject(()=>step(s,{...base,kind:"recover",canonical:false,monitorReconciled:true,reservationIntact:true}));
 reject(()=>step(s,{...base,kind:"commit"}));
 requireThat(step(s,{...base,kind:"restart"}).quarantined,"quarantine lost on restart");
 checks++;
 return checks;
}

const result={...explore(),negativeControls:negativeControls()};
console.log(JSON.stringify(result));
