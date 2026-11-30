// Structural/arithmetic verification only. Never substitutes for independent chain or signature verification.
import fs from "node:fs";
function req(x,msg){if(!x)throw Error(msg)}

function uint(x){req(typeof x==="string"&&/^(0|[1-9]\d*)$/.test(x),"noncanonical uint");return BigInt(x)}

function sint(x){req(typeof x==="string"&&/^-?(0|[1-9]\d*)$/.test(x)&&x!=="-0","noncanonical int");return BigInt(x)}

function hex(x){req(typeof x==="string"&&/^[a-f0-9]{64}$/.test(x)&&x!=="0".repeat(64),"missing evidence hash");return x}

function percentile(values){const v=values.slice().sort((a,b)=>a-b);req(v.length>0,"empty metric");return {n:v.length,p50:v[Math.ceil(v.length*.50)-1],p95:v[Math.ceil(v.length*.95)-1],p99:v[Math.ceil(v.length*.99)-1]}}

function verifyCampaign(doc,fixture=false){
 req(doc.network==="testnet4","wrong network");
 req(doc.mode===(fixture?"synthetic_fixture":"funded_testnet4"),"wrong evidence mode");
 req(doc.start_ms>=0&&Number.isSafeInteger(doc.start_ms)&&Number.isSafeInteger(doc.end_ms)&&doc.end_ms-doc.start_ms>=86_400_000,"campaign duration");
 hex(doc.start_block);hex(doc.end_block);req(doc.start_block!==doc.end_block,"same checkpoint");
 req(Array.isArray(doc.accounts)&&doc.accounts.length>=2,"accounts");
 const owners=new Map(), agents=new Set(), outpoints=new Set();
 for(const a of doc.accounts){
  hex(a.owner);hex(a.agent);req(!owners.has(a.owner)&&!agents.has(a.agent),"duplicate owner/agent");
  agents.add(a.agent);req(/^[a-f0-9]{64}:[0-9]+$/.test(a.funding)&&!outpoints.has(a.funding),"duplicate funding");outpoints.add(a.funding);
  uint(a.initial);uint(a.final);hex(a.withdrawal_tx);owners.set(a.owner,{net:0n,initial:uint(a.initial),final:uint(a.final)});
 }
 req(Array.isArray(doc.batches)&&doc.batches.length>0,"empty batches");
 let prev=0;const payIds=new Set(), payHashes=new Set(), digestSet=new Set(), metrics={ack:[],prepared:[],firstPayment:[],persisted:[],commit:[]};let peakGross=0n,peakNet=0n,poolDelta=0n,committed=0,aborted=0;
 for(const b of doc.batches){
  req(Number.isSafeInteger(b.sequence)&&b.sequence===++prev,"sequence gap");
  hex(b.digest);req(!digestSet.has(b.digest),"duplicate digest");digestSet.add(b.digest);
  req(Number.isSafeInteger(b.admit_ms)&&Number.isSafeInteger(b.commit_ms)&&b.admit_ms>=doc.start_ms&&b.commit_ms<=doc.end_ms&&b.commit_ms>=b.admit_ms,"batch clock");
  req(b.phase==="committed"||b.phase==="aborted","unresolved batch");
  req(Array.isArray(b.rows),"rows");
  if(b.phase==="aborted"){req(b.rows.length===0&&b.external_started===false,"abort after external effect");aborted++;continue}
  committed++;req(b.external_started===true&&b.rows.length>0,"missing settlement");
  const times=[b.admit_ms,b.ack_ms,b.prepare_ms,b.first_payment_ms,b.last_monitor_ms,b.commit_ms];
  req(times.every(Number.isSafeInteger)&&times.every((v,i)=>i===0||v>=times[i-1]),"causal timestamps");
  ["ack","prepared","firstPayment","persisted","commit"].forEach((k,i)=>metrics[k].push(times[i+1]-times[0]));
  const seen=new Set();let gross=0n,total=0n;
  for(const row of b.rows){
   const a=owners.get(row.owner);req(a&&!seen.has(row.owner),"unknown/duplicate account");seen.add(row.owner);
   const n=sint(row.net);total+=n;a.net+=n;if(n>0n)gross+=n;
   hex(row.owner_monitor);hex(row.venue_monitor);hex(row.independent_monitor);
   if(n!==0n){hex(row.payment_id);hex(row.payment_hash);req(!payIds.has(row.payment_id)&&!payHashes.has(row.payment_hash),"duplicate payment evidence");payIds.add(row.payment_id);payHashes.add(row.payment_hash)}
   else req(row.payment_id===null&&row.payment_hash===null,"zero-net payment");
  }
  const p=sint(b.pool_net);req(total+p===0n,"batch conservation");poolDelta+=p;
  req(uint(b.gross_reserved)>=gross,"gross exposure underfunded");
  if(gross>peakGross)peakGross=gross;const abs=total<0n?-total:total;if(abs>peakNet)peakNet=abs;
 }
 req(committed>0,"no committed trades");
 for(const a of owners.values())req(a.initial+a.net===a.final,"account final balance mismatch");
 req(uint(doc.pool_initial)+poolDelta===uint(doc.pool_final),"pool balance mismatch");
 req(doc.pending===0&&doc.unexplained_sats==="0","unreconciled campaign");
 return {committed,aborted,payments:payIds.size,peakGrossSats:peakGross.toString(),peakNetSats:peakNet.toString(),latency_ms:Object.fromEntries(Object.entries(metrics).map(([k,v])=>[k,percentile(v)])),external_evidence_verified:false};
}

function campaignFixture(){
 const h=n=>n.toString(16).padStart(64,"0"), t=1000;
 return {network:"testnet4",mode:"synthetic_fixture",start_ms:t,end_ms:t+86400000,start_block:h(1),end_block:h(2),pending:0,unexplained_sats:"0",pool_initial:"20",pool_final:"20",accounts:[{owner:h(3),agent:h(5),funding:h(7)+":0",initial:"100",final:"110",withdrawal_tx:h(9)},{owner:h(4),agent:h(6),funding:h(8)+":0",initial:"100",final:"90",withdrawal_tx:h(10)}],batches:[{sequence:1,digest:h(11),phase:"committed",external_started:true,admit_ms:t,ack_ms:t+20,prepare_ms:t+100,first_payment_ms:t+200,last_monitor_ms:t+500,commit_ms:t+600,pool_net:"0",gross_reserved:"10",rows:[{owner:h(3),net:"10",payment_id:h(12),payment_hash:h(13),owner_monitor:h(14),venue_monitor:h(15),independent_monitor:h(16)},{owner:h(4),net:"-10",payment_id:h(17),payment_hash:h(18),owner_monitor:h(19),venue_monitor:h(20),independent_monitor:h(21)}]}]};
}

function campaignTests(){
 const d=campaignFixture();const result=verifyCampaign(d,true);req(result.committed===1&&result.payments===2,"positive control");
 const bad=[x=>x.network="mainnet",x=>x.end_ms--,x=>x.batches[0].rows[1].payment_id=x.batches[0].rows[0].payment_id,x=>x.batches[0].rows[1].payment_hash=x.batches[0].rows[0].payment_hash,x=>x.accounts[0].final="109",x=>x.batches[0].gross_reserved="9",x=>x.batches[0].phase="aborted",x=>x.batches[0].last_monitor_ms=x.batches[0].commit_ms+1,x=>x.batches[0].rows[0].net="11",x=>x.pending=1,x=>x.batches[0].sequence=2,x=>x.accounts[1].agent=x.accounts[0].agent];
 for(const mut of bad){const x=JSON.parse(JSON.stringify(d));mut(x);let failed=false;try{verifyCampaign(x,true)}catch{failed=true}req(failed,"negative receipt accepted")}
 let failed=false;try{verifyCampaign(d)}catch{failed=true}req(failed,"fixture accepted as live");
 return {negativeControls:bad.length+1,result};
}

if(process.argv[2]==="--self-test") console.log(JSON.stringify(campaignTests()));
else if(process.argv.length===3) console.log(JSON.stringify(verifyCampaign(JSON.parse(fs.readFileSync(process.argv[2],"utf8"))),null,2));
else throw Error("usage: node campaign_receipt.mjs <receipt.json>|--self-test");
