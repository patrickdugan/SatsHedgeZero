import { readFileSync } from "node:fs";
function analyze(matrix){
 const keys=["plan_and_propose_ms","five_concurrent_app_votes_ms","native_publish_to_all_rolls_ms","five_concurrent_native_verify_and_wal_ms"];
 const median=xs=>{let a=xs.slice().sort((a,b)=>a-b);return (a[Math.floor((a.length-1)/2)]+a[Math.floor(a.length/2)])/2;};
 const groups=[10,25,100].map(d=>{let cells=matrix.filter(r=>r.loopback_packet_delay_ms===d), complete=cells.filter(r=>r.complete),trading=complete.flatMap(r=>r.ballot_timings_ms.slice(1,3));let phases=Object.fromEntries(keys.map(k=>[k,median(trading.map(r=>r[k]))]));return {delay_ms:d,completed:complete.length,attempted:cells.length,trading_ballots:trading.length,phase_median_ms:phases,median_sum_ms:median(trading.map(r=>keys.reduce((s,k)=>s+r[k],0))),native_share_of_total_median:median(trading.map(r=>r[keys[2]]/keys.reduce((s,k)=>s+r[k],0))),failures:cells.filter(r=>!r.complete).map(r=>({window_ms:r.window_ms,reason:r.failure}))};});
 const counts=[];
 for(let n of [4,5,8,16,32,64]){const p=Math.floor(2*n/3)+1;counts.push({members:n,proofs:p,electorate_http_serial:5+n,electorate_http_batched:5+Math.ceil(n/16),observe_http_serial:7+2*p,observe_http_batched:7+Math.ceil(2*p/16)});}
 return {schema:"SHZ-CHAR-02-RPC-ANALYSIS/V1",source:"receipts/native-matrix/summary.json (completed cells, trade ballots only; failures separately retained)",groups,request_count_model:counts,limitations:"Counts cover individual verify_electorate and observe_decision calls only, assume successful bounded responses, exclude other router operations. No native optimized timing measured; neither request count nor median phase sum proves speedup. Same-host loopback netem affects RPC and P2P."};
}
console.log(JSON.stringify(analyze(JSON.parse(readFileSync(new URL("./receipts/native-matrix/summary.json",import.meta.url),"utf8"))),null,2));
