import { readFileSync } from "node:fs";
function model(source) {
  const scenarios=[{label:"same_host_smoke",native_ms:3953.44,other_checkpoint_ms:30.23+34.49+67.31,sample_note:"two historical trading ballots, no delay injection"}];
  for(const g of source.groups) {
    const p=g.phase_median_ms;
    scenarios.push({label:`loopback_${g.delay_ms}ms`,native_ms:p.native_publish_to_all_rolls_ms,
      other_checkpoint_ms:p.plan_and_propose_ms+p.five_concurrent_app_votes_ms+p.five_concurrent_native_verify_and_wal_ms,
      sample_note:`${g.trading_ballots} trading ballots across ${g.completed}/${g.attempted} completed cells`});
  }
  // Fixed historical stage medians, not a distribution. Optimistic assumption
  // that checkpoint cost is independent of the number of windows.
  let rows=[];
  for(const s of scenarios) for(const interval of [50,100,250]) for(const fast of [25,50,100]) for(const k of [1,8,16,32,64,128]){
    const checkpoint=s.native_ms+s.other_checkpoint_ms;
    const arrival=1000/interval;
    const serial=1000*k/(k*fast+checkpoint);
    const idealOverlap=Math.min(1000/fast,1000*k/checkpoint);
    const oneBufferStable=serial>=arrival;
    rows.push({scenario:s.label,interval_ms:interval,assumed_fast_service_ms:fast,windows_per_checkpoint:k,
      within_current_bound:k<=32,checkpoint_service_ms:+checkpoint.toFixed(3),arrival_windows_per_sec:arrival,
      optimistic_single_prefix_capacity_windows_per_sec:+serial.toFixed(4),
      ideal_overlap_upper_bound_windows_per_sec:+idealOverlap.toFixed(4),
      single_prefix_capacity_at_least_arrival:oneBufferStable,
      ideal_overlap_capacity_at_least_arrival:idealOverlap>=arrival,
      checkpoint_only_min_windows_at_arrival:Math.ceil(checkpoint/interval),
      maximum_single_prefix_backlog_windows_per_second:+Math.max(0,arrival-serial).toFixed(4)});
  }
  const assert=(x,m)=>{if(!x)throw Error(m)};
  assert(rows.length===216,"complete grid");
  for(const r of rows) assert(r.optimistic_single_prefix_capacity_windows_per_sec<=r.ideal_overlap_upper_bound_windows_per_sec+0.0001,"capacity bounds");
  const slice=rows.filter(r=>r.interval_ms===100&&r.assumed_fast_service_ms===35);
  assert(slice.length===0,"no unregistered arm");
  const selected=rows.filter(r=>r.interval_ms===100&&r.assumed_fast_service_ms===25&&r.windows_per_checkpoint===32);
  return {schema:"SHZ-CHAR-03-CAPACITY-MODEL/V1",
    scope:"Arithmetic capacity sweep using historical phase medians and assumed fast service. No measured fast BFT, checkpoint scaling, queueing tails, sustained throughput, or native speedup. Ideal overlap not implemented. Capacities are conditional, not measured bounds on physical performance. Excludes failures from phase medians; historical sample notes preserve their scope.",
    scenarios,selected,rows};
}
console.log(JSON.stringify(model(JSON.parse(readFileSync(new URL("../shz_char_02/receipts/rpc-analysis.json",import.meta.url),"utf8"))),null,2));
