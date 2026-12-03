import {randomUUID} from 'node:crypto';
import {normalizeFish,syntheticBook,fishPrice,brokerTicket,terminalStatus,fillReport} from './fisher.mjs';
const sleep=ms=>new Promise(r=>setTimeout(r,ms));
export class Fisher {
 constructor(io,{now=Date.now,wait=sleep,load=()=>null,save=()=>{},pollMs=2000,cancelWait=35000}={}){Object.assign(this,{io,now,wait,save,pollMs,cancelWait});this.record=load();this.job=null;this.running=false;this.stopRequested=false;}
 get locked(){return this.running||!!this.record;}
 status(){return {running:this.running,locked:this.locked,recovery:this.record?{clientId:this.record.clientId,orderId:this.record.orderId??null,accountMode:this.record.mode}:null,job:this.job};}
 log(message,extra={}){if(!this.job)return;this.job.events.push({at:new Date(this.now()).toISOString(),message,...extra});if(this.job.events.length>200)this.job.events.shift();}
 persist(r){this.save(r);this.record=r;}
 clear(){this.persist(null);}
 start(c,input){if(this.locked)throw Error('Execution engine already active or has an unresolved order.');const cfg=normalizeFish(input);if(!c.accountId)throw Error('Broker account identity missing.');this.stopRequested=false;this.running=true;this.job={id:randomUUID(),state:'starting',config:cfg,mode:c.mode,feed:c.feed,attempts:0,filled:0,price:null,book:null,events:[]};this.log('Frozen strategy authorized.');this.task=this.run(c,cfg);return this.status();}
 stop(){if(this.running){this.stopRequested=true;this.log('Stop requested; cancel and reconcile current order.');}return this.status();}
 async book(c,cfg){const s=await this.io.quotes(c,cfg.legs.map(l=>l.symbol));return syntheticBook(cfg.legs,s,{now:this.now(),maxAge:cfg.maxAge});}
 async read(c){if(!this.record)throw Error('No active order to reconcile.');let o=await this.io.lookup(c,this.record);if(!o?.id||o.client_order_id!==this.record.clientId||(this.record.orderId&&this.record.orderId!==o.id))throw Error('Order identity mismatch.');if(!this.record.orderId)this.persist({...this.record,orderId:o.id});return o;}
 finish(o,cfg){const r=fillReport(o,cfg);if(!terminalStatus(o.status)||o.replaced_by)throw Error('Order not safely terminal.');this.clear();if(this.job)this.job.filled=r.filled;this.log(`Broker confirmed ${o.status}; filled ${r.filled}/${cfg.qty}.`,{orderId:o.id});return r;}
 async cancelAndSettle(c,cfg,known){let o=known??await this.read(c);if(terminalStatus(o.status))return {order:o,...this.finish(o,cfg)};
  if(o.status==='replaced'||o.replaced_by)throw Error('External replacement detected. Resolve in broker account.');
  // Cancel once per working order. On timeout, poll; never send another order while uncertain.
  if(o.status!=='pending_cancel'&&!this.record.cancelRequested){this.persist({...this.record,cancelRequested:true});this.log('Cancellation requested; waiting for broker terminal status.',{orderId:o.id});try{await this.io.cancel(c,o.id);}catch(e){this.log('Cancel response uncertain: '+e.message);}}
  const until=this.now()+this.cancelWait;
  do{await this.wait(this.pollMs);o=await this.read(c);if(terminalStatus(o.status))return {order:o,...this.finish(o,cfg)};if(o.status==='replaced'||o.replaced_by)throw Error('External replacement detected.');}while(this.now()<until);
  throw Error('Cancellation not confirmed. Recovery required; no further submissions.');
 }
 async recover(c){if(this.running)throw Error('Stop the active engine first.');if(!this.record)return this.status();if(c.accountId!==this.record.accountId||c.mode!==this.record.mode)throw Error('Connect the same broker account and environment to recover.');this.running=true;this.job??={state:'recovery',events:[],config:this.record.cfg,attempts:0,filled:0};try{const existing=await this.read(c);if(!terminalStatus(existing.status)&&existing.status!=='pending_cancel'&&this.record.cancelRequested)this.persist({...this.record,cancelRequested:false});const r=await this.cancelAndSettle(c,this.record.cfg,existing);this.job.state=r.any?'filled_or_partial':'recovered';this.log('Recovery complete. Review actual positions before starting again.');}catch(e){this.job.state='blocked';this.log(e.message);throw e;}finally{this.running=false;}return this.status();}
 async run(c,cfg){const deadline=this.now()+cfg.duration*1000;let stage=0,known=null;
  try{await this.io.prepare(c,cfg);while(!this.stopRequested&&this.now()<deadline&&this.job.attempts<cfg.maxAttempts){
   const clock=await this.io.clock(c);if(!clock?.is_open||!Number.isFinite(Date.parse(clock.next_close))||Date.parse(clock.next_close)-this.now()<30000)throw Error('Market is closed or too close to session end.');
   const book=await this.book(c,cfg);this.job.book=book;let cost=fishPrice(cfg,book,stage);if(cost===null){this.log('No valid price within quote, tick, and user limit. Waiting.');this.job.state='waiting';await this.wait(cfg.dwell*1000);continue;}
   // Recheck account positions and open orders immediately before each new strategy submission.
   const payload=await this.io.validate(c,brokerTicket(cfg,cost));if(this.stopRequested||this.now()>=deadline)break;
   // Validation may take time. Refresh the quote; never use a stale pre-validation price.
   const freshClock=await this.io.clock(c);if(!freshClock?.is_open||!Number.isFinite(Date.parse(freshClock.next_close))||Date.parse(freshClock.next_close)-this.now()<30000)throw Error('Session close too near for a new order.');const fresh=await this.book(c,cfg);this.job.book=fresh;if(fishPrice(cfg,fresh,stage)!==cost){this.log('Quote changed during preflight; recomputing.');await this.wait(this.pollMs);continue;}
   if(this.stopRequested||this.now()>=deadline)break;
   const clientId='fish-'+randomUUID();payload.client_order_id=clientId;this.persist({accountId:c.accountId,mode:c.mode,clientId,cfg,cost,orderId:null,cancelRequested:false});this.job.attempts++;this.job.price=cost;this.job.state='submitting';this.log(`Submit ${cost/100} signed net limit.`,{clientId,cost});
   try{known=await this.io.submit(c,payload);}catch(e){if(e.status>=400&&e.status<500&&![408,409,429].includes(e.status)){this.clear();throw e;}throw Error('Submission outcome unknown: '+e.message);}
   if(!known?.id||known.client_order_id!==clientId)throw Error('Missing broker identity; recover by client ID.');this.persist({...this.record,orderId:known.id});this.job.state='working';
   let nextDwell=this.now()+cfg.dwell*1000,change=false;
   while(true){known=await this.read(c);this.job.orderStatus=known.status;this.job.filled=Number(known.filled_qty)||0;
    if(terminalStatus(known.status)){const r=this.finish(known,cfg);if(r.any||known.status!=='canceled'){this.job.state=r.filled===cfg.qty?'filled':r.any?'partial':'ended';return;}throw Error('Unexpected cancellation; strategy stopped.');}
    const r=fillReport(known,cfg);
    if(r.any||this.stopRequested||this.now()>=deadline){const end=await this.cancelAndSettle(c,cfg,known);this.job.state=end.filled===cfg.qty?'filled':end.any?'partial':this.stopRequested?'stopped':'timeout';return;}
    if(this.now()>=nextDwell){stage++;const b=await this.book(c,cfg);this.job.book=b;const next=fishPrice(cfg,b,stage);if(next===null){const end=await this.cancelAndSettle(c,cfg,known);this.job.state=end.any?'partial':'price_bound';return;}if(next!==cost){if(this.job.attempts>=cfg.maxAttempts){const end=await this.cancelAndSettle(c,cfg,known);this.job.state=end.filled===cfg.qty?'filled':end.any?'partial':'attempt_limit';return;}this.log(`Reprice ${cost/100} → ${next/100}; cancel first.`);change=true;break;}nextDwell=this.now()+cfg.dwell*1000;}
    await this.wait(this.pollMs);
   }
   if(change){const end=await this.cancelAndSettle(c,cfg,known);known=null;if(end.any){this.job.state=end.filled===cfg.qty?'filled':'partial';return;}if(end.order.status!=='canceled')throw Error('Previous order did not end in cancellation.');}
  }
  this.job.state=this.stopRequested?'stopped':'timeout';
  }catch(e){this.log(e.message);if(this.record){try{const end=await this.cancelAndSettle(c,cfg);this.job.state=end.any?'partial':'stopped_on_error';}catch(z){this.job.state='blocked';this.log('RECOVERY REQUIRED: '+z.message);}}else this.job.state='stopped_on_error';}
  finally{this.running=false;this.log(`Engine ended: ${this.job.state}.`);}
 }
}
