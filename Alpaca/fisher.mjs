import {parseSymbol, validateOrder} from './engine.mjs';
const cents=x=>Number(x)*100;
const floor=(v,t)=>Math.floor((v+1e-7)/t)*t;
const ceil=(v,t)=>Math.ceil((v-1e-7)/t)*t;
const int=(x,min,max,label)=>{if(x===''||x==null||!Number.isSafeInteger(Number(x))||Number(x)<min||Number(x)>max)throw Error(`${label}: enter ${min}–${max}.`);return Number(x);};
const isBuy=l=>l.intent.startsWith('buy');
export function normalizeFish(x){
 if(!Array.isArray(x.legs)||x.legs.length<1||x.legs.length>4)throw Error('Select one to four option legs.');
 const legs=x.legs.map(l=>({symbol:l.symbol,intent:l.intent,ratio:int(l.ratio??1,1,20,'Leg ratio')}));
 const qty=int(x.qty,1,1000,'Units');
 // Use synthetic positions for shape validation only. Broker positions are revalidated before every submission.
 const ps=legs.filter(l=>l.intent?.endsWith('_close')).map(l=>({symbol:l.symbol,side:l.intent==='sell_to_close'?'long':'short',qty:String(qty*l.ratio)}));
 validateOrder({legs,qty,price:1},ps,[]);
 if(x.cap===''||x.cap==null||!Number.isFinite(cents(x.cap))||Math.abs(cents(x.cap))>1e6||Math.abs(cents(x.cap)-Math.round(cents(x.cap)))>1e-6)throw Error('Enter your worst signed net limit (positive debit, negative credit), to the cent.');
 const cap=Math.round(cents(x.cap));
 if(legs.length===1&&((isBuy(legs[0])&&cap<=0)||(!isBuy(legs[0])&&cap>=0)))throw Error('Single buy requires positive max debit; single sell requires negative min credit.');
 const tick=int(x.tick,1,10,'Price tick (cents)');if(![1,5,10].includes(tick))throw Error('Tick must be 1, 5 or 10 cents.');
 return {legs,qty,cap,tick,improve:int(x.improve,0,20,'Starting improvement (ticks)'),step:int(x.step,1,10,'Step (ticks)'),concede:int(x.concede,0,20,'Max concession past midpoint (ticks)'),dwell:int(x.dwell,3,60,'Dwell (seconds)'),duration:int(x.duration,10,600,'Runtime (seconds)'),maxAttempts:int(x.maxAttempts,1,20,'Max submissions'),maxAge:int(x.maxAge,5,180,'Max quote age (seconds)'),cross:x.cross===true};
}
// All costs signed, per strategy unit per share. A lower cost is always better.
export function syntheticBook(legs,snapshots,{now=Date.now(),maxAge=60,checkTime=true}={}){
 let low=0,high=0,oldest=0,unitsLow=Infinity,unitsHigh=Infinity;
 for(const l of legs){const q=snapshots[l.symbol]?.latestQuote??snapshots[l.symbol];const b=Number(q?.bp),a=Number(q?.ap),t=Date.parse(q?.t),r=Number(l.ratio||1);
  if(!q||q.bp==null||q.ap==null||!Number.isFinite(b)||!Number.isFinite(a)||b<=0||a<b||!Number.isFinite(r)||r<1)throw Error(`Invalid or one-sided quote: ${l.symbol}`);
  if(checkTime&&(!Number.isFinite(t)||now-t>maxAge*1000||t-now>5000))throw Error(`Stale/invalid quote timestamp: ${l.symbol}`);
  if(Number.isFinite(t))oldest=Math.max(oldest,now-t);
  const buy=isBuy(l);low+=r*(buy?b:-a)*100;high+=r*(buy?a:-b)*100;
  unitsLow=Math.min(unitsLow,Math.floor(Number(buy?q.bs:q.as)/r));unitsHigh=Math.min(unitsHigh,Math.floor(Number(buy?q.as:q.bs)/r));
 }
 return {low,high,mid:(low+high)/2,oldest,unitsLow:Number.isFinite(unitsLow)?unitsLow:null,unitsHigh:Number.isFinite(unitsHigh)?unitsHigh:null};
}
export function fishPrice(cfg,book,stage){
 const {tick,cap,improve,step,concede,cross}=cfg;
 const offset=Math.min(concede,-improve+stage*step)*tick;
 // Passive relative to leg-derived natural cost, not a guarantee of exchange maker status.
 const touchBound=cross?floor(book.high,tick):ceil(book.high,tick)-tick;
 const lower=ceil(book.low,tick);const upper=Math.min(floor(cap,tick),touchBound);
 if(lower>upper)return null;
 let p=Math.min(upper,Math.max(lower,floor(book.mid+offset,tick)));
 if(p===0){p=-tick;if(p<lower||p>upper)return null;}
 if(cfg.legs.length===1&&((isBuy(cfg.legs[0])&&p<=0)||(!isBuy(cfg.legs[0])&&p>=0)))return null;
 return p;
}
export function brokerTicket(cfg,cost){return {qty:cfg.qty,legs:cfg.legs.map(l=>({...l})),price:(cfg.legs.length===1?Math.abs(cost):cost)/100};}
export const terminalStatus=s=>['filled','canceled','expired','rejected'].includes(s);
const whole=x=>x!==null&&x!==undefined&&x!==''&&Number.isSafeInteger(Number(x))&&Number(x)>=0;
// A parent terminal status is insufficient for a combination: prove that all its legs had the expected fills.
export function fillReport(order,cfg){
 if(!order||!whole(order.filled_qty)||Number(order.filled_qty)>cfg.qty)throw Error('Missing or inconsistent parent filled quantity.');
 const filled=Number(order.filled_qty);
 if(cfg.legs.length===1){const l=cfg.legs[0];if(order.symbol!==l.symbol||order.side!==(isBuy(l)?'buy':'sell')||Number(order.qty)!==cfg.qty)throw Error('Broker order differs from frozen ticket.');}
 else {if(!Array.isArray(order.legs)||order.legs.length!==cfg.legs.length||Number(order.qty)!==cfg.qty)throw Error('Nested combo fill report unavailable.');for(const l of cfg.legs){const a=order.legs.find(z=>z.symbol===l.symbol);if(!a||a.side!==(isBuy(l)?'buy':'sell')||Number(a.qty)!==cfg.qty*l.ratio||!whole(a.filled_qty)||Number(a.filled_qty)>cfg.qty*l.ratio)throw Error('Combo leg report inconsistent.');if(terminalStatus(order.status)&&Number(a.filled_qty)!==filled*l.ratio)throw Error('Combo leg fill ratio inconsistent. Inspect account manually.');}}
 if(order.status==='filled'&&filled!==cfg.qty)throw Error('Filled status with inconsistent quantity.');
 const any=filled>0||order.legs?.some(l=>Number(l.filled_qty)>0)||order.status==='partially_filled';
 return {filled,any:!!any};
}
