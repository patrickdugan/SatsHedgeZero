export const parseSymbol=s=>{const m=/^([A-Z][A-Z0-9.]{0,9})(\d{2})(\d{2})(\d{2})([CP])(\d{8})$/.exec(s); if(!m)return null;return {root:m[1],expiry:`20${m[2]}-${m[3]}-${m[4]}`,type:m[5],strike:Number(m[6])/1000}};
export function signed(p){const q=Number(p?.qty||0);return p?.side==='short'?-Math.abs(q):q;}
export function validateOrder(input,positions,orders){
 const qty=Number(input.qty),price=Number(input.price),legs=input.legs;
 if(!Number.isSafeInteger(qty)||qty<1||qty>1000)throw Error('Enter a whole positive quantity, at most 1,000.');
 if(!Array.isArray(legs)||legs.length<1||legs.length>4)throw Error('Select one to four distinct contracts.');
 if(!Number.isFinite(price)||Math.abs(price)>10000||Math.abs(price*100-Math.round(price*100))>1e-6|| (legs.length===1&&price<=0))throw Error('Enter a valid limit price in cents.');
 if(new Set(legs.map(l=>l.symbol)).size!==legs.length)throw Error('Duplicate contract.');
 const out=legs.map(l=>{
  if(!parseSymbol(l.symbol))throw Error('Invalid OCC option symbol.');
  if(!['buy_to_open','sell_to_open','buy_to_close','sell_to_close'].includes(l.intent))throw Error('Explicit order intent required.');
  const ratio=Number(l.ratio??1);if(!Number.isSafeInteger(ratio)||ratio<1||ratio>20||(legs.length===1&&ratio!==1))throw Error('Invalid leg ratio.');
  if(orders.some(o=>o.symbol===l.symbol||o.legs?.some(x=>x.symbol===l.symbol)))throw Error(`Existing open order for ${l.symbol}. Cancel and wait for final status first.`);
  const p=positions.find(p=>p.symbol===l.symbol), q=signed(p), n=qty*ratio;
  if(l.intent.endsWith('_close')){const available=p?.qty_available==null?Math.abs(q):Math.min(Math.abs(q),Math.abs(Number(p.qty_available)));if(!Number.isFinite(available)||n>available||(l.intent==='sell_to_close'&&q<=0)||(l.intent==='buy_to_close'&&q>=0))throw Error(`Close blocked: ${l.symbol} position ${q}, requested ${n}.`);}
  if(l.intent==='buy_to_open'&&q<0||l.intent==='sell_to_open'&&q>0)throw Error('Opening intent conflicts with existing position. Use a close first.');
  return {symbol:l.symbol,ratio_qty:String(ratio),side:l.intent.startsWith('buy')?'buy':'sell',position_intent:l.intent};
 });
 if(new Set(out.map(l=>parseSymbol(l.symbol).root)).size!==1)throw Error('All legs must use the same underlying.');
 const base={qty:String(qty),type:'limit',time_in_force:'day',limit_price:price.toFixed(2)};
 if(out.length===1){const {ratio_qty,...leg}=out[0];return {...base,...leg};}
 return {...base,order_class:'mleg',legs:out};
}
