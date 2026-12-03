import http from 'node:http';import {readFile} from 'node:fs/promises';import {randomUUID,randomBytes} from 'node:crypto';import {fileURLToPath} from 'node:url';import {validateOrder,parseSymbol} from './engine.mjs';import {Fisher} from './fisher-runner.mjs';import {journal} from './fisher-journal.mjs';
const port=Number(process.env.PORT||4174), origin=`http://127.0.0.1:${port}`, token=randomBytes(24).toString('hex');
const files={'/':'index.html','/app.mjs':'app.mjs','/styles.css':'styles.css','/math.mjs':'math.mjs','/engine.mjs':'../engine.mjs','/fisher.mjs':'../fisher.mjs'};
const mime={'.html':'text/html; charset=utf-8','.mjs':'text/javascript; charset=utf-8','.css':'text/css; charset=utf-8'};
let conn=null,busy=false,uncertain=null,pendingCancels=new Set(),lastSubmit=null;
class APIError extends Error{constructor(status,msg){super(msg);this.status=status;}}
async function call(c,route,{method='GET',data,market=false}={}){
 const base=market?'https://data.alpaca.markets':c.mode==='live'?'https://api.alpaca.markets':'https://paper-api.alpaca.markets';
 let r;try{r=await fetch(base+route,{method,headers:{'APCA-API-KEY-ID':c.key,'APCA-API-SECRET-KEY':c.secret,'Content-Type':'application/json'},body:data?JSON.stringify(data):undefined,signal:AbortSignal.timeout(12000),redirect:'error'});}catch{throw new APIError(503,'Broker response unavailable. Request outcome may be unknown.');}
 const raw=await r.text();let v;try{v=raw?JSON.parse(raw):null;}catch{throw new APIError(502,'Unexpected broker response.');}if(!r.ok)throw new APIError(r.status,String(v?.message||`Broker HTTP ${r.status}`).slice(0,500));return v;
}
const query=o=>new URLSearchParams(o).toString();
async function openOrders(c){const a=await call(c,'/v2/orders?status=open&limit=500&nested=true');if(!Array.isArray(a)||a.length>=500)throw Error('Open-order list incomplete; trading blocked.');return a;}
async function positions(c){return await call(c,'/v2/positions');}
async function mutate(fn){if(busy)throw Error('Another trading request is in flight.');busy=true;try{return await fn();}finally{busy=false;}}
// Contract metadata and position intent checks are shared by manual and automated submissions.
async function checkContracts(c,legs){
 if(!Array.isArray(legs)||legs.length<1||legs.length>4||legs.some(l=>!parseSymbol(l.symbol)))throw Error('Invalid option legs.');
 const contracts=await Promise.all(legs.map(l=>call(c,'/v2/options/contracts/'+encodeURIComponent(l.symbol))));
 for(const a of contracts){const d=a.deliverables;if(!a.tradable||a.status!=='active'||Number(a.multiplier)!==100||Number(a.size)!==100||(Array.isArray(d)&&(d.length!==1||d[0].type!=='equity'||d[0].symbol!==a.underlying_symbol||Number(d[0].amount??a.size)!==100)))throw Error('Only active, tradable standard 100-share options are supported.');}
 return contracts;
}
const fish=new Fisher({
 prepare:async(c,cfg)=>{await checkContracts(c,cfg.legs);},
 clock:c=>call(c,'/v2/clock'),
 quotes:async(c,symbols)=>(await call(c,`/v1beta1/options/snapshots?${query({symbols:symbols.join(','),feed:c.feed})}`,{market:true})).snapshots||{},
 validate:async(c,x)=>{if(c!==conn||uncertain)throw Error('Account changed or unresolved manual submission.');const [ps,os]=await Promise.all([positions(c),openOrders(c)]);return validateOrder(x,ps,os);},
 submit:(c,payload)=>call(c,'/v2/orders',{method:'POST',data:payload}),
 lookup:(c,r)=>r.orderId?call(c,'/v2/orders/'+encodeURIComponent(r.orderId)+'?nested=true'):call(c,'/v2/orders:by_client_order_id?'+query({client_order_id:r.clientId,nested:true})),
 cancel:(c,id)=>call(c,'/v2/orders/'+encodeURIComponent(id),{method:'DELETE'})
},journal(fileURLToPath(new URL('./.fish-recovery.json',import.meta.url))));
function guardFish(){if(fish.locked)throw Error('Mid-fisher is active or has an unresolved order. Stop/recover it before other order actions.');}
const idOk=id=>/^[0-9a-f-]{36}$/i.test(id);
function requireConnection(){if(!conn)throw Error('Connect your Alpaca account first.');return conn;}
function json(res,code,obj){res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(obj));}
async function body(req){let s='';for await(const b of req){s+=b;if(s.length>100000)throw Error('Request too large.');}return JSON.parse(s||'{}');}
const server=http.createServer(async(req,res)=>{
 res.setHeader('X-Content-Type-Options','nosniff');res.setHeader('Referrer-Policy','no-referrer');res.setHeader('X-Frame-Options','DENY');res.setHeader('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
 try{
 if(req.headers.host!==`127.0.0.1:${port}`)return json(res,403,{error:'Use the exact localhost URL printed by the server.'});
 const u=new URL(req.url,origin),p=u.pathname,m=req.method;
 if(m==='GET'&&files[p]){let content=await readFile(new URL('./public/'+files[p],import.meta.url),'utf8');if(p==='/')content=content.replace('__LOCAL_TOKEN__',token);res.writeHead(200,{'Content-Type':mime[files[p].slice(files[p].lastIndexOf('.'))],'Cache-Control':'no-store'});return res.end(content);}
 if(!p.startsWith('/api/')||req.headers['x-desk-token']!==token|| (req.headers.origin&&req.headers.origin!==origin))return json(res,403,{error:'Forbidden'});
 if(m==='POST'&&p==='/api/connect')return json(res,200,await mutate(async()=>{const x=await body(req);if(fish.running)throw Error('Stop the execution engine first.');if(uncertain)throw Error('Unresolved submission: reconcile before switching accounts.');if(!['paper','live'].includes(x.mode)||!['indicative','opra'].includes(x.feed)||!x.key||!x.secret||x.key.length>512||x.secret.length>512)throw Error('Enter valid credentials and mode.');const c={key:x.key,secret:x.secret,mode:x.mode,feed:x.feed};const a=await call(c,'/v2/account');c.accountId=a.id;if(!c.accountId)throw Error('Broker account ID missing.');if(fish.record&&(fish.record.accountId!==c.accountId||fish.record.mode!==c.mode))throw Error('An unresolved automated order requires reconnecting to its original account and environment.');conn=c;if(!fish.record)fish.job=null;lastSubmit=null;pendingCancels.clear();return {mode:c.mode,feed:c.feed,account:a};}));
 if(m==='POST'&&p==='/api/disconnect')return json(res,200,await mutate(async()=>{guardFish();if(uncertain)throw Error('Reconcile uncertain order first.');conn=null;pendingCancels.clear();return {ok:true};}));
 const c=requireConnection();
 if(m==='GET'&&p==='/api/fish')return json(res,200,fish.status());
 if(m==='POST'&&p==='/api/fish/start')return json(res,200,await mutate(async()=>{const x=await body(req);if(c!==conn||uncertain||pendingCancels.size)throw Error('Resolve pending manual order operations first.');guardFish();if(x.confirm!==`FISH ${c.mode.toUpperCase()}`)throw Error('Explicit strategy authorization required.');if(c.feed==='indicative'&&x.acceptIndicative!==true)throw Error('Acknowledge that indicative quotes are modified.');return fish.start(c,x);}));
 if(m==='POST'&&p==='/api/fish/stop')return json(res,200,fish.stop());
 if(m==='POST'&&p==='/api/fish/recover')return json(res,200,await mutate(async()=>{if(c!==conn)throw Error('Account changed.');return await fish.recover(c);}));
 if(m==='GET'&&p==='/api/state'){
  const [account,ps,os,clock]=await Promise.all([call(c,'/v2/account'),positions(c),call(c,'/v2/orders?status=all&limit=100&nested=true'),call(c,'/v2/clock')]);
  for(const o of os){if(['filled','canceled','expired','rejected','replaced'].includes(o.status))pendingCancels.delete(o.id);}
  return json(res,200,{account,positions:ps,orders:os,clock,mode:c.mode,feed:c.feed,uncertain,lastSubmit,pendingCancels:[...pendingCancels],fish:fish.status(),at:new Date().toISOString()});
 }
 if(m==='GET'&&p==='/api/chain'){
  const root=u.searchParams.get('root')||'IBIT',expiry=u.searchParams.get('expiry')||'';
  if(!/^[A-Z][A-Z0-9.]{0,9}$/.test(root)||expiry&&!/^\d{4}-\d{2}-\d{2}$/.test(expiry))throw Error('Invalid underlying or expiry.');
  let snaps={},next=null,pages=0;do{const q={feed:c.feed,limit:1000};if(expiry)q.expiration_date=expiry;if(next)q.page_token=next;const r=await call(c,`/v1beta1/options/snapshots/${root}?${query(q)}`,{market:true});Object.assign(snaps,r.snapshots);next=r.next_page_token;pages++;}while(next&&pages<4);
  return json(res,200,{snapshots:snaps,truncated:!!next,feed:c.feed});
 }
 if(m==='GET'&&p==='/api/snapshots'){
  const symbols=(u.searchParams.get('symbols')||'').split(',');if(symbols.length>100||symbols.some(s=>!parseSymbol(s)))throw Error('Invalid contract list.');
  return json(res,200,await call(c,`/v1beta1/options/snapshots?${query({symbols:symbols.join(','),feed:c.feed})}`,{market:true}));
 }
 if(m==='GET'&&p==='/api/underlying'){
  const root=u.searchParams.get('root')||'IBIT';if(!/^[A-Z][A-Z0-9.]{0,9}$/.test(root))throw Error('Invalid root.');return json(res,200,await call(c,`/v2/stocks/${root}/snapshot`,{market:true}));
 }
 if(m==='POST'&&p==='/api/order')return json(res,200,await mutate(async()=>{
  const x=await body(req);guardFish();if(c!==conn)throw Error('Account changed.');if(uncertain)throw Error('Reconcile uncertain submission first.');if(x.confirm!==`SEND ${c.mode.toUpperCase()}`)throw Error('Explicit confirmation required.');
  await checkContracts(c,x.legs);
  const [ps,os]=await Promise.all([positions(c),openOrders(c)]);const payload=validateOrder(x,ps,os);const client_order_id='desk-'+randomUUID();payload.client_order_id=client_order_id;
  uncertain={client_order_id,kind:'submit',at:new Date().toISOString()};lastSubmit=uncertain;try{const result=await call(c,'/v2/orders',{method:'POST',data:payload});uncertain=null;lastSubmit={client_order_id,id:result.id,status:result.status};return result;}catch(e){if(e.status&&e.status>=400&&e.status<500&&![408,409,429].includes(e.status))uncertain=null;throw e;}
 }));
 if(m==='POST'&&p==='/api/reconcile')return json(res,200,await mutate(async()=>{if(!uncertain)return {ok:true};const o=await call(c,'/v2/orders:by_client_order_id?'+query({client_order_id:uncertain.client_order_id}));lastSubmit={client_order_id:uncertain.client_order_id,id:o.id,status:o.status};uncertain=null;return o;}));
 if(m==='POST'&&p==='/api/cancel')return json(res,200,await mutate(async()=>{const x=await body(req);guardFish();if(!idOk(x.id)||c!==conn)throw Error('Invalid order ID.');if(pendingCancels.has(x.id))throw Error('Cancel already requested; wait for broker status.');const o=await call(c,'/v2/orders/'+x.id);if(['filled','canceled','expired','rejected','replaced','pending_cancel','pending_replace'].includes(o.status))throw Error('Current status: '+o.status);pendingCancels.add(x.id);try{await call(c,'/v2/orders/'+x.id,{method:'DELETE'});return {requested:true,id:x.id};}catch(e){if(e.status&&e.status<500)pendingCancels.delete(x.id);throw e;}}));
 if(m==='POST'&&p==='/api/reprice')return json(res,200,await mutate(async()=>{const x=await body(req);guardFish();if(c!==conn||uncertain||!idOk(x.id)||pendingCancels.has(x.id)||x.confirm!==`SEND ${c.mode.toUpperCase()}`)throw Error('Reprice blocked.');const o=await call(c,'/v2/orders/'+x.id),price=Number(x.price);if(!['new','partially_filled'].includes(o.status)||o.type!=='limit'||o.order_class==='mleg'||!parseSymbol(o.symbol)||!Number.isFinite(price)||price<=0||Math.abs(price*100-Math.round(price*100))>1e-6)throw Error('Order is not eligible for single-leg limit repricing.');const client_order_id='desk-'+randomUUID();uncertain={client_order_id,kind:'replace',at:new Date().toISOString()};try{const r=await call(c,'/v2/orders/'+x.id,{method:'PATCH',data:{limit_price:price.toFixed(2),client_order_id}});uncertain=null;lastSubmit={client_order_id,id:r.id,status:r.status};return r;}catch(e){if(e.status&&e.status<500&&![408,409,429].includes(e.status))uncertain=null;throw e;}}));
 return json(res,404,{error:'Unknown route'});
 }catch(e){return json(res,Math.min(599,Math.max(400,e.status||400)),{error:String(e.message||'Request failed'),uncertain});}
});
server.listen(port,'127.0.0.1',()=>console.log(`Alpaca Desk: ${origin}\nCredentials are memory-only. Ctrl+C to stop.`));
