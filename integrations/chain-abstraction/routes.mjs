// Pure routing and read-only 1Click quote plumbing. Never broadcast or credit collateral.
const SOURCE_CHAINS = new Set(['sol','eth','base','arb','polygon','bnb','btc','btcln']);
const SMART = new Set(['sol','eth','base','arb','polygon','bnb']);
export function planRoutes({chain, destination, network}) {
  if (!SOURCE_CHAINS.has(chain)) throw Error('unsupported source chain');
  if (!['regtest','testnet4','mainnet'].includes(network)) throw Error('unknown network');
  if (!['btc-collateral','lightning','tap'].includes(destination)) throw Error('unknown destination');
  if (destination === 'tap') return [{provider:'tap',mode:'disabled',reason:'asset and bridge unverified'}];
  if (destination === 'btc-collateral' && chain === 'btc')
    return [{provider:'direct-btc',mode:network === 'mainnet' ? 'planned' : 'testnet-preflight',requires:'verified account script and chain watcher'}];
  if (destination === 'btc-collateral' && chain === 'btcln')
    return [{provider:'ln-to-btc',mode:'planned',requires:'separate confirmed collateral output'}];
  if (SMART.has(chain)) {
    if (destination === 'lightning') return [{provider:'atomiq',mode:'planned',requires:'fixed invoice and LN backend; no DLC credit'}];
    if(network==='testnet4'&&chain==='sol') return [
      {provider:'atomiq',mode:'testnet-sdk-pilot',requires:'Solana devnet native SOL, verified P2TR output, explicit approval and persistent journal'},
      {provider:'near-1click',mode:'disabled',reason:'mainnet-only quote path'}];
    return ['near-1click','atomiq'].map(provider=>({provider,mode:network === 'mainnet' ? 'dry-quote-only' : 'disabled',requires:'confirmed BTC output; provider chain and asset support'}));
  }
  return [{provider:'unsupported',mode:'disabled'}];
}
const positive = n => typeof n === 'string' && /^[1-9][0-9]*$/.test(n);
const asset = (tokens, id, chain, decimals) => {
  if (!Array.isArray(tokens) || typeof id !== 'string' || !id.startsWith('nep141:')) throw Error('invalid asset selection');
  const hits = tokens.filter(t=>t.assetId===id);
  if (hits.length!==1 || hits[0].blockchain!==chain || hits[0].decimals!==decimals) throw Error('asset identity mismatch');
  return id;
};
export function makeNearDryQuote({tokens, source, btc, amountSats, recipient, refundTo, slippageBps=50, deadlineMs, nowMs, network}) {
  if (network!=='mainnet' || !SMART.has(source?.chain) || btc?.chain!=='btc' || btc?.decimals!==8) throw Error('mainnet quote planning only');
  if (!positive(amountSats) || BigInt(amountSats)>2100000000000000n) throw Error('invalid output amount');
  // Syntax filter only: caller must verify full Bitcoin script/address and source refund ownership.
  if (typeof recipient!=='string' || !/^bc1[qp][a-z0-9]{10,87}$/.test(recipient)) throw Error('expected mainnet segwit recipient');
  if (typeof refundTo!=='string' || !(source.chain==='sol' ? /^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(refundTo) : /^0x[0-9a-fA-F]{40}$/.test(refundTo))) throw Error('refund address incompatible with source');
  if (!Number.isInteger(slippageBps)||slippageBps<0||slippageBps>100) throw Error('invalid slippage');
  if (!Number.isSafeInteger(nowMs)||!Number.isSafeInteger(deadlineMs)||deadlineMs<=nowMs||deadlineMs-nowMs>600000) throw Error('bad quote deadline');
  if (!Number.isInteger(source.decimals)||source.decimals<0||source.decimals>30) throw Error('invalid source decimals');
  return Object.freeze({dry:true,swapType:'EXACT_OUTPUT',slippageTolerance:slippageBps,
    originAsset:asset(tokens,source.id,source.chain,source.decimals),depositType:'ORIGIN_CHAIN',
    destinationAsset:asset(tokens,btc.id,'btc',8),amount:amountSats,recipient,recipientType:'DESTINATION_CHAIN',
    refundTo,refundType:'ORIGIN_CHAIN',deadline:new Date(deadlineMs).toISOString()});
}
const BASE='https://1click.chaindefuser.com/v0';
async function json(fetcher,url,init) {
  const r=await fetcher(url,{...init,redirect:'error',cache:'no-store'});
  if(!r.ok) throw Error('1Click HTTP '+r.status);
  return r.json();
}
export const getNearTokens=(fetcher=fetch)=>json(fetcher,BASE+'/tokens',{method:'GET'});
export async function nearDryQuote(input,fetcher=fetch) {
  const request=makeNearDryQuote(input);
  const response=await json(fetcher,BASE+'/quote',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(request)});
  const echo=response?.quoteRequest, q=response?.quote;
  if(!echo||Object.keys(request).some(k=>echo[k]!==request[k])) throw Error('quote request mismatch');
  if(!positive(q?.amountIn)||!positive(q?.amountOut)||BigInt(q.amountOut)!==BigInt(request.amount)) throw Error('invalid quote amounts');
  // EXACT_OUTPUT amountIn already includes input slippage; minAmountIn is the API's lower bound.
  if(q.minAmountIn!==undefined && (!positive(q.minAmountIn)||BigInt(q.minAmountIn)>BigInt(q.amountIn))) throw Error('invalid min input');
  if(q.minAmountOut!==undefined && (!positive(q.minAmountOut)||BigInt(q.minAmountOut)!==BigInt(request.amount))) throw Error('invalid exact output floor');
  if(q.maxAmountIn!==undefined && (!positive(q.maxAmountIn)||BigInt(q.maxAmountIn)<BigInt(q.amountIn))) throw Error('invalid max input');
  // Do not propagate payable deposit addresses, opaque provider data, or an execution instruction.
  return {mode:'dry-quote-only',amountIn:q.amountIn,amountOut:q.amountOut,maxAmountIn:q.maxAmountIn??q.amountIn,minAmountIn:q.minAmountIn??null,deadline:request.deadline};
}
