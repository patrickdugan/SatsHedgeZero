// External wallet link v1. Wallet signatures prove identity only; the separate SHZ owner
// secret stays local. Never request a transaction, seed phrase, or generic signature.
import { hex, unhex, pubkey, bip340Sign } from './crypto.js';
import { linkHash } from './wallet.js';

const utf8 = s=>new TextEncoder().encode(s);
const solKey = pk=>{
  const bytes=pk?.toBytes?.();
  if (!(bytes instanceof Uint8Array)||bytes.length!==32) throw Error('invalid Solana public key');
  return hex(bytes);
};
const evmKey = accounts=>{
  const address=accounts?.[0];
  if(typeof address!=='string'||!/^0x[0-9a-fA-F]{40}$/.test(address)) throw Error('invalid EVM account');
  return address.slice(2).toLowerCase();
};
export function externalProvider(kind,win=globalThis) {
  if(kind==='solana') {
    const p=win.phantom?.solana;
    return p?.isPhantom&&typeof p.connect==='function'&&typeof p.signMessage==='function' ? p : null;
  }
  if(kind==='evm') {
    const p=win.ethereum;
    const candidates=(Array.isArray(p?.providers)?p.providers:[p]).filter(x=>x?.isMetaMask&&typeof x.request==='function');
    return candidates.length===1?candidates[0]:null;
  }
  return null;
}
export function externalMessage(network,kind,wallet,tradeKey,hash,expiry) {
  return ['Lightninger TESTNET wallet link v1','Venue network: '+network,'Wallet type: '+kind,'Wallet: '+wallet,
    'Owner key: '+tradeKey,'Authorization expires (unix microseconds): '+expiry,'Challenge: '+hash,
    'This authorizes the separate browser owner key; no payment or withdrawal is requested.'].join('\n');
}
export async function connectExternal({api,kind,provider,network,tradeKeyFor,nowUs=()=>Date.now()*1000,signal}) {
  if(!/^[0-9a-f]{64}$/.test(network)) throw Error('venue network unavailable');
  const check=()=>{if(signal?.aborted)throw Error('cancelled');};
  check();
  let wallet;
  if(kind==='solana') {
    const result=await provider.connect();
    wallet=solKey(result.publicKey);
    if(solKey(provider.publicKey)!==wallet)throw Error('Solana account changed');
  } else if(kind==='evm') {
    wallet=evmKey(await provider.request({method:'eth_requestAccounts'}));
  } else throw Error('unsupported wallet kind');
  check();
  const tradeSecret=tradeKeyFor(kind+'.'+wallet), tradeKey=hex(pubkey(tradeSecret));
  const c=await api('/api/wallet/external/challenge',{kind,wallet,trade_key:tradeKey});
  const token=unhex(c.challenge,112), data=new DataView(token.buffer,token.byteOffset,token.byteLength);
  const linkExpiry=Number(data.getBigUint64(32,false)), expiry=Number(data.getBigUint64(40,false)), now=nowUs();
  if(c.venue!==network||c.kind!==kind||c.wallet!==wallet||c.trade_key!==tradeKey||hex(token.slice(0,32))!==tradeKey||
     !Number.isSafeInteger(expiry)||!Number.isSafeInteger(linkExpiry)||c.expires_us!==expiry||c.link_expires_us!==linkExpiry||
     expiry<=now||expiry>now+360_000_000||linkExpiry<=expiry||linkExpiry>now+86_460_000_000)
    throw Error('challenge identity or expiry mismatch');
  const hash=hex(await linkHash(network,kind,unhex(wallet),unhex(tradeKey,32),token.slice(80),linkExpiry));
  const message=externalMessage(network,kind,wallet,tradeKey,hash,linkExpiry);
  if(c.hash!==hash||c.message!==message)throw Error('challenge message mismatch');
  check();
  let wallet_signature;
  if(kind==='solana') {
    const sig=await provider.signMessage(utf8(message),'utf8');
    if(!(sig.signature instanceof Uint8Array)||sig.signature.length!==64||solKey(sig.publicKey)!==wallet||solKey(provider.publicKey)!==wallet) throw Error('invalid signature or changed Solana account');
    wallet_signature=hex(sig.signature);
  } else {
    const sig=await provider.request({method:'personal_sign',params:['0x'+hex(utf8(message)),'0x'+wallet]});
    if(typeof sig!=='string'||!/^0x[0-9a-fA-F]{130}$/.test(sig)||evmKey(await provider.request({method:'eth_accounts'}))!==wallet) throw Error('invalid signature or changed EVM account');
    wallet_signature=sig.slice(2).toLowerCase();
  }
  check();
  if(nowUs()>=expiry)throw Error('challenge expired');
  const session_signature=hex(await bip340Sign(unhex(hash,32),tradeSecret));
  check();
  const r=await api('/api/wallet/external/link',{kind,wallet,challenge:c.challenge,wallet_signature,session_signature});
  check();
  if(r.trade_key!==tradeKey||r.link?.wallet!==wallet||r.link?.kind!==kind||r.link?.expires_us!==linkExpiry) throw Error('link receipt mismatch');
  return {kind,wallet,trade_key:tradeKey,expires_us:linkExpiry,tradeSecret};
}
