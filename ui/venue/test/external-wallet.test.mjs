import {test} from 'node:test';
import assert from 'node:assert/strict';
import {hex,unhex,pubkey} from '../crypto.js';
import {linkHash} from '../wallet.js';
import {connectExternal,externalMessage,externalProvider} from '../external-wallet.js';
const network='07'.repeat(32), now=1700000000000000, secret=unhex('05'.repeat(32));
const owner=hex(pubkey(secret)), wallet='12'.repeat(20), sol='34'.repeat(32);
async function mockApi(kind,addr,mutate=x=>x) {
  const token=new Uint8Array(112); token.set(unhex(owner),0); token.fill(9,48);
  const data=new DataView(token.buffer);const expiry=now+300000000,linkExpiry=now+86400000000;
  data.setBigUint64(32,BigInt(linkExpiry));data.setBigUint64(40,BigInt(expiry));
  const hash=hex(await linkHash(network,kind,unhex(addr),unhex(owner),token.slice(80),linkExpiry));
  let calls=0;
  const api=async(path,b)=>{
    calls++;
    if(path.endsWith('/challenge')){
      assert.deepEqual(b,{kind,wallet:addr,trade_key:owner});
      return mutate({kind,wallet:addr,trade_key:owner,venue:network,challenge:hex(token),hash,expires_us:expiry,link_expires_us:linkExpiry,
        message:externalMessage(network,kind,addr,owner,hash,linkExpiry)});
    }
    assert.equal(path,'/api/wallet/external/link');
    assert.equal(b.kind,kind);assert.equal(b.wallet,addr);assert.equal(b.challenge,hex(token));assert.equal(b.session_signature.length,128);
    assert.equal(b.wallet_signature.length,kind==='evm'?130:128);
    return {trade_key:owner,link:{kind,wallet:addr,expires_us:linkExpiry}};
  };
  return {api,count:()=>calls};
}
const common={network,tradeKeyFor:()=>secret,nowUs:()=>now};
test('MetaMask requests only account access and personal_sign; verify receipt',async()=>{
 const m=await mockApi('evm',wallet);
 let methods=[];
 const provider={isMetaMask:true,request:async({method,params})=>{
   methods.push(method);
   if(method==='personal_sign'){
     assert.equal(params[1],'0x'+wallet);
     const msg=new TextDecoder().decode(unhex(params[0].slice(2)));
     assert.match(msg,/Lightninger TESTNET wallet link v1/);
     assert.match(msg,new RegExp(owner));
     return '0x'+'11'.repeat(65);
   }
   return ['0x'+wallet];
 }};
 const r=await connectExternal({...common,kind:'evm',provider,api:m.api});
 assert.equal(r.trade_key,owner);assert.equal(r.wallet,wallet);assert.equal(m.count(),2);
 assert.deepEqual(methods,['eth_requestAccounts','personal_sign','eth_accounts']);
 assert.equal(externalProvider('evm',{ethereum:provider}),provider);
 assert.equal(externalProvider('evm',{ethereum:{providers:[provider,provider]}}),null);
});
test('Phantom Solana signing; account mutation and challenge substitution refuse link',async()=>{
 const pk={toBytes:()=>unhex(sol)};
 const provider={isPhantom:true,publicKey:pk,connect:async()=>({publicKey:pk}),
   signMessage:async()=>({signature:new Uint8Array(64),publicKey:pk})};
 const m=await mockApi('solana',sol);
 assert.equal((await connectExternal({...common,kind:'solana',provider,api:m.api})).wallet,sol);
 assert.equal(externalProvider('solana',{phantom:{solana:provider}}),provider);
 const bad=await mockApi('solana',sol,x=>({...x,message:'send funds'}));
 await assert.rejects(connectExternal({...common,kind:'solana',provider,api:bad.api}),/message mismatch/);
 assert.equal(bad.count(),1);
 const changed=await mockApi('solana',sol);
 provider.signMessage=async()=>({signature:new Uint8Array(64),publicKey:{toBytes:()=>unhex('ab'.repeat(32))}});
 await assert.rejects(connectExternal({...common,kind:'solana',provider,api:changed.api}),/changed Solana account/);
 assert.equal(changed.count(),1);
});
test('aborted and expired challenges refuse wallet signing',async()=>{
 const m=await mockApi('evm',wallet,x=>({...x,expires_us:now}));
 let signatures=0;
 const provider={request:async({method})=>{if(method==='personal_sign')signatures++;return ['0x'+wallet]}};
 await assert.rejects(connectExternal({...common,kind:'evm',provider,api:m.api}),/expiry mismatch/);
 const ctl=new AbortController();ctl.abort();
 await assert.rejects(connectExternal({...common,kind:'evm',provider,api:m.api,signal:ctl.signal}),/cancelled/);
 assert.equal(signatures,0);
});
