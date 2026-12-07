import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {prepareNativeFunding,fundingMatches} from '../native-funding.js';
import * as Coll from '../collateral.js';
const V=JSON.parse(readFileSync(new URL('../../../sdk/vectors/collateral_vectors.json',import.meta.url),'utf8'));
const pin={owner:V.trader,batcherKey:V.batcher,network:'regtest',expectedAddress:V.account_in.address_regtest};
const view={network:'regtest',tip_height:100,batcher_key:V.batcher,min_conf:1,account:null,seen:null,
  deposit:{address:V.account_in.address_regtest,script:V.account_in,refund_height:V.refund_height_in,credit_by_height:120}};
const status={collateral:{network:'regtest',tip_height:100,batcher_key:V.batcher,min_conf:1,rpc_error:null}};
const apiFor=(c=view,s=status)=>async path=>{if(path==='/api/status')return structuredClone(s);assert.equal(path,'/api/collateral/'+V.trader);return structuredClone(c);};
test('real Rust-generated script fixture; short owner-bound display approval',async()=>{
 const proof=await prepareNativeFunding(apiFor(),{...pin,now:()=>1000});
 assert.equal(proof.spk,V.account_in.spk);assert.equal(proof.validUntil,61000);
 assert.equal(fundingMatches(proof,view,V.trader,1000),true);
 for(const v of [{...view,seen:{}},{...view,account:{}},{...view,network:'testnet4'},{...view,tip_height:99},{...view,tip_height:115},
    {...view,deposit:{...view.deposit,address:'changed'}},{...view,deposit:{...view.deposit,credit_by_height:121}},
    {...view,deposit:{...view.deposit,script:{spk:'5120'+'00'.repeat(32)}}}])
   assert.equal(fundingMatches(proof,v,V.trader,1000),false);
 assert.equal(fundingMatches(proof,view,V.batcher,1000),false);
 assert.equal(fundingMatches(proof,view,V.trader,61000),false);
});
test('fresh status, independent pin, and exact address gate',async()=>{
 for(const [c,s,p] of [
   [view,{collateral:{...status.collateral,rpc_error:'offline'}},pin],
   [view,{collateral:{...status.collateral,min_conf:2}},pin],
   [view,{collateral:{...status.collateral,tip_height:101}},pin],
   [view,status,{...pin,batcherKey:V.trader}],
   [view,status,{...pin,network:'mainnet'}],
   [view,status,{...pin,expectedAddress:'other'}],
   [{...view,seen:{}},status,pin],
   [{...view,deposit:{...view.deposit,credit_by_height:105}},status,pin],
 ]) await assert.rejects(prepareNativeFunding(apiFor(c,s),p));
});
test('venue masks payable address/QR until verified, masks on owner change or failed refresh',async()=>{
 let current=view, fail=false;
 const st={owner:V.trader,account:null,collateral:status.collateral};
 const api=async path=>{if(fail)throw Error('offline');return apiFor(current)(path);};
 Coll.init({st,api,esc:s=>String(s??''),fmt:String,short:s=>s,rerender:()=>{},store:{get:()=>null}});
 await Coll.refresh();assert.ok(!Coll.walletHtml().includes(pin.expectedAddress));assert.match(Coll.walletHtml(),/Verify native BTC deposit/);
 await Coll.verifyFunding(pin);assert.ok(Coll.walletHtml().includes(pin.expectedAddress));assert.match(Coll.walletHtml(),/Phantom mainnet BTC cannot fund/);
 st.owner=V.batcher;assert.ok(!Coll.walletHtml().includes(pin.expectedAddress));st.owner=V.trader;
 current={...view,seen:{txid:'a',vout:0,value:50000,confirmations:0,required:1}};
 await Coll.refresh();assert.ok(!Coll.walletHtml().includes(pin.expectedAddress));assert.match(Coll.walletHtml(),/Deposit seen/);
 current=view;await Coll.refresh();assert.ok(!Coll.walletHtml().includes(pin.expectedAddress));
 await Coll.verifyFunding(pin);fail=true;await Coll.refresh();assert.ok(!Coll.walletHtml().includes(pin.expectedAddress));
});
