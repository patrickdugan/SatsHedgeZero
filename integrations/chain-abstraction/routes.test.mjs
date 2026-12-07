import test from 'node:test';
import assert from 'node:assert/strict';
import {planRoutes,makeNearDryQuote,nearDryQuote} from './routes.mjs';
import {verifiedNativeDeposit} from './native.mjs';
import {accountScript} from '../../ui/venue/settle.js';
import {hex,bech32mEncode} from '../../ui/venue/crypto.js';
test('prefer direct native BTC; never mix Lightning payment with collateral credit',()=>{
  assert.equal(planRoutes({chain:'btc',destination:'btc-collateral',network:'testnet4'})[0].provider,'direct-btc');
  assert.equal(planRoutes({chain:'btc',destination:'btc-collateral',network:'mainnet'})[0].mode,'planned');
  assert.equal(planRoutes({chain:'sol',destination:'lightning',network:'mainnet'})[0].mode,'planned');
  assert.equal(planRoutes({chain:'btcln',destination:'btc-collateral',network:'mainnet'})[0].provider,'ln-to-btc');
  assert.ok(planRoutes({chain:'eth',destination:'btc-collateral',network:'testnet4'}).every(x=>x.mode==='disabled'));
  assert.equal(planRoutes({chain:'sol',destination:'tap',network:'mainnet'})[0].mode,'disabled');
});
const req={tokens:[{assetId:'nep141:fixture.sol',blockchain:'sol',decimals:6},{assetId:'nep141:fixture.btc',blockchain:'btc',decimals:8}],
 source:{chain:'sol',id:'nep141:fixture.sol',decimals:6},btc:{chain:'btc',id:'nep141:fixture.btc',decimals:8},
 amountSats:'20000',recipient:'bc1q'+'a'.repeat(38),refundTo:'1'.repeat(32),nowMs:1700000000000,deadlineMs:1700000180000,network:'mainnet'};
test('NEAR dry exact-output quote; reject network, identity, deadline, slippage and amount mutations',()=>{
  const q=makeNearDryQuote(req);
  assert.equal(q.dry,true);assert.equal(q.amount,'20000');assert.equal(q.swapType,'EXACT_OUTPUT');
  assert.equal(q.recipient,req.recipient);assert.equal(q.refundTo,req.refundTo);
  for(const mutation of [{network:'testnet4'},{amountSats:'1.1'},{slippageBps:101},{deadlineMs:req.nowMs},
    {refundTo:'0x'+'1'.repeat(40)},{recipient:'tb1q'+'a'.repeat(38)},{source:{...req.source,decimals:9}}])
    assert.throws(()=>makeNearDryQuote({...req,...mutation}));
});
test('quote reply must bind request; payable fields are discarded',async()=>{
  const fake=async(url,init)=>{
    assert.equal(url,'https://1click.chaindefuser.com/v0/quote');
    assert.equal(init.redirect,'error'); const quoteRequest=JSON.parse(init.body);
    return {ok:true,json:async()=>({quoteRequest,quote:{amountIn:'1000000',amountOut:'20000',maxAmountIn:'1005000',depositAddress:'do-not-pay'}})};
  };
  const result=await nearDryQuote(req,fake);
  assert.equal(result.mode,'dry-quote-only'); assert.equal(result.amountOut,'20000');assert.equal(result.depositAddress,undefined);
  await assert.rejects(nearDryQuote(req,async()=>({ok:true,json:async()=>({quoteRequest:{...makeNearDryQuote(req),recipient:'wrong'},quote:{amountIn:'1',amountOut:'20000'}})})));
});
const owner='79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const batcherKey='c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5';
test('verify actual SHZ Taproot output; reject mutations and existing deposit',async()=>{
  const s=await accountScript(owner,batcherKey,1000);
  const address=bech32mEncode('tb',1,s.outputKey);
  const view={network:'testnet4',tip_height:600,batcher_key:batcherKey,min_conf:1,deposit:{
    refund_height:1000,credit_by_height:800,script:{spk:hex(s.spk)},address},account:null,seen:null};
  const cfg={owner,batcherKey,network:'testnet4',minLockBlocks:200,minRemainingBlocks:12};
  assert.equal((await verifiedNativeDeposit(view,cfg)).address,address);
  for(const mutated of [{...view,network:'mainnet'},{...view,seen:{}},{...view,account:{}},{...view,tip_height:790},
     {...view,deposit:{...view.deposit,address:bech32mEncode('tb',1,new Uint8Array(32))}},
     {...view,deposit:{...view.deposit,refund_height:1001}},
     {...view,deposit:{...view.deposit,script:{spk:'5120'+'00'.repeat(32)}}}])
    await assert.rejects(verifiedNativeDeposit(mutated,cfg));
  await assert.rejects(verifiedNativeDeposit(view,{...cfg,owner:batcherKey}));
  await assert.rejects(verifiedNativeDeposit(view,{...cfg,batcherKey:owner}));
});
