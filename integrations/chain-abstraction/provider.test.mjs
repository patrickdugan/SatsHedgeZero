import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {accountScript} from '../../ui/venue/settle.js';
import {hex,bech32mEncode} from '../../ui/venue/crypto.js';
import {quoteAtomiq,executeAtomiq,inspectAtomiq,refundAtomiq,refundApprovalId,assertDevnetRpc,DEVNET_GENESIS} from './atomiq.mjs';
import {initDevnetRuntime} from './atomiq-devnet.mjs';
import {createFileJournal} from './swap-journal.mjs';
import {cappedNearFundingQuote} from './near-funding.mjs';
import {planRoutes} from './routes.mjs';

const owner='79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798';
const batcherKey='c6047f9441ed7d6d3045406e95c07cd85c778e4b8cef3ca7abac09b95c709ee5';
const now=()=>1700000000000;
async function fixture(){
  const script=await accountScript(owner,batcherKey,1000);
  const address=bech32mEncode('tb',1,script.outputKey);
  const pin={owner,batcherKey,network:'testnet4',expectedAddress:address};
  let view={network:'testnet4',tip_height:600,batcher_key:batcherKey,min_conf:1,deposit:{address,script:{spk:hex(script.spk)},refund_height:1000,credit_by_height:800},account:null,seen:null};
  const api=async path=>path==='/api/status'?{collateral:{network:view.network,batcher_key:batcherKey,tip_height:view.tip_height,min_conf:1,rpc_error:null}}:structuredClone(view);
  const sourceAddress='1'.repeat(32),walletHex='00'.repeat(32);
  const signer={getAddress:()=>sourceAddress};
  const sourceToken={chainId:'SOLANA',ticker:'SOL',decimals:9,address:'native-fixture'},btcToken={chainId:'BITCOIN',ticker:'BTC',decimals:8,address:''};
  let execs=0,refunds=0,refund=false,success=false;
  const swap={getId:()=> 'fixture-swap',getInputAddress:()=>sourceAddress,getOutputAddress:()=>address,getInputToken:()=>sourceToken,getOutputToken:()=>btcToken,
    getInput:()=>({token:sourceToken,rawAmount:1000n}),getOutput:()=>({token:btcToken,rawAmount:20000n}),getSmartChainNetworkFee:async()=>({token:sourceToken,rawAmount:50n}),
    getQuoteExpiry:()=>now()+120000,getExpiry:()=>now()+43200000,isQuoteExpired:()=>false,isQuoteSoftExpired:()=>false,isInitiated:()=>execs>0,
    getOutputTxId:()=>success?'ab'.repeat(32):null,isSuccessful:()=>success,isRefundable:()=>refund,isFailed:()=>false,
    execute:async()=>{execs++;success=true;return true;},getRefundNetworkFee:async()=>({token:sourceToken,rawAmount:30n}),refund:async()=>{refunds++;refund=false;return 'fixture-refund';}};
  const runtime={swapper:{swap:async(...args)=>{assert.deepEqual(args,[sourceToken,btcToken,20000n,7,sourceAddress,address]);return swap;}},
    sourceToken,btcToken,exactOut:7,bitcoinNetwork:'testnet4',solanaNetwork:'devnet',assertDevnet:async()=>{},restoreSwap:async id=>id===swap.getId()?swap:null};
  return {runtime,signer,api,pin,sourceAddress,walletHex,amountSats:20000n,maxLamports:2000n,now,swap,execs:()=>execs,refunds:()=>refunds,allowRefund:()=>{success=false;refund=true;},mutate:v=>{view={...view,...v}}};
}
test('devnet/testnet4 route, exact-output SDK quote, approval and durable one-attempt journal',async()=>{
 const f=await fixture(),q=await quoteAtomiq(f),dir=await mkdtemp(join(tmpdir(),'shz-swap-'));
 try{
  const journal=await createFileJournal(dir),arg={...f,...q,journal,approvedId:q.receipt.approvalId};
  assert.equal(planRoutes({chain:'sol',destination:'btc-collateral',network:'testnet4'})[0].mode,'testnet-sdk-pilot');
  assert.equal(q.receipt.amountSats,'20000');assert.equal(q.receipt.amountIn,'1000');
  await assert.rejects(executeAtomiq(arg),/disabled/);
  await assert.rejects(executeAtomiq({...arg,enableTestnetExecution:true,approvedId:'bad'}),/approval/);
  const r=await executeAtomiq({...arg,enableTestnetExecution:true});
  assert.equal(r.state,'await-bitcoin-confirmation');assert.equal(r.collateralCredit,false);assert.equal(f.execs(),1);
  assert.equal((await journal.read(q.receipt)).receipt.approvalId,q.receipt.approvalId);
  await assert.rejects(journal.reserve(q.receipt),/EEXIST/);
  assert.equal(inspectAtomiq({...arg}).collateralCredit,false);
 }finally{await rm(dir,{recursive:true,force:true});}
});
test('quote rejects cross-network, signer substitution, output mutation, short horizon and cost excess',async()=>{
 let f=await fixture();
 await assert.rejects(quoteAtomiq({...f,runtime:{...f.runtime,solanaNetwork:'mainnet'}}),/network mismatch/);
 await assert.rejects(quoteAtomiq({...f,walletHex:'ab'.repeat(32)}),/signer/);
 await assert.rejects(quoteAtomiq({...f,maxLamports:1049n}),/fee/);
 f.swap.getOutputAddress=()=> 'other';await assert.rejects(quoteAtomiq(f),/recipient/);
 f=await fixture();f.mutate({tip_height:700});await assert.rejects(quoteAtomiq(f),/horizon/);
 f=await fixture();f.swap.getExpiry=()=>now()+90000000;await assert.rejects(quoteAtomiq(f),/refund horizon/);
});
test('ambiguous execution is reserved; explicit refundable swap only, no automatic retry',async()=>{
 const f=await fixture(),q=await quoteAtomiq(f),dir=await mkdtemp(join(tmpdir(),'shz-swap-'));
 try{
  const journal=await createFileJournal(dir),arg={...f,...q,journal,approvedId:q.receipt.approvalId,enableTestnetExecution:true};
  f.swap.execute=async()=>{throw Error('RPC disconnected after possible submission');};
  await assert.rejects(executeAtomiq(arg),/RPC disconnected/);
  await assert.rejects(executeAtomiq(arg),/EEXIST/);
  const refundArg={...arg,maxRefundLamports:100n,approvedRefundId:refundApprovalId(q.receipt,100n)};
  await assert.rejects(refundAtomiq({...arg,maxRefundLamports:100n,approvedRefundId:q.receipt.approvalId}),/approval required/);
  await assert.rejects(refundAtomiq(refundArg),/not refundable/);
  f.allowRefund();
  assert.equal(inspectAtomiq(arg).state,'refund-available');
  await assert.rejects(refundAtomiq({...refundArg,maxRefundLamports:29n,approvedRefundId:refundApprovalId(q.receipt,29n)}),/fee/);
  assert.equal((await refundAtomiq(refundArg)).collateralCredit,false);
  assert.equal(f.refunds(),1);
 }finally{await rm(dir,{recursive:true,force:true});}
});
test('post-approval funding mutation fails closed before execution',async()=>{
 const f=await fixture(),q=await quoteAtomiq(f),dir=await mkdtemp(join(tmpdir(),'shz-swap-'));
 try{
  f.mutate({seen:{txid:'old'}});
  await assert.rejects(executeAtomiq({...f,...q,journal:await createFileJournal(dir),approvedId:q.receipt.approvalId,enableTestnetExecution:true}),/existing collateral/);
  assert.equal(f.execs(),0);
 }finally{await rm(dir,{recursive:true,force:true});}
});
test('RPC genesis verified',async()=>{
 await assertDevnetRpc(async(url,opts)=>{assert.equal(JSON.parse(opts.body).method,'getGenesisHash');return {ok:true,json:async()=>({result:DEVNET_GENESIS})};});
 await assert.rejects(assertDevnetRpc(async()=>({ok:true,json:async()=>({result:'mainnet'})})),/genesis mismatch/);
});
test('NEAR exact output uses amountIn with slippage baked in; checksum, pin and cap',async()=>{
 const script=await accountScript(owner,batcherKey,1000),recipient=bech32mEncode('bc',1,script.outputKey);
 const source={chain:'sol',id:'nep141:fixture.sol',decimals:6},btc={chain:'btc',id:'nep141:fixture.btc',decimals:8};
 const request={source,btc,allowedSource:source,allowedBtc:btc,recipient,expectedSpk:hex(script.spk),maxInput:'1100',
   tokens:[{assetId:source.id,blockchain:'sol',decimals:6},{assetId:btc.id,blockchain:'btc',decimals:8}],amountSats:'20000',refundTo:'1'.repeat(32),network:'mainnet',nowMs:now(),deadlineMs:now()+180000};
 const fetcher=async(url,init)=>({ok:true,json:async()=>({quoteRequest:JSON.parse(init.body),quote:{amountIn:'1050',minAmountIn:'1000',amountOut:'20000',minAmountOut:'20000'}})});
 const q=await cappedNearFundingQuote(request,fetcher);
 assert.equal(q.maxAmountIn,'1050');assert.equal(q.collateralCredit,false);assert.equal(q.depositAddress,undefined);
 await assert.rejects(cappedNearFundingQuote({...request,maxInput:'1049'},fetcher),/cap/);
 await assert.rejects(cappedNearFundingQuote({...request,recipient:recipient.slice(0,-1)+'x'},fetcher),/checksum|mismatch/);
 await assert.rejects(cappedNearFundingQuote({...request,allowedSource:btc},fetcher),/allowlisted/);
});

test('actual SDK configuration shape: persistent hooks, testnet4 and pre-init storage',async()=>{
  let options,initCalls=0;
  const source={chainId:'SOLANA',ticker:'SOL',address:'native-fixture',decimals:9};
  const btc={chainId:'BITCOIN',ticker:'BTC',address:'',decimals:8};
  const swapper={init:async()=>{initCalls++;},getTypedSwapById:async(...args)=>args};
  class Factory {
    constructor(chains){assert.deepEqual(chains,['SolanaInitializer']);this.Tokens={SOLANA:{SOL:source},BITCOIN:{BTC:btc}};}
    newSwapper(o){options=o;return swapper;}
  }
  const sdk={SwapperFactory:Factory,BitcoinNetwork:{TESTNET4:4},SwapAmountType:{EXACT_OUT:7},SwapType:{TO_BTC:8}};
  const solana={SolanaInitializer:'SolanaInitializer'},fetcher=async()=>({ok:true,json:async()=>({result:DEVNET_GENESIS})});
  await assert.rejects(initDevnetRuntime({sdk,solana,storageOptions:{storage:{}},fetcher}),/both persistent/);
  const swapStorage=()=>({}),chainStorageCtor=()=>({});
  const rt=await initDevnetRuntime({sdk,solana,storageOptions:{swapStorage,chainStorageCtor,bitcoinNetwork:0},fetcher});
  assert.equal(initCalls,1);assert.equal(options.bitcoinNetwork,4);assert.equal(options.saveUninitializedSwaps,true);assert.equal(options.noSwapCache,true);
  assert.equal(options.swapStorage,swapStorage);assert.equal(options.chainStorageCtor,chainStorageCtor);
  assert.deepEqual(await rt.restoreSwap('id'),['id','SOLANA',8]);
});
test('refuse to sign a quote missing from SDK persistent store',async()=>{
 const f=await fixture(),q=await quoteAtomiq(f),dir=await mkdtemp(join(tmpdir(),'shz-swap-'));
 try{
  const journal=await createFileJournal(dir);
  await assert.rejects(executeAtomiq({...f,...q,runtime:{...f.runtime,restoreSwap:async()=>null},journal,approvedId:q.receipt.approvalId,enableTestnetExecution:true}),/stored quote missing/);
  assert.equal(f.execs(),0);
 }finally{await rm(dir,{recursive:true,force:true});}
});
