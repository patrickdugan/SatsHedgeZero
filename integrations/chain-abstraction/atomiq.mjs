// Testnet4 only. No venue balance writes, automatic retry, fallback or refund.
// SDK, signer and journal are trusted integration boundaries; use faucet-only keys.
import { createHash } from 'node:crypto';
import { prepareNativeFunding } from '../../ui/venue/native-funding.js';

export const DEVNET_GENESIS='EtWTRABZaYq6iMfeYKouRu166VU2xqa1wcaWoxPkrZBG';
export const POLICY=Object.freeze({minBlocks:144,maxSats:100000n,maxLamports:1000000000n,maxRefundMs:24*60*60*1000});
const base58='123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const req=(cond,msg)=>{if(!cond)throw Error(msg)};
const key=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const id=x=>typeof x==='string'&&x.length>0&&x.length<=256;
const uint=x=>typeof x==='bigint'&&x>=0n;
const sameToken=(a,b)=>a?.chainId===b?.chainId&&a?.address===b?.address&&a?.decimals===b?.decimals&&a?.ticker===b?.ticker;
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
function sourceHex(address) {
  req(typeof address==='string'&&address.length>=32&&address.length<=44,'invalid Solana address');
  let n=0n;
  for(const c of address){const d=base58.indexOf(c);req(d>=0,'invalid Solana address');n=n*58n+BigInt(d);}
  let h=n===0n?'':n.toString(16);if(h.length%2)h='0'+h;
  h='00'.repeat(address.match(/^1*/)[0].length)+h;
  req(key(h),'invalid Solana address length');
  return h;
}
const validSol=t=>t?.chainId==='SOLANA'&&t.ticker==='SOL'&&t.decimals===9&&typeof t.address==='string';
const validBtc=t=>t?.chainId==='BITCOIN'&&t.ticker==='BTC'&&t.decimals===8&&t.address==='';
const txid=s=>typeof s==='string'&&/^[0-9a-fA-F]{64}$/.test(s)?s.toLowerCase():null;
export async function assertDevnetRpc(fetcher=fetch) {
  const r=await fetcher('https://api.devnet.solana.com',{method:'POST',redirect:'error',headers:{'content-type':'application/json'},body:JSON.stringify({jsonrpc:'2.0',id:1,method:'getGenesisHash'})});
  req(r.ok,'devnet RPC unavailable');
  const j=await r.json();
  req(j?.result===DEVNET_GENESIS,'Solana devnet genesis mismatch');
}
/** All caller-supplied SDK dependencies must be initialized for TESTNET4. */
async function checkRuntime(runtime,signer,sourceAddress,walletHex) {
  req(runtime?.bitcoinNetwork==='testnet4'&&runtime?.solanaNetwork==='devnet','pilot network mismatch');
  req(validSol(runtime.sourceToken)&&validBtc(runtime.btcToken),'unsupported token');
  await runtime.assertDevnet();
  req(sourceHex(sourceAddress)===walletHex&&await signer.getAddress()===sourceAddress,'source signer / linked wallet mismatch');
}
async function deposit(api,pin,now) {
  req(pin?.network==='testnet4','Bitcoin testnet4 required');
  const p=await prepareNativeFunding(api,{...pin,now});
  req(p.creditByHeight-p.checkedTip>=Math.max(POLICY.minBlocks,p.minConf+12),'insufficient collateral credit horizon for swap');
  return p;
}
function matchesSwap(swap,runtime,sourceAddress,p,amountSats,maxLamports) {
  req(swap.getInputAddress()===sourceAddress&&swap.getOutputAddress()===p.address,'swap recipient or sender changed');
  req(sameToken(swap.getInputToken(),runtime.sourceToken)&&sameToken(swap.getOutputToken(),runtime.btcToken),'swap token changed');
  const input=swap.getInput(),output=swap.getOutput();
  req(sameToken(input.token,runtime.sourceToken)&&sameToken(output.token,runtime.btcToken),'swap amount token changed');
  req(uint(input.rawAmount)&&input.rawAmount>0n&&input.rawAmount<=maxLamports&&output.rawAmount===amountSats,'swap amount exceeds cap or output mismatch');
  return input.rawAmount;
}
async function quoteFields(swap,runtime,sourceAddress,p,amountSats,maxLamports,now) {
  const input=matchesSwap(swap,runtime,sourceAddress,p,amountSats,maxLamports);
  const quoteExpiry=swap.getQuoteExpiry(),refundExpiry=swap.getExpiry(),t=now();
  req(Number.isSafeInteger(quoteExpiry)&&quoteExpiry>t+30000&&!swap.isQuoteExpired()&&!swap.isQuoteSoftExpired()&&!swap.isInitiated(),'quote expired or already initiated');
  req(Number.isSafeInteger(refundExpiry)&&refundExpiry>quoteExpiry&&refundExpiry<=t+POLICY.maxRefundMs,'unsupported refund horizon');
  const fee=await swap.getSmartChainNetworkFee();
  req(sameToken(fee.token,runtime.sourceToken)&&uint(fee.rawAmount)&&input+fee.rawAmount<=maxLamports,'input plus estimated source fee exceeds cap');
  const swapId=swap.getId();
  req(id(swapId),'invalid SDK swap identifier');
  return {provider:'atomiq',network:'testnet4',sourceNetwork:'devnet',sourceAddress,sourceToken:runtime.sourceToken.address,
    owner:p.owner,batcherKey:p.batcherKey,recipient:p.address,spk:p.spk,creditByHeight:p.creditByHeight,refundHeight:p.refundHeight,
    amountSats:String(amountSats),amountIn:String(input),estimatedNetworkFee:String(fee.rawAmount),maxLamports:String(maxLamports),
    quoteExpiry,refundExpiry,swapId};
}
export async function quoteAtomiq({runtime,signer,api,pin,sourceAddress,walletHex,amountSats,maxLamports,now=Date.now}) {
  req(uint(amountSats)&&amountSats>0n&&amountSats<=POLICY.maxSats&&uint(maxLamports)&&maxLamports>0n&&maxLamports<=POLICY.maxLamports,'pilot amount cap');
  await checkRuntime(runtime,signer,sourceAddress,walletHex);
  const p=await deposit(api,pin,now);
  const swap=await runtime.swapper.swap(runtime.sourceToken,runtime.btcToken,amountSats,runtime.exactOut,sourceAddress,p.address);
  const fields=await quoteFields(swap,runtime,sourceAddress,p,amountSats,maxLamports,now);
  const receipt=Object.freeze({...fields,approvalId:hash(fields)});
  return {receipt,swap};
}
/** Caller explicitly approves the exact receipt. A reservation is synced before any signing.
 * An exception after reservation is ambiguous: never automatically execute a replacement. */
export async function executeAtomiq({runtime,signer,api,pin,walletHex,swap,receipt,approvedId,journal,enableTestnetExecution=false,now=Date.now}) {
  req(enableTestnetExecution===true,'testnet execution disabled');
  req(receipt&&key(receipt.approvalId)&&approvedId===receipt.approvalId,'explicit quote approval required');
  const {approvalId,...approved}=receipt;
  req(hash(approved)===approvalId,'receipt integrity mismatch');
  const amountSats=BigInt(receipt.amountSats),maxLamports=BigInt(receipt.maxLamports);
  req(amountSats>0n&&amountSats<=POLICY.maxSats&&maxLamports>0n&&maxLamports<=POLICY.maxLamports,'pilot amount cap');
  await checkRuntime(runtime,signer,receipt.sourceAddress,walletHex);
  const p=await deposit(api,pin,now);
  const fields=await quoteFields(swap,runtime,receipt.sourceAddress,p,amountSats,maxLamports,now);
  req(hash(fields)===approvalId,'quote changed; review a new quote');
  req(typeof journal?.reserve==='function'&&typeof journal?.record==='function','persistent journal required');
  // Require a recoverable pre-init swap in the SDK store before the irreversible step.
  req(typeof runtime.restoreSwap==='function','SDK recovery storage required');
  const stored=await runtime.restoreSwap(receipt.swapId);
  req(stored&&hash(await quoteFields(stored,runtime,receipt.sourceAddress,p,amountSats,maxLamports,now))===approvalId,'SDK stored quote missing or changed');
  await journal.reserve(receipt);
  try {
    // Re-check source account, quote and funding cutoff after reservation. A failed check
    // retains the reservation for manual reconciliation.
    await checkRuntime(runtime,signer,receipt.sourceAddress,walletHex);
    const fresh=await deposit(api,pin,now);
    req(hash(await quoteFields(stored,runtime,receipt.sourceAddress,fresh,amountSats,maxLamports,now))===approvalId,'quote or collateral changed after reservation');
    await journal.record(receipt,'execution-started',{});
    const result=await stored.execute(signer);
    const state=result===true?'await-bitcoin-confirmation':result===false?'inspect-refund':'execution-unknown';
    const outputTxid=txid(stored.getOutputTxId());
    await journal.record(receipt,state,{outputTxid});
    return {state,outputTxid,collateralCredit:false};
  } catch(e) {
    // Never release the reservation or imply that nothing was broadcast.
    await journal.record(receipt,'execution-unknown',{}).catch(()=>{});
    throw e;
  }
}
/** Restore a swap from the SDK's persistent store; verify all immutable quote fields.
 * This function has no signing or credit capability. */
export function inspectAtomiq({runtime,swap,receipt}) {
  req(swap.getId()===receipt.swapId&&runtime.sourceToken.address===receipt.sourceToken,'recovery swap mismatch');
  const input=matchesSwap(swap,runtime,receipt.sourceAddress,{address:receipt.recipient},BigInt(receipt.amountSats),BigInt(receipt.maxLamports));
  req(String(input)===receipt.amountIn,'recovery input mismatch');
  return {swapId:receipt.swapId,outputTxid:txid(swap.getOutputTxId()),
    state:swap.isSuccessful()?'await-bitcoin-confirmation':swap.isRefundable()?'refund-available':swap.isFailed()?'failed-inspect':'pending-inspect',
    collateralCredit:false};
}
/** Separate explicit refund approval. One attempt per journal reservation; if ambiguous,
 * reconcile on-chain before manual recovery. A refund never changes the venue balance. */
export function refundApprovalId(receipt,maxRefundLamports) {
  req(key(receipt?.approvalId)&&uint(maxRefundLamports)&&maxRefundLamports<=POLICY.maxLamports,'invalid refund approval');
  return hash({action:'testnet-refund',quoteApprovalId:receipt.approvalId,swapId:receipt.swapId,maxRefundLamports:String(maxRefundLamports)});
}
export async function refundAtomiq({runtime,signer,walletHex,swap,receipt,journal,approvedRefundId,maxRefundLamports,enableTestnetExecution=false}) {
  req(enableTestnetExecution===true&&approvedRefundId===refundApprovalId(receipt,maxRefundLamports),'explicit testnet refund approval required');
  const {approvalId,...fields}=receipt;
  req(hash(fields)===approvalId,'receipt integrity mismatch');
  req(uint(maxRefundLamports)&&maxRefundLamports<=POLICY.maxLamports,'invalid refund fee cap');
  await checkRuntime(runtime,signer,receipt.sourceAddress,walletHex);
  req(inspectAtomiq({runtime,swap,receipt}).state==='refund-available','swap is not refundable');
  const fee=await swap.getRefundNetworkFee();
  req(sameToken(fee.token,runtime.sourceToken)&&uint(fee.rawAmount)&&fee.rawAmount<=maxRefundLamports,'estimated refund fee exceeds cap');
  await journal.reserveRefund(receipt);
  try {
    req(await signer.getAddress()===receipt.sourceAddress&&swap.isRefundable(),'refund state changed');
    const refundTx=await swap.refund(signer);
    await journal.record(receipt,'refund-submitted',{refundTx:typeof refundTx==='string'?refundTx:null});
    return {state:'refund-submitted',collateralCredit:false};
  } catch(e) {
    await journal.record(receipt,'refund-unknown',{}).catch(()=>{});
    throw e;
  }
}
