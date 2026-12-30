// Verify existing SHZ deposit output locally. This module cannot send or credit funds.
import { hex } from './crypto.js';
import { accountScript, decodeAddress, HRP } from './settle.js';
const isKey = x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const height = x=>Number.isSafeInteger(x)&&x>0&&x<=499999999;
export async function verifiedNativeDeposit(view,{owner,batcherKey,network,minLockBlocks,minRemainingBlocks}) {
  if (!['regtest','testnet4'].includes(network)||view?.network!==network) throw Error('testnet network mismatch');
  if(!isKey(owner)||!isKey(batcherKey)||view.batcher_key!==batcherKey) throw Error('owner or pinned batcher mismatch');
  if(view.account||view.seen) throw Error('existing collateral/deposit; do not send twice');
  const d=view.deposit;
  if(!d||!height(view.tip_height)||!height(d.refund_height)||!height(d.credit_by_height)) throw Error('invalid deposit heights');
  if(!height(minLockBlocks)||!height(minRemainingBlocks)||d.refund_height-d.credit_by_height<minLockBlocks||
     d.credit_by_height-view.tip_height<minRemainingBlocks) throw Error('insufficient confirmation/refund horizon');
  if(!Number.isSafeInteger(view.min_conf)||view.min_conf<1||minRemainingBlocks<view.min_conf) throw Error('invalid confirmation policy');
  const script=await accountScript(owner,batcherKey,d.refund_height);
  const spk=hex(script.spk);
  if(d.script?.spk!==spk||hex(decodeAddress(d.address,HRP[network]))!==spk) throw Error('deposit script mismatch');
  return Object.freeze({mode:'testnet-preflight',address:d.address,spk,network,owner,batcherKey,
    refundHeight:d.refund_height,creditByHeight:d.credit_by_height,minConf:view.min_conf});
}

/** The user supplies network/key from an independently reviewed deployment receipt. */
export async function prepareNativeFunding(api, {owner, network, batcherKey, expectedAddress, now = Date.now}) {
  if (!isKey(owner)||!isKey(batcherKey)||!['regtest','testnet4'].includes(network)) throw Error('invalid independent deployment pin');
  const status = (await api('/api/status'))?.collateral;
  if (!status || status.rpc_error || status.network!==network || status.batcher_key!==batcherKey)
    throw Error('collateral service unavailable or deployment pin mismatch');
  const view = await api('/api/collateral/'+owner);
  if (view?.deposit?.address!==expectedAddress) throw Error('deposit changed; inspect before authorizing a new address');
  if (view.min_conf!==status.min_conf || !height(status.tip_height) || view.tip_height<status.tip_height)
    throw Error('inconsistent or stale chain status');
  const proof=await verifiedNativeDeposit(view,{owner,batcherKey,network,minLockBlocks:12,minRemainingBlocks:Math.max(6,status.min_conf)});
  return Object.freeze({...proof,checkedTip:view.tip_height,validUntil:now()+60_000});
}

/** A proof is scoped to a single observed deposit, owner, deployment and short display window. */
export function fundingMatches(proof,view,owner,now=Date.now()) {
  const d=view?.deposit;
  return !!(proof && d && !view.account && !view.seen && proof.owner===owner &&
    proof.network===view.network && proof.batcherKey===view.batcher_key &&
    proof.address===d.address && proof.spk===d.script?.spk &&
    proof.refundHeight===d.refund_height && proof.creditByHeight===d.credit_by_height &&
    proof.minConf===view.min_conf && height(view.tip_height) && view.tip_height>=proof.checkedTip &&
    d.credit_by_height-view.tip_height>=Math.max(6,proof.minConf) &&
    Number.isFinite(proof.validUntil) && now<proof.validUntil);
}
