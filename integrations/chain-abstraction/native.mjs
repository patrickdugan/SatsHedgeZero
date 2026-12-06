// Verify existing SHZ deposit output locally. This module cannot send or credit funds.
import { hex } from '../../ui/venue/crypto.js';
import { accountScript, decodeAddress, HRP } from '../../ui/venue/settle.js';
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
