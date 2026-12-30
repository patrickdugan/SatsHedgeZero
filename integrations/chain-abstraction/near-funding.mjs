// Mainnet dry planning only. This wrapper adds a checksum, P2TR script match,
 // pinned assets and input cap. No deposit address, transaction or collateral credit.
import {hex} from '../../ui/venue/crypto.js';
import {decodeAddress} from '../../ui/venue/settle.js';
import {nearDryQuote} from './routes.mjs';
export async function cappedNearFundingQuote({source,btc,allowedSource,allowedBtc,recipient,expectedSpk,maxInput,...rest},fetcher=fetch) {
  if(source?.id!==allowedSource?.id||source?.chain!==allowedSource?.chain||source?.decimals!==allowedSource?.decimals||
     btc?.id!==allowedBtc?.id||btc?.chain!=='btc'||allowedBtc?.chain!=='btc'||btc?.decimals!==8||allowedBtc?.decimals!==8)
    throw Error('asset not independently allowlisted');
  if(typeof maxInput!=='string'||!/^[1-9][0-9]*$/.test(maxInput))throw Error('input cap required');
  if(typeof expectedSpk!=='string'||!/^5120[0-9a-f]{64}$/.test(expectedSpk)||hex(decodeAddress(recipient,'bc'))!==expectedSpk)
    throw Error('mainnet P2TR destination mismatch');
  const q=await nearDryQuote({source,btc,recipient,...rest},fetcher);
  if(BigInt(q.amountIn)>BigInt(maxInput)||BigInt(q.maxAmountIn)>BigInt(maxInput))throw Error('quote exceeds input cap');
  return {...q,source:source.id,destination:btc.id,recipient,collateralCredit:false};
}
