// Explicit SDK initializer for a Node pilot with persistent SDK storage. No key, payment
// or network action until the caller invokes initDevnetRuntime. Pin dependency lock before use.
import { assertDevnetRpc } from './atomiq.mjs';
export async function initDevnetRuntime({sdk,solana,storageOptions,fetcher=fetch}) {
  if(typeof storageOptions?.swapStorage!=='function'||typeof storageOptions?.chainStorageCtor!=='function')
    throw Error('both persistent SDK storage hooks required; see SDK Node setup');
  const verify=()=>assertDevnetRpc(fetcher);
  await verify();
  const factory=new sdk.SwapperFactory([solana.SolanaInitializer]);
  const swapper=factory.newSwapper({...storageOptions,
    chains:{SOLANA:{rpcUrl:'https://api.devnet.solana.com'}},
    bitcoinNetwork:sdk.BitcoinNetwork.TESTNET4,
    saveUninitializedSwaps:true,noSwapCache:true,
    pricingFeeDifferencePPM:20000n,getRequestTimeout:10000,postRequestTimeout:10000});
  await swapper.init();
  return {swapper,sourceToken:factory.Tokens.SOLANA.SOL,btcToken:factory.Tokens.BITCOIN.BTC,
    exactOut:sdk.SwapAmountType.EXACT_OUT,bitcoinNetwork:'testnet4',solanaNetwork:'devnet',assertDevnet:verify,
    restoreSwap:(id)=>swapper.getTypedSwapById(id,'SOLANA',sdk.SwapType.TO_BTC)};
}
