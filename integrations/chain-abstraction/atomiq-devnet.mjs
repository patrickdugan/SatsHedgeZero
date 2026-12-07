// Explicit SDK initializer for a Node pilot with persistent SDK storage. No key, payment
// or network action until the caller invokes initDevnetRuntime. Pin dependency lock before use.
import { assertDevnetRpc } from './atomiq.mjs';
export async function initDevnetRuntime({sdk,solana,storageOptions}) {
  if(typeof storageOptions?.storage!=='object'||!storageOptions.storage)
    throw Error('persistent SDK storage adapter required; see SDK Node setup');
  await assertDevnetRpc();
  const factory=new sdk.SwapperFactory([solana.SolanaInitializer]);
  const swapper=factory.newSwapper({...storageOptions,
    chains:{SOLANA:{rpcUrl:'https://api.devnet.solana.com'}},
    bitcoinNetwork:sdk.BitcoinNetwork.TESTNET4,
    pricingFeeDifferencePPM:20000n,getRequestTimeout:10000,postRequestTimeout:10000});
  await swapper.init();
  return {swapper,sourceToken:factory.Tokens.SOLANA.SOL,btcToken:factory.Tokens.BITCOIN.BTC,
    exactOut:sdk.SwapAmountType.EXACT_OUT,bitcoinNetwork:'testnet4',solanaNetwork:'devnet',assertDevnet:assertDevnetRpc};
}
