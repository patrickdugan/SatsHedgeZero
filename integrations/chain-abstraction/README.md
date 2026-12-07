# LN-INTENTS-01: wallet-native funding pilot

Status: testnet native funding UI and wallet authentication, isolated Atomiq SDK execution pilot, mainnet NEAR dry quote plumbing. No funds sent or credited by this bundle.

## Preferred path

Phantom has native SegWit and Taproot BTC send/receive, but its current help page says Bitcoin dApp connections are unsupported. Use Phantom's Solana wallet for identity (server-verifiable testnet wallet link), or the existing Nostr/LNURL wallet link, and the existing independently generated SHZ BIP340 owner key for collateral. Never request/import a Phantom seed or derive the owner key from a public wallet signature.

1. In the current venue, create/back up the owner key; obtain `POST /api/collateral/address {owner}` and `GET /api/collateral/<owner>`.
2. Click Verify native BTC deposit and supply the expected network and batcher key from an independent deployment receipt. The browser masks the address and QR until verification (60-second display window). Reconstruct `account(T,B,h)` using the existing browser settlement code, pin the batcher key from reviewed deployment configuration, enforce a remaining-block policy and verify the address. `verifiedNativeDeposit` implements the preflight for regtest/testnet4. Check the network independently in the sending wallet; native Phantom BTC support is mainnet, and Phantom testnet4 support is unverified. Use a network-compatible wallet/Bitcoin Core for the pilot.
3. Send directly to the verified script. The existing venue watcher and signed registration govern credit. No receipt from an external swap provider can mint a collateral balance.
4. Reuse `ui/venue/settle.js` and `docs/SHZ_MVP_COLLATERAL.md` for settlement, withdrawal and refund. Use the existing owner-approved agent grants in `ui/venue/agents.js` for fast bounded trading. An agent never receives the owner secret and may not withdraw.
5. A Phantom withdrawal destination can be a native BTC address on the matching network. Current venue supports regtest/testnet4 and full-account withdrawal; mainnet needs a separate reviewed release.

## Cross-chain routes

| Source | Destination | Plan |
| --- | --- | --- |
| Native BTC | Verified BTC collateral output | Direct send, no intermediary |
| SOL/SPL or ETH/ERC20 | BTC collateral output | NEAR Intents 1Click dry quote; Atomiq SOL devnet to BTC testnet4 isolated SDK pilot |
| SOL/SPL or ETH/ERC20 | LN invoice | Atomiq exact output to fixed BOLT11 invoice, or future NEAR HTLC adapter |
| LN invoice receipt | DLC collateral output | Separate, explicitly verified funding operation; no credit from preimage |
| Any | TAP asset | Disabled pending exact asset/bridge/obligation validation |

`routes.mjs` plans these paths and implements a NEAR 1Click read-only token discovery / dry-quote client. Resolve exact source and destination asset IDs and decimals from the published token registry and pin an allowlist; do not match by ticker alone. The quote builder only permits mainnet planning against BTC destinations. The venue deliberately has no live swap execution endpoint, invoice generation, provider credentials or automatic fallback. The isolated Atomiq pilot has explicitly gated SDK execution and refund methods. Never display a dry quote as a payable address. The API token, if needed in future, belongs on the backend.

## Agent follow-up / acceptance gates

- Review the implemented Solana Ed25519 and EVM EIP-191 wallet links in the existing wallet challenge machinery in `crates/shz-venue/src/wallet.rs`. Reuse link hash and owner consent; commit venue/network, wallet address, owner key, nonce, expiry. Verify signatures on server, atomically consume challenges, check wallet account changes, enforce expiry and revocation. EVM contract wallets require EIP-1271 support or explicit refusal. No Bitcoin-provider signing assumption for Phantom. External wallet identity does not grant custody/recovery of the separate SHZ owner key.
- Keep the testnet native collateral route as the first end-to-end case. Check local script and address before payment, pin network and batcher key independently, enforce refund horizon; replay wrong owner, wrong batcher, wrong network, stale address, reorg, repeated quote, repeated output and failed refund cases.
- Add Atomiq SDK as a pinned dependency in an isolated browser/server adapter; verify invoice amount, hash, beneficiary/session and expiry before execution, enforce wallet network, quote max input, fee cap, transaction allowlist, and recover/refund on failure. The direct LN route is enabled only after a real LDK/LND integration can verify incoming payment. An invoice preimage alone cannot prove an arbitrary payment to a colluding recipient.
- Use one native output per onboarding intent under current account semantics. For external swap delivery, choose an exact-output quote, verify provider support for the P2TR destination, enforce the refund address on the source chain and choose a conservative expiry based on block-height credit cutoff. Quote expiry is not a Bitcoin confirmation guarantee. No automatic second send on timeout. Credit only after the chain watcher confirms the correct outpoint and signed registration.
- Persist intent/quote IDs and outpoint uniqueness, provide recovery UI, independent verification and mainnet opt-in. Do not store production owner keys in localStorage (existing browser implementation is testnet-only). Do not deploy or send funds from CI.
- Run a local regtest account/withdraw/refund drill, then testnet4 small-value receipt with a compatible wallet. Provider testnet coverage must be separately established. Mainnet enablement requires a security review, live quotes and an explicit production collateral deployment.

## Sources (checked 2026-12-07)

- [Phantom supported chains](https://help.phantom.com/articles/what-blockchain-networks-does-phantom-support-41372840389651)
- [Phantom dApp connection limits](https://help.phantom.com/articles/29995498642195)
- [Phantom Bitcoin addresses](https://help.phantom.com/articles/supported-bitcoin-addresses-and-balances-in-phantom-21872962238355)
- [NEAR 1Click request format](https://docs.agentsonintents.com/integration/distribution-channels/1click-api/quickstart/making-a-request)
- [Atomiq smart chain to BTC/LN](https://docs.atomiq.exchange/sdk-guide/swaps/smart-chain-to-btc)
- Existing repo base: c9f6e934c8194ad34aa30d41d6b9a2a271b5dd49.

## Run

From repo root: `node --test integrations/chain-abstraction/*.test.mjs` (Node 22+). CI is scoped to this directory. Tests use fixtures and mocked HTTP; they do not establish live liquidity, provider support for P2TR, or on-chain execution.

## UI pilot limits

The UI uses a conservative minimum of 12 blocks between credit cutoff and refund and at least six blocks (or the configured confirmation count if higher) before the cutoff. These are pilot policies, not confirmation guarantees. The local batcher pin is entered via a prompt; mainnet UX and durable deployment configuration need review. Verification uses the venue node's reported tip, so a malicious venue can misreport chain freshness. A testnet4-compatible wallet is required; testnet3 shares the address prefix. The watcher does not prove absence of an unconfirmed payment. Verify the sending wallet/transaction before any retry. No automatic sending or collateral credit is introduced.

## External wallet link stage

The venue exposes POST `/api/wallet/external/challenge` and `/api/wallet/external/link`. The canonical identity is lowercase 32-byte Solana public key hex or 20-byte EVM EOA address hex. The challenge authenticates venue network, wallet kind, wallet identity, owner key, random nonce and expiries; the human-readable message and the BIP340 owner signature commit to the same link hash. The server verifies Ed25519 strictly or recovers a low-S EIP-191 signature, consumes an unexpired challenge once under the venue lock and persists the link. Replay capacity fails closed. Existing wallet expiry and owner-key semantics remain in force. No chain transaction is requested. No SIWE/EIP-1271, domain-bound SIWS, persistent revocation endpoint, mobile WalletConnect, production owner-key storage, or provider live test is included. Browser checks the provider account during linking; later wallet changes do not revoke the server-side owner authorization. Disconnect is local only. This is testnet-only. The existing agent grants, not wallet-link authorization, provide the trading-only scope. A lost owner key cannot be recovered from the external wallet.

## LN-INTENTS-01 provider stage

Atomiq documents SOL devnet / BTC testnet4 support, native tokens on testnets and direct smart-chain to BTC delivery using a proof-timelocked contract. Start with native SOL only. Atomiq is isolated from the venue UI and backend, with no provider key or funding command in CI. SDK target: `@atomiqlabs/sdk@8.9.6`, `@atomiqlabs/chain-solana@13.5.19`; see [SDK version](https://www.npmjs.com/package/@atomiqlabs/sdk) and [chain connector](https://www.jsdelivr.com/package/npm/@atomiqlabs/chain-solana). Install in a separate reviewed environment, lock transitive dependencies and configure both SDK `swapStorage` and `chainStorageCtor` hooks before calling the initializer. The factory sets `saveUninitializedSwaps: true` and `noSwapCache: true`; execution requires the exact quote to be recoverable from SDK storage before reserving the intent. The SDK imports/configuration and live LP are not verified by fixtures. Do not use a mainnet-funded signer. The adapter takes a linked Solana public key (hex) and signer source address, revalidates the devnet RPC genesis, pins the BTC account script and exact recipient, requests integer-satoshi exact output, checks token identity, input and estimated source fees, expiry, and fresh collateral state. Caps selected for the pilot: 100,000 sats, 1 devnet SOL including estimated source fees, 144 blocks remaining before credit cutoff and a refund expiry no more than 24 hours. These are guardrails, not hard on-chain gas caps or delivery guarantees. Source wallet must inspect transactions; no raw SDK transaction allowlist or independent source-chain transaction simulation is implemented.

The Node POSIX file journal reserves a single attempt per testnet owner before executing. The directory must be durable, private and shared by all pilot processes. No retry or cross-provider fallback after reservation; a crash, RPC error or uncertain result needs SDK storage/on-chain reconciliation. Persist the SDK swap itself and receipt before signing. Restore it through SDK storage for status/refund inspection. Refund requires a separate action-specific approval ID binding the swap and refund fee cap, a refundable SDK state, the original signer and an estimated fee cap. Source chain fee and refund state must be checked by the user. A result from either provider only indicates a candidate delivery; the existing Bitcoin watcher and owner registration decide collateral eligibility. Do not resubmit an old funding address if the venue changes its credit cutoff. No output is credited by the adapter. The venue watcher still needs a dedicated pending-output reservation and reorg/late-payment tests for deployment.

`near-funding.mjs` wraps the existing mainnet-only NEAR dry quote request with an independently pinned source/BTC asset pair, mainnet P2TR script check and input cap. Per 1Click API, EXACT_OUTPUT `amountIn` includes slippage; `minAmountIn` is the lower input bound. No payable address is returned. The current venue has no mainnet collateral, so this is a pricing prototype only; no NEAR execution or same-network live provider comparison.

### References

- https://docs.atomiq.exchange/sdk-guide/quick-start/
- https://docs.atomiq.exchange/sdk-guide/swaps/smart-chain-to-btc
- https://docs.atomiq.exchange/sdk-guide/quick-start/creating-quotes
- https://docs.atomiq.exchange/sdk-reference/api/atomiq-sdk/src/classes/ToBTCSwap
- https://docs.atomiq.exchange/sdk-guide/swap-management/refunds
- https://docs.agentsonintents.com/api-reference/oneclick/request-a-swap-quote

Run the offline tests with `node --test integrations/chain-abstraction/*.test.mjs`. Next gate: lock and import the actual SDK, dry quote from a faucet-funded Solana devnet wallet to a testnet4 venue, demonstrate recovery after a restarted process, then explicitly authorize a small testnet transaction. No deployment or funds movement in this PR stage.
