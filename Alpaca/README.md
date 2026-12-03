# Alpaca Desk · SHZ / v0.2

Local options terminal using the dark trading-desk design language of [SatsHedgeZero](https://github.com/patrickdugan/SatsHedgeZero/tree/main/ui). Source-only, no runtime npm packages, no external UI assets or telemetry. Node.js 20+.

## Start on Windows

1. Clone this repository and enter its `Alpaca/` directory (or extract the standalone ZIP). Install Node.js 20 or newer if necessary (https://nodejs.org/).
2. Double-click `START_WINDOWS.cmd` or open a terminal in the folder and run `npm start`.
3. Open **http://127.0.0.1:4174**. The initial positions and quotes are **illustrative demo data**, fictional IBIT positions, not broker records.
4. Click API connection. Choose **Paper** first; enter the matching Alpaca API key and secret on your local machine. Select indicative or entitled OPRA data. After connecting, the actual broker state replaces demo data. Never paste credentials in a chat or commit them to a repository.
5. Test close, cancel, partial fill and multi-leg order behavior on your paper account before considering live use. Live requires separate live credentials and typed `SEND LIVE` for each submission or replacement. No authenticated live or paper trades have been tested by the author of this prototype. Automated runs require their own typed `FISH PAPER` or `FISH LIVE` authorization.

## Close an unwanted position

Click **Sell to close** on a long row (or **Buy to close** on a short row). The ticket locks the action and pre-fills the full signed-position quantity; choose a smaller whole quantity if desired. Enter a limit, or click Bid/Mid/Ask to copy the displayed price, then review and type the confirmation. Quote selection does not change intent. Refreshes retain the ticket. Reset clears the action and price. The backend checks contract metadata, current positions, available quantity and outstanding orders before submitting, and sends an explicit `position_intent`. A conflicting open order blocks submission. Open/close status is controlled by the broker; other trading clients can introduce races, so use one client for order entry.

## Orders and combos

Cancel sends one DELETE and tracks the broker status. A pending cancel is not a confirmed cancellation; a fill can occur while waiting. Reprice uses PATCH for an eligible single-leg limit order, changing price only. Cancel/reprice outcomes and fills remain broker-authoritative. All new orders are LIMIT/DAY, including combos. For a combo, select a contract and explicit intent, add the leg, repeat for each contract (2–4 legs of the same underlying), edit ratios, and enter net limit (positive debit, negative credit). Review before submission. Alpaca's approved options level and validations apply.

Manual orders have no automatic retries. If submission or replacement has an unknown outcome, the server locks new submissions and offers lookup by the client order ID. If lookup fails, check the broker account and support before any restart/resubmission. The manual order lock is in memory and does not survive restart. The mid-fisher has a separate persisted recovery journal. Stopping the app or disconnecting does not cancel existing broker orders. Do not use this prototype for latency-sensitive automated market making. State polling is approximately every four seconds plus request time; chain loads are manual. Quotes are not guaranteed executable. Free indicative quotes are modified and trades delayed. OPRA requires entitlement. Chain results can be truncated; use expiry filters. The app does not implement account maintenance, exercise/assignment, alerts, streaming, or a fully featured broker replacement.

## Mid-fisher / native combo execution (v0.2)

1. Build a single-leg position ticket or a 2–4-leg combo. Use **Combo close leg** on a position row to append its correct close intent. Adjust units and ratios, then click **Fish for midpoint / combo**.
2. On the Execution tab, enter your immutable worst signed net price. A positive price is a maximum debit; a negative price is a minimum credit. For example, `-0.95` means receive at least $95 per strategy unit. The midpoint shortcut copies the displayed synthetic midpoint as your cap. Check the source and freshness; the server refreshes quotes before submitting.
3. Default: start 2 ticks better than the synthetic midpoint, rest 10 seconds, move 1 tick toward the midpoint, no concession past mid, 90-second target runtime, max 8 submissions, 60-second max quote age. Adjust as needed. Tick size is user-selected ($0.01 / $0.05 / $0.10); Alpaca may reject prices/strategies that violate its rules. Enable natural-price reach only if you explicitly want it; natural prices are leg-derived, not guaranteed combo liquidity or passive maker execution.
4. Review frozen symbols, intents, ratios, quantity, net limit and all execution bounds. Type `FISH PAPER` (recommended first) or `FISH LIVE`. Indicative quotes require an explicit acknowledgment because they are modified, unlike subscribed OPRA quotes. No credentials or orders leave your machine except through the local server's requests to Alpaca.
5. Monitor the log. STOP / CANCEL stops further submissions and requests cancellation of the current order. A cancel can race a fill. Wait for terminal status; closing the browser does not stop the local engine. The duration is a target for stopping new submissions and requesting cancellation, not a guaranteed execution/cancellation deadline.

### Pricing and execution policy

All strategy costs are signed per share: `low = sum(buy ratio * bid) - sum(sell ratio * ask)`, `high = sum(buy ratio * ask) - sum(sell ratio * bid)`, `mid=(low+high)/2`. Lower signed cost is always more favorable. A single sell is converted to a positive broker limit with its explicit sell side. For a native combo the signed limit goes to Alpaca as `order_class=mleg`, `qty` strategy units, and explicit `ratio_qty`, `side`, `position_intent` on every leg. Supported combinations depend on Alpaca's options approval, margin, routing, and strategy rules. There is no leg-by-leg fallback. The synthetic book comes from separate legs and is not an actual complex-order book; implied execution and maker status are not guaranteed.

Each reprice uses cancel → broker terminal verification → fresh quote/position/order validation → new limit. A pending cancel or ambiguous response never permits overlapping submissions. Partial fills cancel the remaining strategy and stop; inspect the actual residual book and explicitly authorize another run. Even a zero-fill parent cancellation requires consistent nested leg fill quantities for a combo. Stale, crossed or missing quotes stop the engine; a price outside the authorized range prevents submission. A single engine is active at a time. Manual order mutation is blocked while the engine runs or has unresolved state. Do not use other clients or multiple copies of the app to trade the same contracts concurrently.

The engine writes `.fish-recovery.json` before each submission. It contains account identifier, environment, order/client IDs and strategy parameters, but no keys. On restart, reconnect to the original account/environment and click **Recover unresolved order**. Recovery looks up and, if still working, cancels the recorded order, then verifies terminal status and fill counts. Unknown submissions that cannot be located remain locked; contact Alpaca or verify the authoritative account ledger before manually repairing the recovery file. Never delete the journal to bypass a lock. This journal is local to this installation; do not move/delete it during an active run. Do not shut down the server with a working order; DAY orders can remain active at the broker after process termination. The journal reduces restart risk but is not a distributed or exchange-side lock. The manual order path retains its earlier in-memory uncertainty handling.

Execution uses approximately two-second order status polling, plus network time, and REST snapshot refreshes. It is a patient, bounded limit-price execution algorithm, not a latency-sensitive market maker. Market close, stale quotes, rate limits, network or broker errors may prevent a fill or prompt a recovery lock. No real brokerage order has been sent during development. Mocked lifecycle tests cover cancel/fill races, partial combo fills, lost requests, price bounds and persistent recovery. Paper test with your actual account before enabling live execution.

## Visualizer

Import positions or add manual legs and edit signed quantities, entry marks, IV, and multipliers. Use the scenario price, IV shock, rate and days-forward controls. Model P&L, delta shares, gamma, theta, vega and optional BTC equivalent delta are displayed; BTC reference and ETF reference must be set contemporaneously by the user. All legs should share one underlying. Chart horizon stops at earliest expiry so calendar/diagonal curves do not incorrectly assume a single common expiration. At expiry it models intrinsic value, not actual exercise/assignment. Black–Scholes is European, with fixed rate and no dividend yield, fees, slippage or early exercise. Option expiration time is approximated as 21:00 UTC; actual expiry/cutoff can differ. Option order execution supports standard contracts only; confirm deliverables with the broker.

## Security / tests

Loopback-only HTTP server; strict Host and Origin checks, per-process request token, CSP, fixed Alpaca HTTPS hosts, no stored secrets, no API key returned to browser. Local malware, other processes or untrusted users on the machine are outside this protection model. Credentials remain in server RAM until disconnect or exit. API access has real trading authority, so review source and test with paper first.

`npm test` runs 24 math, order-validation, midpoint pricing and mocked execution lifecycle tests. Browser controls and charts were smoke-tested offline using Chromium; localhost navigation in the test environment was restricted, so this was an offline DOM test and not a full browser/API integration. Actual broker integration (including live and paper orders) remains untested. The server's local HTTP routes were smoke-tested separately. Source is provided to permit further testing and review.

## API references

- https://docs.alpaca.markets/us/docs/options-trading
- https://docs.alpaca.markets/us/reference/postorder
- https://docs.alpaca.markets/us/reference/patchorderbyorderid-1
- https://docs.alpaca.markets/us/reference/optionchain
- https://docs.alpaca.markets/us/reference/optionsnapshots
- https://docs.alpaca.markets/us/reference/get-option-contract-symbol_or_id

Next steps: authenticated paper end-to-end test, trade_updates WebSocket, OPRA streaming, partial-fill residual continuation, combo-book discovery, broker-specific tick validation and latency telemetry.

Additional API reference: https://docs.alpaca.markets/us/reference/getorderbyclientorderid and https://docs.alpaca.markets/us/reference/getorderbyorderid-1.
